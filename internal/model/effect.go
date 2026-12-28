package model

import (
	"bytes"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/Vasant18/whimsey/internal/strictjson"
)

// Risk is how much a tool can do.
type Risk string

const (
	RiskRead         Risk = "read"
	RiskWrite        Risk = "write"
	RiskIrreversible Risk = "irreversible"
)

func (r Risk) Valid() bool { return r == RiskRead || r == RiskWrite || r == RiskIrreversible }

// Floor is the least Whimsey accepts from AgentShield for a call.
type Floor string

const (
	FloorNone Floor = "none"
	FloorAsk  Floor = "ask"
)

// MaxTreeBytes bounds a call tree. Its text is longer than its canonical
// bytes, so a longer tree could never be shown to an approver.
const MaxTreeBytes = 1 << 20

// Effect is the complete, normalised description of one call. It is shown to
// the approver, hashed, and is the only input to the request builder.
type Effect struct {
	Tool        string
	ToolVersion int
	Risk        Risk
	External    bool
	Fields      map[string]any // string, int64, bool, []any and map[string]any
}

// Context is what Whimsey adds beside the effect. Nothing in it changes with
// time, so the same call has the same bytes and finds the same approval.
type Context struct {
	Connection        string
	ConnectionVersion string
	Floor             Floor
	Tainted           bool
}

// secretNamed is AgentShield's pattern: it hides such a value from the
// approver, and then refuses the approval.
var secretNamed = regexp.MustCompile(`(?i)secret|token|passw|credential|authorization|api[_-]?key|private|cookie|session`)

// SecretNamed reports a key that no effect may use.
func SecretNamed(key string) bool { return secretNamed.MatchString(key) }

// ValidKey reports whether a key may appear in an effect's fields.
func ValidKey(key string) bool {
	if key == "" || len(key) > 128 || SecretNamed(key) {
		return false
	}
	for i := 0; i < len(key); i++ {
		if key[i] < ' ' || key[i] > '~' {
			return false
		}
	}
	return true
}

var reservedKeys = []string{"external", "risk", "tool", "tool_version"}

// Validate checks that the effect can be shown and hashed as it stands.
func (e Effect) Validate() error {
	switch {
	case !ValidToolName(e.Tool):
		return errors.New("effect: bad tool name")
	case e.ToolVersion < 1:
		return errors.New("effect: the tool version starts at 1")
	case !e.Risk.Valid():
		return errors.New("effect: unknown risk")
	}
	for key := range e.Fields {
		for _, reserved := range reservedKeys {
			if strings.EqualFold(key, reserved) {
				return fmt.Errorf("effect: a tool cannot set %q", reserved)
			}
		}
	}
	if e.Fields == nil {
		return nil
	}
	return checkField(e.Fields, 0)
}

// The key is not quoted: in an imported operation it is not Whimsey's own.
func checkField(v any, depth int) error {
	if depth > strictjson.MaxDepth {
		return errors.New("effect: nested too deeply")
	}
	switch t := v.(type) {
	case string, int64, bool:
		return nil
	case []any:
		if t == nil {
			return errors.New("effect: a nil list")
		}
		for _, x := range t {
			if err := checkField(x, depth+1); err != nil {
				return err
			}
		}
		return nil
	case map[string]any:
		if t == nil {
			return errors.New("effect: a nil object")
		}
		for k, x := range t {
			if !ValidKey(k) {
				return errors.New("effect: a key is not printable ASCII or is named like a secret")
			}
			if err := checkField(x, depth+1); err != nil {
				return err
			}
		}
		return nil
	}
	return fmt.Errorf("effect: a %T value cannot be shown", v)
}

func (c Context) validate() error {
	switch {
	case c.Connection != ReservedConnection && !ValidConnectionName(c.Connection):
		return errors.New("call tree: bad connection name")
	case !ValidConnectionVersion(c.ConnectionVersion):
		return errors.New("call tree: bad connection version")
	case c.Floor != FloorNone && c.Floor != FloorAsk:
		return errors.New("call tree: unknown floor")
	}
	return nil
}

// CallTree is the canonical {"ctx", "effect"} sent to AgentShield. Its hash is
// the effect hash.
func CallTree(c Context, e Effect) ([]byte, error) {
	if err := c.validate(); err != nil {
		return nil, err
	}
	if err := e.Validate(); err != nil {
		return nil, err
	}
	effect := map[string]any{
		"external": e.External, "risk": string(e.Risk), "tool": e.Tool, "tool_version": int64(e.ToolVersion),
	}
	for k, v := range e.Fields {
		effect[k] = v
	}
	out, err := strictjson.Canonical(map[string]any{
		"ctx": map[string]any{
			"connection": c.Connection, "connection_version": c.ConnectionVersion,
			"floor": string(c.Floor), "tainted": c.Tainted,
		},
		"effect": effect,
	})
	if err != nil {
		return nil, fmt.Errorf("call tree: %w", err)
	}
	if len(out) > MaxTreeBytes {
		return nil, fmt.Errorf("call tree: %d bytes, over the limit of %d", len(out), MaxTreeBytes)
	}
	return out, nil
}

// ParseCallTree reads back the bytes CallTree wrote, and nothing else: what is
// executed from a stored tree is exactly what was hashed and approved.
func ParseCallTree(data []byte) (Context, Effect, error) {
	bad := func() (Context, Effect, error) {
		return Context{}, Effect{}, errors.New("call tree: not a tree Whimsey wrote")
	}
	v, err := strictjson.Decode(data, MaxTreeBytes)
	if err != nil {
		return bad()
	}
	root, _ := v.(map[string]any)
	ctx, _ := root["ctx"].(map[string]any)
	effect, _ := root["effect"].(map[string]any)
	if len(root) != 2 || len(ctx) != 4 || effect == nil {
		return bad()
	}
	var c Context
	c.Connection, _ = ctx["connection"].(string)
	c.ConnectionVersion, _ = ctx["connection_version"].(string)
	floor, _ := ctx["floor"].(string)
	c.Floor = Floor(floor)
	c.Tainted, _ = ctx["tainted"].(bool)

	var e Effect
	e.Tool, _ = effect["tool"].(string)
	risk, _ := effect["risk"].(string)
	e.Risk = Risk(risk)
	e.External, _ = effect["external"].(bool)
	toolVersion, _ := effect["tool_version"].(int64)
	e.ToolVersion = int(toolVersion)
	for _, key := range reservedKeys {
		delete(effect, key)
	}
	e.Fields = effect

	// A missing or mistyped value above reads as its zero, which writes back
	// as different bytes.
	again, err := CallTree(c, e)
	if err != nil || !bytes.Equal(again, data) {
		return bad()
	}
	return c, e, nil
}
