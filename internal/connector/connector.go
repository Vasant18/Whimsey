// Package connector defines what a provider's code is: tools that validate,
// describe, build and filter, and never touch the network or a credential.
package connector

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/schema"
)

// DefaultMaxResult caps a result; a tool may only lower it.
const DefaultMaxResult = 256 << 10

// CutField is the result field that counts the fields cut to their Longest.
const CutField = "cut"

// Info describes a tool. Its zero values are the careful ones.
type Info struct {
	Name        string
	Version     int // bumps when rendering or building changes
	Risk        model.Risk
	Description string
	Args        *schema.Compiled
	Rights      []string // what the provider must grant, such as "issues:write"

	EffectKeys  []string // every key Render may put in an effect, nested ones too
	ContentKeys []string // of those, the ones recorded as a hash and a length

	// ResultFields are all of a result that reaches the agent, as paths such as
	// "title" or "customer.name". A list on the way applies to each element.
	// None means nothing.
	ResultFields []string
	// Longest is the bytes a text field is cut to once searched, by its path.
	Longest map[string]int

	ContentTypes []string // response types that are read
	MaxResult    int      // bytes; 0 means DefaultMaxResult

	TrustedResult bool // false: the result holds text someone else could have written
	Verified      bool // false: shown as "early", not yet run against the real provider
}

// ResultLimit is the size a result is cut at.
func (i Info) ResultLimit() int {
	if i.MaxResult > 0 && i.MaxResult < DefaultMaxResult {
		return i.MaxResult
	}
	return DefaultMaxResult
}

// Result is what Filter keeps of a response.
type Result struct {
	Data  any      // only listed fields, of the types strictjson.Decode returns
	Notes []string // written by the connector, never by the provider
}

// Tool is one action of a connection.
type Tool interface {
	Info() Info
	// Render checks the connection's bounds and returns the effect.
	Render(args schema.Value, c Connection) (model.Effect, error)
	// Check applies the bounds again to an effect just before it runs.
	Check(e model.Effect, c Connection) error
	Build(e model.Effect) (model.Request, error)
	Filter(r model.Response) (Result, error)
}

// Shaped is a tool whose result depends on what the call asked for as well as
// on the answer, such as how many comments to show. Filter must still be whole:
// it is what runs where no effect is known.
type Shaped interface {
	Tool
	FilterFor(r model.Response, e model.Effect) (Result, error)
}

// Connector is the code for one provider.
type Connector interface {
	Name() string
	Version() int
	// Tools refuses a connection the connector cannot enforce, such as one
	// with an unknown bound.
	Tools(c Connection) ([]Tool, error)
}

// CheckInfo refuses a tool that could not be shown to an approver or listed to
// an agent.
func CheckInfo(i Info) error {
	switch {
	case !model.ValidToolName(i.Name):
		return errors.New("tool: bad name")
	case i.Version < 1:
		return fmt.Errorf("tool %s: the version starts at 1", i.Name)
	case !i.Risk.Valid():
		return fmt.Errorf("tool %s: unknown risk", i.Name)
	case i.Description == "" || CheckLine(i.Description) != nil:
		return fmt.Errorf("tool %s: needs a description of visible characters", i.Name)
	case i.Args == nil:
		return fmt.Errorf("tool %s: no argument schema", i.Name)
	case i.MaxResult < 0 || i.MaxResult > DefaultMaxResult:
		return fmt.Errorf("tool %s: the result cap is %d bytes, over the limit of %d", i.Name, i.MaxResult, DefaultMaxResult)
	}
	for n, key := range i.EffectKeys {
		reserved := slices.ContainsFunc([]string{"external", "risk", "tool", "tool_version"}, func(r string) bool {
			return strings.EqualFold(r, key)
		})
		if !model.ValidKey(key) || reserved || slices.Contains(i.EffectKeys[:n], key) {
			return fmt.Errorf("tool %s: effect key %q cannot be used", i.Name, key)
		}
	}
	for _, key := range i.ContentKeys {
		if !slices.Contains(i.EffectKeys, key) {
			return fmt.Errorf("tool %s: content key %q is not an effect key", i.Name, key)
		}
	}
	if err := checkFields(i.ResultFields); err != nil {
		return fmt.Errorf("tool %s: %w", i.Name, err)
	}
	for field, most := range i.Longest {
		if most < 1 || field == CutField || !slices.Contains(i.ResultFields, field) || !slices.Contains(i.ResultFields, CutField) {
			return fmt.Errorf("tool %s: field %q cannot be given a length", i.Name, field)
		}
	}
	return nil
}

// checkFields refuses a list that could mean two things: a path twice, a path
// that is also the start of another, or two names that differ only in case.
func checkFields(fields []string) error {
	for n, field := range fields {
		parts := strings.Split(field, ".")
		if slices.ContainsFunc(parts, func(p string) bool { return !model.ValidKey(p) }) {
			return fmt.Errorf("result field %q cannot be used", field)
		}
		for _, other := range fields[:n] {
			theirs := strings.Split(other, ".")
			for k := range min(len(parts), len(theirs)) {
				if parts[k] != theirs[k] {
					if strings.EqualFold(parts[k], theirs[k]) {
						return fmt.Errorf("result fields %q and %q differ only in case", other, field)
					}
					break
				}
				if k == min(len(parts), len(theirs))-1 {
					return fmt.Errorf("result fields %q and %q overlap", other, field)
				}
			}
		}
	}
	return nil
}

// CheckEffect holds an effect to what its tool declared, so a rendering fault
// cannot lower the risk or add something nobody listed.
func CheckEffect(i Info, e model.Effect) error {
	if e.Tool != i.Name || e.ToolVersion != i.Version || e.Risk != i.Risk {
		return fmt.Errorf("tool %s: the effect names another tool, version or risk", i.Name)
	}
	if err := e.Validate(); err != nil {
		return err
	}
	return declared(i, e.Fields)
}

func declared(i Info, v any) error {
	switch t := v.(type) {
	case []any:
		for _, x := range t {
			if err := declared(i, x); err != nil {
				return err
			}
		}
	case map[string]any:
		for k, x := range t {
			if !slices.Contains(i.EffectKeys, k) {
				return fmt.Errorf("tool %s: the effect has a key the tool does not declare", i.Name)
			}
			if err := declared(i, x); err != nil {
				return err
			}
		}
	}
	return nil
}

// Registry holds the connectors built into the binary.
type Registry struct{ byName map[string]Connector }

func NewRegistry(connectors ...Connector) (*Registry, error) {
	r := &Registry{byName: map[string]Connector{}}
	for _, c := range connectors {
		if c == nil || !model.ValidConnectionName(c.Name()) || c.Version() < 1 {
			return nil, errors.New("registry: a connector needs a name and a version")
		}
		if r.byName[c.Name()] != nil {
			return nil, fmt.Errorf("registry: %s is registered twice", c.Name())
		}
		r.byName[c.Name()] = c
	}
	return r, nil
}

// Version is a connector's, which is part of a connection's own version.
func (r *Registry) Version(name string) (int, bool) {
	c := r.byName[name]
	if c == nil {
		return 0, false
	}
	return c.Version(), true
}

// Tools returns a connection's tools by name, each one checked.
func (r *Registry) Tools(c Connection) (map[string]Tool, error) {
	if err := c.Check(); err != nil {
		return nil, err
	}
	connector := r.byName[c.Connector]
	if connector == nil {
		return nil, fmt.Errorf("connection %s: no connector %q", c.Name, c.Connector)
	}
	list, err := connector.Tools(c)
	if err != nil {
		return nil, fmt.Errorf("connection %s: %w", c.Name, err)
	}
	tools := map[string]Tool{}
	for _, t := range list {
		if t == nil {
			return nil, fmt.Errorf("connection %s: a tool is missing", c.Name)
		}
		info := t.Info()
		if err := CheckInfo(info); err != nil {
			return nil, fmt.Errorf("connection %s: %w", c.Name, err)
		}
		if err := checkGuarded(t, info); err != nil {
			return nil, fmt.Errorf("connection %s: %w", c.Name, err)
		}
		if tools[info.Name] != nil {
			return nil, fmt.Errorf("connection %s: two tools are called %s", c.Name, info.Name)
		}
		tools[info.Name] = t
	}
	for _, name := range c.Unattended {
		if t := tools[name]; t == nil || t.Info().Risk != model.RiskIrreversible {
			return nil, fmt.Errorf("connection %s: unattended lists %q, which is not an irreversible tool", c.Name, name)
		}
	}
	return tools, nil
}
