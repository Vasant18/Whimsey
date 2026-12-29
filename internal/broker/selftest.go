//go:build unix

package broker

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/token"
)

// LiveCheck is what became of one read tool of a connection, without a word of
// what the provider holds.
type LiveCheck struct {
	Tool    string `json:"tool"`
	Outcome string `json:"outcome"` // ok, held, failed or skipped
	Detail  string `json:"detail,omitempty"`
}

// LiveSelftest runs each read tool of a connection once, as the agent of the
// claims, against the target its [selftest] table names. The calls are decided
// and recorded as any other; only the shape of an answer is given back.
func (b *Broker) LiveSelftest(ctx context.Context, claims token.Claims, connection string) ([]LiveCheck, error) {
	if claims.Bearer() == "" || claims.Agent == "" {
		return nil, refuse(model.CodeUnauthenticated, "the call has no verified token")
	}
	if !b.usable() {
		return nil, errSealed
	}
	l := b.link(connection)
	if l == nil || !l.conn.Allows(claims.Agent) {
		return nil, errNotFound
	}
	out := []LiveCheck{}
	for _, name := range slices.Sorted(maps.Keys(l.tools)) {
		info := l.tools[name].Info()
		if info.Risk != model.RiskRead || !claims.Permits(connection, name) {
			continue
		}
		args, needs, err := probe(info.Args, l.conn.Selftest.Target, b.clock.Now())
		if err != nil {
			return nil, err
		}
		if needs != "" {
			out = append(out, LiveCheck{name, "skipped", "it needs " + needs})
			continue
		}
		got, err := b.CallTool(ctx, claims, connection, name, args)
		switch {
		case err != nil:
			e := b.asModel(err)
			out = append(out, LiveCheck{name, "failed", string(e.Code) + ": " + e.Message})
		case got.Pending:
			out = append(out, LiveCheck{name, "held", "call " + got.CallID + " waits for approval " + got.Approval})
		default:
			out = append(out, LiveCheck{name, "ok", shape(got.Result.Data, 0)})
		}
	}
	return out, nil
}

// probe fills the arguments a tool requires from the connection's test target
// and the time. needs names one it cannot.
func probe(schema json.Marshaler, target string, now time.Time) (args map[string]any, needs string, err error) {
	written, err := schema.MarshalJSON()
	if err != nil {
		return nil, "", err
	}
	var s struct {
		Required []string `json:"required"`
	}
	if err := json.Unmarshal(written, &s); err != nil {
		return nil, "", err
	}
	args = map[string]any{}
	for _, name := range s.Required {
		switch {
		case name == "from" || name == "to":
			day := map[string]int{"from": -1, "to": 1}[name]
			args[name] = now.UTC().AddDate(0, 0, day).Format(time.RFC3339)
		case target != "" && (name == "repo" || name == "channel" || name == "label" || name == "calendar"):
			args[name] = target
		case name == "repo" || name == "channel" || name == "label" || name == "calendar":
			return nil, "a [selftest] target in the connection file", nil
		default:
			return nil, "the argument " + name, nil
		}
	}
	return args, "", nil
}

// shape names the kinds and keys of a result, never a value.
func shape(v any, depth int) string {
	switch t := v.(type) {
	case nil:
		return "nothing"
	case string:
		return "text"
	case bool:
		return "true or false"
	case []any:
		if len(t) == 0 {
			return "an empty list"
		}
		return fmt.Sprintf("%d of %s", len(t), shape(t[0], depth+1))
	case map[string]any:
		if depth > 3 {
			return "an object"
		}
		var fields []string
		for _, k := range slices.Sorted(maps.Keys(t)) {
			fields = append(fields, k+": "+shape(t[k], depth+1))
		}
		return "{" + strings.Join(fields, ", ") + "}"
	}
	return "a number"
}
