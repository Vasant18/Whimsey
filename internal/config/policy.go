package config

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/pelletier/go-toml/v2"

	"github.com/Vasant18/whimsey/internal/broker"
	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/safeout"
)

// policyFile is the part of an AgentShield policy that Whimsey has a view on.
// What is well formed is for veilctl to say.
type policyFile struct {
	Anonymous string `toml:"anonymous"`
	Approvers int    `toml:"approvers"`
	Role      []struct {
		Name  string   `toml:"name"`
		Allow []string `toml:"allow"`
		Ask   []string `toml:"ask"`
	} `toml:"role"`
	Rule []struct {
		Name   string `toml:"name"`
		When   string `toml:"when"`
		Effect string `toml:"effect"`
	} `toml:"rule"`
}

// The rules that keep a floor in view: nothing narrower counts.
var floorRules = []string{
	`call.args.ctx.floor == "ask"`,
	`has(call.args.ctx) && call.args.ctx.floor == "ask"`,
}

// CheckPolicy looks at an AgentShield policy for what would let more through
// than the connections mean. notes are not faults.
func CheckPolicy(data []byte, links []broker.Link, registry *connector.Registry) (findings, notes []string, err error) {
	if len(data) > maxConfig {
		return nil, nil, fmt.Errorf("policy: over the limit of %d bytes", maxConfig)
	}
	var p policyFile
	if err := toml.Unmarshal(data, &p); err != nil {
		return nil, nil, errors.New("policy: not TOML: " + safeout.Line(err.Error()))
	}
	find := func(format string, args ...any) {
		findings = append(findings, safeout.Line(fmt.Sprintf(format, args...)))
	}
	if p.Anonymous != "deny" {
		find(`anonymous is not "deny"`)
	}
	floor := false
	for _, r := range p.Rule {
		when := strings.Join(strings.Fields(r.When), " ")
		floor = floor || r.Effect == "ask" && slices.Contains(floorRules, when)
	}
	if !floor {
		find("no rule asks when call.args.ctx.floor is \"ask\"")
	}

	tools := map[string]map[string]connector.Tool{}
	lends := map[string]bool{}
	for _, l := range links {
		lends[l.Connection.Name] = l.Connection.Lease != nil
		t, err := registry.Tools(l.Connection)
		if err != nil {
			return nil, nil, errors.New(safeout.Line(err.Error()))
		}
		tools[l.Connection.Name] = t
	}
	for _, role := range p.Role {
		for i, list := range [][]string{role.Allow, role.Ask} {
			outright := i == 0
			for _, permission := range list {
				server, tool, ok := strings.Cut(permission, ":")
				if !ok {
					find("role %s: %q is not connection:tool", role.Name, permission)
					continue
				}
				servers, known := 0, 0
				// Whimsey's own tool is there whatever is connected.
				if match(server, model.ReservedConnection) && match(tool, model.ExportTool) {
					servers, known = 1, 1
					// AgentShield reads none as one.
					if p.Approvers < 2 {
						find("role %s: %q lets one person approve %s:%s, which gives out every secret; set approvers = 2 or more",
							role.Name, permission, model.ReservedConnection, model.ExportTool)
					}
					if outright {
						find("role %s: %q allows %s:%s, which cannot be undone, without a person",
							role.Name, permission, model.ReservedConnection, model.ExportTool)
					}
				} else if server == model.ReservedConnection {
					servers = 1
				}
				for name, all := range tools {
					if !match(server, name) {
						continue
					}
					servers++
					// Not flagged when allowed outright: a lease asks whatever a
					// policy says.
					if lends[name] && match(tool, "lease") {
						known++
					}
					for toolName, t := range all {
						if !match(tool, toolName) {
							continue
						}
						known++
						if outright && t.Info().Risk == model.RiskIrreversible {
							find("role %s: %q allows %s:%s, which cannot be undone, without a person", role.Name, permission, name, toolName)
						}
					}
				}
				switch {
				case servers == 0:
					notes = append(notes, safeout.Line(fmt.Sprintf("role %s: %q names no connection that is configured here", role.Name, permission)))
				case known == 0:
					find("role %s: %q names no tool", role.Name, permission)
				}
			}
		}
	}
	return findings, notes, nil
}

// match is AgentShield's glob: * is any run, empty included.
func match(pattern, s string) bool {
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return pattern == s
	}
	if !strings.HasPrefix(s, parts[0]) {
		return false
	}
	s = s[len(parts[0]):]
	for _, part := range parts[1 : len(parts)-1] {
		i := strings.Index(s, part)
		if i < 0 {
			return false
		}
		s = s[i+len(part):]
	}
	return strings.HasSuffix(s, parts[len(parts)-1])
}
