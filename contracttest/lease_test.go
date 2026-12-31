package contracttest

import (
	"os"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/shield"
)

// A real AgentShield denies a lease under the shipped policy, and asks a person
// once the operator narrows that rule and gives a role the permission.
func TestLeasesUnderARealAgentShield(t *testing.T) {
	data, err := os.ReadFile("../policy/whimsey.toml")
	if err != nil {
		t.Fatal(err)
	}
	const rule = `when   = 'call.tool.startsWith("lease")'`
	narrowed := strings.Replace(string(data), rule, `when   = 'call.tool.startsWith("lease") && call.server != "github"'`, 1)
	if narrowed == string(data) {
		t.Fatal("the rule is not in the shipped policy")
	}
	lease := tool("github", "lease", model.RiskIrreversible)
	lease.floor, lease.internal = model.FloorAsk, false

	for name, c := range map[string]struct {
		policy, role string
		action       shield.Action
		rule         string
	}{
		"as shipped":               {string(data), testerRole, shield.Refuse, "no-leases"},
		"narrowed":                 {narrowed, testerRole, shield.Hold, ""},
		"narrowed, without a role": {narrowed, "\n[[role]]\nname  = \"tester\"\nallow = [\"github:get_file\"]\n", shield.Refuse, ""},
	} {
		p := startBare(t)
		p.asAdmin("POST", "/v1/authz/policies?activate=1", c.policy+c.role, 201, nil)
		p.addAgent("fix-bot", "tester")
		d, code := p.authorize(p.claims("fix-bot"), lease.tree(t))
		if d.Action != c.action || c.rule != "" && d.Rule != c.rule {
			t.Errorf("%s: %+v %s", name, d, code)
		}
	}
}
