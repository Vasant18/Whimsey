package shield

import (
	"encoding/json"
	"os"
	"regexp"
	"testing"

	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/policy"
)

var denyLeases = regexp.MustCompile(`(?m)^\[\[rule\]\]\nname +=.*\nwhen += 'call\.tool\.startsWith\("lease"\)'\neffect += "deny"$`)

// The shipped policies deny the tool a lease is asked as, and where an operator
// allows it, a lease still asks: a plain allow is not taken. A real AgentShield
// is asked in contracttest.
func TestLeasesAreDeniedThenAsk(t *testing.T) {
	shipped := map[string]string{"policy/whimsey.toml": policy.Shipped}
	for _, name := range []string{"company", "microsoft-atlassian"} {
		data, err := os.ReadFile("../../examples/" + name + "/policy.toml")
		if err != nil {
			t.Fatal(err)
		}
		shipped["examples/"+name] = string(data)
	}
	for name, text := range shipped {
		if !denyLeases.MatchString(text) {
			t.Errorf("%s does not deny leases", name)
		}
	}

	lease, err := model.CallTree(
		model.Context{Connection: "github", ConnectionVersion: "9c1f04d2a7b35e60", Floor: model.FloorAsk},
		model.Effect{Tool: "lease", ToolVersion: 1, Risk: model.RiskIrreversible, External: true, Fields: map[string]any{"grant": "push-fix"}})
	if err != nil {
		t.Fatal(err)
	}
	a := agent(t)
	s := newStub(t, says(200, `{"decision":"allow","step":"allowed","reason":"r","agent":"support-bot","permission":"github:lease"}`))
	d, err := client(t, s.URL).Authorize(background(), a, lease)
	if d.Action != Refuse || codeOf(err) != model.CodeFloorNotMet {
		t.Errorf("allowed without a person: %d, %v", d.Action, err)
	}
	var sent map[string]json.RawMessage
	if err := json.Unmarshal(s.requests()[0].body, &sent); err != nil {
		t.Fatal(err)
	}
	if string(sent["server"]) != `"github"` || string(sent["tool"]) != `"lease"` || string(sent["require_approval"]) != "true" {
		t.Errorf("sent %s %s %s", sent["server"], sent["tool"], sent["require_approval"])
	}
}
