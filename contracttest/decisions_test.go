package contracttest

import (
	"context"
	"testing"

	"github.com/Vasant18/whimsey/internal/decisions"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/strictjson"
)

// What log verify reads is what a real control plane serves: the hashes chain,
// and an allow is found by agent, token, connection, tool, effect hash and step.
func TestARealDecisionExportChains(t *testing.T) {
	p := start(t)
	p.addAgent("support-agent", "tester")
	claims := p.claims("support-agent")
	read := call{connection: "github", tool: "get_issue", version: "9c1f04d2a7b35e60", risk: model.RiskRead,
		floor: model.FloorNone, internal: true, toolVersion: 1, fields: map[string]any{"repo": "acme/a <b>"}}
	tree := read.tree(t)
	for range 2 {
		d, err := p.client.Authorize(context.Background(), claims, tree)
		if err != nil {
			t.Fatal(err)
		}
		if d.Step == "" {
			t.Fatal("no step")
		}
	}
	status, export := p.try(p.admin, "GET", "/v1/decisions?from=1&limit=100", "")
	if status != 200 {
		t.Fatal(status)
	}
	allows, err := decisions.Allows(append(export, export...), "whimsey")
	if err != nil {
		t.Fatal(err)
	}
	total := 0
	for key, n := range allows {
		total += n
		if key.Agent != "support-agent" || key.JTI != claims.ID || key.Connection != "github" || key.Tool != "get_issue" ||
			key.ArgsSHA256 != strictjson.Hash(tree) {
			t.Errorf("%+v", key)
		}
	}
	if total != 2 {
		t.Errorf("%d allows: %v", total, allows)
	}
}
