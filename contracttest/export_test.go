package contracttest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/shield"
)

func TestAnExportNeedsTwoPeople(t *testing.T) {
	export := call{connection: model.ReservedConnection, tool: model.ExportTool, version: "9c1f04d2a7b35e60",
		risk: model.RiskIrreversible, floor: model.FloorAsk, toolVersion: 1,
		fields: map[string]any{"recipient": "0123456789abcdef0123456789abcdef"}}

	p := start(t)
	p.addAgent("ops-bot", "operations")
	if d, code := p.authorize(p.claims("ops-bot"), export.tree(t)); d.Action != shield.Refuse || code != model.CodeDenied {
		t.Fatalf("the shipped policy lets an export be asked for: %+v %s", d, code)
	}

	p = startBare(t)
	shipped, err := os.ReadFile(filepath.Join("..", "policy", "whimsey.toml"))
	if err != nil {
		t.Fatal(err)
	}
	two := strings.Replace(string(shipped), "approvers = 1\n", "approvers = 2\n", 1) +
		"\n[[role]]\nname = \"operations\"\nask = [\"whimsey:vault_export\"]\n"
	p.asAdmin("POST", "/v1/authz/policies?activate=1", two, 201, nil)
	p.addAgent("ops-bot", "operations")
	agent, tree := p.claims("ops-bot"), export.tree(t)
	d := p.held(agent, tree)
	p.approve(d.Approval)
	p.vote(d.Approval, "approve", "")
	if again := p.held(agent, tree); again.Approval != d.Approval {
		t.Fatalf("one person was enough: %+v", again)
	}
	if status, out := p.try(p.dan, "POST", "/v1/approvals/"+d.Approval+"/approve", ""); status != 200 {
		t.Fatalf("the second approver: %d %s", status, out)
	}
	if got, code := p.authorize(agent, tree); got.Action != shield.Run || got.Step != "approved" || got.Approval != d.Approval {
		t.Fatalf("after two people: %+v %s", got, code)
	}
}
