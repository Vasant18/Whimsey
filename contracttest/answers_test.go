package contracttest

import (
	"context"
	"encoding/pem"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/shield"
	"github.com/Vasant18/whimsey/internal/token"
)

func itoa(n int) string { return strconv.Itoa(n) }

func tool(connection, name string, risk model.Risk) call {
	c := mail()
	c.connection, c.tool, c.risk, c.floor, c.internal = connection, name, risk, model.FloorNone, true
	c.fields = map[string]any{}
	return c
}

func TestAnswersUnderTheShippedPolicy(t *testing.T) {
	p := start(t)
	p.addAgent("support-bot", "support-agent")
	p.addAgent("tester-bot", "tester")
	support, tester := p.claims("support-bot"), p.claims("tester-bot")
	floored := func(c call) call { c.floor = model.FloorAsk; return c }
	tainted := func(c call) call { c.tainted = true; return c }
	search := tool("gmail-support", "search_messages", model.RiskRead)
	write := tool("gmail-support", "label_message", model.RiskWrite)

	for _, c := range []struct {
		name   string
		agent  token.Claims
		call   call
		action shield.Action
		code   model.Code
		step   string
		rule   string
	}{
		{"a read of the role", support, search, shield.Run, "", "allowed", ""},
		{"an ask of the role", support, tool("gmail-support", "create_draft", model.RiskWrite), shield.Hold, "", "ask-permission", ""},
		{"not in the role", support, tool("gmail-support", "send_message", model.RiskWrite), shield.Refuse, model.CodeDenied, "scope", ""},
		{"a floor does not add a permission", support, floored(write), shield.Refuse, model.CodeDenied, "scope", ""},
		{"the floor", support, floored(search), shield.Hold, "", "ask-rule", "whimsey-floor"},
		{"a lease", tester, tool("github", "lease_token", model.RiskRead), shield.Refuse, model.CodeDenied, "deny-rule", "no-leases"},
		{"a write", tester, write, shield.Run, "", "allowed", ""},
		{"a tainted write", tester, tainted(write), shield.Hold, "", "ask-rule", "tainted-writes-ask"},
		{"a tainted irreversible", tester, tainted(tool("github", "delete_branch", model.RiskIrreversible)), shield.Hold, "", "ask-rule", "tainted-writes-ask"},
		{"a tainted read", tester, tainted(search), shield.Run, "", "allowed", ""},
	} {
		d, code := p.authorize(c.agent, c.call.tree(t))
		if d.Action != c.action || code != c.code || d.Step != c.step || d.Rule != c.rule {
			t.Errorf("%s: %+v %s", c.name, d, code)
		}
	}
}

// The has() guards keep the shipped rules from asking about other planes' calls.
func TestShippedRulesLeaveOtherCallsAlone(t *testing.T) {
	p := start(t)
	p.addAgent("tester-bot", "tester")
	var a struct {
		Decision string `json:"decision"`
		Step     string `json:"step"`
	}
	p.request(p.laptop, "POST", "/v1/plane/authorize", jsonText(t, map[string]any{"server": "files", "tool": "read_file",
		"args": map[string]any{"path": "a"}, "token": p.login("tester-bot", []string{"laptop"}, nil)}), 200, &a)
	if a.Decision != "allow" || a.Step != "allowed" {
		t.Errorf("%+v", a)
	}
}

func TestShippedPolicyIsTheDocumentedOne(t *testing.T) {
	shipped, err := os.ReadFile("../policy/whimsey.toml")
	if err != nil {
		t.Fatal(err)
	}
	page, err := os.ReadFile("../docs/architecture/policy.md")
	if err != nil {
		t.Fatal(err)
	}
	_, block, ok := strings.Cut(string(page), "## The shipped policy")
	_, block, ok2 := strings.Cut(block, "```toml\n")
	block, _, ok3 := strings.Cut(block, "```")
	_, body, ok4 := strings.Cut(string(shipped), "\n\n")
	if !ok || !ok2 || !ok3 || !ok4 || body != block {
		t.Error("policy/whimsey.toml and the block in policy.md differ")
	}
}

func TestRefusalsFromARealControlPlane(t *testing.T) {
	p := start(t)
	p.addAgent("support-bot", "support-agent")
	search := tool("gmail-support", "search_messages", model.RiskRead).tree(t)
	refused := func(name string, agent token.Claims, code model.Code, step string) {
		t.Helper()
		d, got := p.authorize(agent, search)
		if d.Action != shield.Refuse || got != code || d.Step != step {
			t.Errorf("%s: %+v %s", name, d, got)
		}
	}

	draft := tool("gmail-support", "create_draft", model.RiskWrite).tree(t)
	agent := p.claims("support-bot")
	d := p.held(agent, draft)
	if status := p.vote(d.Approval, "deny", `{"note":"no"}`); status != 200 {
		t.Fatalf("deny: %d", status)
	}
	if st, err := p.client.Wait(context.Background(), d.Approval, 0); err != nil || st.State != shield.Denied {
		t.Errorf("%+v %v", st, err)
	}
	if got, code := p.authorize(agent, draft); got.Action != shield.Refuse || code != model.CodeApprovalDenied {
		t.Errorf("after a person said no: %+v %s", got, code)
	}

	p.asAdmin("POST", "/v1/tokens/"+agent.ID+"/revoke", "", 204, nil)
	refused("a revoked token", agent, model.CodeDenied, "bad-token")

	agent = p.claims("support-bot")
	p.asAdmin("POST", "/v1/agents/support-bot/disable", "", 200, nil)
	refused("a disabled agent", agent, model.CodeDenied, "bad-token")

	bare := startBare(t)
	bare.addAgent("support-bot", "support-agent")
	p, agent = bare, bare.claims("support-bot")
	refused("no policy", agent, model.CodeDenied, "no-policy")

	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.server.Certificate().Raw})
	wrong, err := shield.New(shield.Config{URL: p.server.URL, PlaneToken: secret("plane"), CA: ca})
	if err != nil {
		t.Fatal(err)
	}
	p.client = wrong
	refused("a wrong plane token", agent, model.CodeControlPlaneRefused, "")

	p.server.Close()
	refused("a control plane that is gone", agent, model.CodeControlPlaneUnavailable, "")
}

// Whimsey reads scopes as AgentShield does, or lists tools an agent cannot call.
func TestScopesMatchAgentShield(t *testing.T) {
	p := start(t)
	p.addAgent("tester-bot", "tester")
	for _, scopes := range [][]string{
		nil, {"gmail-support:get_message"}, {"gmail-support:get_*"}, {"*:get_message"}, {"gmail*:*sage"}, {"github:*"},
		{"github:*", "gmail-support:search_messages"},
	} {
		agent, err := p.tokens.Verify(p.login("tester-bot", []string{"whimsey"}, scopes))
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"get_message", "search_messages"} {
			d, _ := p.authorize(agent, tool("gmail-support", name, model.RiskRead).tree(t))
			if allowed := d.Action == shield.Run; allowed != agent.Permits("gmail-support", name) {
				t.Errorf("%v %s: AgentShield %+v, Permits %v", scopes, name, d, !allowed)
			}
		}
	}
}

func TestRealTokens(t *testing.T) {
	p := start(t)
	p.addAgent("support-bot", "support-agent")
	for name, aud := range map[string][]string{"no audience": nil, "another plane": {"laptop"}} {
		if _, err := p.tokens.Verify(p.login("support-bot", aud, nil)); err != token.ErrAudience {
			t.Errorf("%s: %v", name, err)
		}
	}
	old := p.login("support-bot", []string{"whimsey", "laptop"}, nil)
	before := time.Now()
	c, err := p.tokens.Verify(old)
	if err != nil || c.Agent != "support-bot" || c.Expires.Sub(c.Issued) != 5*time.Minute || c.Issued.After(before.Add(time.Second)) {
		t.Fatalf("%v %v", c.Agent, err)
	}

	p.asAdmin("POST", "/v1/issuer/rotate", "", 200, nil)
	served, err := p.client.Keys(context.Background())
	if err != nil || len(served) != 2 {
		t.Fatalf("%d %v", len(served), err)
	}
	unpinned := p.tokens.SetKeys(served)
	if len(unpinned) != 1 {
		t.Fatalf("the new key is not reported: %v", unpinned)
	}
	if _, err := p.tokens.Verify(p.login("support-bot", []string{"whimsey"}, nil)); err != token.ErrSignature {
		t.Errorf("a key that is not pinned: %v", err)
	}
	if _, err := p.tokens.Verify(old); err != nil {
		t.Errorf("the retired key inside its grace: %v", err)
	}
}
