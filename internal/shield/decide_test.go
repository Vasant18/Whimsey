package shield

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/token"
)

const approval = "0123456789abcdef"

func codeOf(err error) model.Code {
	var e *model.Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

// Every row of the table in policy.md.
func TestEveryAnswer(t *testing.T) {
	const run, hold, refuse = Run, Hold, Refuse
	mine := `"agent":"support-bot"`
	allow := func(step string, more ...string) string {
		return `{"decision":"allow","step":"` + step + `","reason":"r",` + strings.Join(append(more, mine), ",") + `}`
	}
	deny := func(step string) string {
		return `{"decision":"deny","step":"` + step + `","rule":"no-leases","reason":"r",` + mine + `}`
	}
	ask := `{"decision":"ask","step":"plane-ask","reason":"r","approval":"` + approval + `","expires_ms":1798383600000,` + mine + `}`
	spent := `"approval":"` + approval + `"`
	a := agent(t)
	for _, c := range []struct {
		name, body    string
		floorNone     Action
		floorNoneCode model.Code
		floorAsk      Action
		floorAskCode  model.Code
	}{
		{"a spent approval", allow("approved", spent), run, "", run, ""},
		{"allowed by a role", allow("allowed", `"permission":"gmail-support:send_message"`), run, "", refuse, model.CodeFloorNotMet},
		{"allowed by a rule", allow("allow-rule", `"rule":"fine","failed_rules":["x"]`), run, "", refuse, model.CodeFloorNotMet},
		{"allowed, naming an approval", allow("allowed", spent), run, "", refuse, model.CodeFloorNotMet},
		{"a step like approved", allow("approved-x", spent), run, "", refuse, model.CodeFloorNotMet},
		{"approved without an ID", allow("approved"), refuse, model.CodeControlPlaneRefused, refuse, model.CodeControlPlaneRefused},
		{"approved with a bad ID", allow("approved", `"approval":"../x"`), refuse, model.CodeControlPlaneRefused, refuse, model.CodeControlPlaneRefused},
		{"asked", ask, hold, "", hold, ""},
		{"asked without an ID", `{"decision":"ask","step":"ask-rule","reason":"r","expires_ms":5,` + mine + `}`,
			refuse, model.CodeControlPlaneRefused, refuse, model.CodeControlPlaneRefused},
		{"asked with a bad ID", strings.Replace(ask, approval, "a/../b", 1), refuse, model.CodeControlPlaneRefused, refuse, model.CodeControlPlaneRefused},
		{"asked with no expiry", strings.Replace(ask, `"expires_ms":1798383600000,`, ``, 1),
			refuse, model.CodeControlPlaneRefused, refuse, model.CodeControlPlaneRefused},
		{"asked with a negative expiry", strings.Replace(ask, "1798383600000", "-1", 1),
			refuse, model.CodeControlPlaneRefused, refuse, model.CodeControlPlaneRefused},
		{"unshowable", deny("approval-unshowable"), refuse, model.CodeApprovalUnshowable, refuse, model.CodeApprovalUnshowable},
		{"a person said no", deny("approval-denied"), refuse, model.CodeApprovalDenied, refuse, model.CodeApprovalDenied},
		{"a deny rule", deny("deny-rule"), refuse, model.CodeDenied, refuse, model.CodeDenied},
		{"a step unknown here", deny("something-new"), refuse, model.CodeDenied, refuse, model.CodeDenied},
		{"no policy, no agent", `{"decision":"deny","step":"no-policy","reason":"r"}`, refuse, model.CodeDenied, refuse, model.CodeDenied},
		{"a bad token, no agent", `{"decision":"deny","step":"bad-token","reason":"r"}`, refuse, model.CodeDenied, refuse, model.CodeDenied},
		{"allow with no agent", `{"decision":"allow","step":"anonymous","reason":"r"}`,
			refuse, model.CodeControlPlaneRefused, refuse, model.CodeControlPlaneRefused},
		{"ask with no agent", strings.Replace(ask, ","+mine, "", 1), refuse, model.CodeControlPlaneRefused, refuse, model.CodeControlPlaneRefused},
		{"allow for another agent", strings.Replace(allow("approved", spent), "support-bot", "other-bot", 1),
			refuse, model.CodeControlPlaneRefused, refuse, model.CodeControlPlaneRefused},
		{"ask for another agent", strings.Replace(ask, "support-bot", "other-bot", 1),
			refuse, model.CodeControlPlaneRefused, refuse, model.CodeControlPlaneRefused},
		{"deny for another agent", strings.Replace(deny("deny-rule"), "support-bot", "other-bot", 1),
			refuse, model.CodeControlPlaneRefused, refuse, model.CodeControlPlaneRefused},
	} {
		s := newStub(t, says(200, c.body))
		for _, f := range []struct {
			floor model.Floor
			want  Action
			code  model.Code
		}{{model.FloorNone, c.floorNone, c.floorNoneCode}, {model.FloorAsk, c.floorAsk, c.floorAskCode}} {
			d, err := client(t, s.URL).Authorize(background(), a, tree(t, f.floor))
			if d.Action != f.want || codeOf(err) != f.code || (err == nil) != (f.want != Refuse) {
				t.Errorf("%s, floor %s: action %d, %v", c.name, f.floor, d.Action, err)
			}
		}
	}
}

func TestWhatADecisionCarries(t *testing.T) {
	a := agent(t)
	s := newStub(t, says(200, `{"decision":"ask","step":"plane-ask","reason":"r","agent":"support-bot","approval":"`+approval+`","expires_ms":77}`))
	d, err := client(t, s.URL).Authorize(background(), a, tree(t, model.FloorAsk))
	if err != nil || d.Approval != approval || d.ExpiresMs != 77 || d.Step != "plane-ask" {
		t.Errorf("%+v %v", d, err)
	}

	// A rule name is the control plane's text: cleaned before it goes further,
	// and its reason goes nowhere.
	long := strings.Repeat("\u00e9", 200)
	body, _ := json.Marshal(map[string]any{"decision": "deny", "step": "deny-rule", "rule": "a\nb\u202e" + long,
		"reason": "SENTINEL", "agent": "support-bot"})
	s = newStub(t, says(200, string(body)))
	d, err = client(t, s.URL).Authorize(background(), a, tree(t, model.FloorNone))
	var e *model.Error
	if !errors.As(err, &e) || e.Step != "deny-rule" || d.Action != Refuse {
		t.Fatalf("%+v %v", d, err)
	}
	if len(e.Rule) > 128 || !strings.HasPrefix(e.Rule, `a\x0a`) || strings.ContainsAny(e.Rule, "\n\u202e") || e.Rule != d.Rule {
		t.Errorf("rule %q", e.Rule)
	}
	if strings.Contains(e.Error(), "SENTINEL") || strings.Contains(e.Error(), a.Bearer()) || strings.Contains(e.Error(), planeToken) {
		t.Errorf("message %q", e.Error())
	}
}

func TestOnlyAWholeAnswerIsRead(t *testing.T) {
	a := agent(t)
	good := `{"decision":"allow","step":"allowed","reason":"r","agent":"support-bot"}`
	open := strings.TrimSuffix(good, "}")
	for name, body := range map[string]string{
		"empty": "", "null": "null", "a list": "[" + good + "]", "text": "allow", "an empty object": "{}",
		"cut short": good[:len(good)-1], "trailing data": good + good, "trailing text": good + " x",
		"a repeated key": open + `,"decision":"allow"}`, "a second answer under another case": open + `,"Decision":"deny"}`,
		"an unknown key": open + `,"obligations":[]}`, "a null": open + `,"rule":null}`, "a null agent": strings.Replace(good, `"support-bot"`, "null", 1),
		"a key in another case": strings.Replace(good, `"decision"`, `"Decision"`, 1),
		"a number for text":     strings.Replace(good, `"allow"`, "1", 1), "a fraction": open + `,"expires_ms":1.5}`,
		"an unknown decision": strings.Replace(good, `"allow"`, `"permit"`, 1), "upper case": strings.Replace(good, `"allow"`, `"ALLOW"`, 1),
		"no decision": strings.Replace(good, `"decision":"allow",`, "", 1), "no step": strings.Replace(good, `"step":"allowed",`, "", 1),
		"an empty step": strings.Replace(good, `"allowed"`, `""`, 1), "a step with a newline": strings.Replace(good, `"allowed"`, `"allowed\n"`, 1),
		"invalid UTF-8": strings.Replace(good, `"r"`, "\"\xff\"", 1),
		"too large":     open + `,"permission":"` + strings.Repeat("x", 70<<10) + `"}`,
	} {
		s := newStub(t, says(200, body))
		d, err := client(t, s.URL).Authorize(background(), a, tree(t, model.FloorNone))
		if d.Action != Refuse || codeOf(err) != model.CodeControlPlaneRefused {
			t.Errorf("%s: action %d, %v", name, d.Action, err)
		}
	}
	s := newStub(t, says(200, good+"\n"))
	if d, err := client(t, s.URL).Authorize(background(), a, tree(t, model.FloorNone)); err != nil || d.Action != Run {
		t.Errorf("the good answer: %+v %v", d, err)
	}
}

func TestFloorAsksAgentShieldToRequireAPerson(t *testing.T) {
	a := agent(t)
	s := newStub(t, says(200, `{"decision":"deny","step":"scope","reason":"r","agent":"support-bot"}`))
	c := client(t, s.URL)
	for _, floor := range []model.Floor{model.FloorAsk, model.FloorNone} {
		sent := tree(t, floor)
		c.Authorize(background(), a, sent)
		got := s.requests()[len(s.requests())-1]
		var body map[string]json.RawMessage
		if err := json.Unmarshal(got.body, &body); err != nil {
			t.Fatal(err)
		}
		if string(body["require_approval"]) == "true" != (floor == model.FloorAsk) {
			t.Errorf("floor %s: require_approval %s", floor, body["require_approval"])
		}
		// The bytes that were hashed are the bytes that are sent.
		if string(body["args"]) != string(sent) {
			t.Errorf("args %s, want %s", body["args"], sent)
		}
		var tok string
		json.Unmarshal(body["token"], &tok)
		if got.method != "POST" || got.path != "/v1/plane/authorize" || got.auth != "Bearer "+planeToken || tok != a.Bearer() ||
			string(body["server"]) != `"gmail-support"` || string(body["tool"]) != `"send_message"` {
			t.Errorf("sent %s %s %s", got.method, got.path, got.body)
		}
	}
}

// An empty token would be decided by the policy's anonymous setting, and a tree
// Whimsey did not write has no floor to trust: neither is sent.
func TestWhatIsNeverSent(t *testing.T) {
	s := newStub(t, says(200, `{"decision":"allow","step":"allowed","reason":"r","agent":"support-bot"}`))
	c := client(t, s.URL)
	a := agent(t)
	forged := a
	forged.Agent = ""
	good := tree(t, model.FloorAsk)
	for name, call := range map[string]struct {
		claims token.Claims
		tree   []byte
	}{
		"no token":              {token.Claims{Agent: "support-bot"}, good},
		"no agent":              {forged, good},
		"no tree":               {a, nil},
		"a tree with spaces":    {a, []byte(" " + string(good))},
		"a tree with no floor":  {a, []byte(strings.Replace(string(good), `"floor":"ask",`, "", 1))},
		"a floor written twice": {a, []byte(strings.Replace(string(good), `"floor":"ask",`, `"floor":"ask","floor":"none",`, 1))},
		"something else":        {a, []byte(`{"ctx":{},"effect":{}}`)},
	} {
		d, err := c.Authorize(background(), call.claims, call.tree)
		if d.Action != Refuse || codeOf(err) != model.CodeInternal {
			t.Errorf("%s: action %d, %v", name, d.Action, err)
		}
	}
	if n := len(s.requests()); n != 0 {
		t.Errorf("%d requests were sent", n)
	}
}
