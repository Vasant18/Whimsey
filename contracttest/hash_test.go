package contracttest

import (
	"context"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/shield"
	"github.com/Vasant18/whimsey/internal/strictjson"
)

// Strings and numbers that two JSON writers may spell differently.
var hard = map[string]any{
	"markup": "<script>&amp;</script>", "separators": "a\u2028b\u2029c", "quotes": `"\/`, "lines": "a\r\nb\tc",
	"controls": "a\x01\x1f\x7f", "accents": "\u00e9 e\u0301", "far": "\U0001d11e \U0001f469\u200d\U0001f680", "hidden": "a\u202eb\u200bc\ufeffd",
	"replacement": "\ufffd", "empty": "", "spaces": " \u00a0\u2003", "escaped": `\u0041 \u003c %s`, "largest": int64(math.MaxInt64),
	"least": int64(math.MinInt64), "zero": int64(0), "yes": true, "no": false, "none": []any{}, "nothing": map[string]any{},
	"deep": map[string]any{"z": []any{map[string]any{"b": "2", "a": "1", "B <": "3"}}}, "A upper": "x", "_under": "y",
}

func TestArgsHashMatchesAgentShield(t *testing.T) {
	p := start(t)
	p.addAgent("support-bot", "tester")
	agent := p.claims("support-bot")

	each := []map[string]any{hard, {}}
	for k, v := range hard {
		each = append(each, map[string]any{k: v})
	}
	for _, fields := range each {
		c := mail()
		c.fields = fields
		tree := c.tree(t)
		want := strictjson.Hash(tree)
		d := p.held(agent, tree)
		if got := p.approval(d.Approval).ArgsSHA256; got != want {
			t.Errorf("approval of %s: hash %s, want %s", tree, got, want)
		}
		logged := p.lastDecision()
		if logged.ArgsSHA256 != want || !logged.RequireApproval || logged.Agent != "support-bot" || logged.Step != d.Step {
			t.Errorf("log of %s: %+v", tree, logged)
		}
	}
}

func TestChangedEffectNeedsNewApproval(t *testing.T) {
	p := start(t)
	p.addAgent("support-bot", "tester")
	p.addAgent("other-bot", "tester")
	agent := p.claims("support-bot")

	approved := p.held(agent, mail().tree(t))
	p.approve(approved.Approval)

	changes := map[string]func(*call){
		"recipient":     func(c *call) { c.fields["to"] = []any{"mallory@customer.example"} },
		"one more":      func(c *call) { c.fields["to"] = []any{"pat@customer.example", "mallory@evil.example"} },
		"body":          func(c *call) { c.fields["body"] = "Hello Pat " },
		"a new field":   func(c *call) { c.fields["cc"] = []any{} },
		"a gone field":  func(c *call) { delete(c.fields, "body") },
		"connection":    func(c *call) { c.connection = "gmail-sales" },
		"version":       func(c *call) { c.version = "9c1f04d2a7b35e61" },
		"tool":          func(c *call) { c.tool = "create_draft" },
		"tool version":  func(c *call) { c.toolVersion = 2 },
		"risk":          func(c *call) { c.risk = model.RiskIrreversible },
		"external":      func(c *call) { c.internal = true },
		"tainted":       func(c *call) { c.tainted = true },
		"another floor": func(c *call) { c.floor = model.FloorNone; c.tainted = true },
	}
	for name, change := range changes {
		c := mail()
		change(&c)
		d, code := p.authorize(agent, c.tree(t))
		if d.Action != shield.Hold || code != "" || d.Approval == approved.Approval {
			t.Errorf("%s: %+v %s", name, d, code)
		}
	}
	// Another agent's same call is its own request.
	if d := p.held(p.claims("other-bot"), mail().tree(t)); d.Approval == approved.Approval {
		t.Error("another agent found the approval")
	}

	d, code := p.authorize(agent, mail().tree(t))
	if d.Action != shield.Run || code != "" || d.Approval != approved.Approval || d.Step != "approved" {
		t.Fatalf("the approved call: %+v %s", d, code)
	}
	// One approval is one call.
	if d := p.held(agent, mail().tree(t)); d.Approval == approved.Approval {
		t.Error("a spent approval was found again")
	}
}

// longMail is a call whose text does not fit on one page.
func longMail() call {
	c := mail()
	c.fields["body"] = strings.Repeat("A line of the letter, with <markup> & a hidden \u202e mark.\n", 1500)
	return c
}

func TestLongCallNeedsWholeTextApproval(t *testing.T) {
	p := start(t)
	p.addAgent("support-bot", "tester")
	agent := p.claims("support-bot")
	tree := longMail().tree(t)

	d := p.held(agent, tree)
	a := p.approval(d.Approval)
	if a.Pages < 2 || len(a.TextSHA256) != 64 || len(a.Args) != 0 || a.ArgsSHA256 != strictjson.Hash(tree) {
		t.Fatalf("%d pages, %d bytes of arguments", a.Pages, len(a.Args))
	}
	named := `{"text_sha256":"` + a.TextSHA256 + `"}`
	if status := p.vote(d.Approval, "approve", ""); status == 200 {
		t.Error("approved without naming the text")
	}
	if status := p.vote(d.Approval, "approve", named); status == 200 {
		t.Error("approved before any page was read")
	}
	var text strings.Builder
	for n := 1; n <= a.Pages; n++ {
		if status := p.vote(d.Approval, "approve", named); status == 200 {
			t.Errorf("approved with page %d unread", n)
		}
		var page struct {
			Text string `json:"text"`
		}
		p.request(p.carol, "GET", "/v1/approvals/"+d.Approval+"/pages/"+itoa(n), "", 200, &page)
		text.WriteString(page.Text)
	}
	if !strings.Contains(text.String(), "A line of the letter") || !strings.Contains(text.String(), `\u202e`) {
		t.Error("the pages do not show the call")
	}
	// Still held, whatever the pages say.
	if again := p.held(agent, tree); again.Approval != d.Approval {
		t.Error("the same call made another request")
	}
	if status := p.vote(d.Approval, "approve", `{"text_sha256":"`+strings.Repeat("0", 64)+`"}`); status == 200 {
		t.Error("approved another text")
	}
	if status := p.vote(d.Approval, "approve", named); status != 200 {
		t.Fatalf("approve: %d", status)
	}
	got, code := p.authorize(agent, tree)
	if got.Action != shield.Run || code != "" || got.Approval != d.Approval {
		t.Fatalf("%+v %s", got, code)
	}

	// Too long to show as text, though the tree is within the limit.
	c := mail()
	items := make([]any, 120_000)
	for i := range items {
		items[i] = ""
	}
	c.fields["to"] = items
	if d, code := p.authorize(agent, c.tree(t)); d.Action != shield.Refuse || code != model.CodeApprovalUnshowable {
		t.Errorf("unshowable: %+v %s", d, code)
	}
}

func TestWaitReportsAndSpendsNothing(t *testing.T) {
	p := start(t)
	p.addAgent("support-bot", "tester")
	agent := p.claims("support-bot")
	d := p.held(agent, mail().tree(t))
	ctx := context.Background()

	st, err := p.client.Wait(ctx, d.Approval, 0)
	if err != nil || st.State != shield.Pending || st.ExpiresMs != d.ExpiresMs {
		t.Fatalf("%+v %v", st, err)
	}
	done := make(chan shield.Status, 1)
	go func() {
		st, err := p.client.Wait(ctx, d.Approval, 30*time.Second)
		if err != nil {
			t.Error(err)
		}
		done <- st
	}()
	p.approve(d.Approval)
	select {
	case st = <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("the wait did not end")
	}
	if st.State != shield.Approved {
		t.Fatalf("%+v", st)
	}
	if got, _ := p.authorize(agent, mail().tree(t)); got.Action != shield.Run {
		t.Fatalf("waiting spent the approval: %+v", got)
	}
	if st, err := p.client.Wait(ctx, d.Approval, 0); err != nil || st.State != shield.Used {
		t.Errorf("after it ran: %+v %v", st, err)
	}
}
