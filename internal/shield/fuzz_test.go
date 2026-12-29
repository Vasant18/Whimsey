package shield

import (
	"testing"

	"github.com/Vasant18/whimsey/internal/model"
)

// Whatever is answered, a call that needs a person runs only on a spent
// approval, and only for this agent.
func FuzzAnswer(f *testing.F) {
	for _, seed := range []string{
		`{"decision":"allow","step":"approved","reason":"","agent":"support-bot","approval":"0123456789abcdef"}`,
		`{"decision":"allow","step":"allowed","reason":"","agent":"support-bot"}`,
		`{"decision":"ask","step":"ask-rule","reason":"","agent":"support-bot","approval":"0123456789abcdef","expires_ms":9}`,
		`{"decision":"deny","step":"scope","reason":""}`, `{}`, `[`,
	} {
		f.Add([]byte(seed), true)
		f.Add([]byte(seed), false)
	}
	f.Fuzz(func(t *testing.T, body []byte, floorAsk bool) {
		floor := model.FloorNone
		if floorAsk {
			floor = model.FloorAsk
		}
		d, err := judge(body, "support-bot", floor)
		if (err == nil) != (d.Action != Refuse) {
			t.Fatalf("%d %v for %q", d.Action, err, body)
		}
		a, parseErr := parseAnswer(body)
		if d.Action == Refuse {
			return
		}
		if parseErr != nil || a.Agent != "support-bot" {
			t.Fatalf("%q was used", body)
		}
		switch {
		case d.Action == Hold && a.Decision == "ask" && a.Approval != "" && a.ExpiresMs > 0:
		case d.Action == Run && a.Decision == "allow" && (!floorAsk || a.Step == "approved" && a.Approval != ""):
		default:
			t.Fatalf("action %d for %q with floor %s", d.Action, body, floor)
		}
	})
}
