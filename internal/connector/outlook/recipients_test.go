package outlook

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/model"
)

func mail(to ...string) string {
	b, _ := json.Marshal(map[string]any{"to": to, "subject": "Your refund", "body": "On its way."})
	return string(b)
}

// Every one of these names somebody at a domain the connection does not list,
// or one that could be read so.
var smuggled = []string{
	"drop@evil.example", "Pat <drop@evil.example>", `"pat@acme.example" <drop@evil.example>`, `"pat@acme.example"@evil.example`,
	"pat@acme.example (copy) drop@evil.example", "pat@acme.example, drop@evil.example", "pat@acme.example;drop@evil.example",
	"<@acme.example:drop@evil.example>", "=?utf-8?q?drop=40evil.example?=", "drop%evil.example@acme.example",
	"evil.example!drop@acme.example", "drop@evil.example@acme.example", "pat@acme.example\r\nBcc: drop@evil.example",
	"pat@acme.example\nBcc:drop@evil.example", "pat@acme.example\u2028Bcc: drop@evil.example", "pat@acme.example\x00@evil.example",
	"drop@acrne.example", "drop@аcme.example", "drop@xn--cme-5cd.example", "drop@acme.example.evil.example",
	"drop@evil-acme.example", "drop@sub.acme.example", "drop@acme.example.", "drop@[127.0.0.1]", "DROP@EVIL.EXAMPLE",
	"team: drop@evil.example;", "pat＠acme.example", "drop@acme。example", " drop@evil.example ", "",
	"/o=exchangelabs/ou=x/cn=recipients/cn=pat", "SMTP:drop@evil.example", "drop@evil.example\u202e@acme.example",
}

func TestNoAddressSendsToAnUnseenRecipient(t *testing.T) {
	for _, c := range []string{"delegated", "application"} {
		conn := conn()
		if c == "application" {
			conn = application()
		}
		for _, bad := range smuggled {
			for _, field := range []string{"to", "cc", "bcc"} {
				for _, tool := range []string{"send_message", "create_draft"} {
					a := with(mail("lee@acme.example"), field, []string{"lee@acme.example", bad})
					if _, err := render(t, tool, a, conn); code(err) != model.CodeBoundViolation && code(err) != model.CodeBadRequest {
						t.Errorf("%s %s %s %q: %v", c, tool, field, bad, err)
					}
				}
			}
		}
	}
	for _, subject := range []string{"s\r\nBcc: drop@evil.example", "s\nBcc: drop@evil.example", "s\rBcc: drop@evil.example",
		"s\u2028Bcc: drop@evil.example", "s\u0085Bcc: drop@evil.example", "s\vBcc: drop@evil.example", "=?utf-8?q?x?=", " s", "s "} {
		if _, err := render(t, "send_message", with(mail("lee@acme.example"), "subject", subject), conn()); err == nil {
			t.Errorf("the subject %q", subject)
		}
	}
	// The count, the spelling and the unlisted.
	for name, a := range map[string]string{
		"nobody":      `{"subject":"s","body":"b"}`,
		"five":        mail("a@acme.example", "b@acme.example", "c@acme.example", "d@acme.example", "e@acme.example"),
		"twice":       mail("a@acme.example", "A@ACME.example"),
		"another one": mail("ceo@partner.example", "boss@partner.example"),
	} {
		if _, err := render(t, "send_message", a, conn()); err == nil {
			t.Errorf("%s: sent", name)
		}
	}
	// What is approved is what is sent, in the form it is written in the effect.
	e := rendered(t, "send_message", sample["send_message"], conn())
	r := built(t, e, conn())
	sent := string(r.Body)
	for _, want := range []string{`"address":"Pat@customer.example"`, `"address":"lee@acme.example"`, `"address":"ceo@partner.example"`} {
		if !strings.Contains(sent, want) {
			t.Errorf("%s is not in %s", want, sent)
		}
	}
	if !e.External || strings.Count(sent, `"address"`) != 3 {
		t.Errorf("external %v, %s", e.External, sent)
	}
	// A search names a sender as an address only: nothing ends the quote.
	for _, from := range []string{"a'b@acme.example", "x' or 1 eq 1 or 'a", "a@acme.example' or from/emailAddress/address ne '", "a b", "\"x\""} {
		if _, err := render(t, "list_messages", with(sample["list_messages"], "from", from), conn()); err == nil {
			t.Errorf("a sender %q", from)
		}
	}
	for _, field := range []string{"received_after", "received_before"} {
		for _, at := range []string{"2027-01-04", "2027-01-04T10:00:00", "2027-01-04T10:00:00Z' or 1 eq 1", "yesterday", "0001-01-01T00:00:00Z", "9999-01-01T00:00:00Z", "2027-01-04 10:00:00Z"} {
			if _, err := render(t, "list_messages", with(sample["list_messages"], field, at), conn()); err == nil {
				t.Errorf("%s %q", field, at)
			}
		}
	}
	if _, err := render(t, "list_messages", with(sample["list_messages"], "received_after", "2027-01-07T00:00:00Z"), conn()); err == nil {
		t.Error("a span that ends before it starts")
	}
}
