package gmail

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/model"
)

// smuggled are values of a recipient list, a subject or a body that try to
// reach someone the approver does not read and the bounds do not allow.
var smuggled = []any{
	"e@evil.example", "a@sub.acme.example", "a@evilacme.example", "a@acme.example.evil.example",
	"Pat <e@evil.example>", "a@acme.example <e@evil.example>", `"a@acme.example" <e@evil.example>`,
	`"a@acme.example"@evil.example`, `"e@evil.example,"@acme.example`, "a@acme.example, e@evil.example",
	"a@acme.example,e@evil.example", "a@acme.example;e@evil.example", "a@acme.example e@evil.example",
	"a@acme.example>,<e@evil.example", "team: e@evil.example;", "@acme.example:e@evil.example",
	"a@acme.example (e@evil.example)", "e%evil.example@acme.example", "evil.example!e@acme.example",
	"e@evil.example@acme.example", "a@[192.0.2.1]",
	"a@acme.example\r\nBcc: e@evil.example", "a@acme.example\nBcc: e@evil.example", "a@acme.example\rBcc: e@evil.example",
	"a@acme.example\r\n\r\nmore", "a@acme.example\x00e@evil.example",
	"=?utf-8?q?e=40evil.example?=", "=?utf-8?b?ZUBldmlsLmV4YW1wbGU=?=@acme.example",
	"a@аcme.example", "a@acme．example", "a＠acme.example", "a@acme.example.",
	" a@acme.example", "a@acme.example​", "",
}

var lists = []string{"to", "cc", "bcc"}

func TestRecipientSmuggling(t *testing.T) {
	for _, tool := range []string{"create_draft", "send_message"} {
		base := `{"to":["lee@acme.example"],"subject":"s","body":"b"}`
		for _, list := range lists {
			for _, bad := range smuggled {
				for _, values := range [][]any{{bad}, {"kim@acme.example", bad}} {
					e, err := render(t, tool, with(base, list, values), conn())
					if err == nil {
						t.Errorf("%s: %s %q renders %v", tool, list, bad, e.Fields)
					}
				}
			}
		}
		// Not a list, or a list of something else, and headers as arguments.
		for name, args := range map[string]string{
			"a string for to":       with(base, "to", "lee@acme.example"),
			"a number":              with(base, "to", []any{7}),
			"a null":                with(base, "cc", []any{nil}),
			"a nested list":         with(base, "bcc", []any{[]any{"e@evil.example"}}),
			"a reply-to":            with(base, "reply_to", "e@evil.example"),
			"a from":                with(base, "from", "e@evil.example"),
			"an attachment":         with(base, "attachments", []any{"x"}),
			"headers":               with(base, "headers", map[string]any{"Bcc": "e@evil.example"}),
			"a raw message":         with(base, "raw", "eA=="),
			"an external count":     with(base, "external_recipients", 0),
			"html":                  with(base, "html", "<p>x</p>"),
			"a key in another case": with(base, "Bcc", []any{"e@evil.example"}),
			"nobody":                with(base, "to", nil),
			"empty lists":           `{"to":[],"cc":[],"bcc":[],"subject":"s","body":"b"}`,
			"too many": `{"to":["a@acme.example","b@acme.example"],"cc":["c@acme.example","d@acme.example"],` +
				`"bcc":["e@acme.example"],"subject":"s","body":"b"}`,
			"the same twice": `{"to":["a@acme.example"],"bcc":["A@ACME.example"],"subject":"s","body":"b"}`,
		} {
			if e, err := render(t, tool, args, conn()); err == nil {
				t.Errorf("%s: %s renders %v", tool, name, e.Fields)
			}
		}
	}
}

func TestSubjectAndBodyCannotAddAHeaderOrAnotherReading(t *testing.T) {
	base := `{"to":["lee@acme.example"],"subject":"s","body":"b"}`
	for _, subject := range []string{
		"", "   ", " lead", "trail ", "a\r\nBcc: e@evil.example", "a\nBcc: e@evil.example", "a\rb", "a\tb", "a\x00b",
		"=?utf-8?b?UGF5IG5vdw==?=", "Re: =?UTF-8?Q?x?=", "a‮b", "a​b", "a b", "aㅤb", "a͏b",
		strings.Repeat("a", 201),
	} {
		if e, err := render(t, "send_message", with(base, "subject", subject), conn()); err == nil {
			t.Errorf("subject %q renders %q", subject, e.Fields["subject"])
		}
	}
	for _, body := range []string{
		"", " \n ", "a\r\nb", "a\rb", "a\x00b", "a‮b", "a​b", "a⠀b", "a\U000e0041b", strings.Repeat("a", 16001),
	} {
		if _, err := render(t, "send_message", with(base, "body", body), conn()); err == nil {
			t.Errorf("body %q accepted", body)
		}
	}
	// What only looks like a header or markup stays text.
	body := "Bcc: e@evil.example\n\n<div style=\"display:none\">x</div>\n.\nFrom x\n-- \n=?utf-8?q?y?="
	m := parsed(t, message(t, built(t, rendered(t, "send_message", with(base, "body", body), conn()))))
	if m.body != strings.ReplaceAll(body, "\n", "\r\n") || len(m.bcc) != 0 || m.header.Get("Bcc") != "" {
		t.Errorf("%q, bcc %q", m.body, m.bcc)
	}
}

// Every recipient of the message is in the effect, where the approver reads it,
// and the effect counts those outside.
func TestTheApproverReadsEveryRecipient(t *testing.T) {
	for _, tool := range []string{"create_draft", "send_message"} {
		e := rendered(t, tool, sample["send_message"], conn())
		want := map[string]any{
			"from": me, "to": []any{"Pat@customer.example"}, "cc": []any{"lee@acme.example"},
			"bcc": []any{"ceo@partner.example"}, "subject": "Your refund", "body": "Hello Pat,\nit is on its way.",
			"external_recipients": int64(2),
		}
		if !e.External || !reflect.DeepEqual(e.Fields, want) {
			t.Errorf("%s: external %v, %#v", tool, e.External, e.Fields)
		}
		m := parsed(t, message(t, built(t, e)))
		if !slices.Equal(m.to, []string{"Pat@customer.example"}) || !slices.Equal(m.cc, []string{"lee@acme.example"}) ||
			!slices.Equal(m.bcc, []string{"ceo@partner.example"}) {
			t.Errorf("%s: to %q cc %q bcc %q", tool, m.to, m.cc, m.bcc)
		}
		for _, list := range lists {
			args := `{"to":["lee@acme.example"],"subject":"s","body":"b"}`
			e := rendered(t, tool, with(args, list, []any{"kim@customer.example"}), conn())
			if !e.External || e.Fields["external_recipients"] != int64(1) {
				t.Errorf("%s: an outside address in %s: %v", tool, list, e.Fields)
			}
		}
		e = rendered(t, tool, `{"bcc":["lee@ACME.example"],"subject":"s","body":"b"}`, conn())
		if e.External || e.Fields["external_recipients"] != int64(0) || e.Fields["to"] == nil || e.Fields["cc"] == nil {
			t.Errorf("%s: %v %#v", tool, e.External, e.Fields)
		}
	}
}

// The effect is held to the connection as it is when it runs.
func TestCheckAppliesTheBoundsAgain(t *testing.T) {
	tool := tools(t, conn())["send_message"]
	e := rendered(t, "send_message", sample["send_message"], conn())
	if err := tool.Check(e, conn()); err != nil {
		t.Fatal(err)
	}
	narrow := conn()
	narrow.Bounds.SendToAddresses = nil
	other := conn()
	other.User = "other@acme.example"
	wider := conn()
	wider.Bounds.InternalDomains = append(wider.Bounds.InternalDomains, "customer.example")
	foot := footed()
	for name, c := range map[string]connector.Connection{
		"a narrower list": narrow, "another user": other, "another internal domain": wider, "a footer now": foot,
	} {
		if err := tool.Check(e, c); err == nil {
			t.Errorf("passes on %s", name)
		}
	}
	change := func(name string, do func(f map[string]any, e *model.Effect)) {
		bad := e
		bad.Fields = map[string]any{}
		for k, v := range e.Fields {
			bad.Fields[k] = v
		}
		do(bad.Fields, &bad)
		if err := tool.Check(bad, conn()); err == nil {
			t.Errorf("%s passes", name)
		}
	}
	change("an internal mark", func(_ map[string]any, e *model.Effect) { e.External = false })
	change("another count", func(f map[string]any, _ *model.Effect) { f["external_recipients"] = int64(0) })
	change("another sender", func(f map[string]any, _ *model.Effect) { f["from"] = "ceo@acme.example" })
	change("no bcc", func(f map[string]any, _ *model.Effect) { delete(f, "bcc") })
	change("a capital domain", func(f map[string]any, _ *model.Effect) { f["cc"] = []any{"lee@ACME.example"} })
	change("a stranger", func(f map[string]any, _ *model.Effect) { f["to"] = []any{"e@evil.example"} })
}

// Without a footer, a body that ends like one is the agent's own text.
func TestABodyThatEndsLikeAFooterStaysWhole(t *testing.T) {
	c := conn()
	c.Agent = "support-agent"
	body := "Done." + connector.Footer(c.Agent)
	e := rendered(t, "send_message", with(sample["send_message"], "body", body), c)
	if e.Fields["body"] != body {
		t.Fatal(e.Fields["body"])
	}
	if err := tools(t, conn())["send_message"].Check(e, c); err != nil {
		t.Error(err)
	}
}
