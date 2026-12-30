package outlook

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/model"
)

func shown(e model.Effect) []string {
	var all []string
	for key, v := range e.Fields {
		// A count Whimsey made, which is sent nowhere; the mailbox is the path.
		if key == "external_recipients" {
			continue
		}
		switch x := v.(type) {
		case string:
			all = append(all, x)
		case int64:
			all = append(all, strconv.FormatInt(x, 10))
		case []any:
			for _, y := range x {
				all = append(all, y.(string))
			}
		}
	}
	return all
}

// values is every value of a request that the connector does not fix.
func values(t *testing.T, tool string, r model.Request) []string {
	t.Helper()
	var all []string
	for _, s := range r.Path {
		if !s.Literal() {
			all = append(all, s.Text())
		}
	}
	for name, v := range r.Query {
		if len(v) != 1 {
			t.Errorf("%s: %s is %q", tool, name, v)
		}
		switch name {
		case "$select":
			if v[0] != listFields && v[0] != readFields {
				t.Errorf("%s: $select is %q", tool, v[0])
			}
		case "$orderby":
			if v[0] != "receivedDateTime desc" {
				t.Errorf("%s: $orderby is %q", tool, v[0])
			}
		case "$top":
			all = append(all, v[0])
		case "$filter":
			rest := v[0]
			for _, p := range []string{"receivedDateTime ge ", " and receivedDateTime lt ", " and from/emailAddress/address eq '"} {
				rest = strings.ReplaceAll(rest, p, "\n")
			}
			for _, part := range strings.Split(rest, "\n") {
				if part = strings.TrimSuffix(part, "'"); part != "" && part != epoch {
					all = append(all, part)
				}
			}
		default:
			t.Errorf("%s: a parameter %s", tool, name)
		}
	}
	if len(r.Body) > 0 {
		var m struct {
			Message wireMessage `json:"message"`
		}
		var direct wireMessage
		if json.Unmarshal(r.Body, &m) != nil || json.Unmarshal(r.Body, &direct) != nil {
			t.Fatalf("%s: %s", tool, r.Body)
		}
		if m.Message.Subject == "" {
			m.Message = direct
		}
		all = append(all, m.Message.Subject, m.Message.Body.Content)
		all = append(all, m.Message.addresses()...)
	}
	return all
}

func changedField(key string, v any) any {
	switch key {
	case "folder":
		return handled
	case "id":
		return msgID + "x"
	case "from":
		return "kim@acme.example"
	case "limit":
		return v.(int64) + 1
	case "to", "cc", "bcc":
		return append(slices.Clone(v.([]any)), "extra@acme.example")
	case "received_after", "received_before":
		return "2027-02-01T00:00:00Z"
	}
	return v.(string) + "1"
}

// Nothing goes to Graph that the approver did not read, and nothing the
// approver reads is left out of what is sent.
func TestRequestHasNothingUnseen(t *testing.T) {
	for _, g := range golden() {
		e := rendered(t, g.tool, g.args, g.c)
		r := built(t, e, g.c)
		first := wire(r)
		visible := shown(e)
		for _, v := range values(t, g.tool, r) {
			if !slices.Contains(visible, v) {
				t.Errorf("%s: %q is sent and not in the effect %q", g.name, v, visible)
			}
		}
		if from, ok := e.Fields["from"]; ok && (g.tool == "create_draft" || g.tool == "send_message") && (e.Fields["mailbox"] == "me") != (from != e.Fields["mailbox"]) {
			t.Errorf("%s: the sender %v is not who the path names (%v)", g.name, from, e.Fields["mailbox"])
		}
		for key, value := range e.Fields {
			// A written mail's sender is the path: the person, or the mailbox.
			if key == "external_recipients" || (key == "from" && (g.tool == "create_draft" || g.tool == "send_message")) {
				continue
			}
			changed := e
			changed.Fields = map[string]any{}
			for k, v := range e.Fields {
				changed.Fields[k] = v
			}
			changed.Fields[key] = changedField(key, value)
			if key == "mailbox" {
				changed.Fields[key] = "kim@acme.example"
			}
			if key == "received_after" && value == "" {
				changed.Fields[key] = "2027-02-01T00:00:00Z"
			}
			r, err := tools(t, g.c)[g.tool].Build(changed)
			if err != nil {
				t.Errorf("%s: %s: %v", g.name, key, err)
			} else if wire(r) == first {
				t.Errorf("%s: %q is shown and changes nothing that is sent", g.name, key)
			}
		}
	}
}

func TestBuildTakesOnlyItsOwnFields(t *testing.T) {
	for _, name := range names {
		e := rendered(t, name, sample[name], conn())
		build := tools(t, conn())[name].Build
		try := func(what string, change func(map[string]any, *model.Effect)) {
			bad := e
			bad.Fields = map[string]any{}
			for k, v := range e.Fields {
				bad.Fields[k] = v
			}
			change(bad.Fields, &bad)
			if _, err := build(bad); err == nil {
				t.Errorf("%s: built with %s", name, what)
			}
		}
		try("an extra field", func(f map[string]any, _ *model.Effect) { f["attachments"] = "x" })
		try("another tool", func(_ map[string]any, e *model.Effect) { e.Tool = "other" })
		try("another version", func(_ map[string]any, e *model.Effect) { e.ToolVersion = 2 })
		try("another risk", func(_ map[string]any, e *model.Effect) { e.Risk = model.RiskIrreversible })
		for key := range e.Fields {
			try("no "+key, func(f map[string]any, _ *model.Effect) { delete(f, key) })
			try(key+" swapped for another field", func(f map[string]any, _ *model.Effect) { delete(f, key); f["extra"] = "x" })
			try(key+" of another kind", func(f map[string]any, _ *model.Effect) { f[key] = true })
		}
		bad := map[string][]any{
			"id":              {"", "a/b", "..", "a?alt=x", "a b", strings.Repeat("a", 513), "a%2fb"},
			"folder":          {"", "inbox", "Inbox", "a/b", "AAAA-example-folder-id/x", "short", "AAAA-example-folder-id-inbox?x=1"},
			"mailbox":         {"", "Me", "users/x", "a b", "x@evil.example/y", "ME"},
			"from":            {`a' or 'b`, "a b", "Pat <a@acme.example>", "a@acme.example\r\n", "a@ACME.example\u0000"},
			"to":              {[]any{"Pat <e@evil.example>"}, []any{"a@acme.example, e@evil.example"}, []any{"a@acme.example\r\nBcc: e@evil.example"}, []any{"a@ACME.example"}, []any{int64(1)}, "a@acme.example", []any(nil)},
			"cc":              {[]any{"a@acme.example\r\n"}},
			"bcc":             {[]any{""}},
			"subject":         {"", "a\r\nBcc: e@evil.example", "=?utf-8?q?x?=", " a", strings.Repeat("a", 256), "a\xff"},
			"body":            {"", "a\rb", "a\x00b", "a‮b"},
			"received_after":  {"2027-01-04", "2027-01-04T10:00:00+05:30", "x", "2027-01-04T10:00:00Z' or 1 eq 1"},
			"received_before": {"2027-01-04", "2027-01-04T10:00:00+05:30", "x"},
			"limit":           {int64(0), int64(51), "7"},
		}
		for key, values := range bad {
			if _, ok := e.Fields[key]; !ok {
				continue
			}
			for _, v := range values {
				try(fmt.Sprintf("%s %q", key, v), func(f map[string]any, _ *model.Effect) { f[key] = v })
			}
		}
		if name == "create_draft" || name == "send_message" {
			try("nobody", func(f map[string]any, _ *model.Effect) { f["to"], f["cc"], f["bcc"] = []any{}, []any{}, []any{} })
		}
	}
}
