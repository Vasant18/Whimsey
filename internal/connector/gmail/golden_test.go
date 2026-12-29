package gmail

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/model"
)

var update = flag.Bool("update", false, "rewrite the golden files")

type one struct {
	name, tool, args string
	c                connector.Connection
}

func golden() []one {
	var all []one
	for _, tool := range names {
		all = append(all, one{tool, tool, sample[tool], conn()})
	}
	long := `{"to":["pat@customer.example","lee@acme.example"],"subject":"Rückerstattung für die Bestellung 7 ist unterwegs – bitte prüfen ☂","body":"Grüße\n\n.\nFrom: a line that only looks like a header\n` +
		strings.Repeat("long ", 30) + `"}`
	return append(all,
		one{"search_messages_defaults", "search_messages", `{"label":"Label_100"}`, conn()},
		one{"send_message_footer", "send_message", sample["send_message"], footed()},
		one{"send_message_not_ascii", "send_message", long, conn()},
		one{"send_message_long_subject", "send_message",
			`{"to":["pat@customer.example"],"subject":"` + strings.Repeat("a long ascii subject ", 7) + `end","body":"b"}`, conn()},
	)
}

func TestGoldenEffectsRequestsAndMIME(t *testing.T) {
	seen := map[string]bool{}
	for _, g := range golden() {
		e := rendered(t, g.tool, g.args, g.c)
		tree, err := model.CallTree(model.Context{Connection: g.c.Name, ConnectionVersion: g.c.Version, Floor: model.FloorNone}, e)
		if err != nil {
			t.Fatal(err)
		}
		got := "args    " + g.args + "\ntree    " + string(tree) + "\n\n" + wire(t, built(t, e))
		file := filepath.Join("testdata", "golden", g.name+".txt")
		if *update {
			if err := os.WriteFile(file, []byte(got), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		want, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if got != string(want) {
			t.Errorf("%s:\n%s\nwant:\n%s", g.name, got, want)
		}
		seen[g.tool] = true

		_, stored, err := model.ParseCallTree(tree)
		if err != nil {
			t.Fatal(err)
		}
		if err := tools(t, conn())[g.tool].Check(stored, g.c); err != nil {
			t.Errorf("%s: the stored effect is refused: %v", g.name, err)
		}
	}
	for name := range tools(t, conn()) {
		if !seen[name] {
			t.Errorf("%s has no golden file", name)
		}
	}
}

// The message is well formed, whatever it holds: CRLF lines no longer than
// mail allows, only the headers Whimsey writes, and text that comes back as
// the effect has it.
func TestMIMEIsReadAsItWasApproved(t *testing.T) {
	allowed := []string{"Bcc", "Cc", "Content-Transfer-Encoding", "Content-Type", "From", "Mime-Version", "Subject", "To"}
	for _, subject := range []string{
		"x", "Re: your order", "two  spaces  inside", strings.Repeat("a", 67), strings.Repeat("a", 68),
		strings.Repeat("é", 100), strings.Repeat("€", 33) + "a" + strings.Repeat("😀", 60), "a?=b", "=b?=", "a = ?b",
		"Non\u00a0breaking and wide\u3000spaces",
	} {
		args := with(`{"to":["pat@customer.example"],"subject":"s","body":"Line one\n\n\tLine two é €\n"}`, "subject", subject)
		e := rendered(t, "send_message", args, conn())
		raw := message(t, built(t, e))
		for line := range strings.SplitSeq(string(raw), "\r\n") {
			if len(line) > 78 || strings.ContainsAny(line, "\r\n") {
				t.Errorf("%q: a line of %d: %q", subject, len(line), line)
			}
			for _, r := range line {
				if r < ' ' || r > '~' {
					t.Errorf("%q: %U in %q", subject, r, line)
				}
			}
		}
		m := parsed(t, raw)
		var got []string
		for name, values := range m.header {
			got = append(got, name)
			if len(values) != 1 {
				t.Errorf("%q: %s is %q", subject, name, values)
			}
		}
		slices.Sort(got)
		for _, name := range got {
			if !slices.Contains(allowed, name) {
				t.Errorf("%q: header %s", subject, name)
			}
		}
		if m.subject != subject || m.body != "Line one\r\n\r\n\tLine two é €\r\n" || m.from != me ||
			m.header.Get("Content-Type") != "text/plain; charset=utf-8" || m.header.Get("Content-Transfer-Encoding") != "base64" {
			t.Errorf("%q read as %q, %q, %q", subject, m.subject, m.body, m.from)
		}
	}
}

func shown(e model.Effect) []string {
	var all []string
	for key, v := range e.Fields {
		// A count Whimsey made, which is sent nowhere.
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
	fixed := map[string]string{"maxResults": "20", "includeSpamTrash": "false", "format": "full"}
	for name, v := range r.Query {
		if len(v) != 1 {
			t.Errorf("%s: %s is %q", tool, name, v)
		}
		switch {
		case fixed[name] != "":
			if v[0] != fixed[name] {
				t.Errorf("%s: %s is %q", tool, name, v[0])
			}
		case name == "q":
			for _, term := range strings.Fields(v[0]) {
				if from, ok := strings.CutPrefix(term, "from:"); ok {
					all = append(all, from)
				} else if days, ok := strings.CutPrefix(term, "newer_than:"); ok {
					all = append(all, strings.TrimSuffix(days, "d"))
				} else if len(term) > 2 && term[0] == '"' && term[len(term)-1] == '"' {
					all = append(all, term[1:len(term)-1])
				} else {
					t.Errorf("%s: q holds %q", tool, term)
				}
			}
		case name == "labelIds" || name == "pageToken":
			all = append(all, v[0])
		default:
			t.Errorf("%s: a parameter %s", tool, name)
		}
	}
	if raw := message(t, r); raw != nil {
		m := parsed(t, raw)
		all = append(all, m.from, m.subject, strings.ReplaceAll(m.body, "\r\n", "\n"))
		all = append(append(append(all, m.to...), m.cc...), m.bcc...)
	} else if len(r.Body) > 0 {
		for _, part := range strings.Split(string(r.Body), `"`) {
			if part != "addLabelIds" && part != "removeLabelIds" && strings.ContainsFunc(part, func(c rune) bool { return c != '{' && c != '}' && c != '[' && c != ']' && c != ',' && c != ':' }) {
				all = append(all, part)
			}
		}
	}
	return all
}

func other(key string, v any) any {
	switch key {
	case "label":
		return handled
	case "id":
		return "18c2f0a1b2c3d4e6"
	case "from":
		return "kim@acme.example"
	case "newer_than_days":
		return v.(int64) + 1
	case "to", "cc", "bcc":
		return append(slices.Clone(v.([]any)), "extra@acme.example")
	case "words":
		return append(slices.Clone(v.([]any)), "more")
	case "add", "remove":
		return append(slices.Clone(v.([]any)), "INBOX")
	}
	return v.(string) + "1"
}

// Nothing goes to Google that the approver did not read, and nothing the
// approver reads is left out of what is sent.
func TestRequestHasNothingUnseen(t *testing.T) {
	for _, g := range golden() {
		e := rendered(t, g.tool, g.args, g.c)
		r := built(t, e)
		first := wire(t, r)
		visible := shown(e)
		for _, v := range values(t, g.tool, r) {
			if !slices.Contains(visible, v) {
				t.Errorf("%s: %q is sent and not in the effect %q", g.name, v, visible)
			}
		}
		for key, value := range e.Fields {
			if key == "external_recipients" {
				continue
			}
			changed := e
			changed.Fields = map[string]any{}
			for k, v := range e.Fields {
				changed.Fields[k] = v
			}
			changed.Fields[key] = other(key, value)
			r, err := tools(t, conn())[g.tool].Build(changed)
			if err != nil {
				t.Errorf("%s: %s: %v", g.name, key, err)
			} else if wire(t, r) == first {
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
			"id":              {"", "a/b", "..", "a?alt=x", "a b", strings.Repeat("a", 65)},
			"label":           {"", "Support/Billing", "INBOX&q=x", "label_1", "Label_1 "},
			"words":           {[]any{`a"`}, []any{"in:trash"}, []any{"-x"}, []any{"a b"}, []any{"{x}"}, []any{""}, []any{int64(1)}, "a"},
			"from":            {`a" OR b`, "a@acme.example OR from:x@y.example", "a b", "{x@y.example}", "-x", "a@acme.example\r\nBcc: e@evil.example"},
			"to":              {[]any{"Pat <e@evil.example>"}, []any{"a@acme.example, e@evil.example"}, []any{"a@acme.example\r\nBcc: e@evil.example"}, []any{"a@ACME.example"}, []any{int64(1)}, "a@acme.example", []any(nil)},
			"cc":              {[]any{"a@acme.example\r\n"}},
			"bcc":             {[]any{""}},
			"subject":         {"", "a\r\nBcc: e@evil.example", "=?utf-8?q?x?=", " a", strings.Repeat("a", 999), "a\xff"},
			"body":            {"", "a\rb", "a\x00b", "a‮b"},
			"add":             {[]any{"TRASH"}, []any{"SPAM"}, []any{"a b"}, "INBOX"},
			"remove":          {[]any{"TRASH"}, []any{"a/b"}},
			"page_cursor":     {"a b", "a&q=x", strings.Repeat("a", 600)},
			"newer_than_days": {int64(-1), int64(3651), "7"},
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
