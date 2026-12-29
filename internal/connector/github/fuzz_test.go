package github

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/respond"
	"github.com/Vasant18/whimsey/internal/scan"
)

// Whatever the arguments, what renders is an effect that can be shown, passes
// the check, and builds a request inside an allowed repository.
func FuzzArguments(f *testing.F) {
	for i, name := range names {
		f.Add(uint8(i), []byte(sample[name]), false)
		f.Add(uint8(i), []byte(sample[name]), true)
	}
	f.Add(uint8(0), []byte(`{"repo":"ACME/Docs","path":"a/../b","ref":"a:b"}`), false)
	f.Add(uint8(3), []byte(`{"repo":"acme/docs","title":"t","body":"<!-- x -->"}`), true)
	f.Fuzz(func(t *testing.T, which uint8, args []byte, footer bool) {
		name := names[int(which)%len(names)]
		c := conn()
		if footer {
			c = footed()
		}
		tool := tools(t, conn())[name]
		value, err := tool.Info().Args.Parse(args, 1<<20)
		if err != nil {
			return
		}
		e, err := tool.Render(value, c)
		if err != nil {
			return
		}
		if err := tool.Check(e, c); err != nil {
			t.Fatalf("what renders does not pass the check: %v", err)
		}
		if _, err := model.CallTree(model.Context{Connection: c.Name, ConnectionVersion: c.Version, Floor: model.FloorNone}, e); err != nil {
			// A tree too long to be shown is refused where it is written.
			if len(args) < 1<<18 {
				t.Fatal(err)
			}
			return
		}
		r, err := tool.Build(e)
		if err != nil {
			t.Fatalf("what renders does not build: %v", err)
		}
		if err := r.Check(); err != nil {
			t.Fatal(err)
		}
		if len(r.Path) < 4 || r.Path[0].Text() != "repos" || r.Path[1].Text() != "acme" ||
			r.Path[2].Text() != "support" && r.Path[2].Text() != "docs" {
			t.Fatalf("%q leaves the allowed repositories", wire(r))
		}
		for _, v := range e.Fields {
			if s, ok := v.(string); ok && connector.CheckText(s) != nil {
				t.Fatalf("%q holds what cannot be seen", s)
			}
		}
	})
}

// A body that is accepted holds none of the openings the rules are about.
func FuzzBody(f *testing.F) {
	for _, s := range []string{
		"text", "<!-- x -->", "![a](b)", "[](x)", "[a]: b", "&#8203;", "$\\phantom{x}$", "```mermaid", "|a|\n|-|\n|b|c|",
		"- > [\nx]: y", "```a b```", "> 1. ~~~ x", "> [\n> ](x)", `[a](b "c")`,
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, body string) {
		if !utf8.ValidString(body) || checkMarkup(body) != nil {
			return
		}
		if _, after, found := strings.Cut(body, "<"); found && after != "" {
			if c := after[0]; c == '!' || c == '/' || c == '?' || c|0x20 >= 'a' && c|0x20 <= 'z' {
				t.Fatalf("%q may hold HTML", body)
			}
		}
		// Without the quote markers, as a reader of a quoted block has it.
		var lines []string
		for line := range strings.SplitSeq(body, "\n") {
			lines = append(lines, strings.TrimLeft(line, " \t>"))
		}
		unquoted := strings.Join(lines, "\n")
		for _, hidden := range []string{"<!--", "[](", "[\n](", "[\n\n](", "[\\\n](", "&#8203;", "&zwj;", "\n```mermaid\n"} {
			if strings.Contains(body, hidden) || strings.Contains(unquoted, hidden) {
				t.Fatalf("%q holds %q", body, hidden)
			}
		}
		for _, after := range strings.Split(body, "](")[1:] {
			if address, _, closed := strings.Cut(after, ")"); !closed || strings.ContainsAny(address, " \t\n(<\\") {
				t.Fatalf("%q may hold a link with a title", body)
			}
		}
		for line := range strings.SplitSeq(body, "\n") {
			if strings.HasPrefix(line, "[") {
				if label, _, found := strings.Cut(line[1:], "]:"); found && !strings.ContainsAny(label, `[]\`) {
					t.Fatalf("%q holds a link definition", body)
				}
			}
		}
		// Nothing follows a body that changes what the rules said of it: the
		// footer is added after they ran.
		if err := checkMarkup(body + "\n\n" + footerStart + "a_b.c-d" + footerEnd); err != nil {
			t.Fatalf("%q with a footer: %v", body, err)
		}
	})
}

// Whatever a provider answers, filtering does not panic, and only listed fields
// of plain kinds come out.
func FuzzAnswers(f *testing.F) {
	for i, body := range []string{
		file("abc", 3), `[{"number":1,"title":"a","user":{"login":"x"}},{"pull_request":1},7,null,[]]`,
		`{"number":7,"title":{"a":"b"},"user":[1],"comments":"x"}`, `{"number":1}`, `{"id":1}`,
		`{"head":"x","base":null,"user":1}`, `{"number":1}`,
	} {
		for which := range names {
			f.Add(uint8(which), i%2 == 0, []byte(body))
		}
	}
	// a sealed set refuses every answer, and then nothing below runs
	set := scan.New()
	set.Open()
	f.Fuzz(func(t *testing.T, which uint8, _ bool, body []byte) {
		tool := tools(t, conn())[names[int(which)%len(names)]]
		info := tool.Info()
		status := 200
		if info.Risk != model.RiskRead {
			status = 201
		}
		out, err := respond.Process(tool, respond.Answer{Response: model.Response{Status: status, ContentType: "application/json", Body: body}}, set)
		if err != nil {
			return
		}
		if info.TrustedResult {
			// The result of a write is not marked, so it may hold no text.
			m, _ := out.Data.(map[string]any)
			for k, v := range m {
				if _, ok := v.(int64); !ok || k != info.ResultFields[0] {
					t.Fatalf("%s: %#v", info.Name, out.Data)
				}
			}
			if out.Data != nil && m == nil {
				t.Fatalf("%s: %#v", info.Name, out.Data)
			}
			return
		}
		items, list := out.Data.([]any)
		if !list {
			items = []any{out.Data}
		}
		for _, item := range items {
			m, _ := item.(map[string]any)
			for k, v := range m {
				switch v.(type) {
				case map[string]any:
					t.Fatalf("%s: %s is an object", info.Name, k)
				}
				if !strings.Contains(" "+strings.Join(info.ResultFields, " ")+" ", " "+k+" ") {
					t.Fatalf("%s: %s is not listed", info.Name, k)
				}
			}
		}
	})
}
