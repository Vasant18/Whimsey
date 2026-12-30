package jira

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/respond"
	"github.com/Vasant18/whimsey/internal/scan"
)

// Whatever the arguments, what renders is an effect that can be shown, passes
// the check and builds a request for the connection's site and listed projects.
// A search is always one of the forms that are built, and holds no word as
// anything but a quoted word.
func FuzzArguments(f *testing.F) {
	for i, name := range names {
		f.Add(uint8(i), []byte(sample[name]), false)
		f.Add(uint8(i), []byte(sample[name]), true)
	}
	f.Add(uint8(0), []byte(`{"words":["a\" OR project = \"SECRET"],"issue_type":"Bug"}`), false)
	f.Add(uint8(0), []byte(`{"project":"SUP","words":["or","AND"],"updated_after_days":3}`), true)
	f.Add(uint8(3), []byte(`{"key":"SUP-1","body":"{\"type\":\"mention\"} @all [x](y)"}`), true)
	f.Add(uint8(2), []byte(`{"project":"DOCS","issue_type":"Task","summary":"s","description":"d"}`), false)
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
			t.Fatal(err)
		}
		r, err := tool.Build(e)
		if err != nil {
			t.Fatalf("what renders does not build: %v", err)
		}
		if err := r.Check(); err != nil {
			t.Fatal(err)
		}
		if r.Path[2].Text() != c.CloudID {
			t.Fatalf("%s is not for the site", wire(r))
		}
		if q := r.Query.Get("jql"); q != "" {
			if !skeletonOf.MatchString(quoted.ReplaceAllString(q, `""`)) {
				t.Fatalf("the query %q is not of the forms that are built", q)
			}
			in := regexp.MustCompile(`^project in \(([^)]*)\)`).FindStringSubmatch(q)[1]
			for _, p := range strings.Split(strings.ReplaceAll(in, `"`, ""), ",") {
				if !slices.Contains(c.Bounds.Projects, p) {
					t.Fatalf("%q leaves the listed projects", q)
				}
			}
			for _, m := range quoted.FindAllStringSubmatch(q, -1)[len(strings.Split(in, ",")):] {
				if m[1] != "" && !word.MatchString(m[1]) && !typeName.MatchString(m[1]) {
					t.Fatalf("%q holds %q", q, m[1])
				}
			}
		}
		if len(r.Body) > 0 {
			var body map[string]any
			if err := json.Unmarshal(r.Body, &body); err != nil {
				t.Fatal(err)
			}
			types, extras := map[string]bool{}, 0
			walk(body, types, &extras)
			for typ := range types {
				if !slices.Contains([]string{"doc", "paragraph", "text", "hardBreak", ""}, typ) {
					t.Fatalf("%s holds a %s node", r.Body, typ)
				}
			}
			if extras != 0 {
				t.Fatalf("%s holds a mark or an attribute", r.Body)
			}
		}
		if g, ok := tool.(connector.Guarded); ok {
			gr, err := g.Guard(e, c)
			if err != nil || connector.CheckGuard(gr) != nil {
				t.Fatalf("the guard: %v", err)
			}
		}
	})
}

// Whatever Jira answers, filtering does not panic, only listed fields of plain
// kinds come out, no issue of an unlisted project is among them, and a write
// returns nothing but an identifier.
func FuzzAnswers(f *testing.F) {
	for _, body := range []string{
		`{"issues":[` + issue("SUP-1", "SUP", "x") + `,7,null,[]],"nextPageToken":"a=","isLast":false}`,
		full(hidden, []string{comment("A", hidden)}, 1), full(`"text"`, nil, 0), full(`null`, []string{`1`, `null`, `{}`}, 9),
		`{"id":"10001","key":"SUP-12"}`, `{"id":"10050"}`, `{"issues":[{"key":"SUP-1","fields":{"project":{"key":"SUP"},"summary":{"a":[1]}}}]}`,
		`{"key":"SUP-1","fields":{"project":{"key":"SUP"},"comment":{"comments":"x","total":"y"},"description":[]}}`,
	} {
		for which := range names {
			f.Add(uint8(which), []byte(body))
		}
	}
	set := scan.New()
	set.Open()
	f.Fuzz(func(t *testing.T, which uint8, body []byte) {
		tool := tools(t, conn())[names[int(which)%len(names)]]
		info := tool.Info()
		out, err := respond.Process(tool, respond.Answer{
			Response: model.Response{Status: 200, ContentType: "application/json", Body: body},
			Effect:   rendered(t, info.Name, sample[info.Name], conn()),
		}, set)
		if err != nil || out.Data == nil {
			return
		}
		if info.TrustedResult {
			m, _ := out.Data.(map[string]any)
			if len(m) != 1 || (m["id"] == nil) == (m["key"] == nil) {
				t.Fatalf("%s: %#v", info.Name, out.Data)
			}
			return
		}
		var walk func(v any, path string)
		walk = func(v any, path string) {
			switch x := v.(type) {
			case []any:
				for _, item := range x {
					walk(item, path)
				}
			case map[string]any:
				for k, item := range x {
					walk(item, strings.TrimPrefix(path+"."+k, "."))
				}
			case nil:
			default:
				if !slices.Contains(info.ResultFields, path) {
					t.Fatalf("%s: %q is not listed in %#v", info.Name, path, out.Data)
				}
				if s, ok := x.(string); ok && strings.Contains(s, "<<<") {
					t.Fatalf("a marker in %q", s)
				}
			}
		}
		walk(out.Data, "")
		for name, listKey := range map[string]string{"search_issues": "issues"} {
			if info.Name != name {
				continue
			}
			m, _ := out.Data.(map[string]any)
			list, _ := m[listKey].([]any)
			for _, item := range list {
				p, _ := item.(map[string]any)["project"].(string)
				if !slices.Contains(conn().Bounds.Projects, p) {
					t.Fatalf("%#v is not in a listed project", item)
				}
			}
		}
	})
}
