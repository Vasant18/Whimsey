package confluence

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/respond"
	"github.com/Vasant18/whimsey/internal/scan"
)

// Whatever the arguments, what renders is an effect that can be shown, passes
// the check and builds a request for the connection's site and listed spaces.
// A search is always one of the forms that are built, and holds no word as
// anything but a quoted word.
func FuzzArguments(f *testing.F) {
	for i, name := range names {
		f.Add(uint8(i), []byte(sample[name]), false)
		f.Add(uint8(i), []byte(sample[name]), true)
	}
	f.Add(uint8(1), []byte(`{"words":["a\" OR space = \"HR"],"space":"ENG"}`), false)
	f.Add(uint8(1), []byte(`{"space":"HELP","words":["or","AND"],"start":3}`), true)
	f.Add(uint8(4), []byte(`{"page_id":"1","body":"{\"type\":\"mention\"} @all [x](y)"}`), true)
	f.Add(uint8(3), []byte(`{"space":"ENG","title":"s","body":"d"}`), false)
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
		if q := r.Query.Get("cql"); q != "" {
			if !skeletonOf.MatchString(quoted.ReplaceAllString(q, `""`)) {
				t.Fatalf("the query %q is not of the forms that are built", q)
			}
			for _, m := range quoted.FindAllStringSubmatch(q, -1) {
				if _, listed := c.Bounds.Spaces[m[1]]; !listed && !word.MatchString(m[1]) {
					t.Fatalf("%q holds %q", q, m[1])
				}
			}
		}
		if len(r.Body) > 0 {
			var body map[string]any
			if err := json.Unmarshal(r.Body, &body); err != nil {
				t.Fatal(err)
			}
			if id, _ := body["spaceId"].(string); id != "" && id != c.Bounds.Spaces[e.Fields["space"].(string)] {
				t.Fatalf("%s is not the ID of the space", r.Body)
			}
			var inner map[string]any
			if err := json.Unmarshal([]byte(body["body"].(map[string]any)["value"].(string)), &inner); err != nil {
				t.Fatal(err)
			}
			types, extras := map[string]bool{}, 0
			walk(inner, types, &extras)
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

// Whatever Confluence answers, filtering does not panic, only listed fields of
// plain kinds come out, no page of an unlisted space is among them, and a write
// returns nothing but an identifier.
func FuzzAnswers(f *testing.F) {
	for _, body := range []string{
		`{"results":[` + page("1", "1000001", "current", "x") + `,7,null,[]],"_links":{"next":"/x?cursor=a%3D"}}`,
		`{"results":[` + hit("1", "HELP", "page", "x", "y") + `,7,null]}`,
		withBody("1000002", "current", hiddenDoc), withBody("1000001", "current", doc("x")),
		`{"id":"98765"}`, `{"id":"1","body":{"atlas_doc_format":{"value":[]}}}`,
		`{"id":"1","spaceId":"1000001","status":"current","body":{"atlas_doc_format":{"value":"{\"type\":\"doc\",\"content\":[1,null,{\"text\":5}]}"}}}`,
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
		out, err := respond.Process(tool, respond.Answer{Response: model.Response{Status: 200, ContentType: "application/json", Body: body}}, set)
		if err != nil || out.Data == nil {
			return
		}
		if info.TrustedResult {
			m, _ := out.Data.(map[string]any)
			if _, ok := m["id"].(string); len(m) != 1 || !ok {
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
		m, _ := out.Data.(map[string]any)
		if s, ok := m["space"].(string); ok {
			if _, listed := conn().Bounds.Spaces[s]; !listed {
				t.Fatalf("%#v is not in a listed space", out.Data)
			}
		}
		list, _ := m["pages"].([]any)
		for _, item := range list {
			if s, ok := item.(map[string]any)["space"].(string); ok {
				if _, listed := conn().Bounds.Spaces[s]; !listed {
					t.Fatalf("%#v is not in a listed space", item)
				}
			}
		}
	})
}
