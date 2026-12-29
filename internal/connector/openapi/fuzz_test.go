package openapi

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/respond"
)

// load returns a connection's tools, or nil if it does not start. Whatever
// starts holds tools an approver could be shown.
func load(t *testing.T, c connector.Connection) map[string]connector.Tool {
	registry, err := connector.NewRegistry(New())
	if err != nil {
		t.Fatal(err)
	}
	tools, err := registry.Tools(c)
	if err != nil {
		if strings.ContainsFunc(err.Error(), func(r rune) bool { return r < ' ' }) {
			t.Fatalf("a control character in %q", err)
		}
		return nil
	}
	for _, tool := range tools {
		if _, err := json.Marshal(tool.Info().Args); err != nil {
			t.Fatal(err)
		}
	}
	return tools
}

// called renders arguments and holds what comes out to the rules of a request.
func called(t *testing.T, tool connector.Tool, c connector.Connection, args []byte) {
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
	tree, err := model.CallTree(model.Context{Connection: c.Name, ConnectionVersion: c.Version, Floor: model.FloorNone}, e)
	if err != nil {
		if strings.Contains(err.Error(), "over the limit") {
			return
		}
		t.Fatal(err)
	}
	_, read, err := model.ParseCallTree(tree)
	if err != nil {
		t.Fatal(err)
	}
	// What a held call is built from is what was stored.
	r, err := tool.Build(read)
	if err != nil {
		t.Fatalf("what renders does not build: %v", err)
	}
	if err := r.Check(); err != nil {
		t.Fatal(err)
	}
	template := strings.Split(strings.SplitN(e.Fields["endpoint"].(string), " /", 2)[1], "/")
	if len(r.Path) != len(template) {
		t.Fatalf("%q is not %q", wire(r), template)
	}
	for i, s := range r.Path {
		if strings.HasPrefix(template[i], "{") == s.Literal() || strings.ContainsAny(s.Text(), `/\%?#;,*: `) {
			t.Fatalf("%q in %q", s.Text(), wire(r))
		}
	}
	for header := range r.Header {
		if header != "Accept" && header != "Content-Type" {
			t.Fatalf("sets %s", header)
		}
	}
	for name, values := range r.Query {
		for _, v := range values {
			if name == "_method" || v == "" || connector.CheckLine(v) != nil {
				t.Fatalf("%s=%q", name, v)
			}
		}
	}
}

func FuzzImport(f *testing.F) {
	f.Add([]byte(billing))
	f.Add([]byte(`{"openapi":"3.1.0","paths":{"/a":{"get":{"operationId":"op"}}}}`))
	f.Add(single("/a/{id}", "post", `{"operationId":"op","parameters":[{"$ref":"#/components/p"}],"requestBody":{"$ref":"#/components/b"}}`,
		`{"p":{"$ref":"#/components/p"},"b":{"$ref":"#/paths"}}`).DocumentData)
	f.Fuzz(func(t *testing.T, document []byte) {
		c := conn()
		c.DocumentData = document
		for _, id := range []string{"op"} {
			c.Operations = append(c.Operations, connector.Operation{ID: id, Tool: "fuzzed", Fields: []string{"id"}})
		}
		for _, operations := range [][]connector.Operation{c.Operations, c.Operations[len(c.Operations)-1:]} {
			c.Operations = operations
			for name, tool := range load(t, c) {
				for _, args := range []string{`{}`, sample[name], `{"path":{"id":"a"},"body":{}}`} {
					called(t, tool, c, []byte(args))
				}
			}
		}
	})
}

func FuzzSchema(f *testing.F) {
	for _, s := range [][2]string{
		{`{"type":"string","maxLength":3}`, `{"body":{"p":"ab"}}`},
		{`{"type":"array","items":{"type":"integer","enum":[1,2]}}`, `{"body":{"p":[1]}}`},
		{`{"$ref":"#/components/schemas/A"}`, `{"body":{"p":{"a":[{"a":[]}]}}}`},
		{`{"type":"object","properties":{"_x":{"type":"boolean"}},"required":["_x"]}`, `{"body":{"p":{"_x":true}}}`},
		{`{"type":"string","pattern":"a)|(b"}`, `{"body":{"p":"b"}}`},
	} {
		f.Add(s[0], []byte(s[1]))
	}
	f.Fuzz(func(t *testing.T, property string, args []byte) {
		c := withBody(property, `{"schemas":{"A":{"type":"object","properties":{"a":{"type":"array","items":{"$ref":"#/components/schemas/B"}}}},`+
			`"B":{"type":"object","properties":{"a":{"type":"array","items":{"type":"string"}}}}}}`)
		for _, tool := range load(t, c) {
			called(t, tool, c, args)
		}
	})
}

// No template and no value can add, remove or change a segment of a path, or
// reach another path of the document.
func FuzzPath(f *testing.F) {
	for _, s := range [][3]string{
		{"/a/{id}", "/a/export", "export"}, {"/a/{id}", "/a/{id}.csv", "1.CSV"}, {"/a/{id}/b", "/a/all/b", "All"},
		{"/a/{id}", "/b", "../b"}, {"/{id}", "/a", "%2e"}, {"/a/{id}", "/a/x{y}z", "x1z"},
	} {
		f.Add(s[0], s[1], s[2])
	}
	f.Fuzz(func(t *testing.T, path, other, value string) {
		quoted := func(s string) string { b, _ := json.Marshal(s); return string(b) }
		c := conn()
		c.DocumentData = []byte(`{"openapi":"3.0.0","paths":{` + quoted(path) + `:{"get":{"operationId":"op","parameters":` +
			`[{"name":"id","in":"path","required":true,"schema":{"type":"string"}}]}},` + quoted(other) + `:{}}}`)
		c.Operations = []connector.Operation{{ID: "op", Tool: "op", Fields: []string{}}}
		args := []byte(`{"path":{"id":` + quoted(value) + `}}`)
		for _, tool := range load(t, c) {
			called(t, tool, c, args)
			v, err := tool.Info().Args.Parse(args, 1<<20)
			if err != nil {
				continue
			}
			if _, err := tool.Render(v, c); err != nil {
				continue
			}
			// The request as written is not the other path.
			sent := strings.Replace(path, "{id}", value, 1)
			if other != path && !strings.ContainsAny(other, "{}?#") && strings.EqualFold(strings.Trim(other, "/"), strings.Trim(sent, "/")) {
				t.Fatalf("%q with %q is the path %q", path, value, other)
			}
		}
	})
}

func FuzzArguments(f *testing.F) {
	for i, name := range names {
		f.Add(uint8(i), []byte(sample[name]))
	}
	f.Add(uint8(0), []byte(`{"query":{"ids":["a,b"],"tag":[],"_method":"DELETE"}}`))
	f.Add(uint8(3), []byte(`{"path":{"id":".."},"body":{"amount_cents":1,"reason":"\u200b"}}`))
	f.Fuzz(func(t *testing.T, which uint8, args []byte) {
		c := conn()
		called(t, tools(t, c)[names[int(which)%len(names)]], c, args)
	})
}

// Whatever a provider answers, filtering does not panic and only listed fields
// come out.
func FuzzAnswers(f *testing.F) {
	for _, body := range []string{
		`{"data":[{"id":"a","status":"<<<","customer":{"name":"x","email":"e"}},7,null,[]]}`,
		`{"id":"in_42","amount":1,"customer":[{"name":{"x":1}}]}`, `[{"id":1}]`, `7`, `"x"`, `null`, ``,
	} {
		for which := range names {
			f.Add(uint8(which), []byte(body))
		}
	}
	set := opened()
	f.Fuzz(func(t *testing.T, which uint8, body []byte) {
		tool := tools(t, conn())[names[int(which)%len(names)]]
		info := tool.Info()
		out, err := respond.Process(tool, respond.Answer{Response: model.Response{Status: 200, ContentType: "application/json", Body: body}}, set)
		if err != nil {
			return
		}
		if !out.Untrusted {
			t.Fatal("an answer is trusted")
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
			}
		}
		walk(out.Data, "")
	})
}
