package confluence

import (
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/adf"
	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/model"
)

var update = flag.Bool("update", false, "rewrite the golden files")

type one struct {
	name, tool, args string
	c                connector.Connection
}

// golden is every effect and request that is written down.
func golden() []one {
	var all []one
	for _, tool := range names {
		all = append(all, one{tool, tool, sample[tool], conn()})
	}
	return append(all,
		one{"list_pages_defaults", "list_pages", `{"space":"HR"}`, conn()},
		one{"search_pages_defaults", "search_pages", `{}`, conn()},
		one{"search_pages_one_word", "search_pages", `{"words":["login"]}`, conn()},
		one{"create_page_top", "create_page", `{"space":"ENG","title":"Notes","body":"Hello."}`, conn()},
		one{"create_page_footer", "create_page", sample["create_page"], footed()},
		one{"comment_page_footer", "comment_page", sample["comment_page"], footed()},
	)
}

func TestGoldenEffectsAndRequests(t *testing.T) {
	seen := map[string]bool{}
	for _, g := range golden() {
		e := rendered(t, g.tool, g.args, g.c)
		tree, err := model.CallTree(model.Context{Connection: g.c.Name, ConnectionVersion: g.c.Version, Floor: model.FloorNone}, e)
		if err != nil {
			t.Fatal(err)
		}
		got := "args    " + g.args + "\ntree    " + string(tree) + "\n\n" + wire(built(t, e))
		if guard, ok := tools(t, conn())[g.tool].(connector.Guarded); ok {
			r, err := guard.Guard(e, g.c)
			if err != nil {
				t.Fatal(err)
			}
			got += "\nguard\n" + wire(r)
		}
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

		// The effect that was stored for approval is the one that runs.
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

// skeleton is the forms the query of a search may take, with each quoted value
// left empty.
var skeleton = regexp.MustCompile(`^type = page AND space (= ""|in \(""(,"")+\))( AND text ~ "")*$`)

var quoted = regexp.MustCompile(`"([^"]*)"`)

// values is every string of an effect, lists opened.
func values(e model.Effect) []string {
	var all []string
	for _, v := range e.Fields {
		switch x := v.(type) {
		case string:
			all = append(all, x)
		case int64:
			all = append(all, strconv.FormatInt(x, 10))
		case []any:
			for _, y := range x {
				s, _ := y.(string)
				all = append(all, s)
			}
		}
	}
	return all
}

// plain is a body of the request read back as the text it shows.
func plain(t *testing.T, value string) string {
	t.Helper()
	r, err := adf.ReadJSON([]byte(value))
	if err != nil {
		t.Fatal(err)
	}
	if r.UnknownNodes+r.Media+r.Links != 0 {
		t.Errorf("the document holds more than text: %+v", r)
	}
	return strings.Join(strings.Fields(r.Text), " ")
}

// fixed is what a request carries whatever the call.
var fixed = map[string]string{"expand": "content.space", "status": "current", "body-format": "atlas_doc_format"}

// dynamic is every value of a request that is not fixed by the connector.
func dynamic(t *testing.T, tool string, r model.Request) []string {
	t.Helper()
	var all []string
	for i, s := range r.Path {
		if !s.Literal() && i != 2 {
			all = append(all, s.Text())
		}
	}
	for name, values := range r.Query {
		if len(values) != 1 {
			t.Errorf("%s: %s is %q", tool, name, values)
		}
		switch want, isFixed := fixed[name]; {
		case isFixed:
			if values[0] != want {
				t.Errorf("%s: %s is %q", tool, name, values[0])
			}
		case name == "limit" || name == "start" || name == "cursor":
			all = append(all, values...)
		case name == "cql":
			if !skeleton.MatchString(quoted.ReplaceAllString(values[0], `""`)) {
				t.Errorf("%s: the query %q is not of the forms that are built", tool, values[0])
			}
			for _, m := range quoted.FindAllStringSubmatch(values[0], -1) {
				all = append(all, m[1])
			}
		default:
			t.Errorf("%s: the parameter %s is not one that is built", tool, name)
		}
	}
	if len(r.Body) > 0 {
		var body map[string]any
		if err := json.Unmarshal(r.Body, &body); err != nil {
			t.Fatalf("%v in %s", err, r.Body)
		}
		for name, v := range body {
			switch x := v.(type) {
			case string:
				if name == "status" {
					if x != "current" {
						t.Errorf("%s: status is %q", tool, x)
					}
					continue
				}
				all = append(all, x)
			case map[string]any:
				if x["representation"] != "atlas_doc_format" || len(x) != 2 {
					t.Errorf("%s: the body is %v", tool, x)
				}
				all = append(all, plain(t, x["value"].(string)))
			default:
				t.Errorf("%s: %s is %T", tool, name, v)
			}
		}
	}
	return all
}

// Nothing goes to the provider that the approver did not read, and nothing the
// approver reads is left out of what is sent.
func TestRequestHasNothingUnseen(t *testing.T) {
	for _, g := range golden() {
		e := rendered(t, g.tool, g.args, g.c)
		r := built(t, e)
		first := wire(r)
		visible := values(e)
		norm := make([]string, len(visible))
		for i, v := range visible {
			norm[i] = strings.Join(strings.Fields(v), " ")
		}
		for _, v := range dynamic(t, g.tool, r) {
			if !slices.Contains(norm, v) && !slices.Contains(visible, v) {
				t.Errorf("%s: %q is sent and not in the effect", g.name, v)
			}
		}
		for key, value := range e.Fields {
			changed := e
			changed.Fields = map[string]any{}
			for k, v := range e.Fields {
				changed.Fields[k] = v
			}
			changed.Fields[key] = other(key, value)
			// A space is its key and its ID together: changing one is refused,
			// so both change.
			if key == "space" {
				changed.Fields["space_id"] = conn().Bounds.Spaces[changed.Fields["space"].(string)]
			}
			if key == "space_id" {
				continue
			}
			r, err := tools(t, conn())[g.tool].Build(changed)
			if err != nil {
				t.Errorf("%s: %s: %v", g.name, key, err)
			} else if wire(r) == first {
				t.Errorf("%s: %q is shown and changes nothing that is sent", g.name, key)
			}
		}
	}
}

// other is another value the same field could hold.
func other(key string, v any) any {
	switch key {
	case "space":
		if v == "HR" {
			return "ENG"
		}
		return "HR"
	case "spaces":
		if len(v.([]any)) == 1 && v.([]any)[0] == "HR" {
			return []any{"ENG"}
		}
		return []any{"HR"}
	case "words":
		return append(slices.Clone(v.([]any)), "extra")
	case "id", "page_id", "parent_id":
		return v.(string) + "9"
	case "limit", "start":
		return v.(int64) + 1
	}
	return v.(string) + "x"
}
