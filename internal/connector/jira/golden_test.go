package jira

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
		one{"search_issues_defaults", "search_issues", `{}`, conn()},
		one{"search_issues_one_word", "search_issues", `{"words":["login"]}`, conn()},
		one{"get_issue_defaults", "get_issue", `{"key":"DOCS-7"}`, conn()},
		one{"create_issue_footer", "create_issue", sample["create_issue"], footed()},
		one{"comment_issue_footer", "comment_issue", sample["comment_issue"], footed()},
		one{"comment_issue_internal", "comment_issue", `{"key":"DOCS-3","body":"Done."}`, conn()},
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

// skeletons are the forms the query of a search may take, with each quoted
// value left empty.
var skeleton = regexp.MustCompile(`^project in \(""(,"")*\)( AND text ~ "")*( AND issuetype = "")?( AND updated >= -[0-9]+d)? ORDER BY updated DESC$`)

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

// plain is a document of the request read back as the text it shows.
func plain(t *testing.T, doc any) string {
	t.Helper()
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	r, err := adf.ReadJSON(b)
	if err != nil {
		t.Fatal(err)
	}
	if r.UnknownNodes+r.Media+r.Links != 0 {
		t.Errorf("the document holds more than text: %+v", r)
	}
	return strings.Join(strings.Fields(r.Text), " ")
}

// dynamic is every value of a request that is not fixed by the connector.
func dynamic(t *testing.T, tool string, r model.Request) []string {
	t.Helper()
	var all []string
	for i, s := range r.Path {
		if s.Literal() {
			continue
		}
		if i != 2 {
			all = append(all, s.Text())
		}
	}
	for name, values := range r.Query {
		if len(values) != 1 {
			t.Errorf("%s: %s is %q", tool, name, values)
		}
		switch name {
		case "fields":
		case "maxResults", "nextPageToken":
			all = append(all, values...)
		case "jql":
			if !skeleton.MatchString(quoted.ReplaceAllString(values[0], `""`)) {
				t.Errorf("%s: the query %q is not of the forms that are built", tool, values[0])
			}
			for _, m := range quoted.FindAllStringSubmatch(values[0], -1) {
				all = append(all, m[1])
			}
			if m := regexp.MustCompile(`-([0-9]+)d`).FindStringSubmatch(values[0]); m != nil {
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
		if f, ok := body["fields"].(map[string]any); ok {
			all = append(all, f["project"].(map[string]any)["key"].(string), f["issuetype"].(map[string]any)["name"].(string), f["summary"].(string), plain(t, f["description"]))
		} else {
			all = append(all, plain(t, body["body"]))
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
			// It shapes the answer, not the request: a filter test holds it.
			if key == "max_comments" {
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
			} else if wire(r) == first {
				t.Errorf("%s: %q is shown and changes nothing that is sent", g.name, key)
			}
		}
	}
}

// other is another value the same field could hold.
func other(key string, v any) any {
	switch key {
	case "projects":
		if len(v.([]any)) == 1 && v.([]any)[0] == "OPS" {
			return []any{"SUP"}
		}
		return []any{"OPS"}
	case "words":
		return append(slices.Clone(v.([]any)), "extra")
	case "issue_type":
		if v == "Bug" {
			return "Task"
		}
		return "Bug"
	case "project":
		if v == "OPS" {
			return "SUP"
		}
		return "OPS"
	case "key":
		return "OPS-99"
	case "limit", "updated_after_days", "max_comments":
		return v.(int64) + 1
	case "page_cursor":
		return v.(string) + "x"
	}
	return v.(string) + "x"
}
