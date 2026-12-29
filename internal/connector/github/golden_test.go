package github

import (
	"encoding/json"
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

// golden is every effect and request that is written down.
func golden() []struct {
	name, tool, args string
	c                connector.Connection
} {
	type one = struct {
		name, tool, args string
		c                connector.Connection
	}
	var all []one
	for _, tool := range names {
		all = append(all, one{tool, tool, sample[tool], conn()})
	}
	return append(all,
		one{"get_file_defaults", "get_file", `{"repo":"ACME/Docs","path":".github/a#b?c.md"}`, conn()},
		one{"list_issues_defaults", "list_issues", `{"repo":"acme/docs"}`, conn()},
		one{"create_issue_footer", "create_issue", `{"repo":"acme/support","title":"Login fails"}`, footed()},
		one{"comment_issue_footer", "comment_issue", `{"repo":"acme/docs","number":7,"body":"Done."}`, footed()},
		one{"create_pull_request_footer", "create_pull_request", sample["create_pull_request"], footed()},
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
	}
	for name := range tools(t, conn()) {
		if !seen[name] {
			t.Errorf("%s has no golden file", name)
		}
	}
}

// dynamic is every value of a request that is not fixed by the connector.
func dynamic(t *testing.T, r model.Request) []string {
	t.Helper()
	var all []string
	for _, s := range r.Path {
		if !s.Literal() {
			all = append(all, s.Text())
		}
	}
	for name, values := range r.Query {
		if name == "per_page" {
			if len(values) != 1 || values[0] != "30" {
				t.Errorf("per_page is %q", values)
			}
			continue
		}
		all = append(all, values...)
	}
	if len(r.Body) > 0 {
		var body map[string]string
		if err := json.Unmarshal(r.Body, &body); err != nil {
			t.Fatalf("%v in %s", err, r.Body)
		}
		for _, v := range body {
			all = append(all, v)
		}
	}
	return all
}

func shown(e model.Effect) []string {
	var all []string
	for k, v := range e.Fields {
		switch x := v.(type) {
		case string:
			if k == "repo" {
				all = append(all, strings.Split(x, "/")...)
			} else if k == "path" {
				all = append(all, strings.Split(x, "/")...)
			}
			all = append(all, x)
		case int64:
			all = append(all, strconv.FormatInt(x, 10))
		}
	}
	return all
}

// other is another value the same field could hold.
func other(key string, v any) any {
	switch x := v.(type) {
	case int64:
		return x + 1
	case string:
		switch key {
		case "repo":
			return "acme/other"
		case "state":
			return "closed"
		}
		return x + "x"
	}
	panic(fmt.Sprintf("%s is a %T", key, v))
}

// Nothing goes to the provider that the approver did not read, and nothing the
// approver reads is left out of what is sent.
func TestRequestHasNothingUnseen(t *testing.T) {
	for _, g := range golden() {
		e := rendered(t, g.tool, g.args, g.c)
		first := wire(built(t, e))
		visible := shown(e)
		for _, v := range dynamic(t, built(t, e)) {
			if !slices.Contains(visible, v) {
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
			r, err := tools(t, conn())[g.tool].Build(changed)
			if err != nil {
				t.Errorf("%s: %s: %v", g.name, key, err)
			} else if wire(r) == first {
				t.Errorf("%s: %q is shown and changes nothing that is sent", g.name, key)
			}
		}
	}
}

// Build takes exactly the fields of its tool: one more would be shown and not
// sent, one less would be sent as nothing.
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
		try("an extra field", func(f map[string]any, _ *model.Effect) { f["draft"] = "true" })
		try("another tool", func(_ map[string]any, e *model.Effect) { e.Tool = "other" })
		try("another version", func(_ map[string]any, e *model.Effect) { e.ToolVersion = 2 })
		try("another risk", func(_ map[string]any, e *model.Effect) { e.Risk = model.RiskIrreversible })
		for key := range e.Fields {
			try("no "+key, func(f map[string]any, _ *model.Effect) { delete(f, key) })
			try(key+" swapped for another field", func(f map[string]any, _ *model.Effect) { delete(f, key); f["extra"] = "x" })
			try(key+" of another kind", func(f map[string]any, _ *model.Effect) { f[key] = true })
			try(key+" as the other kind", func(f map[string]any, _ *model.Effect) {
				if _, text := f[key].(string); text {
					f[key] = int64(7)
				} else {
					f[key] = "7"
				}
			})
			try(key+" as a list", func(f map[string]any, _ *model.Effect) { f[key] = []any{f[key]} })
		}
		if _, ok := e.Fields["repo"]; ok {
			for _, repo := range []string{"acme", "acme/support/x", "/support", "acme/..", "../x", "acme/", "", "acme/support.git", "a cme/support", "\u0430cme/support"} {
				try("the repository "+repo, func(f map[string]any, _ *model.Effect) { f["repo"] = repo })
			}
		}
		if _, ok := e.Fields["path"]; ok {
			for _, path := range []string{"", "/a", "a/", "a//b", "../a", "a/../../b", "./a", `a\b`, "a%2fb"} {
				try("the path "+path, func(f map[string]any, _ *model.Effect) { f["path"] = path })
			}
		}
		for _, key := range []string{"number", "page"} {
			if _, ok := e.Fields[key]; ok {
				try(key+" zero", func(f map[string]any, _ *model.Effect) { f[key] = int64(0) })
				try(key+" negative", func(f map[string]any, _ *model.Effect) { f[key] = int64(-1) })
			}
		}
	}
}
