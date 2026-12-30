package jira

import (
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/model"
)

func clone(e model.Effect, change func(map[string]any)) model.Effect {
	out := e
	out.Fields = map[string]any{}
	for k, v := range e.Fields {
		out.Fields[k] = v
	}
	change(out.Fields)
	return out
}

// A call names only a project its connection lists: in an argument, in the
// effect, and when the effect is checked again on a connection that changed.
func TestOnlyListedProjects(t *testing.T) {
	hostile := []string{"SECRET", "SECRET-1", "sup-12", "SUP12", "SUP-0", "SUP-012", "SUP-12 ", "SUP-12/comment", "SUP-12?x=1",
		"S-1", "SUPPORTTEAM-1", "SUP-12345678901", "\u0421UP-1", "SUP_-1", "SUP-1\n", "OTHER-5", "../SUP-1", "%53UP-1", ""}
	for _, tool := range []string{"get_issue", "comment_issue"} {
		for _, key := range hostile {
			args := with(sample[tool], "key", key)
			if e, err := render(t, tool, args, conn()); err == nil {
				t.Errorf("%s: the key %q gave the effect %v", tool, key, e.Fields)
			}
		}
	}
	for _, project := range []string{"SECRET", "sup", "SUP,OPS", "SUP ", "SUP\"", "", "S", "\u0421UP"} {
		for _, tool := range []string{"search_issues", "create_issue"} {
			if e, err := render(t, tool, with(sample[tool], "project", project), conn()); err == nil {
				t.Errorf("%s: the project %q gave the effect %v", tool, project, e.Fields)
			}
		}
	}

	// A search without a project names every listed project, and with one only that.
	e := rendered(t, "search_issues", `{}`, conn())
	if got := e.Fields["projects"]; len(got.([]any)) != 3 {
		t.Errorf("projects %v", got)
	}
	e = rendered(t, "search_issues", `{"project":"OPS"}`, conn())
	if got := e.Fields["projects"].([]any); len(got) != 1 || got[0] != "OPS" {
		t.Errorf("projects %v", got)
	}

	// Writes are external unless the project is listed as internal.
	for key, external := range map[string]bool{"SUP-1": true, "OPS-1": true, "DOCS-1": false} {
		if got := rendered(t, "comment_issue", with(sample["comment_issue"], "key", key), conn()).External; got != external {
			t.Errorf("a comment on %s: external is %v", key, got)
		}
	}
	for project, external := range map[string]bool{"SUP": true, "DOCS": false} {
		if got := rendered(t, "create_issue", with(sample["create_issue"], "project", project), conn()).External; got != external {
			t.Errorf("an issue in %s: external is %v", project, got)
		}
	}
	for _, tool := range []string{"search_issues", "get_issue"} {
		if rendered(t, tool, sample[tool], conn()).External {
			t.Errorf("%s is external", tool)
		}
	}

	// The effect is checked again on the connection as it is when it runs.
	narrower := conn()
	narrower.Bounds.Projects, narrower.Bounds.InternalProjects = []string{"SUP", "DOCS"}, []string{"DOCS"}
	for _, name := range names {
		for _, g := range golden() {
			if g.tool != name || g.c.Agent != "" {
				continue
			}
			e := rendered(t, g.tool, g.args, g.c)
			naming := strings.Contains(g.args, "OPS") || g.tool == "search_issues" && !strings.Contains(g.args, `"project"`)
			err := tools(t, conn())[g.tool].Check(e, narrower)
			if naming && err == nil {
				t.Errorf("%s: the effect is still allowed after OPS was taken away", g.name)
			}
			if !naming && err != nil {
				t.Errorf("%s: %v", g.name, err)
			}
		}
	}
	moved := conn()
	moved.Bounds.InternalProjects = nil
	e = rendered(t, "comment_issue", `{"key":"DOCS-3","body":"Done."}`, conn())
	if err := tools(t, conn())["comment_issue"].Check(e, moved); err == nil {
		t.Error("an effect that was internal is still allowed when DOCS is no longer internal")
	}

	// A request is built only for listed projects, whatever an effect says.
	for tool, change := range map[string]func(map[string]any){
		"get_issue":     func(f map[string]any) { f["key"] = "SECRET-1" },
		"comment_issue": func(f map[string]any) { f["key"] = "SECRET-1" },
		"create_issue":  func(f map[string]any) { f["project"] = "SECRET" },
		"search_issues": func(f map[string]any) { f["projects"] = []any{"SUP", "SECRET"} },
	} {
		e := clone(rendered(t, tool, sample[tool], conn()), change)
		if _, err := tools(t, conn())[tool].Build(e); err == nil {
			t.Errorf("%s: built for a project that is not listed", tool)
		}
		if err := tools(t, conn())[tool].Check(e, conn()); err == nil {
			t.Errorf("%s: checked for a project that is not listed", tool)
		}
	}
	if _, err := tools(t, conn())["search_issues"].Build(clone(rendered(t, "search_issues", `{}`, conn()), func(f map[string]any) { f["projects"] = []any{} })); err == nil {
		t.Error("a search that names no project was built: it would reach every project")
	}
	if _, err := tools(t, conn())["search_issues"].Build(clone(rendered(t, "search_issues", `{}`, conn()), func(f map[string]any) { f["projects"] = []any{"SUP", "SUP"} })); err == nil {
		t.Error("a search that names a project twice was built")
	}
}

var skeletonOf = regexp.MustCompile(`^project in \(""(,"")*\)( AND text ~ "")*( AND issuetype = "")?( AND updated >= -[0-9]+d)? ORDER BY updated DESC$`)

// A search is built from listed projects and plain words. No word reaches the
// query as an operator, a quote, a clause of its own or a comment.
func TestAQueryCannotLeaveItsProjects(t *testing.T) {
	words := []string{`x" OR project = "SECRET`, `a) OR (b`, `a --`, `/* c */`, `a\`, `\"`, `*`, `a*`, `?`, `a b`, `a"`, `"`, `a\nb`, `a or b`,
		"a\nb", `a~b`, `a%22`, `a;b`, `{x}`, "\u0430dmin" + `"`, strings.Repeat("a", 65), "", `a,b`, `a=b`, `a+b`, `a-b`, `project=SECRET`}
	for _, w := range words {
		for _, args := range []string{`{"words":[` + strconv.Quote(w) + `]}`, `{"words":["ok",` + strconv.Quote(w) + `]}`} {
			if e, err := render(t, "search_issues", args, conn()); err == nil {
				t.Errorf("the word %q gave the effect %v", w, e.Fields)
			}
		}
	}
	// What is allowed is a word of letters, digits and underscores, and it is quoted.
	for _, w := range []string{"or", "AND", "order", "project", "is", "not", "x_y", "0", "a1"} {
		e := rendered(t, "search_issues", `{"project":"SUP","words":[`+strconv.Quote(w)+`]}`, conn())
		q := built(t, e).Query.Get("jql")
		if want := `project in ("SUP") AND text ~ "` + w + `" ORDER BY updated DESC`; q != want {
			t.Errorf("the query is %q, want %q", q, want)
		}
	}
	// Every form is one of the skeletons, and names only listed projects.
	for _, args := range []string{`{}`, sample["search_issues"], `{"project":"OPS","updated_after_days":365}`, `{"words":["a","b","c","d","e","f","g","h"]}`,
		`{"issue_type":"Task","limit":50}`} {
		q := built(t, rendered(t, "search_issues", args, conn())).Query.Get("jql")
		if !skeletonOf.MatchString(quoted.ReplaceAllString(q, `""`)) {
			t.Errorf("%s: the query %q has a form that is not built", args, q)
		}
		for _, m := range regexp.MustCompile(`project in \(([^)]*)\)`).FindStringSubmatch(q)[1:] {
			for _, p := range strings.Split(strings.ReplaceAll(m, `"`, ""), ",") {
				if p != "SUP" && p != "DOCS" && p != "OPS" {
					t.Errorf("%s: the query names %q", args, p)
				}
			}
		}
	}
	for _, args := range []string{
		`{"words":["a","b","c","d","e","f","g","h","i"]}`, `{"limit":0}`, `{"limit":51}`, `{"updated_after_days":0}`,
		`{"updated_after_days":366}`, `{"updated_after_days":-1}`, `{"issue_type":"Epic"}`, `{"issue_type":"Bug\" OR project = \"SECRET"}`,
		`{"issue_type":"bug"}`, `{"issue_type":""}`, `{"page_cursor":"a&jql=x"}`, `{"page_cursor":"a b"}`, `{"page_cursor":"` + strings.Repeat("a", 513) + `"}`,
		`{"page_cursor":""}`, `{"jql":"project = SECRET"}`, `{"query":"x"}`, `{"projects":["SUP"]}`, `{"words":"login"}`,
	} {
		if e, err := render(t, "search_issues", args, conn()); err == nil {
			t.Errorf("%s gave the effect %v", args, e.Fields)
		}
	}

	// An effect that is made by hand is held to the same forms.
	good := rendered(t, "search_issues", sample["search_issues"], conn())
	for name, change := range map[string]func(map[string]any){
		"a quote in a word":         func(f map[string]any) { f["words"] = []any{`x" OR project = "SECRET`} },
		"a space in a word":         func(f map[string]any) { f["words"] = []any{"a b"} },
		"a lone quote in a word":    func(f map[string]any) { f["words"] = []any{`a"b`} },
		"an extra field":            func(f map[string]any) { f["labels"] = []any{"x"} },
		"nine words":                func(f map[string]any) { f["words"] = []any{"a", "b", "c", "d", "e", "f", "g", "h", "i"} },
		"a quote in the type":       func(f map[string]any) { f["issue_type"] = `Bug" OR project = "SECRET` },
		"a type the file lacks":     func(f map[string]any) { f["issue_type"] = "Epic" },
		"an and in the cursor":      func(f map[string]any) { f["page_cursor"] = "a&jql=project=SECRET" },
		"a long cursor":             func(f map[string]any) { f["page_cursor"] = strings.Repeat("a", 513) },
		"days over the limit":       func(f map[string]any) { f["updated_after_days"] = int64(366) },
		"a negative number of days": func(f map[string]any) { f["updated_after_days"] = int64(-1) },
		"a limit of 51":             func(f map[string]any) { f["limit"] = int64(51) },
		"a word that is a number":   func(f map[string]any) { f["words"] = []any{int64(1)} },
		"a text as the limit":       func(f map[string]any) { f["limit"] = "5" },
	} {
		if r, err := tools(t, conn())["search_issues"].Build(clone(good, change)); err == nil {
			t.Errorf("%s: built %s", name, wire(r))
		}
	}
	if _, err := tools(t, conn())["search_issues"].Build(good); err != nil {
		t.Fatal(err)
	}
}

// Every request is for the site of the connection, through the gateway, and no
// argument can name another.
func TestEveryJiraRequestIsForTheNamedSite(t *testing.T) {
	other := conn()
	other.CloudID = "11111111-2222-4333-8444-555555555555"
	check := func(r model.Request, wantSite string, what string) {
		t.Helper()
		if len(r.Path) < 7 {
			t.Errorf("%s: the path is %v", what, r.Path)
			return
		}
		head := []string{"ex", "jira", wantSite, "rest", "api", "3"}
		for i, h := range head {
			if r.Path[i].Text() != h {
				t.Errorf("%s: segment %d is %q, want %q", what, i, r.Path[i].Text(), h)
			}
		}
		for i, s := range r.Path[6:] {
			if strings.Contains(s.Text(), "-") && uuidShaped.MatchString(s.Text()) {
				t.Errorf("%s: segment %d names a site: %q", what, i+6, s.Text())
			}
		}
		if len(r.Header) != 0 {
			for name := range r.Header {
				if name != "Accept" && name != "Content-Type" {
					t.Errorf("%s: header %s", what, name)
				}
			}
		}
	}
	for _, c := range []connector.Connection{conn(), other} {
		all := map[string]connector.Tool{}
		registry, err := connector.NewRegistry(New())
		if err != nil {
			t.Fatal(err)
		}
		if all, err = registry.Tools(c); err != nil {
			t.Fatal(err)
		}
		for _, name := range names {
			tool := all[name]
			value, err := tool.Info().Args.Parse([]byte(sample[name]), 1<<20)
			if err != nil {
				t.Fatal(err)
			}
			e, err := tool.Render(value, c)
			if err != nil {
				t.Fatal(err)
			}
			r, err := tool.Build(e)
			if err != nil {
				t.Fatal(err)
			}
			check(r, c.CloudID, name)
			if g, ok := tool.(connector.Guarded); ok {
				r, err := g.Guard(e, c)
				if err != nil {
					t.Fatal(err)
				}
				check(r, c.CloudID, name+" guard")
			}
		}
	}
	// A site, a host or a path in a value is refused; it is no segment of a path.
	for _, key := range []string{"SUP-1/../../x", "11111111-2222-4333-8444-555555555555", "SUP-1%2F..", "ex"} {
		if _, err := render(t, "get_issue", with(sample["get_issue"], "key", key), conn()); err == nil {
			t.Errorf("the key %q was taken", key)
		}
	}
	// A connection with no site has no tools.
	none := conn()
	none.CloudID = ""
	registry, _ := connector.NewRegistry(New())
	if _, err := registry.Tools(none); err == nil {
		t.Error("a connection with no site has tools")
	}
}

var uuidShaped = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// No tool deletes, edits, transitions, assigns, links, attaches or notifies,
// and a create sends the four fields and no more.
func TestNoJiraRequestChangesAnythingElse(t *testing.T) {
	all := tools(t, conn())
	if len(all) != 4 {
		t.Errorf("%d tools", len(all))
	}
	for name := range all {
		for _, word := range []string{"delete", "edit", "update", "assign", "transition", "link", "attach", "watch", "move", "notify"} {
			if strings.Contains(name, word) {
				t.Errorf("the tool %s", name)
			}
		}
	}
	posted := map[string]string{"create_issue": "issue", "comment_issue": "comment"}
	for _, g := range golden() {
		e := rendered(t, g.tool, g.args, g.c)
		r := built(t, e)
		check := func(r model.Request, what string) {
			t.Helper()
			path := wire(r)
			for _, word := range []string{"transitions", "assignee", "watchers", "attachments", "notify", "remotelink", "issueLink", "properties", "delete", "bulk", "changelog", "worklog", "vote"} {
				if strings.Contains(strings.ToLower(path), strings.ToLower(word)) {
					t.Errorf("%s: %s names %s", g.name, what, word)
				}
			}
			if r.Method != "GET" && r.Method != "POST" {
				t.Errorf("%s: %s is a %s", g.name, what, r.Method)
			}
		}
		check(r, "the request")
		if g.tool != "create_issue" && g.tool != "comment_issue" {
			if r.Method != "GET" || !r.ReadOnly || len(r.Body) != 0 {
				t.Errorf("%s: a read is %s with %d bytes", g.name, r.Method, len(r.Body))
			}
			continue
		}
		if r.Method != "POST" || r.ReadOnly || len(r.Query) != 0 {
			t.Errorf("%s: %s %v", g.name, r.Method, r.Query)
		}
		if r.Path[len(r.Path)-1].Text() != posted[g.tool] && g.tool == "create_issue" || g.tool == "comment_issue" && r.Path[len(r.Path)-1].Text() != "comment" {
			t.Errorf("%s: the path ends in %q", g.name, r.Path[len(r.Path)-1].Text())
		}
		var body map[string]any
		must(t, json.Unmarshal(r.Body, &body))
		if g.tool == "create_issue" {
			f, _ := body["fields"].(map[string]any)
			keys := map[string]bool{}
			for k := range f {
				keys[k] = true
			}
			if len(body) != 1 || len(keys) != 4 || !keys["project"] || !keys["issuetype"] || !keys["summary"] || !keys["description"] {
				t.Errorf("%s: the body is %s", g.name, r.Body)
			}
		} else if len(body) != 1 || body["body"] == nil {
			t.Errorf("%s: the body is %s", g.name, r.Body)
		}
		if g, ok := tools(t, conn())[g.tool].(connector.Guarded); ok {
			gr, err := g.Guard(e, conn())
			must(t, err)
			must(t, connector.CheckGuard(gr))
			check(gr, "the guard")
		}
	}
}

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
