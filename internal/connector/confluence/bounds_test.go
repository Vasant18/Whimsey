package confluence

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

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// A call names only a space its connection lists, by its key and by its ID.
func TestOnlyListedSpaces(t *testing.T) {
	for _, space := range []string{"SECRET", "eng", "ENG ", "ENG,HR", `ENG"`, "ENG/x", "../ENG", "ENG\n", "", "\u0415NG", "%45NG", "ENG*"} {
		for _, tool := range []string{"list_pages", "search_pages", "create_page"} {
			if e, err := render(t, tool, with(sample[tool], "space", space), conn()); err == nil {
				t.Errorf("%s: the space %q gave the effect %v", tool, space, e.Fields)
			}
		}
	}

	// The request carries the ID the file gives for the key.
	for key, id := range conn().Bounds.Spaces {
		e := rendered(t, "list_pages", `{"space":"`+key+`"}`, conn())
		if e.Fields["space_id"] != id {
			t.Errorf("%s: the ID is %v", key, e.Fields["space_id"])
		}
		r := built(t, e)
		if got := r.Path[7].Text(); got != id || r.Path[6].Text() != "spaces" {
			t.Errorf("%s: the path is %v", key, wire(r))
		}
	}

	// A search without a space names every listed space, and with one only that.
	if got := rendered(t, "search_pages", `{}`, conn()).Fields["spaces"].([]any); len(got) != 3 {
		t.Errorf("spaces %v", got)
	}
	if got := rendered(t, "search_pages", `{"space":"HR"}`, conn()).Fields["spaces"].([]any); len(got) != 1 || got[0] != "HR" {
		t.Errorf("spaces %v", got)
	}

	// A write is external unless the space is internal. A comment names a page,
	// not a space, so it is internal only if every listed space is.
	for space, external := range map[string]bool{"ENG": false, "HELP": true, "HR": true} {
		if got := rendered(t, "create_page", with(with(sample["create_page"], "space", space), "parent_id", nil), conn()).External; got != external {
			t.Errorf("a page in %s: external is %v", space, got)
		}
	}
	if !rendered(t, "comment_page", sample["comment_page"], conn()).External {
		t.Error("a comment is internal though two listed spaces are not")
	}
	all := conn()
	all.Bounds.InternalSpaces = []string{"ENG", "HELP", "HR"}
	if rendered(t, "comment_page", sample["comment_page"], all).External {
		t.Error("a comment is external though every listed space is internal")
	}
	for _, tool := range []string{"list_pages", "search_pages", "get_page"} {
		if rendered(t, tool, sample[tool], conn()).External {
			t.Errorf("%s is external", tool)
		}
	}

	// The effect is checked again on the connection as it is when it runs.
	narrower := conn()
	narrower.Bounds.Spaces = map[string]string{"ENG": "1000001", "HELP": "1000002"}
	for _, g := range golden() {
		if g.c.Agent != "" {
			continue
		}
		e := rendered(t, g.tool, g.args, g.c)
		naming := strings.Contains(g.args, `"HR"`) || g.tool == "search_pages" && !strings.Contains(g.args, `"space"`)
		err := tools(t, conn())[g.tool].Check(e, narrower)
		if naming && err == nil {
			t.Errorf("%s: the effect is still allowed after HR was taken away", g.name)
		}
		if !naming && err != nil {
			t.Errorf("%s: %v", g.name, err)
		}
	}
	// A space whose ID changed in the file is not the one that was approved.
	moved := conn()
	moved.Bounds.Spaces = map[string]string{"ENG": "1000009", "HELP": "1000002", "HR": "1000003"}
	e := rendered(t, "list_pages", `{"space":"ENG"}`, conn())
	if err := tools(t, conn())["list_pages"].Check(e, moved); err == nil {
		t.Error("an effect with the old ID of a space is still allowed")
	}

	// A request is built only for a listed space, and only with the key and the
	// ID that the file pairs.
	for name, c := range map[string]struct {
		tool   string
		change func(map[string]any)
	}{
		"an unlisted space":                      {"list_pages", func(f map[string]any) { f["space"], f["space_id"] = "SECRET", "1000009" }},
		"an unlisted ID":                         {"list_pages", func(f map[string]any) { f["space_id"] = "1000009" }},
		"another space's ID":                     {"list_pages", func(f map[string]any) { f["space_id"] = "1000002" }},
		"another space's ID, create":             {"create_page", func(f map[string]any) { f["space_id"] = "1000001" }},
		"a search of no space":                   {"search_pages", func(f map[string]any) { f["spaces"] = []any{} }},
		"a search of an unlisted space":          {"search_pages", func(f map[string]any) { f["spaces"] = []any{"ENG", "SECRET"} }},
		"a search of a space twice":              {"search_pages", func(f map[string]any) { f["spaces"] = []any{"ENG", "ENG"} }},
		"a page that is not digits":              {"get_page", func(f map[string]any) { f["id"] = "1/../2" }},
		"a page of 20 digits":                    {"get_page", func(f map[string]any) { f["id"] = strings.Repeat("1", 20) }},
		"a parent that is not digits":            {"create_page", func(f map[string]any) { f["parent_id"] = "1x" }},
		"a comment on a page that is not digits": {"comment_page", func(f map[string]any) { f["page_id"] = "../1" }},
	} {
		e := clone(rendered(t, c.tool, sample[c.tool], conn()), c.change)
		if r, err := tools(t, conn())[c.tool].Build(e); err == nil {
			t.Errorf("%s: built %s", name, wire(r))
		}
		if err := tools(t, conn())[c.tool].Check(e, conn()); err == nil {
			t.Errorf("%s: checked", name)
		}
	}
	for _, id := range []string{"", "x", "-1", "1.5", "1 2", "12345678901234567890", "1\n", "\u0661"} {
		if e, err := render(t, "get_page", `{"id":`+strconv.Quote(id)+`}`, conn()); err == nil {
			t.Errorf("the page ID %q gave %v", id, e.Fields)
		}
	}
}

var skeletonOf = regexp.MustCompile(`^type = page AND space (= ""|in \(""(,"")+\))( AND text ~ "")*$`)

// A search is built from listed spaces and plain words. No word reaches the
// query as an operator, a quote, a clause of its own or a comment.
func TestASearchCannotLeaveItsSpaces(t *testing.T) {
	words := []string{`x" OR space = "HR`, `a) OR (b`, `a --`, `/* c */`, `a\`, `\"`, `*`, `a*`, `?`, `a b`, `a"`, `"`, "a\nb", `a~b`, `a%22`,
		`a;b`, `{x}`, strings.Repeat("a", 65), "", `a,b`, `a=b`, `space=HR`, `a+b`, `a-b`, `a.b`}
	for _, w := range words {
		for _, args := range []string{`{"words":[` + strconv.Quote(w) + `]}`, `{"space":"ENG","words":["ok",` + strconv.Quote(w) + `]}`} {
			if e, err := render(t, "search_pages", args, conn()); err == nil {
				t.Errorf("the word %q gave the effect %v", w, e.Fields)
			}
		}
	}
	for _, w := range []string{"or", "AND", "order", "space", "type", "x_y", "0", "a1"} {
		e := rendered(t, "search_pages", `{"space":"ENG","words":[`+strconv.Quote(w)+`]}`, conn())
		if want := `type = page AND space = "ENG" AND text ~ "` + w + `"`; built(t, e).Query.Get("cql") != want {
			t.Errorf("the query is %q, want %q", built(t, e).Query.Get("cql"), want)
		}
	}
	for _, args := range []string{`{}`, sample["search_pages"], `{"space":"HR"}`, `{"words":["a","b","c","d","e","f","g","h"]}`, `{"limit":50,"start":1000}`} {
		q := built(t, rendered(t, "search_pages", args, conn())).Query.Get("cql")
		if !skeletonOf.MatchString(quoted.ReplaceAllString(q, `""`)) {
			t.Errorf("%s: the query %q has a form that is not built", args, q)
		}
		for _, m := range quoted.FindAllStringSubmatch(q, -1) {
			if _, listed := conn().Bounds.Spaces[m[1]]; !listed && !word.MatchString(m[1]) {
				t.Errorf("%s: the query names %q", args, m[1])
			}
		}
	}
	if q := built(t, rendered(t, "search_pages", `{}`, conn())).Query.Get("cql"); q != `type = page AND space in ("ENG","HELP","HR")` {
		t.Errorf("the query is %q", q)
	}
	for _, args := range []string{
		`{"words":["a","b","c","d","e","f","g","h","i"]}`, `{"limit":0}`, `{"limit":51}`, `{"start":-1}`, `{"start":1001}`,
		`{"cql":"space = HR"}`, `{"query":"x"}`, `{"spaces":["ENG"]}`, `{"words":"login"}`, `{"start":"1"}`,
	} {
		if e, err := render(t, "search_pages", args, conn()); err == nil {
			t.Errorf("%s gave the effect %v", args, e.Fields)
		}
	}
	good := rendered(t, "search_pages", sample["search_pages"], conn())
	for name, change := range map[string]func(map[string]any){
		"a quote in a word":       func(f map[string]any) { f["words"] = []any{`x" OR space = "HR`} },
		"a space in a word":       func(f map[string]any) { f["words"] = []any{"a b"} },
		"nine words":              func(f map[string]any) { f["words"] = []any{"a", "b", "c", "d", "e", "f", "g", "h", "i"} },
		"a start over 1000":       func(f map[string]any) { f["start"] = int64(1001) },
		"a negative start":        func(f map[string]any) { f["start"] = int64(-1) },
		"a limit of 51":           func(f map[string]any) { f["limit"] = int64(51) },
		"a word that is a number": func(f map[string]any) { f["words"] = []any{int64(1)} },
		"a text as the limit":     func(f map[string]any) { f["limit"] = "5" },
	} {
		if r, err := tools(t, conn())["search_pages"].Build(clone(good, change)); err == nil {
			t.Errorf("%s: built %s", name, wire(r))
		}
	}
	// A cursor is one value of plain characters.
	for _, c := range []string{"a&space=HR", "a b", strings.Repeat("a", 513), "a/b", ""} {
		if e, err := render(t, "list_pages", with(sample["list_pages"], "page_cursor", c), conn()); err == nil {
			t.Errorf("the cursor %q gave %v", c, e.Fields)
		}
		if r, err := tools(t, conn())["list_pages"].Build(clone(rendered(t, "list_pages", sample["list_pages"], conn()), func(f map[string]any) { f["page_cursor"] = c })); err == nil && c != "" {
			t.Errorf("the cursor %q was built into %s", c, wire(r))
		}
	}
	for _, args := range []string{`{"space":"ENG","limit":0}`, `{"space":"ENG","limit":51}`} {
		if _, err := render(t, "list_pages", args, conn()); err == nil {
			t.Errorf("%s was taken", args)
		}
	}
}

var uuidShaped = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// Every request is for the site of the connection, through the gateway, and no
// argument can name another.
func TestEveryConfluenceRequestIsForTheNamedSite(t *testing.T) {
	other := conn()
	other.CloudID = "11111111-2222-4333-8444-555555555555"
	check := func(r model.Request, wantSite, what string) {
		t.Helper()
		head := []string{"ex", "confluence", wantSite, "wiki"}
		if len(r.Path) < 6 {
			t.Errorf("%s: the path is %v", what, r.Path)
			return
		}
		for i, h := range head {
			if r.Path[i].Text() != h {
				t.Errorf("%s: segment %d is %q, want %q", what, i, r.Path[i].Text(), h)
			}
		}
		for i, s := range r.Path[4:] {
			if uuidShaped.MatchString(s.Text()) {
				t.Errorf("%s: segment %d names a site: %q", what, i+4, s.Text())
			}
		}
		for name := range r.Header {
			if name != "Accept" && name != "Content-Type" {
				t.Errorf("%s: header %s", what, name)
			}
		}
	}
	for _, c := range []connector.Connection{conn(), other} {
		registry, err := connector.NewRegistry(New())
		must(t, err)
		all, err := registry.Tools(c)
		must(t, err)
		for _, name := range names {
			tool := all[name]
			value, err := tool.Info().Args.Parse([]byte(sample[name]), 1<<20)
			must(t, err)
			e, err := tool.Render(value, c)
			must(t, err)
			r, err := tool.Build(e)
			must(t, err)
			check(r, c.CloudID, name)
			if g, ok := tool.(connector.Guarded); ok {
				r, err := g.Guard(e, c)
				must(t, err)
				check(r, c.CloudID, name+" guard")
			}
		}
	}
	for _, id := range []string{"1/../../x", "11111111-2222-4333-8444-555555555555", "1%2F..", "wiki"} {
		if _, err := render(t, "get_page", `{"id":`+strconv.Quote(id)+`}`, conn()); err == nil {
			t.Errorf("the ID %q was taken", id)
		}
	}
	none := conn()
	none.CloudID = ""
	registry, _ := connector.NewRegistry(New())
	if _, err := registry.Tools(none); err == nil {
		t.Error("a connection with no site has tools")
	}
}

// No tool updates, moves, archives, trashes or deletes a page, edits or deletes
// a comment or reads an attachment, and a page is created as published with
// nothing else set.
func TestNoConfluenceRequestChangesAnythingElse(t *testing.T) {
	all := tools(t, conn())
	if len(all) != 5 {
		t.Errorf("%d tools", len(all))
	}
	for name := range all {
		for _, word := range []string{"delete", "edit", "update", "move", "archive", "trash", "restore", "attach", "label", "property", "watch"} {
			if strings.Contains(name, word) {
				t.Errorf("the tool %s", name)
			}
		}
	}
	for _, g := range golden() {
		e := rendered(t, g.tool, g.args, g.c)
		r := built(t, e)
		check := func(r model.Request, what string) {
			t.Helper()
			path := strings.ToLower(wire(r))
			for _, word := range []string{"attachments", "labels", "properties", "versions", "restrictions", "delete", "move", "archive", "trash", "inline-comments", "children", "descendants", "whiteboards", "databases", "folders", "tasks", "private", "root-level", "embedded", "draft"} {
				if strings.Contains(path[:strings.IndexByte(path, '\n')], word) {
					t.Errorf("%s: %s names %s", g.name, what, word)
				}
			}
			if r.Method != "GET" && r.Method != "POST" {
				t.Errorf("%s: %s is a %s", g.name, what, r.Method)
			}
		}
		check(r, "the request")
		switch g.tool {
		case "create_page", "comment_page":
		default:
			if r.Method != "GET" || !r.ReadOnly || len(r.Body) != 0 {
				t.Errorf("%s: a read is %s with %d bytes", g.name, r.Method, len(r.Body))
			}
			continue
		}
		if r.Method != "POST" || r.ReadOnly || len(r.Query) != 0 {
			t.Errorf("%s: %s %v", g.name, r.Method, r.Query)
		}
		var body map[string]any
		must(t, json.Unmarshal(r.Body, &body))
		keys := map[string]bool{}
		for k := range body {
			keys[k] = true
		}
		if g.tool == "create_page" {
			want := 4
			if g.name == "create_page" || g.name == "create_page_footer" {
				want = 5
			}
			if len(keys) != want || !keys["spaceId"] || !keys["status"] || !keys["title"] || !keys["body"] || body["status"] != "current" || keys["parentId"] != (want == 5) {
				t.Errorf("%s: the body is %s", g.name, r.Body)
			}
		} else if len(keys) != 2 || !keys["pageId"] || !keys["body"] {
			t.Errorf("%s: the body is %s", g.name, r.Body)
		}
		gd := tools(t, conn())[g.tool].(connector.Guarded)
		gr, err := gd.Guard(e, conn())
		must(t, err)
		must(t, connector.CheckGuard(gr))
		check(gr, "the guard")
	}
}
