package gcalendar

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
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
	allDay := `{"calendar":"primary","title":"Release freeze","start":"2027-01-04","end":"2027-01-06"}`
	return append(all,
		one{"create_event_all_day", "create_event", allDay, conn()},
		one{"create_event_footer", "create_event", sample["create_event"], footed()},
		one{"create_event_footer_alone", "create_event", allDay, footed()},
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

func effectValues(e model.Effect) []string {
	var all []string
	for _, v := range e.Fields {
		switch x := v.(type) {
		case string:
			all = append(all, x)
		case []any:
			for _, y := range x {
				all = append(all, y.(string))
			}
		}
	}
	return all
}

func values(t *testing.T, tool string, r model.Request) []string {
	t.Helper()
	var all []string
	for _, s := range r.Path {
		if !s.Literal() {
			all = append(all, s.Text())
		}
	}
	fixed := map[string]string{"maxResults": "50", "singleEvents": "true", "orderBy": "startTime"}
	for name, v := range r.Query {
		switch {
		case len(v) != 1:
			t.Errorf("%s: %s is %q", tool, name, v)
		case fixed[name] != "":
			if v[0] != fixed[name] {
				t.Errorf("%s: %s is %q", tool, name, v[0])
			}
		case name == "timeMin" || name == "timeMax" || name == "pageToken":
			all = append(all, v[0])
		case name == "sendUpdates":
		default:
			t.Errorf("%s: a parameter %s", tool, name)
		}
	}
	if len(r.Body) > 0 {
		b := body(t, r)
		for _, s := range []string{b.Summary, b.Description, b.Location} {
			if s != "" {
				all = append(all, s)
			}
		}
		for _, m := range []map[string]string{b.Start, b.End} {
			for k, v := range m {
				if k != "date" && k != "dateTime" {
					t.Errorf("%s: a time field %s", tool, k)
				}
				all = append(all, v)
			}
		}
		for _, a := range b.Attendees {
			all = append(all, a.Email)
		}
	}
	return all
}

func other(key string, v any) any {
	switch key {
	case "calendar":
		return me
	case "id":
		return "ev2"
	case "from":
		return "2027-01-03T00:00:00Z"
	case "to":
		return "2027-01-12T00:00:00Z"
	case "start":
		return strings.Replace(v.(string), "01-04", "01-03", 1)
	case "end":
		return strings.Replace(v.(string), "2027-", "2028-", 1)
	case "attendees":
		return append(slices.Clone(v.([]any)), "extra@acme.example")
	case "notify":
		return !v.(bool)
	}
	return v.(string) + "x"
}

func TestRequestHasNothingUnseen(t *testing.T) {
	for _, g := range golden() {
		e := rendered(t, g.tool, g.args, g.c)
		r := built(t, e)
		first := wire(r)
		visible := effectValues(e)
		for _, v := range values(t, g.tool, r) {
			if !slices.Contains(visible, v) {
				t.Errorf("%s: %q is sent and not in the effect", g.name, v)
			}
		}
		for key, value := range e.Fields {
			// A count Whimsey made, which is sent nowhere.
			if key == "external_attendees" {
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
		try("an extra field", func(f map[string]any, _ *model.Effect) { f["recurrence"] = "x" })
		try("another tool", func(_ map[string]any, e *model.Effect) { e.Tool = "other" })
		try("another version", func(_ map[string]any, e *model.Effect) { e.ToolVersion = 2 })
		try("another risk", func(_ map[string]any, e *model.Effect) { e.Risk = model.RiskIrreversible })
		for key := range e.Fields {
			try("no "+key, func(f map[string]any, _ *model.Effect) { delete(f, key) })
			try(key+" swapped for another field", func(f map[string]any, _ *model.Effect) { delete(f, key); f["extra"] = "x" })
			try(key+" of another kind", func(f map[string]any, _ *model.Effect) { f[key] = map[string]any{} })
		}
		bad := map[string][]any{
			"calendar":    {"", "..", "a/b", "a%2fb"},
			"id":          {"", "..", "a/b", "a?x=1", "a b"},
			"title":       {"", "a\nb", "<b>x</b>", "=?x", " a"},
			"description": {"<!-- x -->", "a‮b", "a\rb"},
			"location":    {"a\nb", "<i>"},
			"start":       {"x", "2027-01-04T10:00:00"},
			"end":         {"x", "2027-01-04", ""},
			"from":        {"2027-01-04", "x"},
			"to":          {"2027-01-04", ""},
			"page_cursor": {"a b", "a&x=1"},
			"attendees":   {[]any{"Pat <e@evil.example>"}, []any{"a@ACME.example"}, []any{int64(1)}, "a@acme.example", []any(nil)},
			"notify":      {"true", int64(1)},
		}
		for key, values := range bad {
			if _, ok := e.Fields[key]; !ok {
				continue
			}
			for _, v := range values {
				try(fmt.Sprintf("%s %q", key, v), func(f map[string]any, _ *model.Effect) { f[key] = v })
			}
		}
	}
}
