package confluence

import (
	"testing"

	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/model"
)

func pageAs(id, space, status string) string {
	return `{"id":"` + id + `","spaceId":"` + space + `","status":"` + status + `","title":"t"}`
}

func spaceAs(id, key string) string { return `{"id":"` + id + `","key":"` + key + `","name":"n"}` }

func guardOf(t *testing.T, tool, args string) (connector.Guarded, model.Effect) {
	t.Helper()
	g, ok := tools(t, conn())[tool].(connector.Guarded)
	if !ok {
		t.Fatalf("%s has no guard", tool)
	}
	return g, rendered(t, tool, args, conn())
}

// A comment on a page and a page under a parent are written only if the page
// lives in a listed space now, and is a current page.
func TestAConfluenceWriteChecksWhereThePageLives(t *testing.T) {
	type try struct {
		r    model.Response
		want model.Code // empty admits
	}
	unusable := map[string]try{
		"a page that is not JSON":  {reply(200, `<html>`), model.CodeUpstreamError},
		"a list":                   {reply(200, `[]`), model.CodeUpstreamError},
		"repeated keys":            {reply(200, `{"id":"12345","id":"1","spaceId":"1000001","status":"current"}`), model.CodeUpstreamError},
		"no space":                 {reply(200, `{"id":"12345","status":"current"}`), model.CodeUpstreamError},
		"no id":                    {reply(200, `{"spaceId":"1000001","status":"current"}`), model.CodeUpstreamError},
		"no status":                {reply(200, `{"id":"12345","spaceId":"1000001"}`), model.CodeUpstreamError},
		"a space that is a number": {reply(200, `{"id":"12345","spaceId":1000001,"status":"current"}`), model.CodeUpstreamError},
		"not a success":            {reply(404, pageAs("12345", "1000001", "current")), model.CodeUpstreamError},
	}

	t.Run("a comment", func(t *testing.T) {
		g, e := guardOf(t, "comment_page", sample["comment_page"])
		r, err := g.Guard(e, conn())
		must(t, err)
		must(t, connector.CheckGuard(r))
		if r.Path[len(r.Path)-1].Text() != "12345" || r.Path[len(r.Path)-2].Text() != "pages" || len(r.Query) != 0 {
			t.Errorf("the guard is %s", wire(r))
		}
		cases := map[string]try{
			"in a listed space":            {reply(200, pageAs("12345", "1000002", "current")), ""},
			"in another listed space":      {reply(200, pageAs("12345", "1000003", "current")), ""},
			"moved to an unlisted space":   {reply(200, pageAs("12345", "1000999", "current")), model.CodeBoundViolation},
			"a space whose ID is a prefix": {reply(200, pageAs("12345", "100000", "current")), model.CodeBoundViolation},
			"trashed":                      {reply(200, pageAs("12345", "1000001", "trashed")), model.CodeBoundViolation},
			"a draft":                      {reply(200, pageAs("12345", "1000001", "draft")), model.CodeBoundViolation},
			"archived":                     {reply(200, pageAs("12345", "1000001", "archived")), model.CodeBoundViolation},
			"another page":                 {reply(200, pageAs("12346", "1000001", "current")), model.CodeBoundViolation},
		}
		for name, c := range unusable {
			cases[name] = c
		}
		for name, c := range cases {
			if got := code(g.Admit(c.r, e, conn())); got != c.want {
				t.Errorf("%s: %q, want %q", name, got, c.want)
			}
		}
	})

	t.Run("a page under a parent", func(t *testing.T) {
		g, e := guardOf(t, "create_page", sample["create_page"]) // HELP, parent 777
		r, err := g.Guard(e, conn())
		must(t, err)
		must(t, connector.CheckGuard(r))
		if r.Path[len(r.Path)-1].Text() != "777" || r.Path[len(r.Path)-2].Text() != "pages" {
			t.Errorf("the guard is %s", wire(r))
		}
		cases := map[string]try{
			"in the space of the new page": {reply(200, pageAs("777", "1000002", "current")), ""},
			"in another listed space":      {reply(200, pageAs("777", "1000001", "current")), model.CodeBoundViolation},
			"in an unlisted space":         {reply(200, pageAs("777", "1000999", "current")), model.CodeBoundViolation},
			"trashed":                      {reply(200, pageAs("777", "1000002", "trashed")), model.CodeBoundViolation},
			"another page":                 {reply(200, pageAs("778", "1000002", "current")), model.CodeBoundViolation},
		}
		for name, c := range unusable {
			cases[name] = c
		}
		for name, c := range cases {
			if got := code(g.Admit(c.r, e, conn())); got != c.want {
				t.Errorf("%s: %q, want %q", name, got, c.want)
			}
		}
	})

	t.Run("a page at the top of a space", func(t *testing.T) {
		g, e := guardOf(t, "create_page", `{"space":"ENG","title":"T","body":"b"}`)
		r, err := g.Guard(e, conn())
		must(t, err)
		must(t, connector.CheckGuard(r))
		if r.Path[len(r.Path)-1].Text() != "1000001" || r.Path[len(r.Path)-2].Text() != "spaces" {
			t.Errorf("the guard is %s", wire(r))
		}
		// The key and the ID are those of the file.
		for name, c := range map[string]try{
			"the space and its key":  {reply(200, spaceAs("1000001", "ENG")), ""},
			"another key for the ID": {reply(200, spaceAs("1000001", "HR")), model.CodeBoundViolation},
			"another ID for the key": {reply(200, spaceAs("1000002", "ENG")), model.CodeBoundViolation},
			"a key in lower case":    {reply(200, spaceAs("1000001", "eng")), model.CodeBoundViolation},
			"no key":                 {reply(200, `{"id":"1000001"}`), model.CodeUpstreamError},
			"a key that is a number": {reply(200, `{"id":"1000001","key":5}`), model.CodeUpstreamError},
			"not JSON":               {reply(200, `x`), model.CodeUpstreamError},
			"not a success":          {reply(403, spaceAs("1000001", "ENG")), model.CodeUpstreamError},
		} {
			if got := code(g.Admit(c.r, e, conn())); got != c.want {
				t.Errorf("%s: %q, want %q", name, got, c.want)
			}
		}
	})

	t.Run("an effect that is not whole has no guard", func(t *testing.T) {
		g, e := guardOf(t, "comment_page", sample["comment_page"])
		e.Fields = map[string]any{"page_id": "12345"}
		if _, err := g.Guard(e, conn()); err == nil {
			t.Error("a guard was built from half an effect")
		}
	})
}

// Only the writes are guarded, and the registry holds each guard to a read.
func TestOnlyAWriteIsGuarded(t *testing.T) {
	for name, tool := range tools(t, conn()) {
		_, guarded := tool.(connector.Guarded)
		if guarded != (tool.Info().Risk == model.RiskWrite) {
			t.Errorf("%s: guarded is %v", name, guarded)
		}
	}
}
