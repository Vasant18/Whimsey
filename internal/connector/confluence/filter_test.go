package confluence

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/respond"
	"github.com/Vasant18/whimsey/internal/scan"
)

func filtered(t *testing.T, tool string, r model.Response) (connector.Result, error) {
	t.Helper()
	return tools(t, conn())[tool].Filter(r)
}

func found(r connector.Result, notes string) bool {
	return strings.Contains(strings.Join(r.Notes, "\n"), notes)
}

func page(id, space, status, title string) string {
	return fmt.Sprintf(`{"id":%q,"spaceId":%q,"status":%q,"title":%q,"parentId":"900","version":{"number":3,"createdAt":"2026-06-01T10:00:00.000Z"},"createdAt":"2026-05-01T10:00:00.000Z"}`,
		id, space, status, title)
}

func TestAListShowsOnlyCurrentPagesOfListedSpaces(t *testing.T) {
	body := `{"results":[` + page("1", "1000001", "current", "one") + `,` + page("2", "1000999", "current", "two") + `,` +
		page("3", "1000001", "trashed", "three") + `,` + page("x", "1000001", "current", "four") + `,7,` + page("5", "1000002", "current", "five") +
		`],"_links":{"next":"/wiki/api/v2/spaces/1000001/pages?cursor=abc_-%3D&limit=5","base":"https://x.example"}}`
	r, err := filtered(t, "list_pages", reply(200, body))
	must(t, err)
	data := r.Data.(map[string]any)
	list := data["pages"].([]any)
	if len(list) != 2 {
		t.Fatalf("%d pages: %v", len(list), list)
	}
	first := list[0].(map[string]any)
	if first["id"] != "1" || first["title"] != "one" || first["status"] != "current" || first["parent_id"] != "900" || first["version"] != int64(3) || len(first) != 5 {
		t.Errorf("the first is %v", first)
	}
	if data["next_cursor"] != "abc_-=" {
		t.Errorf("cursor %v", data["next_cursor"])
	}
	if !found(r, "4 pages were left out") {
		t.Errorf("notes %v", r.Notes)
	}
	for name, c := range map[string]struct {
		body   string
		cursor bool
		note   string
		fail   bool
	}{
		"the last page":                {`{"results":[],"_links":{}}`, false, "", false},
		"no links":                     {`{"results":[]}`, false, "", false},
		"a link with no cursor":        {`{"results":[],"_links":{"next":"/wiki/api/v2/pages"}}`, false, "no page cursor that can be used", false},
		"a link to elsewhere":          {`{"results":[],"_links":{"next":"https://evil.example/x?cursor=abc"}}`, true, "", false},
		"two cursors":                  {`{"results":[],"_links":{"next":"/x?cursor=a&cursor=b"}}`, false, "no page cursor that can be used", false},
		"a cursor of other characters": {`{"results":[],"_links":{"next":"/x?cursor=a%20b"}}`, false, "no page cursor that can be used", false},
		"a link that is a number":      {`{"results":[],"_links":{"next":5}}`, false, "no page cursor that can be used", false},
		"no list":                      {`{"size":3}`, false, "", true},
		"a list that is a map":         {`{"results":{"a":1}}`, false, "", true},
		"not an object":                {`[]`, false, "", true},
	} {
		r, err := filtered(t, "list_pages", reply(200, c.body))
		if (err != nil) != c.fail {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if err != nil {
			continue
		}
		if _, got := r.Data.(map[string]any)["next_cursor"]; got != c.cursor {
			t.Errorf("%s: cursor %v", name, r.Data)
		}
		if c.note != "" && !found(r, c.note) {
			t.Errorf("%s: notes %v", name, r.Notes)
		}
	}
	// The link itself is never among the result: only its cursor.
	if strings.Contains(fmt.Sprint(data), "evil") || strings.Contains(fmt.Sprint(data), "wiki/api") {
		t.Errorf("the link is in %v", data)
	}
}

func hit(id, space, kind, title, excerpt string) string {
	return fmt.Sprintf(`{"content":{"id":%q,"type":%q,"status":"current","title":"c","space":{"key":%q}},"title":%q,"excerpt":%q,"url":"/x","lastModified":"x"}`,
		id, kind, space, title, excerpt)
}

func TestASearchShowsOnlyPagesOfListedSpaces(t *testing.T) {
	body := `{"results":[` + hit("1", "HELP", "page", "one", "an @@@hl@@@excerpt@@@endhl@@@") + `,` + hit("2", "SECRET", "page", "two", "x") + `,` +
		hit("3", "HELP", "blogpost", "three", "x") + `,` + hit("y", "HELP", "page", "four", "x") + `,` +
		`{"content":{"id":"5","type":"page"},"title":"no space"},7,` + hit("6", "HR", "page", "six", "y") + `],"start":0,"limit":25,"size":6}`
	r, err := filtered(t, "search_pages", reply(200, body))
	must(t, err)
	list := r.Data.(map[string]any)["pages"].([]any)
	if len(list) != 2 {
		t.Fatalf("%d results: %v", len(list), list)
	}
	first := list[0].(map[string]any)
	if first["id"] != "1" || first["space"] != "HELP" || first["title"] != "one" || !strings.Contains(first["excerpt"].(string), "excerpt") || len(first) != 4 {
		t.Errorf("the first is %v", first)
	}
	if !found(r, "5 results were left out") {
		t.Errorf("notes %v", r.Notes)
	}
	if _, err := filtered(t, "search_pages", reply(200, `{"size":0}`)); err == nil {
		t.Error("an answer with no results was read")
	}
}

func doc(text string) string {
	b, _ := json.Marshal(text)
	return `{"type":"doc","version":1,"content":[{"type":"paragraph","content":[{"type":"text","text":` + string(b) + `}]}]}`
}

// withBody is a page whose body is the document, as the string Confluence
// gives it.
func withBody(space, status, document string) string {
	value, _ := json.Marshal(document)
	return fmt.Sprintf(`{"id":"12345","spaceId":%q,"status":%q,"title":"T","version":{"number":4,"createdAt":"2026-06-01T10:00:00.000Z"},"createdAt":"2026-05-01T10:00:00.000Z",
	  "body":{"atlas_doc_format":{"representation":"atlas_doc_format","value":%s}}}`, space, status, value)
}

const hiddenDoc = `{"type":"doc","version":1,"content":[
 {"type":"paragraph","content":[{"type":"text","text":"visible "},{"type":"mention","attrs":{"id":"u1","text":"@Jane"}}]},
 {"type":"expand","attrs":{"title":"closed"},"content":[{"type":"paragraph","content":[{"type":"text","text":"collapsed text"}]}]},
 {"type":"inlineCard","attrs":{"url":"https://card.example/x"}},
 {"type":"futureWidget","content":[{"type":"text","text":"inside"}]},
 {"type":"mediaSingle","content":[{"type":"media","attrs":{"id":"m"}}]}]}`

func TestAPageIsReadAsText(t *testing.T) {
	r, err := filtered(t, "get_page", reply(200, withBody("1000002", "current", hiddenDoc)))
	must(t, err)
	d := r.Data.(map[string]any)
	for _, want := range []string{"visible @Jane", "collapsed text", "https://card.example/x", "inside"} {
		if !strings.Contains(d["text"].(string), want) {
			t.Errorf("the text %q lacks %q", d["text"], want)
		}
	}
	if d["id"] != "12345" || d["space"] != "HELP" || d["title"] != "T" || d["version"] != int64(4) || d["created"] != "2026-05-01T10:00:00.000Z" ||
		d["updated"] != "2026-06-01T10:00:00.000Z" {
		t.Errorf("data %v", d)
	}
	if !found(r, "of a type this reader does not know was read through: futureWidget") || !found(r, "media") {
		t.Errorf("notes %v", r.Notes)
	}

	// Another space, or a page that is not current, is a page that is not there.
	for name, body := range map[string]string{
		"an unlisted space":        withBody("1000999", "current", doc("x")),
		"trashed":                  withBody("1000001", "trashed", doc("x")),
		"a draft":                  withBody("1000001", "draft", doc("x")),
		"archived":                 withBody("1000001", "archived", doc("x")),
		"no space":                 `{"id":"12345","status":"current"}`,
		"no status":                `{"id":"12345","spaceId":"1000001"}`,
		"an ID that is not digits": `{"id":"1/2","spaceId":"1000001","status":"current"}`,
	} {
		if _, err := filtered(t, "get_page", reply(200, body)); code(err) != model.CodeUpstreamNotFound {
			t.Errorf("%s: %v", name, err)
		}
	}

	// A body that is not a document is not shown, and it is said.
	r, err = filtered(t, "get_page", reply(200, `{"id":"1","spaceId":"1000001","status":"current"}`))
	if err != nil || r.Data.(map[string]any)["text"] != "" || !found(r, "no body") {
		t.Errorf("%v %v", r, err)
	}
	r, err = filtered(t, "get_page", reply(200, `{"id":"1","spaceId":"1000001","status":"current","body":{"atlas_doc_format":{"value":{"type":"doc"}}}}`))
	if err != nil || r.Data.(map[string]any)["text"] != "" || !found(r, "not a document in text form") {
		t.Errorf("%v %v", r, err)
	}
	for _, bad := range []string{`not json`, `{"type":"doc"} {"type":"doc"}`, `{"a":1,"a":2}`} {
		if _, err := filtered(t, "get_page", reply(200, withBody("1000001", "current", bad))); err == nil {
			t.Errorf("the body %q was read", bad)
		}
	}
	many := `{"type":"doc","content":[` + strings.Repeat(`{"type":"paragraph"},`, 20_001) + `{"type":"paragraph"}]}`
	_, err = filtered(t, "get_page", reply(200, withBody("1000001", "current", many)))
	if code(err) != model.CodeUpstreamError || !strings.Contains(err.Error(), "20003 nodes, over the limit of 20000") {
		t.Errorf("%v", err)
	}
	deep := strings.Repeat(`{"type":"blockquote","content":[`, 50) + strings.Repeat(`]}`, 50)
	_, err = filtered(t, "get_page", reply(200, withBody("1000001", "current", deep)))
	if code(err) != model.CodeUpstreamError || !strings.Contains(err.Error(), "nested more than 40 levels") {
		t.Errorf("%v", err)
	}
}

func TestAWriteReturnsOnlyItsIdentifier(t *testing.T) {
	for _, tool := range []string{"create_page", "comment_page"} {
		r, err := filtered(t, tool, reply(200, `{"id":"98765","status":"current","title":"x","spaceId":"1000001","_links":{"webui":"/x"},"body":{}}`))
		if err != nil || fmt.Sprint(r.Data) != "map[id:98765]" {
			t.Errorf("%s: %v %v", tool, r, err)
		}
		// An answer that does not say what happened is not a failure: the
		// agent would write again.
		for _, body := range []string{``, `<html>`, `{}`, `{"id":"abc"}`, `{"id":98765}`, `{"id":""}`, `{"id":"12345678901234567890"}`, `[]`, `{"id":"1","id":"2"}`} {
			if _, err := filtered(t, tool, reply(200, body)); code(err) != model.CodeOutcomeUnknown {
				t.Errorf("%s %q: %v", tool, body, err)
			}
		}
	}
	if _, err := filtered(t, "get_page", reply(200, `<html>`)); err == nil || code(err) == model.CodeOutcomeUnknown {
		t.Errorf("%v", err)
	}
}

// Removing what stands before it brings a late token into a long page's result.
func TestNoPartOfATokenInALongPageIsShown(t *testing.T) {
	part := strings.Repeat("a1B2c3D4e5", 4)
	token := "cfat_" + part
	// Near the most a reading once kept.
	const most = 512 << 10
	for _, left := range []int{8, 12, 19, 30} {
		text := strings.Repeat("\u200b", (most-left)/3) + strings.Repeat(".", (most-left)%3) + token + " end"
		known := scan.New()
		known.Open()
		out, err := respond.Process(tools(t, conn())["get_page"], respond.Answer{
			Response: reply(200, withBody("1000002", "current", doc(text))),
		}, known)
		must(t, err)
		got, err := out.Text()
		must(t, err)
		if strings.Contains(got, "cfat_") || strings.Contains(got, part[:3]) || out.Redactions != 1 {
			t.Fatalf("%d before the old limit: %d, %q", left, out.Redactions, got)
		}
	}
}
