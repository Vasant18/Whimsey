package jira

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/adf"
	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/model"
)

func filtered(t *testing.T, tool string, r model.Response) (connector.Result, error) {
	t.Helper()
	tl := tools(t, conn())[tool]
	if s, ok := tl.(connector.Shaped); ok {
		return s.FilterFor(r, rendered(t, tool, sample[tool], conn()))
	}
	return tl.Filter(r)
}

func found(r connector.Result, notes string) bool {
	return strings.Contains(strings.Join(r.Notes, "\n"), notes)
}

func issue(key, project, summary string) string {
	return fmt.Sprintf(`{"id":"1","key":%q,"self":"https://x.example/1","fields":{"summary":%q,"status":{"name":"Open"},"issuetype":{"name":"Bug"},"project":{"key":%q,"name":"n"},"updated":"2026-06-01T10:00:00.000+0000"}}`,
		key, summary, project)
}

func TestASearchAnswerShowsOnlyListedIssues(t *testing.T) {
	body := `{"issues":[` + issue("SUP-1", "SUP", "one") + `,` + issue("SECRET-2", "SECRET", "two") + `,` + issue("SUP-3", "DOCS", "three") + `,` +
		issue("nokey", "SUP", "four") + `,` + `7,` + issue("DOCS-5", "DOCS", "five") + `],"nextPageToken":"abc_-=","isLast":false}`
	r, err := filtered(t, "search_issues", reply(200, body))
	if err != nil {
		t.Fatal(err)
	}
	data := r.Data.(map[string]any)
	list := data["issues"].([]any)
	if len(list) != 2 {
		t.Fatalf("%d issues: %v", len(list), list)
	}
	first := list[0].(map[string]any)
	if first["key"] != "SUP-1" || first["summary"] != "one" || first["status"] != "Open" || first["issue_type"] != "Bug" ||
		first["project"] != "SUP" || first["updated"] != "2026-06-01T10:00:00.000+0000" || len(first) != 6 {
		t.Errorf("the first is %v", first)
	}
	if data["next_cursor"] != "abc_-=" {
		t.Errorf("cursor %v", data["next_cursor"])
	}
	if !found(r, "4 issues were left out") {
		t.Errorf("notes %v", r.Notes)
	}

	for name, c := range map[string]struct {
		body     string
		cursor   bool
		note     string
		wantFail bool
	}{
		"the last page":            {`{"issues":[],"nextPageToken":"abc","isLast":true}`, false, "", false},
		"no token":                 {`{"issues":[],"isLast":true}`, false, "", false},
		"a token that is not one":  {`{"issues":[],"nextPageToken":"a b&c"}`, false, "no page cursor that can be used", false},
		"a token that is a number": {`{"issues":[],"nextPageToken":5}`, false, "no page cursor that can be used", false},
		"a long token":             {`{"issues":[],"nextPageToken":"` + strings.Repeat("a", 513) + `"}`, false, "no page cursor that can be used", false},
		"no list":                  {`{"total":3}`, false, "", true},
		"a list that is a map":     {`{"issues":{"a":1}}`, false, "", true},
		"not an object":            {`[]`, false, "", true},
	} {
		r, err := filtered(t, "search_issues", reply(200, c.body))
		if (err != nil) != c.wantFail {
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
}

// An issue that was moved to a project the connection does not list can still
// be reached under its old key. Its answer names the project it is in now, and
// it is shown as an issue that is not there.
func TestAMovedIssueIsNotShown(t *testing.T) {
	for name, body := range map[string]string{
		"moved to an unlisted project":                   issue("SECRET-9", "SECRET", "x"),
		"a key under a project that is not its own":      issue("SUP-1", "SECRET", "x"),
		"a project that is not its key's, though listed": issue("SUP-1", "DOCS", "x"),
		"no project":            `{"key":"SUP-1","fields":{"summary":"x"}}`,
		"no key":                `{"fields":{"project":{"key":"SUP"}}}`,
		"a key that is not one": `{"key":"sup-1","fields":{"project":{"key":"SUP"}}}`,
	} {
		_, err := filtered(t, "get_issue", reply(200, body))
		if code(err) != model.CodeUpstreamNotFound {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := filtered(t, "get_issue", reply(200, issue("DOCS-9", "DOCS", "x"))); err != nil {
		t.Errorf("an issue of a listed project, reached under its old key: %v", err)
	}
}

const hidden = `{"type":"doc","version":1,"content":[
 {"type":"paragraph","content":[{"type":"text","text":"visible "},{"type":"mention","attrs":{"id":"u1","text":"@Jane"}}]},
 {"type":"expand","attrs":{"title":"closed"},"content":[{"type":"paragraph","content":[{"type":"text","text":"collapsed text"}]}]},
 {"type":"inlineCard","attrs":{"url":"https://card.example/x"}},
 {"type":"futureWidget","content":[{"type":"text","text":"inside"}]},
 {"type":"mediaSingle","content":[{"type":"media","attrs":{"id":"m"}}]}]}`

func comment(author, body string) string {
	return fmt.Sprintf(`{"id":"1","author":{"displayName":%q},"created":"2026-06-01T10:00:00.000+0000","body":%s}`, author, body)
}

func plainDoc(text string) string {
	b, _ := json.Marshal(text)
	return `{"type":"doc","version":1,"content":[{"type":"paragraph","content":[{"type":"text","text":` + string(b) + `}]}]}`
}

func full(description string, comments []string, total int) string {
	return fmt.Sprintf(`{"id":"1","key":"SUP-12","fields":{"summary":"S","description":%s,"status":{"name":"Open"},"issuetype":{"name":"Bug"},
	  "project":{"key":"SUP"},"reporter":{"displayName":"Rae"},"created":"2026-05-01T10:00:00.000+0000","updated":"2026-06-01T10:00:00.000+0000",
	  "comment":{"comments":[%s],"total":%d,"maxResults":100,"startAt":0}}}`, description, strings.Join(comments, ","), total)
}

func TestAnIssueIsReadAsText(t *testing.T) {
	r, err := filtered(t, "get_issue", reply(200, full(hidden, []string{comment("Al", plainDoc("first")), comment("Bo", hidden)}, 2)))
	if err != nil {
		t.Fatal(err)
	}
	d := r.Data.(map[string]any)
	for _, want := range []string{"visible @Jane", "collapsed text", "https://card.example/x", "inside"} {
		if !strings.Contains(d["description"].(string), want) {
			t.Errorf("the description %q lacks %q", d["description"], want)
		}
	}
	if d["key"] != "SUP-12" || d["project"] != "SUP" || d["reporter"] != "Rae" || d["status"] != "Open" || d["issue_type"] != "Bug" || d["comment_count"] != int64(2) {
		t.Errorf("data %v", d)
	}
	if !found(r, "of a type this reader does not know were read through: futureWidget") || !found(r, "media") {
		t.Errorf("notes %v", r.Notes)
	}
	list := d["comments"].([]any)
	if len(list) != 2 || list[0].(map[string]any)["author"] != "Al" || list[0].(map[string]any)["body"] != "first" {
		t.Errorf("comments %v", list)
	}

	// A description that is not a document is read as text, and said to be.
	r, err = filtered(t, "get_issue", reply(200, full(`"plain words"`, nil, 0)))
	if err != nil || r.Data.(map[string]any)["description"] != "plain words" || !found(r, "of the wrong kind") {
		t.Errorf("%v %v", r, err)
	}
	// None at all is none.
	r, err = filtered(t, "get_issue", reply(200, full(`null`, nil, 0)))
	if err != nil || r.Data.(map[string]any)["description"] != "" || len(r.Notes) != 0 {
		t.Errorf("%v %v", r, err)
	}
	// A document over the limit of nodes is refused, with the count.
	many := `{"type":"doc","content":[` + strings.Repeat(`{"type":"paragraph"},`, 20_001) + `{"type":"paragraph"}]}`
	_, err = filtered(t, "get_issue", reply(200, full(many, nil, 0)))
	if code(err) != model.CodeUpstreamError || !strings.Contains(err.Error(), "20003 nodes, over the limit of 20000") {
		t.Errorf("%v", err)
	}
}

// How many comments are shown is the effect's, and how many there are is
// always said.
func TestTheLatestCommentsAreShownAndTheTotalIsSaid(t *testing.T) {
	var list []string
	for i := 1; i <= 7; i++ {
		list = append(list, comment(fmt.Sprintf("a%d", i), plainDoc(fmt.Sprintf("c%d", i))))
	}
	tool := tools(t, conn())["get_issue"].(connector.Shaped)
	for _, c := range []struct {
		args  string
		want  []string
		total int64
		note  string
	}{
		{`{"key":"SUP-12"}`, []string{"c1", "c2", "c3", "c4", "c5", "c6", "c7"}, 7, ""},
		{`{"key":"SUP-12","max_comments":3}`, []string{"c5", "c6", "c7"}, 7, "3 of the 7 comments are shown, the latest"},
		{`{"key":"SUP-12","max_comments":0}`, nil, 7, "0 of the 7 comments are shown"},
		{`{"key":"SUP-12","max_comments":50}`, []string{"c1", "c2", "c3", "c4", "c5", "c6", "c7"}, 7, ""},
	} {
		r, err := tool.FilterFor(reply(200, full("null", list, 7)), rendered(t, "get_issue", c.args, conn()))
		if err != nil {
			t.Fatal(err)
		}
		d := r.Data.(map[string]any)
		var got []string
		for _, x := range d["comments"].([]any) {
			got = append(got, x.(map[string]any)["body"].(string))
		}
		if strings.Join(got, " ") != strings.Join(c.want, " ") || d["comment_count"] != c.total {
			t.Errorf("%s: %v of %v", c.args, got, d["comment_count"])
		}
		if c.note != "" && !found(r, c.note) {
			t.Errorf("%s: notes %v", c.args, r.Notes)
		}
		if c.note == "" && len(r.Notes) != 0 {
			t.Errorf("%s: notes %v", c.args, r.Notes)
		}
	}
	// The answer holds fewer comments than there are: it is said.
	r, err := tool.FilterFor(reply(200, full("null", list[:2], 40)), rendered(t, "get_issue", `{"key":"SUP-12","max_comments":50}`, conn()))
	if err != nil || r.Data.(map[string]any)["comment_count"] != int64(40) || !found(r, "the answer holds 2 of the 40 comments") {
		t.Errorf("%v %v", r, err)
	}
	// An effect that is not whole shows the default number.
	r, err = tool.FilterFor(reply(200, full("null", list, 7)), model.Effect{})
	if err != nil || len(r.Data.(map[string]any)["comments"].([]any)) != 7 {
		t.Errorf("%v %v", r, err)
	}
}

func TestAWriteReturnsOnlyItsIdentifier(t *testing.T) {
	r, err := filtered(t, "create_issue", reply(201, `{"id":"10001","key":"SUP-77","self":"https://x.example/rest/api/3/issue/10001"}`))
	if err != nil || fmt.Sprint(r.Data) != "map[key:SUP-77]" {
		t.Errorf("%v %v", r, err)
	}
	r, err = filtered(t, "comment_issue", reply(201, `{"id":"10050","self":"https://x.example","body":{"type":"doc"},"author":{"accountId":"u"}}`))
	if err != nil || fmt.Sprint(r.Data) != "map[id:10050]" {
		t.Errorf("%v %v", r, err)
	}
	// An answer that does not say what happened is not a failure: the agent
	// would write again.
	for tool, bodies := range map[string][]string{
		"create_issue":  {``, `<html>`, `{}`, `{"key":"sup-1"}`, `{"key":"SECRET-1"}`, `{"key":7}`, `[]`, `{"key":"SUP-1","key":"SUP-2"}`},
		"comment_issue": {``, `<html>`, `{}`, `{"id":"abc"}`, `{"id":10050}`, `{"id":""}`, `{"id":"1234567890123456789012"}`},
	} {
		for _, body := range bodies {
			_, err := filtered(t, tool, reply(201, body))
			if code(err) != model.CodeOutcomeUnknown {
				t.Errorf("%s %q: %v", tool, body, err)
			}
		}
	}
	// A read that cannot be read is a failure.
	if _, err := filtered(t, "get_issue", reply(200, `<html>`)); err == nil || code(err) == model.CodeOutcomeUnknown {
		t.Errorf("%v", err)
	}
	// Every field of a result is one the tool lists.
	for name, tool := range tools(t, conn()) {
		info := tool.Info()
		for _, f := range info.ResultFields {
			if strings.ContainsAny(f, " /") {
				t.Errorf("%s: %q", name, f)
			}
		}
	}
}

// A document is read to the levels the page promises, wherever it sits in the
// answer, and the levels it has over say so with a count.
func TestADocumentOfTheLevelsPromisedIsReadInAnIssueAndItsComments(t *testing.T) {
	quotes := func(n int) string {
		return `{"type":"doc","version":1,"content":[` + strings.Repeat(`{"type":"blockquote","content":[`, n) +
			`{"type":"paragraph","content":[{"type":"text","text":"deep words"}]}` + strings.Repeat(`]}`, n) + `]}`
	}
	// The doc is one level, each quote another, the paragraph one and its text one.
	atLimit, over := quotes(adf.MaxDepth-3), quotes(adf.MaxDepth-2)
	for name, body := range map[string]string{
		"description": full(atLimit, nil, 0), "comment": full(`null`, []string{comment("Al", atLimit)}, 1),
	} {
		r, err := filtered(t, "get_issue", reply(200, body))
		if err != nil || !strings.Contains(fmt.Sprint(r.Data), "deep words") {
			t.Errorf("a %s of %d levels: %v %v", name, adf.MaxDepth, r.Data, err)
		}
	}
	for name, body := range map[string]string{
		"description": full(over, nil, 0), "comment": full(`null`, []string{comment("Al", over)}, 1),
		"description far too deep": full(quotes(100_000), nil, 0), "comment far too deep": full(`null`, []string{comment("Al", quotes(100_000))}, 1),
	} {
		_, err := filtered(t, "get_issue", reply(200, body))
		if code(err) != model.CodeUpstreamError || !strings.Contains(err.Error(), "nested more than") || !strings.ContainsAny(err.Error(), "0123456789") {
			t.Errorf("a %s over the levels: %v", name, err)
		}
	}
	_, err := filtered(t, "get_issue", reply(200, full(over, nil, 0)))
	if err == nil || !strings.Contains(err.Error(), "nested more than 40 levels") {
		t.Errorf("the document over its levels: %v", err)
	}
}
