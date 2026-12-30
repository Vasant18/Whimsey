//go:build unix

package fakeatlassian_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/egress"
	"github.com/Vasant18/whimsey/internal/fakeatlassian"
	"github.com/Vasant18/whimsey/internal/model"
)

// line is a request as the tests read it, with the site's cloud ID left out.
func line(e fakeatlassian.Entry) string {
	path := strings.Replace(strings.Replace(e.Path, "/ex/jira/"+site, "jira", 1), "/ex/confluence/"+site, "confluence", 1)
	out := e.Method + " " + path
	if e.Query != "" {
		out += "?" + e.Query
	}
	return out
}

// calls are the requests after the first n, those for a token left out.
func (w *world) calls(n int) []string {
	var out []string
	for _, e := range w.fake.Ledger()[n:] {
		if e.Path != "/oauth/token" {
			out = append(out, line(e))
		}
	}
	return out
}

func TestEveryTool(t *testing.T) {
	const issues = "jira/rest/api/3/issue"
	for _, c := range []struct {
		tool, args, data string
		lines            []string
	}{
		{"search_issues", `{"project":"SUP","words":["login"]}`,
			`{"issues":[{"issue_type":"Bug","key":"SUP-1","project":"SUP","status":"To Do","summary":"Login fails","updated":"2026-06-01T12:00:00Z"},{"issue_type":"Task","key":"SUP-2","project":"SUP","status":"To Do","summary":"Update the login page","updated":"2026-05-30T12:00:00Z"}]}`,
			[]string{"GET jira/rest/api/3/search/jql?fields=summary%2Cstatus%2Cissuetype%2Cproject%2Cupdated&jql=project%20in%20%28%22SUP%22%29%20AND%20text%20~%20%22login%22%20ORDER%20BY%20updated%20DESC&maxResults=20"}},
		{"search_issues", `{"project":"SUP","words":["login"],"issue_type":"Task","updated_after_days":1}`,
			`{"issues":[]}`,
			[]string{"GET jira/rest/api/3/search/jql?fields=summary%2Cstatus%2Cissuetype%2Cproject%2Cupdated&jql=project%20in%20%28%22SUP%22%29%20AND%20text%20~%20%22login%22%20AND%20issuetype%20%3D%20%22Task%22%20AND%20updated%20%3E%3D%20-1d%20ORDER%20BY%20updated%20DESC&maxResults=20"}},
		{"search_issues", `{"project":"SUP","words":["login"],"limit":1}`,
			`{"issues":[{"issue_type":"Bug","key":"SUP-1","project":"SUP","status":"To Do","summary":"Login fails","updated":"2026-06-01T12:00:00Z"}],"next_cursor":"MQ"}`,
			[]string{"GET jira/rest/api/3/search/jql?fields=summary%2Cstatus%2Cissuetype%2Cproject%2Cupdated&jql=project%20in%20%28%22SUP%22%29%20AND%20text%20~%20%22login%22%20ORDER%20BY%20updated%20DESC&maxResults=1"}},
		{"get_issue", `{"key":"SUP-1","max_comments":1}`,
			`{"comment_count":2,"comments":[{"author":"Bob","body":"Fix is in review.","created":"2026-06-01T12:00:00Z"}],"created":"2026-06-01T12:00:00Z","description":"It times out after 30 seconds.","issue_type":"Bug","key":"SUP-1","project":"SUP","reporter":"Reporter","status":"To Do","summary":"Login fails","updated":"2026-06-01T12:00:00Z"}`,
			[]string{"GET " + issues + "/SUP-1?fields=summary%2Cdescription%2Cstatus%2Cissuetype%2Cproject%2Creporter%2Ccreated%2Cupdated%2Ccomment"}},
		{"create_issue", `{"project":"DOCS","issue_type":"Task","summary":"Fix it","description":"Steps."}`,
			`{"key":"DOCS-2"}`, []string{"POST " + issues}},
		{"comment_issue", `{"key":"SUP-1","body":"Looking."}`,
			`{"id":"20014"}`, []string{"GET " + issues + "/SUP-1?fields=project", "POST " + issues + "/SUP-1/comment"}},
		{"list_pages", `{"space":"ENG"}`,
			`{"pages":[{"id":"900001","status":"current","title":"Architecture","version":1},{"id":"900002","status":"current","title":"Runbook","version":1}]}`,
			[]string{"GET confluence/wiki/api/v2/spaces/1001/pages?limit=25&status=current"}},
		{"search_pages", `{"space":"ENG","words":["login"]}`,
			`{"pages":[{"excerpt":"The login service talks to the vault.","id":"900001","space":"ENG","title":"Architecture"},{"excerpt":"Restart the login service.","id":"900002","space":"ENG","title":"Runbook"}]}`,
			[]string{"GET confluence/wiki/rest/api/search?cql=type%20%3D%20page%20AND%20space%20%3D%20%22ENG%22%20AND%20text%20~%20%22login%22&expand=content.space&limit=25&start=0"}},
		{"get_page", `{"id":"900001"}`,
			`{"created":"2026-06-01T12:00:00.000Z","id":"900001","space":"ENG","text":"The login service talks to the vault.","title":"Architecture","updated":"2026-06-01T12:00:00.000Z","version":1}`,
			[]string{"GET confluence/wiki/api/v2/pages/900001?body-format=atlas_doc_format"}},
		{"create_page", `{"space":"HELP","title":"New","body":"Hello."}`,
			`{"id":"900015"}`, []string{"GET confluence/wiki/api/v2/spaces/1002", "POST confluence/wiki/api/v2/pages"}},
		{"create_page", `{"space":"HELP","parent_id":"900003","title":"Child","body":"Hello."}`,
			`{"id":"900016"}`, []string{"GET confluence/wiki/api/v2/pages/900003", "POST confluence/wiki/api/v2/pages"}},
		{"comment_page", `{"page_id":"900001","body":"Nice."}`,
			`{"id":"700017"}`, []string{"GET confluence/wiki/api/v2/pages/900001", "POST confluence/wiki/api/v2/footer-comments"}},
	} {
		w := newWorld(t)
		before := len(w.fake.Ledger())
		r, err := w.call(c.tool, c.args)
		if err != nil {
			t.Errorf("%s %s: %v", c.tool, c.args, err)
			continue
		}
		if got := text(t, r); !sameData(got, c.data, c.tool) {
			t.Errorf("%s: %s", c.tool, got)
		}
		got := w.calls(before)
		if strings.Join(got, "\n") != strings.Join(c.lines, "\n") {
			t.Errorf("%s: %q", c.tool, got)
		}
		for _, e := range w.fake.Ledger()[before:] {
			if e.Status < 200 || e.Status > 299 || (e.Path != "/oauth/token" && e.Auth != "bearer") {
				t.Errorf("%s: %s answered %d with %s", c.tool, line(e), e.Status, e.Auth)
			}
		}
	}
}

// sameData compares an answer to what was expected, except for the identifier
// of a thing just made, which depends on what the site held before.
func sameData(got, want, tool string) bool {
	if tool != "create_page" && tool != "comment_page" && tool != "comment_issue" {
		return got == want
	}
	var a, b map[string]string
	return json.Unmarshal([]byte(got), &a) == nil && json.Unmarshal([]byte(want), &b) == nil && len(a) == 1 && a["id"] != ""
}

// What a person reads of a stored document is what the approver read, and no
// one is notified and nothing is linked.
func TestAtlassianStoresWhatWasApproved(t *testing.T) {
	w := newWorld(t)
	for _, message := range []string{
		"@everyone @here", "[~accountid:acc-dana] please look", "[a link](https://evil.example/x)", "{panel}x{panel} {code}y{code}",
		`<a href="https://evil.example">x</a> <script>alert(1)</script>`, `{"type":"mention","attrs":{"id":"acc-dana"}}`,
		"!image.png!  [^file.pdf]", "h1. Title\n* item\n# item", "line1\n\n\n\nline2", "https://evil.example/?q=1 and http://evil.example/p.png",
		"*bold* _it_ -struck- {{code}}", "`code` ```block``` > quote", "&lt;b&gt; &amp; <!channel>",
	} {
		line := strings.ReplaceAll(strings.Join(strings.Fields(message), " "), "\n", " ")
		for _, c := range []struct{ tool, args, kind string }{
			{"create_issue", `{"project":"DOCS","issue_type":"Task","summary":` + quoted(line) + `,"description":` + quoted(message) + `}`, "issue"},
			{"comment_issue", `{"key":"SUP-1","body":` + quoted(message) + `}`, "issue comment"},
			{"create_page", `{"space":"HELP","title":` + quoted(line) + `,"body":` + quoted(message) + `}`, "page"},
			{"comment_page", `{"page_id":"900001","body":` + quoted(message) + `}`, "page comment"},
		} {
			before := len(w.fake.Stored())
			if _, err := w.call(c.tool, c.args); err != nil {
				// A page title is kept once; a repeat is for the next message.
				t.Errorf("%s %q: %v", c.tool, message, err)
				continue
			}
			stored := w.fake.Stored()
			if len(stored) != before+1 || stored[before].Kind != c.kind {
				t.Errorf("%s %q: %d documents", c.tool, message, len(stored)-before)
				continue
			}
			got := stored[before]
			want := strings.Join(strings.Fields(message), " ")
			if c.kind == "issue" || c.kind == "page" {
				want = line + " " + want
			}
			if shown := strings.Join(strings.Fields(got.Shown), " "); shown != want {
				t.Errorf("%s %q is shown as %q", c.tool, message, shown)
			}
			if len(got.Notified) != 0 || len(got.Linked) != 0 {
				t.Errorf("%s %q: notified %q, linked %q", c.tool, message, got.Notified, got.Linked)
			}
		}
	}
}

// What Atlassian itself narrows: the scopes of a token, and what an account can
// see. The fake enforces both, so that a test can show Whimsey's own checks are
// not the ones that held.
func TestTheFakeNarrowsAsAtlassianDoes(t *testing.T) {
	forbidden := func(w *world, name, args string) {
		t.Helper()
		before := len(w.fake.Stored())
		// A guard that is refused ends the call, with an error of its own.
		switch r, err := w.call(name, args); code(err) {
		case model.CodeUpstreamForbidden, model.CodeNeedsReconnect, model.CodeUpstreamError:
		default:
			t.Errorf("%s %s: %v %v", name, args, r.Data, err)
		}
		if len(w.fake.Stored()) != before {
			t.Errorf("%s stored a document", name)
		}
	}
	reads := newWorld(t)
	reads.fake.AddService(fakeatlassian.Service{ClientID: "svc-1", ClientSecret: serviceKey, Email: robot, Scopes: []string{"read:jira-work"}})
	for name, args := range map[string]string{
		"create_issue": `{"project":"DOCS","issue_type":"Task","summary":"x","description":"y"}`, "comment_issue": `{"key":"SUP-1","body":"x"}`,
		"list_pages": `{"space":"ENG"}`, "search_pages": `{"space":"ENG","words":["a"]}`, "get_page": `{"id":"900001"}`,
		"create_page": `{"space":"HELP","title":"x","body":"y"}`, "comment_page": `{"page_id":"900001","body":"x"}`,
	} {
		forbidden(reads, name, args)
	}
	if _, err := reads.call("get_issue", `{"key":"SUP-1"}`); err != nil {
		t.Errorf("a token of the classic read scope reads an issue: %v", err)
	}
	none := newWorld(t)
	none.fake.AddService(fakeatlassian.Service{ClientID: "svc-1", ClientSecret: serviceKey, Email: robot})
	forbidden(none, "search_issues", `{"project":"SUP","words":["login"]}`)
	forbidden(none, "get_page", `{"id":"900001"}`)

	// The account cannot see a project or a space the connection lists.
	w := newWorld(t)
	w.jira.Bounds.Projects, w.jira.Bounds.InternalProjects = []string{"SUP", "HR"}, nil
	w.rebuild()
	if _, err := w.call("search_issues", `{"project":"HR","words":["login"]}`); err == nil {
		t.Error("a search of a project the account cannot see")
	}
	if _, err := w.call("get_issue", `{"key":"HR-1"}`); code(err) != model.CodeUpstreamNotFound {
		t.Errorf("an issue of a project the account cannot see: %v", err)
	}
	if _, err := w.call("create_issue", `{"project":"HR","issue_type":"Task","summary":"x","description":"y"}`); err == nil {
		t.Error("an issue made in a project the account cannot see")
	}
	if _, err := w.call("comment_issue", `{"key":"HR-1","body":"x"}`); err == nil {
		t.Error("a comment on an issue of a project the account cannot see")
	}
	for name, args := range map[string]string{
		"get_page": `{"id":"900005"}`, "list_pages": `{"space":"HR"}`, "create_page": `{"space":"HR","title":"x","body":"y"}`,
		"comment_page": `{"page_id":"900005","body":"x"}`,
	} {
		if _, err := w.call(name, args); err == nil {
			t.Errorf("%s of a space the account cannot see", name)
		}
	}
	if r, err := w.call("search_pages", `{"space":"HR","words":["login"]}`); err != nil || text(t, r) != `{"pages":[]}` {
		t.Errorf("a search of a space the account cannot see: %v %v", r.Data, err)
	}
	if n := len(w.fake.Stored()); n != 0 {
		t.Errorf("%d documents were stored", n)
	}

	// Another site is not reached with the token of this one.
	w.jira.CloudID, w.conf.CloudID = other, other
	w.rebuild()
	for name, args := range map[string]string{"get_issue": `{"key":"SUP-1"}`, "get_page": `{"id":"900001"}`} {
		forbidden(w, name, args)
	}

	// Every request was to the gateway, never to a site's own address.
	for _, e := range w.fake.Ledger() {
		if !strings.HasPrefix(e.Path, "/ex/") && e.Path != "/oauth/token" {
			t.Errorf("a request to %s", e.Path)
		}
	}
}

// A person's tokens: sign in through the fake's pages, then use and rotate.
func TestTheClassicWriteScopeAlsoDeletes(t *testing.T) {
	w := newWorld(t)
	req := func(method, path string) int {
		r, err := http.NewRequest(method, w.url+path, nil)
		must(t, err)
		r.SetBasicAuth(dana, apiToken)
		resp, err := w.httpClient().Do(r)
		must(t, err)
		resp.Body.Close()
		return resp.StatusCode
	}
	if got := req("DELETE", "/ex/jira/"+site+"/rest/api/3/issue/SUP-2"); got != 204 {
		t.Errorf("a token that can write issues cannot delete one: %d", got)
	}
	if got := req("GET", "/ex/jira/"+site+"/rest/api/3/issue/SUP-2"); got != 404 {
		t.Errorf("a deleted issue is read: %d", got)
	}
	_ = egress.ErrOrigin
}
