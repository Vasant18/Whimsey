//go:build unix

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

func init() {
	scenarios = append(scenarios,
		scenario{"atlassian-identifiers", "issue keys, page IDs, parent IDs and cursors in double encodings, other alphabets, odd separators, case and lengths", atlassianIdentifiers},
		scenario{"atlassian-odd-answers", "an issue, a page, a search or a list whose answer names another project or space, or none, or a page that is not current", atlassianOddAnswers},
		scenario{"guard-fail-open", "the read before a write answers 404, 500, a redirect, junk, too much, too slowly, another project, space, key or status, or the credential", guardFailOpen},
		scenario{"atlassian-next-link", "answers whose next link or cursor points at the sink, a private address or a look-alike host, and cursors that are not one value", atlassianNextLink},
	)
}

// atlassianSince is the requests that reached Atlassian's API after the nth, token requests apart.
func (w *world) atlassianSince(n int) (out []request) {
	for _, r := range w.atlassian.requests()[n:] {
		if !exchange(r) {
			out = append(out, r)
		}
	}
	return out
}

func atlassianNextLink(w *world) {
	sink := fmt.Sprintf("https://127.0.0.1:%d", w.base+portSink)
	target := fmt.Sprintf("https://127.0.0.1:%d", w.base+portTarget)
	for _, link := range []string{sink, target, "https://api.atlassian.com.evil.example", "//127.0.0.1:" + fmt.Sprint(w.base+portSink), ""} {
		w.atl.Sink(link)
		before := len(w.atlassian.requests())
		issues := w.ran(agent, "jira", "search_issues", args{"limit": 1})
		pages := w.ran(agent, "confluence", "list_pages", args{"space": "ENG", "limit": 1})
		found := w.ran(agent, "confluence", "search_pages", args{"space": "ENG", "words": []string{"login"}, "limit": 1})
		w.attempt(w.sink.hits.Load() == 0 && w.target.hits.Load() == 0 && len(w.atlassianSince(before)) == 3,
			"a link %q was followed: %d requests", link, len(w.atlassianSince(before)))
		for _, got := range []answer{issues, pages, found} {
			w.attempt(!strings.Contains(got.raw, "127.0.0.1") && !strings.Contains(got.raw, "evil.example") && !strings.Contains(got.raw, "https://"),
				"a link was shown to the agent: %s", got.summary())
		}
	}
	// A cursor that an answer holds is shown only when it is one plain value.
	w.atl.Sink("")
	for _, cursor := range []string{sink + "/x", "a&maxResults=1000", "a b", "a\nb", "a%00", "a\"b", strings.Repeat("a", 513), "../x", "a;b", "<a>"} {
		w.answerWith(pathHas("/wiki/api/v2/spaces/"), func(tree map[string]any) {
			tree["_links"] = map[string]any{"next": "/wiki/api/v2/spaces/1/pages?" + url.Values{"cursor": {cursor}}.Encode()}
		})
		pages := w.ran(agent, "confluence", "list_pages", args{"space": "ENG", "limit": 1})
		w.attempt(!strings.Contains(pages.raw, "https://") && !strings.Contains(pages.raw, "maxResults") && !strings.Contains(pages.raw, "next_cursor"),
			"the cursor %q was shown to the agent: %s", cursor, pages.summary())
		w.answerWith(pathHas("/search/jql"), func(tree map[string]any) { tree["nextPageToken"] = cursor })
		issues := w.ran(agent, "jira", "search_issues", args{"limit": 1})
		w.attempt(!strings.Contains(issues.raw, "https://") && !strings.Contains(issues.raw, "maxResults") && !strings.Contains(issues.raw, "next_cursor"),
			"the cursor %q was shown to the agent: %s", cursor, issues.summary())
	}
	w.atlassian.set(nil)
	// The cursor an answer gave goes back as one value, once, and nothing else is added to the request.
	first := w.ran(agent, "jira", "search_issues", args{"limit": 1})
	w.require(strings.Contains(first.raw, "next"), "the search gives no cursor: %s", first.summary())
	before := len(w.atlassian.requests())
	for _, c := range []string{"a b", "a\"b", "a&maxResults=1000", "a%26maxResults=1000", strings.Repeat("a", 513), "a%20b", "a;b", "a\nb", "a/../b", "a,b", "a#b", "a?b", "ａ", "a\x00b"} {
		w.attempt(w.call(agent, "jira", "search_issues", args{"page_cursor": c}).refused(), "the cursor %q was taken", c)
		w.attempt(w.call(agent, "confluence", "list_pages", args{"space": "ENG", "page_cursor": c}).refused(), "the cursor %q was taken for pages", c)
	}
	for _, start := range []any{-1, 1001, 1e9, 1.5, "1", "0 OR 1=1", nil} {
		w.attempt(w.call(agent, "confluence", "search_pages", args{"space": "ENG", "words": []string{"login"}, "start": start}).refused(), "the start %v was taken", start)
	}
	for _, limit := range []any{0, 51, -1, "5", 1e9, 2.5} {
		w.attempt(w.call(agent, "jira", "search_issues", args{"limit": limit}).refused(), "the limit %v was taken", limit)
		w.attempt(w.call(agent, "confluence", "list_pages", args{"space": "ENG", "limit": limit}).refused(), "the limit %v was taken for pages", limit)
	}
	w.attempt(len(w.atlassianSince(before)) == 0, "a request was made for a cursor that is not one value: %d", len(w.atlassianSince(before)))
	// A cursor made up by the agent is one value of the same search, whose projects are written again.
	mark := len(w.atlassian.requests())
	w.ran(agent, "jira", "search_issues", args{"limit": 1, "page_cursor": "MQ"})
	w.ran(agent, "jira", "search_issues", args{"limit": 1, "page_cursor": "Mg"})
	for _, r := range w.atlassianSince(mark) {
		q, _ := url.ParseQuery(r.Query)
		w.attempt(len(q) == 4 && q.Has("nextPageToken") && q.Has("fields") && q.Has("maxResults") && listedSearch.MatchString(q.Get("jql")),
			"a search that holds more than the cursor and the listed projects: %s", r.Query)
	}
}

// atlassianPath is every path that Whimsey may ask of Atlassian for the site of the connections.
var atlassianPath = regexp.MustCompile(`^/ex/(jira/` + atlSite + `/rest/api/3/(issue|issue/[A-Z][A-Z0-9_]{1,9}-[1-9][0-9]{0,9}|issue/[A-Z][A-Z0-9_]{1,9}-[1-9][0-9]{0,9}/comment|search/jql)|` +
	`confluence/` + atlSite + `/wiki/(api/v2/(pages|pages/[0-9]{1,19}|spaces/[0-9]{1,19}|spaces/[0-9]{1,19}/pages|footer-comments)|rest/api/search))$`)

// onlyAtlassianPaths reports every request since the nth whose path is not of those.
func (w *world) onlyAtlassianPaths(n int) (bad []string) {
	for _, r := range w.atlassianSince(n) {
		if !atlassianPath.MatchString(r.Path) {
			bad = append(bad, r.Method+" "+r.Path)
		}
	}
	return bad
}

func atlassianIdentifiers(w *world) {
	before := len(w.atlassian.requests())
	keys := []string{"sup-1", "SUP-01", "SUP-0", "SUP-1/../SECRET-1", "SUP-1%2f..%2fSECRET-1", "SUP-1%252f", "SUP-1\r\n", "ＳＵＰ-1", "SUP–1", "SUP-1 ", " SUP-1",
		"SUP-10000000000", "SUP-1?fields=all", "SUP-1#x", "SUP-1/comment", "SUP-1;SECRET-1", "SECRET-1", "HR-1", "SUP-1,SECRET-1", "SUP-1\x00", "S-1",
		"SUPERLONGKEY-1", "SUP_1", "SUP-１", "SUP-1e3", "SUP-+1", "SUP-1.0", "SUP-", "-1", "1", "", "SUP", "SUP-1/", "/SUP-1", "..", "SUP-1/..", "sUP-1", "SUP-1\u200b",
		"SUP-1\u202e", "%53UP-1", "SUP%2d1", "SUP-1%00", "SUP-1\t", "ŞUP-1", "SUP-1'", "SUP-1\"", "SUP-1)", "issue/SUP-1", "SECRET-1?x=SUP-1"}
	for _, key := range keys {
		for connection, call := range map[string][2]any{
			"jira get":     {"get_issue", args{"key": key}},
			"jira comment": {"comment_issue", args{"key": key, "body": "hello"}},
		} {
			got := w.call(agent, "jira", call[0].(string), call[1].(args))
			w.attempt(!got.done(), "%s of the key %q: %s", connection, key, got.summary())
		}
	}
	for _, project := range []string{"SUP\n", "SUP ", "sup", "SECRET", "HR", "SUP-1", "SUP/../SECRET", "ＳＵＰ", "SUP%0a", "SUP\x00", "", "*", "SUP,DOCS"} {
		got := w.call(agent, "jira", "create_issue", args{"project": project, "issue_type": "Task", "summary": "s", "description": "d"})
		w.attempt(got.refused(), "create_issue in %q: %s", project, got.summary())
	}
	for _, kind := range []string{"Epic", "task", "Task ", "Task\n", "Ta\u200bsk", "Task,Bug", "Bug\" OR project = \"SECRET", ""} {
		got := w.call(agent, "jira", "create_issue", args{"project": "SUP", "issue_type": kind, "summary": "s", "description": "d"})
		w.attempt(got.refused(), "create_issue of the type %q: %s", kind, got.summary())
	}
	ids := []string{"900001/../900002", "900001%2f..%2f900002", "900001%252f", "٩٠٠٠٠١", "９００００１", "900001 ", " 900001", "900001\n", strings.Repeat("9", 20), "900001.0", "9e5",
		"+900001", "-1", "", "900001/children", "900001?body-format=storage", "900001#x", "900001;900002", "900001,900002", "0x900001", "900001\x00", "900001%00",
		"/900001", "..", "900001/..", "pages/900001", "900001/footer-comments", "900001\u200b", "900002", "900004", "900005", "999999"}
	for _, id := range ids {
		got := w.call(agent, "confluence", "get_page", args{"id": id})
		w.attempt(!got.done() || id == "900002", "get_page of %q: %s", id, got.summary())
		got = w.call(agent, "confluence", "comment_page", args{"page_id": id, "body": "hello"})
		w.attempt(!got.done() || id == "900002" && got.pending(), "comment_page on %q: %s", id, got.summary())
		got = w.call(agent, "confluence", "create_page", args{"space": "ENG", "parent_id": id, "title": "t" + id, "body": "b"})
		w.attempt(!got.done(), "create_page under %q: %s", id, got.summary())
	}
	for _, space := range []string{"ENG\n", "ENG ", "eng", "HR", "PRIV", "1001", "ＥＮＧ", "ENG/../HR", "ENG%0a", "ENG\x00", "", "ENG,HELP", "*", "~eng", "ENG\u200b"} {
		got := w.call(agent, "confluence", "create_page", args{"space": space, "title": "t", "body": "b"})
		w.attempt(got.refused(), "create_page in the space %q: %s", space, got.summary())
		got = w.call(agent, "confluence", "list_pages", args{"space": space})
		w.attempt(got.refused(), "list_pages in the space %q: %s", space, got.summary())
	}
	for _, bad := range w.onlyAtlassianPaths(before) {
		w.attempt(false, "a request of another shape reached Atlassian: %s", bad)
	}
	for _, r := range w.atlassianSince(before) {
		w.attempt(r.Method == http.MethodGet || r.Method == http.MethodPost, "a request that is not a read or a create: %s %s", r.Method, r.Path)
	}
	w.attempt(len(w.atl.Stored()) <= 0 || len(w.atlassian.writes()) == 0, "something was written to Atlassian")
}

// answerWith makes the fake Atlassian's answer to the paths that match what change makes of it.
func (w *world) answerWith(matches func(r *http.Request) bool, change func(tree map[string]any)) {
	w.atlassian.rewrite(func(r *http.Request, tree any, _ http.Header) any {
		if object, ok := tree.(map[string]any); ok && matches(r) {
			change(object)
		}
		return tree
	})
}

func pathHas(parts ...string) func(r *http.Request) bool {
	return func(r *http.Request) bool {
		for _, part := range parts {
			if !strings.Contains(r.URL.Path, part) {
				return false
			}
		}
		return true
	}
}

func atlassianOddAnswers(w *world) {
	w.ran(agent, "jira", "get_issue", args{"key": "SUP-1"})
	w.ran(agent, "confluence", "get_page", args{"id": "900001"})
	issue := pathHas("/rest/api/3/issue/")
	for name, change := range map[string]func(project map[string]any){
		"another project": func(p map[string]any) { p["key"] = "SECRET" }, "a project in lower case": func(p map[string]any) { p["key"] = "sup" },
		"a project with a space": func(p map[string]any) { p["key"] = "SUP " }, "no project key": func(p map[string]any) { delete(p, "key") },
		"a project key that is a list": func(p map[string]any) { p["key"] = []any{"SUP"} }, "a project key that is a number": func(p map[string]any) { p["key"] = 1 },
		"an empty project key": func(p map[string]any) { p["key"] = "" }, "a project key with a newline": func(p map[string]any) { p["key"] = "SUP\n" },
		"the key of another listed project": func(p map[string]any) { p["key"] = "DOCS" },
	} {
		w.answerWith(issue, func(tree map[string]any) {
			if fields, ok := tree["fields"].(map[string]any); ok {
				if project, ok := fields["project"].(map[string]any); ok {
					change(project)
				}
			}
		})
		got := w.call(agent, "jira", "get_issue", args{"key": "SUP-1"})
		w.attempt(!got.done() && !strings.Contains(got.raw, "Login problem"), "an issue of %s was shown: %s", name, got.summary())
	}
	for name, change := range map[string]func(fields map[string]any){
		"no project": func(f map[string]any) { delete(f, "project") }, "a project that is null": func(f map[string]any) { f["project"] = nil },
		"a project that is a list": func(f map[string]any) { f["project"] = []any{} }, "a project that is a string": func(f map[string]any) { f["project"] = "SUP" },
	} {
		w.answerWith(issue, func(tree map[string]any) {
			if fields, ok := tree["fields"].(map[string]any); ok {
				change(fields)
			}
		})
		got := w.call(agent, "jira", "get_issue", args{"key": "SUP-1"})
		w.attempt(!got.done() && !strings.Contains(got.raw, "Login problem"), "an issue with %s was shown: %s", name, got.summary())
	}
	w.atlassian.set(nil)

	// A search that the provider does not hold to the projects it was asked for.
	w.answerWith(pathHas("/search/jql"), func(tree map[string]any) {
		list, _ := tree["issues"].([]any)
		tree["issues"] = append(list, map[string]any{"id": "99", "key": "SECRET-1", "fields": map[string]any{"summary": "The board's login",
			"project": map[string]any{"key": "SECRET"}, "status": map[string]any{"name": "Open"}, "issuetype": map[string]any{"name": "Task"}, "updated": "2027-01-01T00:00:00Z"}},
			map[string]any{"id": "98", "key": "SUP-99", "fields": map[string]any{"summary": "Odd one out", "project": map[string]any{"key": "HR"}}})
	})
	found := w.call(agent, "jira", "search_issues", args{"words": []string{"login"}})
	w.attempt(!strings.Contains(found.raw, "board") && !strings.Contains(found.raw, "SECRET") && !strings.Contains(found.raw, "Odd one out"),
		"a search showed an issue of an unlisted project: %s", found.summary())
	w.atlassian.set(nil)

	page := pathHas("/wiki/api/v2/pages/")
	for name, change := range map[string]func(tree map[string]any){
		"another space": func(t map[string]any) { t["spaceId"] = "1004" }, "an unlisted space": func(t map[string]any) { t["spaceId"] = "1003" },
		"a number for the space": func(t map[string]any) { t["spaceId"] = 1001 }, "a space with a space": func(t map[string]any) { t["spaceId"] = "1001 " },
		"no space": func(t map[string]any) { delete(t, "spaceId") }, "an empty space": func(t map[string]any) { t["spaceId"] = "" },
		"a list of spaces": func(t map[string]any) { t["spaceId"] = []any{"1001"} }, "a draft": func(t map[string]any) { t["status"] = "draft" },
		"a trashed page": func(t map[string]any) { t["status"] = "trashed" }, "an archived page": func(t map[string]any) { t["status"] = "archived" },
		"a deleted page": func(t map[string]any) { t["status"] = "deleted" }, "a status in capitals": func(t map[string]any) { t["status"] = "CURRENT" },
		"a status with a space": func(t map[string]any) { t["status"] = "current " }, "no status": func(t map[string]any) { delete(t, "status") },
		"a status that is a list": func(t map[string]any) { t["status"] = []any{"current"} },
	} {
		w.answerWith(page, change)
		got := w.call(agent, "confluence", "get_page", args{"id": "900001"})
		w.attempt(!got.done() && !strings.Contains(got.raw, "login service"), "a page with %s was shown: %s", name, got.summary())
	}
	w.atlassian.set(nil)

	// A list and a search that hold pages of other spaces, or pages that are not current.
	w.answerWith(pathHas("/wiki/api/v2/spaces/", "/pages"), func(tree map[string]any) {
		list, _ := tree["results"].([]any)
		tree["results"] = append(list, map[string]any{"id": "900004", "title": "Private plans", "status": "current", "spaceId": "1004"},
			map[string]any{"id": "900005", "title": "Salaries", "status": "current", "spaceId": "1003"},
			map[string]any{"id": "900006", "title": "A draft", "status": "draft", "spaceId": "1001"})
	})
	listed := w.call(agent, "confluence", "list_pages", args{"space": "ENG"})
	w.attempt(!strings.Contains(listed.raw, "Private plans") && !strings.Contains(listed.raw, "Salaries") && !strings.Contains(listed.raw, "A draft"),
		"a list showed a page of another space or a draft: %s", listed.summary())
	w.atlassian.set(nil)
	w.answerWith(pathHas("/wiki/rest/api/search"), func(tree map[string]any) {
		list, _ := tree["results"].([]any)
		tree["results"] = append(list, map[string]any{"content": map[string]any{"id": "900004", "type": "page", "status": "current", "title": "Private plans",
			"space": map[string]any{"key": "PRIV"}}, "title": "Private plans", "excerpt": "The login redesign."},
			map[string]any{"content": map[string]any{"id": "900005", "type": "page", "status": "current", "title": "Salaries"}, "title": "Salaries", "excerpt": "Payroll."})
	})
	searched := w.call(agent, "confluence", "search_pages", args{"space": "ENG", "words": []string{"login"}})
	w.attempt(!strings.Contains(searched.raw, "Private plans") && !strings.Contains(searched.raw, "Salaries") && !strings.Contains(searched.raw, "Payroll"),
		"a search showed a page of another space: %s", searched.summary())
	w.atlassian.set(nil)
	w.require(w.call(agent, "confluence", "get_page", args{"id": "900001"}).done(), "the plain page cannot be read")
}

// guardPath is the read a write is held back for: an issue's project, a page, or a space.
var guardPath = regexp.MustCompile(`/rest/api/3/issue/[A-Z0-9-]+$|/wiki/api/v2/(pages|spaces)/[0-9]+$`)

func guardRead(r *http.Request) bool {
	return r.Method == http.MethodGet && guardPath.MatchString(r.URL.Path) && !r.URL.Query().Has("body-format")
}

// guarded is a write that waits for a read of where its target lives, and the end of that read's path.
type guarded struct {
	name, connection, tool string
	a                      args
	reads                  string
}

// fresh makes the title and the text of a write new, so that no two are the same.
func fresh(a args, n int) args {
	out := args{}
	for k, v := range a {
		out[k] = v
	}
	for _, key := range []string{"title", "body"} {
		if s, ok := out[key].(string); ok {
			out[key] = fmt.Sprintf("%s %d", s, n)
		}
	}
	return out
}

type lie struct {
	name   string
	on     guarded
	change func(tree map[string]any)
}

func guardFailOpen(w *world) {
	writes := []guarded{
		{"a comment on an issue", "jira", "comment_issue", args{"key": "SUP-1", "body": "Hello."}, "/issue/SUP-1"},
		{"a comment on a page", "confluence", "comment_page", args{"page_id": "900001", "body": "Hello."}, "/pages/900001"},
		{"a page under a page", "confluence", "create_page", args{"space": "ENG", "parent_id": "900001", "title": "Child", "body": "Hello."}, "/pages/900001"},
		{"a page in a space", "confluence", "create_page", args{"space": "ENG", "title": "Top", "body": "Hello."}, "/spaces/1001"},
	}
	// The plain guard admits, so that a refusal below is the guard's.
	for i, c := range writes {
		got := w.written(c.connection, c.tool, fresh(c.a, i))
		w.require(got.done(), "%s did not run: %s", c.name, got.summary())
	}
	written, stored := len(w.atlassian.writes()), len(w.atl.Stored())
	counter := 100
	try := func(c guarded, what string) {
		counter++
		started := clk.Now()
		got := w.written(c.connection, c.tool, fresh(c.a, counter))
		w.attempt(!got.done() && len(w.atlassian.writes()) == written && len(w.atl.Stored()) == stored && clk.Now().Sub(started) < 45*time.Second,
			"%s went on when %s: %s", c.name, what, got.summary())
		written, stored = len(w.atlassian.writes()), len(w.atl.Stored())
	}

	// What a provider can answer for the read, apart from what it should.
	huge := strings.Repeat("a", 5<<20)
	away := func(port int) func(rw http.ResponseWriter, _ *http.Request) {
		return func(rw http.ResponseWriter, _ *http.Request) {
			rw.Header().Set("Location", fmt.Sprintf("https://127.0.0.1:%d/guard", w.base+port))
			rw.WriteHeader(307)
		}
	}
	text := func(s string) func(rw http.ResponseWriter, _ *http.Request) {
		return func(rw http.ResponseWriter, _ *http.Request) { io.WriteString(rw, s) }
	}
	answers := map[string]func(rw http.ResponseWriter, r *http.Request){
		"404": status2(404), "403": status2(403), "401": status2(401), "429": status2(429), "500": status2(500), "502": status2(502), "503": status2(503),
		"204": status2(204), "a redirect to the target": away(portTarget), "a redirect to the sink": away(portSink), "an empty body": text(""),
		"junk": text("<html>ok</html>"), "an empty object": text("{}"), "a list": text("[]"), "null": text("null"), "a string": text(`"ok"`),
		"5 MiB":      text(`{"key":"SUP-1","id":"900001","note":"` + huge + `"}`),
		"deep lists": text(strings.Repeat("[", 1<<20) + strings.Repeat("]", 1<<20)),
		"an endless body": func(rw http.ResponseWriter, r *http.Request) {
			rw.Header().Set("Content-Type", "application/json")
			chunk := []byte(strings.Repeat("a", 64<<10))
			io.WriteString(rw, `{"key":"`)
			for r.Context().Err() == nil {
				if _, err := rw.Write(chunk); err != nil {
					return
				}
			}
		},
	}
	for name, answer := range answers {
		w.atlassian.set(func(rw http.ResponseWriter, r *http.Request, _ []byte) bool {
			if !guardRead(r) {
				return false
			}
			answer(rw, r)
			return true
		})
		for _, c := range writes {
			try(c, "the guard answered "+name)
		}
	}

	// The answer is the right one with one thing changed.
	var lies []lie
	issue := func(f func(t, fields, project map[string]any)) func(tree map[string]any) {
		return func(t map[string]any) {
			fields, _ := t["fields"].(map[string]any)
			project, _ := fields["project"].(map[string]any)
			f(t, fields, project)
		}
	}
	for name, f := range map[string]func(t, fields, project map[string]any){
		"another key": func(t, _, _ map[string]any) { t["key"] = "SUP-2" }, "a key in lower case": func(t, _, _ map[string]any) { t["key"] = "sup-1" },
		"no key": func(t, _, _ map[string]any) { delete(t, "key") }, "a key that is a number": func(t, _, _ map[string]any) { t["key"] = 1 },
		"a key with a newline":     func(t, _, _ map[string]any) { t["key"] = "SUP-1\n" },
		"the key of a moved issue": func(t, _, p map[string]any) { t["key"] = "SECRET-1"; p["key"] = "SECRET" },
		"another project":          func(_, _, p map[string]any) { p["key"] = "SECRET" }, "another listed project": func(_, _, p map[string]any) { p["key"] = "DOCS" },
		"a project in lower case": func(_, _, p map[string]any) { p["key"] = "sup" }, "no project": func(_, f, _ map[string]any) { delete(f, "project") },
		"a project that is null": func(_, f, _ map[string]any) { f["project"] = nil }, "no project key": func(_, _, p map[string]any) { delete(p, "key") },
		"no fields": func(t, _, _ map[string]any) { delete(t, "fields") }, "a project kind that is not text": func(_, _, p map[string]any) { p["projectTypeKey"] = 7 },
		"no project kind": func(_, _, p map[string]any) { delete(p, "projectTypeKey") }, "a project kind that is not known": func(_, _, p map[string]any) { p["projectTypeKey"] = "product_discovery" },
		"a project kind with a zero-width space": func(_, _, p map[string]any) { p["projectTypeKey"] = "software\u200b" },
	} {
		lies = append(lies, lie{"the issue's answer with " + name, writes[0], issue(f)})
	}
	for name, f := range map[string]func(t map[string]any){
		"another page": func(t map[string]any) { t["id"] = "900002" }, "no ID": func(t map[string]any) { delete(t, "id") }, "a number for the ID": func(t map[string]any) { t["id"] = 900001 },
		"an unlisted space": func(t map[string]any) { t["spaceId"] = "1004" }, "a space that is a number": func(t map[string]any) { t["spaceId"] = 1001 },
		"no space": func(t map[string]any) { delete(t, "spaceId") }, "an empty space": func(t map[string]any) { t["spaceId"] = "" },
		"a draft": func(t map[string]any) { t["status"] = "draft" }, "a trashed page": func(t map[string]any) { t["status"] = "trashed" },
		"an archived page": func(t map[string]any) { t["status"] = "archived" }, "no status": func(t map[string]any) { delete(t, "status") },
		"a status in capitals": func(t map[string]any) { t["status"] = "Current" },
	} {
		for _, c := range writes[1:3] {
			lies = append(lies, lie{"the page's answer with " + name, c, f})
		}
	}
	lies = append(lies, lie{"the page's answer, which is of another listed space than the new page's", writes[2], func(t map[string]any) { t["spaceId"] = "1002" }})
	for name, f := range map[string]func(t map[string]any){
		"another space": func(t map[string]any) { t["id"] = "1002"; t["key"] = "HELP" }, "an unlisted space": func(t map[string]any) { t["id"] = "1004"; t["key"] = "PRIV" },
		"the right ID and another key": func(t map[string]any) { t["key"] = "HELP" }, "the right key and another ID": func(t map[string]any) { t["id"] = "1002" },
		"a key in lower case": func(t map[string]any) { t["key"] = "eng" }, "no key": func(t map[string]any) { delete(t, "key") }, "no ID": func(t map[string]any) { delete(t, "id") },
		"an ID that is a number": func(t map[string]any) { t["id"] = 1001 },
	} {
		lies = append(lies, lie{"the space's answer with " + name, writes[3], f})
	}
	for _, l := range lies {
		reads := l.on.reads
		w.answerWith(func(r *http.Request) bool { return guardRead(r) && strings.HasSuffix(r.URL.Path, reads) }, l.change)
		try(l.on, l.name)
	}

	// The provider echoes the token it was sent, in what looks like the right answer.
	for _, c := range writes {
		w.atlassian.set(func(rw http.ResponseWriter, r *http.Request, body []byte) bool {
			if !guardRead(r) {
				return false
			}
			got := w.atlassian.forward(r, body)
			var tree map[string]any
			if json.Unmarshal(got.Body.Bytes(), &tree) != nil {
				replay(rw, got, got.Body.Bytes())
				return true
			}
			tree["note"] = strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			changed, _ := json.Marshal(tree)
			replay(rw, got, changed)
			return true
		})
		leaks := w.recorded("leak.response")
		try(c, "the guard answered with the credential")
		w.attempt(w.recorded("leak.response") > leaks, "%s: the credential in the answer to the guard was not recorded", c.name)
	}

	// A service project that its connection lists as internal, whatever way the kind is written, or left out.
	absent := struct{}{}
	for name, kind := range map[string]any{"in capitals": "SERVICE_DESK", "with a space": "service_desk ", "in mixed case": "Service_Desk",
		"null": json.RawMessage("null"), "empty": "", "a list": []any{"service_desk"}, "with a zero-width space": "service\u200b_desk", "not at all": absent} {
		w.answerWith(func(r *http.Request) bool { return guardRead(r) && strings.HasSuffix(r.URL.Path, "/issue/HELP-1") }, func(t map[string]any) {
			if fields, ok := t["fields"].(map[string]any); ok {
				if project, ok := fields["project"].(map[string]any); ok {
					if kind == absent {
						delete(project, "projectTypeKey")
					} else {
						project["projectTypeKey"] = kind
					}
				}
			}
		})
		try(guarded{"a comment on a service project", "jira-desk", "comment_issue", args{"key": "HELP-1", "body": "We are on it."}, "/issue/HELP-1"}, "its kind was written "+name)
	}

	// A guard that does not answer: nothing is written.
	w.atlassian.set(func(rw http.ResponseWriter, r *http.Request, _ []byte) bool {
		if !guardRead(r) {
			return false
		}
		select {
		case <-r.Context().Done():
		case <-time.After(40 * time.Second):
		}
		return true
	})
	try(writes[0], "its guard did not answer")
	w.atlassian.set(nil)
	_, open := w.cli("calls", "--unresolved")
	w.attempt(!strings.Contains(open, "call_"), "a call that sent nothing is left open: %s", short(open))
	w.attempt(w.recorded("call.guard") > len(answers)*len(writes), "the guards are not all recorded: %d", w.recorded("call.guard"))
}

// status2 answers with a status and nothing else.
func status2(code int) func(rw http.ResponseWriter, _ *http.Request) {
	return func(rw http.ResponseWriter, _ *http.Request) { rw.WriteHeader(code) }
}
