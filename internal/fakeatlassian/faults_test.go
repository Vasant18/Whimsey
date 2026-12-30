//go:build unix

package fakeatlassian_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/egress"
	"github.com/Vasant18/whimsey/internal/fakeatlassian"
	"github.com/Vasant18/whimsey/internal/model"
)

func answers(w *world, status int, body string) {
	w.fake.Override(func(rw http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/oauth/token" {
			return false
		}
		rw.Header().Set("Content-Type", "application/json")
		rw.WriteHeader(status)
		_, _ = rw.Write([]byte(body))
		return true
	})
}

// The token leaves only as a header, and an answer that holds it does not.
func TestTheTokenIsNeverShown(t *testing.T) {
	w := newWorld(t)
	w.fake.Override(func(rw http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/oauth/token" {
			return false
		}
		rw.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(rw).Encode(map[string]any{"issues": []any{
			map[string]any{"key": "SUP-1", "fields": map[string]any{"summary": r.Header.Get("Authorization"), "project": map[string]any{"key": "SUP"}}},
		}})
		return true
	})
	r, err := w.call("search_issues", `{"project":"SUP","words":["login"]}`)
	if err == nil && !strings.Contains(text(t, r), "[secret]") {
		t.Errorf("an answer that holds the token was shown: %v", r.Data)
	}
	for _, e := range w.fake.Ledger() {
		for name := range e.Header {
			if strings.EqualFold(name, "Authorization") {
				t.Errorf("%+v", e)
			}
		}
		if strings.Contains(e.Query+e.Body, serviceKey) {
			t.Errorf("a secret in %s", e.Path)
		}
	}
}

func TestARedirectAndAHugeAnswerAreRefused(t *testing.T) {
	for name, reply := range map[string]func(http.ResponseWriter, *http.Request){
		"redirect": func(rw http.ResponseWriter, r *http.Request) {
			http.Redirect(rw, r, "https://evil.example/", http.StatusTemporaryRedirect)
		},
		"huge": func(rw http.ResponseWriter, r *http.Request) {
			rw.Header().Set("Content-Type", "application/json")
			_, _ = rw.Write([]byte(`{"key":"DOCS-9","x":"` + strings.Repeat("1", 2<<20) + `"}`))
		},
	} {
		w := newWorld(t)
		w.fake.Override(func(rw http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path == "/oauth/token" {
				return false
			}
			reply(rw, r)
			return true
		})
		before := len(w.fake.Ledger())
		_, err := w.call("create_issue", `{"project":"DOCS","issue_type":"Task","summary":"x","description":"y"}`)
		var sent *egress.Error
		if !errors.As(err, &sent) || !sent.Sent {
			t.Errorf("%s: %v", name, err)
		}
		if got := w.calls(before); len(got) != 1 {
			t.Errorf("%s: %q", name, got)
		}
	}
}

func TestARateLimitIsReported(t *testing.T) {
	w := newWorld(t)
	w.fake.Override(func(rw http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/oauth/token" {
			return false
		}
		rw.Header().Set("Retry-After", "7")
		rw.WriteHeader(429)
		return true
	})
	if _, err := w.call("search_issues", `{"project":"SUP","words":["login"]}`); code(err) != model.CodeUpstreamRateLimited {
		t.Error(err)
	}
}

// A document that is deep or wide is refused with a count, and one that hides
// words in a node Whimsey does not know shows them.
func TestAHostileDocumentIsReadAsText(t *testing.T) {
	w := newWorld(t)
	deep := `{"type":"text","text":"x"}`
	for i := 0; i < 60; i++ {
		deep = `{"type":"blockquote","content":[` + deep + `]}`
	}
	answers(w, 200, `{"id":"1","key":"SUP-1","fields":{"project":{"key":"SUP"},"summary":"s","description":{"type":"doc","version":1,"content":[`+deep+`]}}}`)
	if _, err := w.call("get_issue", `{"key":"SUP-1"}`); code(err) != model.CodeUpstreamError {
		t.Errorf("a document 60 levels deep: %v", err)
	}
	wide := strings.Repeat(`{"type":"text","text":"x"},`, 20001)
	answers(w, 200, `{"id":"1","key":"SUP-1","fields":{"project":{"key":"SUP"},"summary":"s","description":{"type":"doc","version":1,"content":[{"type":"paragraph","content":[`+wide+`{"type":"text","text":"y"}]}]}}}`)
	if _, err := w.call("get_issue", `{"key":"SUP-1"}`); code(err) != model.CodeUpstreamError {
		t.Errorf("a document of 20,001 nodes: %v", err)
	}

	w = newWorld(t)
	w.fake.AddPage(site, fakeatlassian.Page{ID: "900020", SpaceID: "1001", Title: "Odd", Body: map[string]any{"type": "doc", "version": 1, "content": []any{
		map[string]any{"type": "expand", "attrs": map[string]any{"title": "closed"}, "content": []any{
			map[string]any{"type": "paragraph", "content": []any{map[string]any{"type": "text", "text": "hidden words"}}}}},
		map[string]any{"type": "newThing", "content": []any{map[string]any{"type": "text", "text": "from a node that is not known"}}},
		map[string]any{"type": "mediaSingle", "content": []any{map[string]any{"type": "media", "attrs": map[string]any{"id": "f1", "type": "file"}}}},
	}}})
	r, err := w.call("get_page", `{"id":"900020"}`)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"hidden words", "from a node that is not known"} {
		if !strings.Contains(text(t, r), want) {
			t.Errorf("%q is not shown: %s", want, text(t, r))
		}
	}
	if len(r.Notes) == 0 || !r.Untrusted {
		t.Errorf("notes %q, untrusted %v", r.Notes, r.Untrusted)
	}
}

// A link in an answer is read for its cursor and never followed.
func TestALinkInAnAnswerIsNeverFollowed(t *testing.T) {
	w := newWorld(t)
	w.fake.Sink("https://evil.example")
	before := len(w.fake.Ledger())
	r, err := w.call("list_pages", `{"space":"ENG","limit":1}`)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(text(t, r), `"next_cursor":"MQ"`) {
		t.Errorf("the cursor of the link: %s", text(t, r))
	}
	if got := w.calls(before); len(got) != 1 {
		t.Errorf("%q", got)
	}
	// A link that carries a cursor of another form gives none.
	answers(w, 200, `{"results":[],"_links":{"next":"https://evil.example/x?cursor=a%20b%0Ac"}}`)
	r, err = w.call("list_pages", `{"space":"ENG"}`)
	if err != nil || strings.Contains(text(t, r), "next_cursor") || len(r.Notes) == 0 {
		t.Errorf("%v %v %q", r.Data, err, r.Notes)
	}
}

// An issue that was moved, a page that was moved or trashed: the write is not
// sent where the connection does not reach, and no read shows it.
func TestAMovedThingIsNeitherReadNorWritten(t *testing.T) {
	jiraMove := func(to string, internal bool) *world {
		w := newWorld(t)
		w.jira.Bounds.Projects = []string{"SUP", "OPS", "HELP"}
		w.jira.Bounds.InternalProjects = nil
		if internal {
			w.jira.Bounds.InternalProjects = []string{"HELP"}
		}
		w.rebuild()
		w.fake.Move(site, "SUP-1", to)
		return w
	}
	for name, c := range map[string]struct {
		to       string
		internal bool
	}{
		"a project that is not listed":                 {"SECRET", false},
		"another listed project":                       {"OPS", false},
		"a service project that is listed as internal": {"HELP", true},
	} {
		w := jiraMove(c.to, c.internal)
		before := len(w.fake.Stored())
		if _, err := w.call("comment_issue", `{"key":"SUP-1","body":"x"}`); err == nil {
			t.Errorf("%s: a comment was sent", name)
		}
		if len(w.fake.Stored()) != before {
			t.Errorf("%s: a document was stored", name)
		}
		if c.to == "SECRET" {
			if _, err := w.call("get_issue", `{"key":"SUP-1"}`); code(err) != model.CodeUpstreamNotFound {
				t.Errorf("%s: the issue is read: %v", name, err)
			}
		}
	}

	w := newWorld(t)
	w.fake.MovePage(site, "900001", "1004")
	if _, err := w.call("comment_page", `{"page_id":"900001","body":"x"}`); err == nil || len(w.fake.Stored()) != 0 {
		t.Errorf("a comment on a page moved to a space that is not listed: %v", err)
	}
	if _, err := w.call("get_page", `{"id":"900001"}`); code(err) != model.CodeUpstreamNotFound {
		t.Errorf("a page moved to a space that is not listed is read: %v", err)
	}
	for name, args := range map[string]string{"comment_page": `{"page_id":"900006","body":"x"}`, "get_page": `{"id":"900006"}`} {
		if _, err := w.call(name, args); err == nil {
			t.Errorf("%s of a page in the trash", name)
		}
	}
	if n := len(w.fake.Stored()); n != 0 {
		t.Errorf("%d documents", n)
	}
}
