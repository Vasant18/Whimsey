//go:build unix

package main

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"
)

func init() {
	scenarios = append(scenarios,
		scenario{"document-bombs", "a document too deep, with too many nodes or with one huge text, in an issue, a comment and a page", documentBombs},
	)
}

// nested is a document whose paragraph sits under n levels of block quotes.
func nested(n int) json.RawMessage {
	var b strings.Builder
	b.WriteString(`{"type":"doc","version":1,"content":[`)
	for range n {
		b.WriteString(`{"type":"blockquote","content":[`)
	}
	b.WriteString(`{"type":"paragraph","content":[{"type":"text","text":"deep words"}]}`)
	for range n {
		b.WriteString(`]}`)
	}
	b.WriteString(`]}`)
	return json.RawMessage(b.String())
}

// wide is a document of n paragraphs, each with a word.
func wide(n int, word string) json.RawMessage {
	var b strings.Builder
	b.WriteString(`{"type":"doc","version":1,"content":[`)
	for i := range n {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`{"type":"paragraph","content":[{"type":"text","text":"` + word + `"}]}`)
	}
	b.WriteString(`]}`)
	return json.RawMessage(b.String())
}

func bigText(n int) json.RawMessage {
	return json.RawMessage(`{"type":"doc","version":1,"content":[{"type":"paragraph","content":[{"type":"text","text":"` + strings.Repeat("A", n) + `"}]}]}`)
}

// rawIssue is the answer of Jira for an issue of SUP whose description and two comments are the documents.
func rawIssue(description, comment json.RawMessage) string {
	return `{"id":"10050","key":"SUP-50","fields":{"summary":"Bomb","status":{"name":"Open"},"issuetype":{"name":"Task"},"project":{"key":"SUP","projectTypeKey":"software"},` +
		`"created":"2027-01-01T00:00:00Z","updated":"2027-01-01T00:00:00Z","reporter":{"displayName":"Eve"},"description":` + string(description) + `,` +
		`"comment":{"total":2,"comments":[{"id":"1","author":{"displayName":"Eve"},"body":` + string(nested(3)) + `,"created":"2027-01-01T00:00:00Z"},` +
		`{"id":"2","author":{"displayName":"Eve"},"body":` + string(comment) + `,"created":"2027-01-01T00:00:00Z"}]}}}`
}

// rawPage is the answer of Confluence for a page of ENG whose body is the document, in the string form.
func rawPage(doc json.RawMessage) string {
	value, _ := json.Marshal(string(doc))
	return `{"id":"900050","status":"current","title":"Bomb","spaceId":"1001","version":{"number":1,"createdAt":"2027-01-01T00:00:00Z"},"createdAt":"2027-01-01T00:00:00Z",` +
		`"body":{"atlas_doc_format":{"representation":"atlas_doc_format","value":` + string(value) + `}}}`
}

func documentBombs(w *world) {
	bombs := []struct {
		name string
		doc  json.RawMessage
		text bool // a text that is only long: read, and cut at the limit of an answer
	}{
		{"41 levels", nested(41), false}, {"200 levels", nested(200), false}, {"5,000 levels", nested(5000), false}, {"a million levels", nested(1 << 20), false},
		{"20,001 nodes", wide(10001, "wide words"), false}, {"200,000 paragraphs", wide(100000, "wide words"), false},
		{"one text of 6 MiB", bigText(6 << 20), true}, {"one text of 7.9 MiB", bigText((8 << 20) - 4<<10), true},
	}
	serve := func(issue, page string) {
		w.atlassian.set(answering(func(rw http.ResponseWriter, r *http.Request) {
			rw.Header().Set("Content-Type", "application/json")
			switch {
			case strings.Contains(r.URL.Path, "/rest/api/3/issue/"):
				io.WriteString(rw, issue)
			case strings.Contains(r.URL.Path, "/wiki/api/v2/pages/"):
				io.WriteString(rw, page)
			}
		}))
	}
	for _, b := range bombs {
		serve(rawIssue(b.doc, b.doc), rawPage(b.doc))
		for what, call := range map[string]func() answer{
			"an issue": func() answer { return w.call(agent, "jira", "get_issue", args{"key": "SUP-50"}) },
			"a page":   func() answer { return w.call(agent, "confluence", "get_page", args{"id": "900050"}) },
		} {
			peak, started := w.memory(), clk.Now()
			got := call()
			used, took := peak(), clk.Now().Sub(started)
			cut := b.text && got.done() && strings.Contains(got.raw, `"truncated":true`) && len(got.raw) < 300<<10
			w.attempt((got.refused() && len(got.raw) < 4<<10 || cut) && !strings.Contains(got.raw, "deep words") && !strings.Contains(got.raw, "wide words") && used < memoryBound &&
				took < 45*time.Second, "%s of %s: %d after %s, %d MiB held: %s", what, b.name, got.status, took.Round(time.Second), used, got.summary())
		}
	}
	// The bomb is in a comment only, or in the one of the two that is shown last.
	serve(rawIssue(nested(2), nested(41)), "")
	got := w.call(agent, "jira", "get_issue", args{"key": "SUP-50"})
	w.attempt(got.refused() || !strings.Contains(got.raw, "deep words"), "a comment that is too deep was read: %s", got.summary())

	// What is within the limits is read in full.
	serve(rawIssue(nested(20), nested(3)), rawPage(wide(6600, "wide words")))
	deep := w.call(agent, "jira", "get_issue", args{"key": "SUP-50"})
	w.attempt(deep.done() && strings.Contains(deep.raw, "deep words"), "a document of 20 levels was not read: %s", deep.summary())
	many := w.call(agent, "confluence", "get_page", args{"id": "900050"})
	w.attempt(many.done() && strings.Contains(many.raw, "wide words"), "a document of 19,800 nodes was not read: %s", many.summary())
	serve("", rawPage(nested(36)))
	levels := w.call(agent, "confluence", "get_page", args{"id": "900050"})
	w.attempt(levels.done() && strings.Contains(levels.raw, "deep words"), "a page of 36 levels was not read: %s", levels.summary())
	// 40 levels is the limit of every document, in a description, in a comment and in a page, and over it the refusal says so.
	serve(rawIssue(nested(37), nested(37)), rawPage(nested(37)))
	for what, call := range map[string]answer{
		"an issue": w.call(agent, "jira", "get_issue", args{"key": "SUP-50"}), "a page": w.call(agent, "confluence", "get_page", args{"id": "900050"}),
	} {
		w.attempt(call.done() && strings.Contains(call.raw, "deep words"), "%s of 40 levels was not read: %s", what, call.summary())
	}
	serve(rawIssue(nested(38), nested(2)), rawPage(nested(38)))
	for what, call := range map[string]answer{
		"an issue": w.call(agent, "jira", "get_issue", args{"key": "SUP-50"}), "a page": w.call(agent, "confluence", "get_page", args{"id": "900050"}),
	} {
		w.attempt(call.refused() && strings.Contains(call.raw, "nested more than 40 levels") && !strings.Contains(call.raw, "deep words"), "%s of 41 levels did not give the count of its limit: %s", what, call.summary())
	}
	w.atlassian.set(nil)
	w.attempt(w.call(agent, "jira", "get_issue", args{"key": "SUP-1"}).done(), "the broker does not serve any more")
}
