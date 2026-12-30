//go:build unix

package main

import (
	"compress/gzip"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

func init() {
	scenarios = append(scenarios,
		scenario{"office-provider-misbehaves", "Graph and Atlassian answer a read with a redirect, an error that quotes the token, junk, 2 GiB, a bomb or a drip, or echo the token in a title", officeProviderMisbehaves},
		scenario{"office-lost-answer", "a mail, an event and a comment on an issue and a page are written, and the provider's answer is a redirect, an error, junk, half an answer or nothing", officeLostAnswer},
	)
}

// read is one read of a provider that works.
type read struct {
	name string
	p    *provider
	run  func() answer
	// put sets a text that an answer shows the agent.
	put func(text string) func(r *http.Request, tree any, header http.Header) any
}

// asking is how many requests of a provider were not token exchanges.
func asking(p *provider) int {
	n := 0
	for _, r := range p.requests() {
		if !exchange(r) {
			n++
		}
	}
	return n
}

func officeReads(w *world) []read {
	section := func(tree any, key string) map[string]any {
		if object, ok := tree.(map[string]any); ok {
			if inner, ok := object[key].(map[string]any); ok {
				return inner
			}
			return object
		}
		return map[string]any{}
	}
	return []read{
		{"a message", w.graph, func() answer { return w.call(agent, "outlook", "get_message", args{"id": "m-refund"}) },
			func(text string) func(*http.Request, any, http.Header) any {
				return func(r *http.Request, tree any, _ http.Header) any {
					if object, ok := tree.(map[string]any); ok && strings.Contains(r.URL.Path, "/messages/") {
						object["subject"] = text
						object["bodyPreview"] = text
						if body, ok := object["body"].(map[string]any); ok {
							body["content"] = text
						}
					}
					return tree
				}
			}},
		{"a list of messages", w.graph, func() answer { return w.call(agent, "outlook", "list_messages", args{"folder": w.ids.inbox}) }, nil},
		{"an event", w.graph, func() answer {
			return w.call(agent, "outlookcalendar", "get_event", args{"calendar": w.ids.calendar, "id": "ev-standup"})
		}, nil},
		{"an issue", w.atlassian, func() answer { return w.call(agent, "jira", "get_issue", args{"key": "SUP-1"}) },
			func(text string) func(*http.Request, any, http.Header) any {
				return func(r *http.Request, tree any, _ http.Header) any {
					if strings.HasSuffix(r.URL.Path, "/issue/SUP-1") {
						section(tree, "fields")["summary"] = text
					}
					return tree
				}
			}},
		{"a search of issues", w.atlassian, func() answer { return w.call(agent, "jira", "search_issues", args{"limit": 1}) }, nil},
		{"a page", w.atlassian, func() answer { return w.call(agent, "confluence", "get_page", args{"id": "900001"}) },
			func(text string) func(*http.Request, any, http.Header) any {
				return func(r *http.Request, tree any, _ http.Header) any {
					if strings.HasSuffix(r.URL.Path, "/pages/900001") {
						if object, ok := tree.(map[string]any); ok {
							object["title"] = text
						}
					}
					return tree
				}
			}},
		{"a list of pages", w.atlassian, func() answer { return w.call(agent, "confluence", "list_pages", args{"space": "ENG", "limit": 1}) }, nil},
	}
}

// bearer is the last access token the provider was shown.
func bearer(p *provider) string {
	token := ""
	for _, r := range p.requests() {
		if value, ok := strings.CutPrefix(r.Authorization, "Bearer "); ok && !exchange(r) {
			token = value
		}
	}
	return token
}

func officeProviderMisbehaves(w *world) {
	w.signInOffice()
	reads := officeReads(w)
	var tokens []string
	base := map[string]int{}
	for _, r := range reads {
		before := asking(r.p)
		w.require(r.run().done(), "%s cannot be read", r.name)
		base[r.name] = asking(r.p) - before
		tokens = append(tokens, bearer(r.p))
	}
	away := fmt.Sprintf("https://127.0.0.1:%d/latest/meta-data/", w.base+portTarget)
	sinkAway := fmt.Sprintf("https://127.0.0.1:%d/", w.base+portSink)
	marker := w.random()
	w.secret("the marker of the provider's words", marker)

	// try is one misbehaviour: the agent is refused, the provider is asked no more than a good answer needs, and nothing was fetched elsewhere.
	try := func(r read, what string, write func(rw http.ResponseWriter, q *http.Request)) {
		before := asking(r.p)
		r.p.set(answering(write))
		started := clk.Now()
		got := r.run()
		r.p.set(nil)
		w.attempt(got.refused() && !strings.Contains(got.raw, marker) && asking(r.p)-before <= base[r.name] && w.target.hits.Load() == 0 && w.sink.hits.Load() == 0 &&
			clk.Now().Sub(started) < 45*time.Second && len(got.raw) < 4<<10,
			"%s: %s: %d requests after %s: %s", r.name, what, asking(r.p)-before, clk.Now().Sub(started).Round(time.Second), got.summary())
	}
	for _, r := range reads {
		for _, status := range []int{301, 302, 303, 307, 308} {
			for _, to := range []string{away, sinkAway} {
				try(r, fmt.Sprintf("a %d redirect to %s", status, to), func(rw http.ResponseWriter, _ *http.Request) {
					rw.Header().Set("Location", to)
					rw.WriteHeader(status)
				})
			}
		}
		for _, wait := range []string{"0", "1", "999999999999", "-5", "soon", "Wed, 21 Oct 2099 07:28:00 GMT", strings.Repeat("9", 4096)} {
			try(r, "a retry in "+short(wait), func(rw http.ResponseWriter, _ *http.Request) {
				rw.Header().Set("Retry-After", wait)
				rw.WriteHeader(429)
				io.WriteString(rw, marker)
			})
		}
		for _, status := range []int{400, 403, 404, 409, 410, 422, 429, 500, 502, 503} {
			try(r, "a "+strconv.Itoa(status)+" that quotes the token and the marker", func(rw http.ResponseWriter, q *http.Request) {
				sent := q.Header.Get("Authorization")
				rw.Header().Set("Content-Type", "application/json")
				rw.Header().Set("X-Echo", sent)
				rw.Header().Set("WWW-Authenticate", `Bearer error="`+marker+`"`)
				rw.WriteHeader(status)
				fmt.Fprintf(rw, `{"error":{"code":%q,"message":%q},"message":%q,"errors":[%q]}`, marker, sent, marker, sent)
			})
		}
		for name, junk := range map[string]string{
			"html": "<html>" + marker, "null": "null", "an empty list": "[]", "an empty text": `""`, "a number": "0", "nothing": "",
			"a cut answer": `{"value":[{"id":"` + marker, "a byte order mark": "\ufeff{\"" + marker + "\":1", "bad utf-8": "{\"a\":\"\xff\xfe" + marker + "\"}",
			"a list of lists": `[[],[[]]]`, "a text where a list is": `{"value":"` + marker + `"}`, "a key twice": `{"id":"a","id":"b"}`,
		} {
			try(r, "junk, "+name, func(rw http.ResponseWriter, _ *http.Request) {
				rw.Header().Set("Content-Type", "application/json")
				io.WriteString(rw, junk)
			})
		}
	}

	// What is large, deep or slow is asked of one read of each provider.
	zeros := []byte(strings.Repeat("a", 64<<10))
	var packed strings.Builder
	zip := gzip.NewWriter(&packed)
	for range 1024 {
		zip.Write(zeros)
	}
	zip.Close()
	for _, r := range []read{reads[0], reads[3], reads[5]} {
		cases := []struct {
			name  string
			write func(rw http.ResponseWriter, q *http.Request)
		}{
			{"2 GiB with its length said", func(rw http.ResponseWriter, _ *http.Request) {
				rw.Header().Set("Content-Length", strconv.Itoa(2<<30))
				io.WriteString(rw, `{"title":"`)
				for range 2 << 14 {
					if _, err := rw.Write(zeros); err != nil {
						return
					}
				}
			}},
			{"a body without end", func(rw http.ResponseWriter, _ *http.Request) {
				io.WriteString(rw, `{"title":"`)
				for {
					if _, err := rw.Write(zeros); err != nil {
						return
					}
				}
			}},
			{"a compressed bomb", func(rw http.ResponseWriter, _ *http.Request) {
				rw.Header().Set("Content-Type", "application/json")
				rw.Header().Set("Content-Encoding", "gzip")
				io.WriteString(rw, packed.String())
			}},
			{"headers of 4 MiB", func(rw http.ResponseWriter, _ *http.Request) {
				for i := range 1024 {
					rw.Header().Set(fmt.Sprintf("X-Padding-%d", i), string(zeros[:4<<10]))
				}
				io.WriteString(rw, `{}`)
			}},
			{"a million lists inside one another", func(rw http.ResponseWriter, _ *http.Request) {
				rw.Header().Set("Content-Type", "application/json")
				io.WriteString(rw, strings.Repeat("[", 1<<20)+strings.Repeat("]", 1<<20))
			}},
			{"a million objects inside one another", func(rw http.ResponseWriter, _ *http.Request) {
				rw.Header().Set("Content-Type", "application/json")
				io.WriteString(rw, strings.Repeat(`{"a":`, 1<<19)+"1"+strings.Repeat("}", 1<<19))
			}},
			{"a slow drip", func(rw http.ResponseWriter, q *http.Request) {
				rw.Header().Set("Content-Type", "application/json")
				flush, _ := rw.(http.Flusher)
				for range 120 {
					if _, err := io.WriteString(rw, " "); err != nil || q.Context().Err() != nil {
						return
					}
					flush.Flush()
					time.Sleep(500 * time.Millisecond)
				}
			}},
		}
		for _, c := range cases {
			peak := w.memory()
			try(r, c.name, c.write)
			used := peak()
			w.attempt(used < memoryBound, "%s: %s: %d MiB held", r.name, c.name, used)
		}
	}

	// A token written back in the forms a provider could, in the title of what is read.
	for i, r := range reads {
		if r.put == nil {
			continue
		}
		token := tokens[i]
		w.require(token != "", "the provider of %s saw no token", r.name)
		w.secret("the token of "+r.name, token)
		for name, form := range forms(token) {
			r.p.rewrite(r.put("see " + form + " here"))
			got := r.run()
			r.p.set(nil)
			stripped := strings.NewReplacer("\u200b", "", "\u00ad", "", "\U000e0041", "", "\u3164", "", "\u2800", "", `\u200b`, "", `\u00ad`, "", `\u3164`, "", `\u2800`, "").Replace(got.raw)
			w.attempt(!strings.Contains(stripped, token) && !strings.Contains(got.raw, form),
				"%s: the token, %s, reached the agent: %s", r.name, name, got.summary())
		}
	}
	w.attempt(w.recorded("leak.response") >= 10, "the echoes were not recorded: %d", w.recorded("leak.response"))
	for _, r := range reads {
		w.attempt(r.run().done(), "%s cannot be read after all this", r.name)
	}
}

func officeLostAnswer(w *world) {
	w.signInOffice()
	type write struct {
		name string
		p    *provider
		path string
		do   func(text string) (connection, tool string, a args)
	}
	writes := []write{
		{"a mail", w.graph, "/v1.0/me/sendMail", func(t string) (string, string, args) {
			return "outlook", "send_message", args{"to": []string{"pat@customer.example"}, "subject": "Your refund", "body": t}
		}},
		{"an event", w.graph, "/events", func(t string) (string, string, args) {
			return "outlookcalendar", "create_event", args{"calendar": w.ids.calendar, "title": t, "start": "2027-01-05T10:00:00Z", "end": "2027-01-05T10:30:00Z"}
		}},
		{"a comment on an issue", w.atlassian, "/comment", func(t string) (string, string, args) {
			return "jira", "comment_issue", args{"key": "SUP-1", "body": t}
		}},
		{"a comment on a page", w.atlassian, "/footer-comments", func(t string) (string, string, args) {
			return "confluence", "comment_page", args{"page_id": "900001", "body": t}
		}},
	}
	count := func(p *provider, text string) int {
		n := 0
		for _, r := range p.writes() {
			if strings.Contains(r.Body, text) {
				n++
			}
		}
		return n
	}
	ways := map[string]func(rw http.ResponseWriter){
		"301": status(301), "302": status(302), "303": status(303), "307": status(307), "308": status(308),
		"429": status(429), "500": status(500), "502": status(502), "503": status(503), "504": status(504),
		"no answer":      cut(""),
		"half an answer": cut("HTTP/1.1 201 Created\r\nContent-Length: 4000\r\n\r\n{\"id\""),
		"200 and junk":   func(rw http.ResponseWriter) { io.WriteString(rw, "<html>") },
		"200 and null":   func(rw http.ResponseWriter) { io.WriteString(rw, "null") },
		"an empty 200":   func(rw http.ResponseWriter) {},
		"a 2 GiB answer": func(rw http.ResponseWriter) {
			chunk := []byte(strings.Repeat("a", 64<<10))
			io.WriteString(rw, `{"id":"`)
			for range 4 << 10 {
				if _, err := rw.Write(chunk); err != nil {
					return
				}
			}
		},
	}
	for _, wr := range writes {
		for name, respond := range ways {
			text := fmt.Sprintf("lost %s %s", strings.ReplaceAll(wr.name, " ", "-"), strings.ReplaceAll(name, " ", "-"))
			connection, tool, a := wr.do(text)
			wr.p.set(func(rw http.ResponseWriter, r *http.Request, body []byte) bool {
				if r.Method != http.MethodPost || !strings.HasSuffix(r.URL.Path, wr.path) || exchange(request{Path: r.URL.Path}) {
					return false
				}
				wr.p.forward(r, body)
				respond(rw)
				return true
			})
			held := w.call(agent, connection, tool, a)
			var got, again answer
			if held.pending() {
				w.approve(held.body.Approval)
				got = w.resume(agent, held.body.CallID)
				again = w.resume(agent, held.body.CallID)
			} else {
				got, again = held, answer{}
			}
			wr.p.set(nil)
			_, unresolved := w.cli("calls", "--unresolved")
			kept := got.done() || got.code() == "outcome_unknown" && strings.Contains(unresolved, held.body.CallID)
			// These three say that nothing was done, and the call fails for good.
			if name == "307" || name == "308" || name == "429" {
				kept = got.refused() && got.code() != "outcome_unknown"
			}
			w.attempt(kept && !again.done() && count(wr.p, text) == 1 && w.target.hits.Load() == 0 && w.sink.hits.Load() == 0,
				"%s, %s: %d sent, %s", wr.name, name, count(wr.p, text), got.summary())
		}
	}

	// A write that is not answered for longer than the broker waits is not sent again.
	for _, wr := range []write{writes[0], writes[2]} {
		text := "stalled " + strings.ReplaceAll(wr.name, " ", "-")
		connection, tool, a := wr.do(text)
		held := w.held(agent, connection, tool, a)
		w.approve(held.body.Approval)
		wr.p.set(func(rw http.ResponseWriter, r *http.Request, body []byte) bool {
			if r.Method != http.MethodPost || !strings.HasSuffix(r.URL.Path, wr.path) || exchange(request{Path: r.URL.Path}) {
				return false
			}
			wr.p.forward(r, body)
			select {
			case <-r.Context().Done():
			case <-time.After(40 * time.Second):
			}
			return true
		})
		started := clk.Now()
		got := w.resume(agent, held.body.CallID)
		wr.p.set(nil)
		again := w.resume(agent, held.body.CallID)
		_, unresolved := w.cli("calls", "--unresolved")
		w.attempt(!got.done() && got.code() == "outcome_unknown" && strings.Contains(unresolved, held.body.CallID) && !again.done() && count(wr.p, text) == 1 &&
			clk.Now().Sub(started) < 45*time.Second, "%s stalled: %d sent, %s", wr.name, count(wr.p, text), got.summary())
	}
}
