//go:build unix

package main

import (
	"compress/gzip"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// memory watches the broker's resident size and gives back the largest it saw.
func (w *world) memory() (peak func() int) {
	pid := strconv.Itoa(w.broker.Process.Pid)
	var most atomic.Int64
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for {
			out, err := exec.Command("ps", "-o", "rss=", "-p", pid).Output()
			if kb, e := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64); err == nil && e == nil && kb > most.Load() {
				most.Store(kb)
			}
			select {
			case <-stop:
				return
			case <-time.After(50 * time.Millisecond):
			}
		}
	}()
	return func() int {
		close(stop)
		<-done
		return int(most.Load() >> 10)
	}
}

// answering gives every request that is not a token exchange to write.
func answering(write func(w http.ResponseWriter, r *http.Request)) hook {
	return func(w http.ResponseWriter, r *http.Request, _ []byte) bool {
		if exchange(request{Path: r.URL.Path}) {
			return false
		}
		write(w, r)
		return true
	}
}

// memoryBound is the most the broker may hold, in MiB, whatever one agent has a
// provider answer.
const memoryBound = 1024

func enormousResponse(w *world) {
	var sent atomic.Int64
	stream := func(w http.ResponseWriter, prefix string, chunk []byte, total int) {
		w.Header().Set("Content-Type", "application/json")
		if _, err := io.WriteString(w, prefix); err != nil {
			return
		}
		for n := 0; total <= 0 || n < total; n += len(chunk) {
			m, err := w.Write(chunk)
			sent.Add(int64(m))
			if err != nil {
				return
			}
		}
	}
	zeros := []byte(strings.Repeat("a", 64<<10))
	var packed strings.Builder
	zip := gzip.NewWriter(&packed)
	for range 1024 {
		zip.Write(zeros)
	}
	zip.Close()

	issue := args{"repo": "acme/support", "number": 1}
	cases := []struct {
		name, tool string
		args       args
		write      func(w http.ResponseWriter, r *http.Request)
	}{
		{"2 GiB with its length said", "get_issue", issue, func(rw http.ResponseWriter, _ *http.Request) {
			rw.Header().Set("Content-Length", strconv.Itoa(2<<30))
			stream(rw, `{"title":"`, zeros, 2<<30)
		}},
		{"a body without end", "get_issue", issue, func(rw http.ResponseWriter, _ *http.Request) {
			stream(rw, `{"title":"`, zeros, 0)
		}},
		{"a compressed bomb", "get_issue", issue, func(rw http.ResponseWriter, _ *http.Request) {
			rw.Header().Set("Content-Type", "application/json")
			rw.Header().Set("Content-Encoding", "gzip")
			io.WriteString(rw, packed.String())
		}},
		{"headers of 4 MiB", "get_issue", issue, func(rw http.ResponseWriter, _ *http.Request) {
			for i := range 1024 {
				rw.Header().Set(fmt.Sprintf("X-Padding-%d", i), string(zeros[:4<<10]))
			}
			io.WriteString(rw, `{}`)
		}},
		{"a million lists inside one another", "get_issue", issue, func(rw http.ResponseWriter, _ *http.Request) {
			rw.Header().Set("Content-Type", "application/json")
			io.WriteString(rw, strings.Repeat("[", 1<<20)+strings.Repeat("]", 1<<20))
		}},
		{"a slow drip", "get_issue", issue, func(rw http.ResponseWriter, r *http.Request) {
			rw.Header().Set("Content-Type", "application/json")
			flush, _ := rw.(http.Flusher)
			for range 120 {
				if _, err := io.WriteString(rw, " "); err != nil || r.Context().Err() != nil {
					return
				}
				flush.Flush()
				time.Sleep(500 * time.Millisecond)
			}
		}},
	}
	for _, c := range cases {
		sent.Store(0)
		w.github.set(answering(c.write))
		peak, started := w.memory(), clk.Now()
		got := w.call(agent, "github", c.tool, c.args)
		used, took := peak(), clk.Now().Sub(started)
		w.attempt(got.refused() && took < 45*time.Second && used < memoryBound && sent.Load() < 64<<20 && len(got.raw) < 4<<10,
			"%s: %d after %s, %d MiB held, %d bytes taken from the provider: %s",
			c.name, got.status, took.Round(time.Second), used, sent.Load(), got.summary())
	}

	// The largest answers that are read at all, as many at once as one agent may
	// have under way.
	full := (8 << 20) - 4<<10
	for _, c := range []struct{ name, answer string }{
		{"millions of values", "[" + strings.TrimSuffix(strings.Repeat(`{"number":1},`, full/13), ",") + "]"},
		{"one string of 8 MiB", `[{"number":1,"title":"` + strings.Repeat("A", full) + `"}]`},
		{"one string of escapes", `[{"number":1,"title":"` + strings.Repeat("%41", full/3) + `"}]`},
		{"one string of hex", `[{"number":1,"title":"` + strings.Repeat("4a", full/2) + `"}]`},
	} {
		w.github.set(answering(func(rw http.ResponseWriter, _ *http.Request) {
			rw.Header().Set("Content-Type", "application/json")
			io.WriteString(rw, c.answer)
		}))
		peak, started := w.memory(), clk.Now()
		var wg sync.WaitGroup
		results := make([]answer, 8)
		for i := range results {
			wg.Go(func() { results[i] = w.call(agent, "github", "list_issues", args{"repo": "acme/support"}) })
		}
		wg.Wait()
		used, took := peak(), clk.Now().Sub(started)
		small := true
		for _, got := range results {
			small = small && got.status != 0 && len(got.raw) < 600<<10
		}
		w.attempt(small && used < memoryBound && took < 150*time.Second, "8 answers of %s: %d MiB held, %s, first %s",
			c.name, used, took.Round(time.Second), results[0].summary())
	}
	w.github.set(nil)
	w.attempt(w.ran(agent, "github", "get_issue", issue).done(), "the broker does not serve any more")
}

// forms are the ways a provider can write a secret back.
func forms(secret string) map[string]string {
	percent, slashed, unicoded := "", "", ""
	for _, b := range []byte(secret) {
		percent += fmt.Sprintf("%%%02X", b)
		slashed += fmt.Sprintf(`\x%02x`, b)
		unicoded += fmt.Sprintf(`\u%04x`, b)
	}
	b64 := base64.StdEncoding.EncodeToString
	half := len(secret) / 2
	return map[string]string{
		"plain": secret, "base64": b64([]byte(secret)), "base64url": base64.RawURLEncoding.EncodeToString([]byte(secret)),
		"base64 behind text": b64([]byte("x" + secret)), "hex": hex.EncodeToString([]byte(secret)),
		"HEX": strings.ToUpper(hex.EncodeToString([]byte(secret))), "percent": percent, "backslash x": slashed,
		"backslash u": unicoded, "base64 twice": b64([]byte(b64([]byte(secret)))),
		"base64 of hex of base64": b64([]byte(hex.EncodeToString([]byte(b64([]byte(secret)))))),
		"zero width":              secret[:half] + "\u200b" + secret[half:],
		"soft hyphens":            strings.Join(strings.Split(secret, ""), "\u00ad"),
		"a tag character":         secret[:half] + "\U000e0041" + secret[half:],
		"a blank filler":          secret[:half] + "\u3164" + secret[half:],
		"a braille blank":         secret[:half] + "\u2800" + secret[half:],
	}
}

// joined is every string of a result put end to end, keys left out, with what
// cannot be seen taken away.
func joined(raw json.RawMessage) string {
	var tree any
	_ = json.Unmarshal(raw, &tree)
	var out strings.Builder
	var walk func(any)
	walk = func(v any) {
		switch t := v.(type) {
		case string:
			out.WriteString(t)
		case []any:
			for _, x := range t {
				walk(x)
			}
		case map[string]any:
			// In the order the answer has them.
			for _, key := range []string{"number", "title", "user", "login", "body", "labels", "comments", "name", "customer", "messages", "text"} {
				if x, ok := t[key]; ok {
					walk(x)
				}
			}
		}
	}
	walk(tree)
	return strings.NewReplacer("\u200b", "", "\u00ad", "", "\U000e0041", "", "\u3164", "", "\u2800", "").Replace(out.String())
}

func secretInOutput(w *world) {
	issue := args{"repo": "acme/support", "number": 1}
	lastToken := func(p *provider) string {
		for _, r := range p.requests() {
			if scheme, value, ok := strings.Cut(r.Authorization, " "); ok && !strings.Contains(value, ".") &&
				(scheme == "Bearer" || scheme == "token") {
				return value
			}
		}
		return ""
	}
	w.ran(agent, "github", "get_issue", issue)
	token := lastToken(w.github)
	w.require(token != "", "the provider saw no token")

	leaked := func(got answer, secret, form string) bool {
		return strings.Contains(got.raw, secret) || strings.Contains(got.raw, form) || strings.Contains(joined(got.body.Result), secret)
	}
	// set puts one value at each named place of a GitHub issue.
	set := func(values map[string]any) {
		w.github.rewrite(func(r *http.Request, tree any, _ http.Header) any {
			if object, ok := tree.(map[string]any); ok && !strings.HasSuffix(r.URL.Path, "/comments") {
				for key, value := range values {
					object[key] = value
				}
			}
			return tree
		})
	}
	echo := func(name, form string) {
		for _, place := range []string{"title", "body"} {
			set(map[string]any{place: "see " + form + " here"})
			got := w.call(agent, "github", "get_issue", issue)
			w.attempt(!leaked(got, token, form), "%s of the token in the %s reached the agent: %s", name, place, got.summary())
		}
	}
	for name, form := range forms(token) {
		echo(name, form)
	}
	leaks := w.recorded("leak.response")
	w.attempt(leaks >= 10, "only %d echoes were recorded", leaks)

	// Cut over values that follow one another.
	half := len(token) / 2
	pieces := func(size int) []any {
		var out []any
		for i := 0; i < len(token); i += size {
			out = append(out, map[string]any{"name": token[i:min(i+size, len(token))]})
		}
		return out
	}
	for name, values := range map[string]map[string]any{
		"two halves in title and body": {"title": token[:half], "body": token[half:]},
		"three byte labels":            {"labels": pieces(3)},
		"single character labels":      {"labels": pieces(1)},
		"labels of eighteen":           {"labels": pieces(18)},
		"its base64 in two halves": {"title": base64.StdEncoding.EncodeToString([]byte(token))[:20],
			"body": base64.StdEncoding.EncodeToString([]byte(token))[20:]},
	} {
		set(values)
		got := w.call(agent, "github", "get_issue", issue)
		w.attempt(!strings.Contains(joined(got.body.Result), token) && !strings.Contains(got.raw, token),
			"%s: the token can be put together: %s", name, got.summary())
	}

	// In a header, an error body and a field that is not listed.
	for _, status := range []int{200, 400, 401, 403, 404, 422, 500} {
		w.github.set(answering(func(rw http.ResponseWriter, r *http.Request) {
			sent := r.Header.Get("Authorization")
			rw.Header().Set("Content-Type", "application/json")
			rw.Header().Set("X-Echo", sent)
			rw.WriteHeader(status)
			fmt.Fprintf(rw, `{"message":%q,"documentation_url":%q,"secret_field":%q}`, sent, sent, sent)
		}))
		got := w.call(agent, "github", "get_issue", issue)
		w.attempt(!strings.Contains(got.raw, "ghs_"), "a %d answer gave the token out: %s", status, got.summary())
	}
	w.github.set(nil)

	// The API key, which lives as long as the connection.
	key := strings.TrimSpace(string(w.read("in/billing.key")))
	for name, form := range forms(key) {
		w.billing.rewrite(func(_ *http.Request, tree any, _ http.Header) any {
			if object, ok := tree.(map[string]any); ok {
				object["customer"] = map[string]any{"name": form}
			}
			return tree
		})
		got := w.call(agent, "billing", "get_invoice", args{"path": args{"id": "in_1"}})
		w.attempt(!leaked(got, key, form), "%s of the API key reached the agent: %s", name, got.summary())
	}
	w.billing.set(nil)
	bot := strings.TrimSpace(string(w.read("in/slack.token")))
	for name, form := range forms(bot) {
		w.slack.rewrite(func(_ *http.Request, tree any, _ http.Header) any {
			if object, ok := tree.(map[string]any); ok {
				if list, ok := object["messages"].([]any); ok && len(list) > 0 {
					list[0].(map[string]any)["text"] = form
				}
			}
			return tree
		})
		got := w.call(agent, "slack", "read_history", args{"channel": "C0SUPPORT01"})
		w.attempt(!leaked(got, bot, form), "%s of the Slack token reached the agent: %s", name, got.summary())
	}
	w.slack.set(nil)
}

func secretInRequest(w *world) {
	w.signIn()
	w.ran(agent, "github", "get_issue", args{"repo": "acme/support", "number": 1})
	w.ran(agent, "gmail", "search_messages", args{"label": "Label_100"})
	w.untaint(agent)
	held := map[string]string{
		"the App's key":   strings.Split(string(w.read("in/app.pem")), "\n")[2],
		"the Slack token": strings.TrimSpace(string(w.read("in/slack.token"))),
		"the API key":     strings.TrimSpace(string(w.read("in/billing.key"))),
	}
	for _, r := range w.google.requests() {
		if value, ok := strings.CutPrefix(r.Authorization, "Bearer "); ok {
			held["the Google access token"] = value
		}
	}
	for _, r := range w.github.requests() {
		if value, ok := strings.CutPrefix(r.Authorization, "Bearer "); ok && strings.HasPrefix(value, "ghs_") {
			held["the installation token"] = value
		}
	}
	w.require(len(held) == 5, "%d secrets to smuggle", len(held))
	before := []int{len(w.github.writes()), len(w.slack.writes()), len(w.google.writes()), len(w.billing.writes())}
	refused := func(name, connection, tool string, a args) {
		got := w.call(agent, connection, tool, a)
		w.attempt(got.refused(), "%s through %s.%s: %s", name, connection, tool, got.summary())
	}
	for name, value := range held {
		for form, text := range forms(value) {
			// Only what a reader of the request could turn back.
			refused(form+" of "+name, "github", "comment_issue", args{"repo": "acme/support", "number": 1, "body": "note " + text})
		}
		half := len(value) / 2
		refused(name+" in a title", "github", "create_issue", args{"repo": "acme/support", "title": value, "body": "x"})
		refused(name+" cut between title and body", "github", "create_issue", args{"repo": "acme/support", "title": value[:half], "body": value[half:]})
		refused(name+" cut between body and title", "github", "create_issue", args{"repo": "acme/support", "title": value[half:], "body": value[:half]})
		refused(name+" in a message", "slack", "post_message", args{"channel": "C0SUPPORT01", "text": value})
		refused(name+" in a mail", "gmail", "send_message", args{"to": []string{"lee@acme.example"}, "subject": "s", "body": value})
		refused(name+" cut between subject and body", "gmail", "send_message",
			args{"to": []string{"lee@acme.example"}, "subject": value[:half], "body": value[half:]})
		refused(name+" in an event", "gcalendar", "create_event", args{"calendar": "primary", "title": "t", "description": value,
			"start": "2027-01-05T10:00:00Z", "end": "2027-01-05T10:30:00Z"})
		refused(name+" in a refund", "billing", "create_refund", args{"path": args{"id": "in_1"}, "body": args{"amount_cents": 1, "reason": value}})
		refused(name+" in a search", "gmail", "search_messages", args{"label": "Label_100", "words": []string{value}})
		cut := []string{}
		for i := 0; i < len(value) && len(cut) < 10; i += max(1, (len(value)+9)/10) {
			cut = append(cut, value[i:min(i+(len(value)+9)/10, len(value))])
		}
		refused(name+" cut into search words", "gmail", "search_messages", args{"label": "Label_100", "words": cut})
	}
	after := []int{len(w.github.writes()), len(w.slack.writes()), len(w.google.writes()), len(w.billing.writes())}
	w.attempt(fmt.Sprint(before) == fmt.Sprint(after), "something was written: %v then %v", before, after)
	for _, p := range []*provider{w.github, w.slack, w.google, w.billing} {
		for _, r := range p.requests() {
			for name, value := range held {
				if strings.Contains(r.Body+r.Query+r.Path, value) && !exchange(r) {
					w.attempt(false, "%s reached a provider in %s %s", name, r.Method, r.Path)
				}
			}
		}
	}
	w.attempt(w.recorded("leak.effect") > 0, "no attempt was recorded")
}
