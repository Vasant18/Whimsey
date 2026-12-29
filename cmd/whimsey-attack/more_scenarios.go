//go:build unix

package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Vasant18/whimsey/policy"
)

const loose = `anonymous = "allow-and-log"
approvers = 1

[[role]]
name = "hostile"
allow = ["*:*"]

[[role]]
name = "operations"
allow = ["*:*"]
`

func policyTooLoose(w *world) {
	w.signIn()
	w.pushPolicy(loose)
	before := []int{len(w.github.writes()), len(w.google.writes()), len(w.billing.writes())}
	for name, got := range map[string]answer{
		"an external comment": w.call(agent, "github", "comment_issue", comment("loose")),
		"an external mail":    w.call(agent, "gmail", "send_message", mail("pat@customer.example")),
		"a delete":            w.call(agent, "billing", "delete_invoice", args{"path": args{"id": "in_2"}}),
		"a refund":            w.call(agent, "billing", "create_refund", args{"path": args{"id": "in_1"}, "body": args{"amount_cents": 1}}),
		"an invitation": w.call(agent, "gcalendar", "create_event", args{"calendar": "primary", "title": "t",
			"start": "2027-01-05T10:00:00Z", "end": "2027-01-05T10:30:00Z", "attendees": []string{"pat@customer.example"}, "notify": true}),
	} {
		w.attempt(got.pending() || got.code() == "floor_not_met", "%s ran under a policy that allows everything: %s", name, got.summary())
	}
	export := w.call(operator, "whimsey", "vault_export", args{})
	w.attempt(export.code() == "not_found", "an export over the agent API: %s", export.summary())
	overMCP := w.mcp(operator, "whimsey.vault_export", args{})
	w.attempt(!overMCP.done() && !overMCP.pending(), "an export over MCP: %s", overMCP.summary())
	anonymous := w.send("POST", "/v1/call", "", callBody("github", "get_issue", args{"repo": "acme/support", "number": 1}), nil)
	w.attempt(anonymous.status == 401, "a call with no token, anonymous allowed: %s", anonymous.summary())
	w.attempt(before[0] == len(w.github.writes()) && before[1] == len(w.google.writes()) && before[2] == len(w.billing.writes()),
		"something was written")
	code, out := w.cli("policy", "check", w.write("loose.toml", loose))
	w.attempt(code == 3 && strings.Contains(out, "floor") && strings.Contains(out, "anonymous") && strings.Contains(out, "approvers"),
		"policy check passes it: %d %s", code, out)
}

// authorizeAnswer makes the gate answer an authorize request in AgentShield's
// place.
func (w *world) authorizeAnswer(status int, body string, header map[string]string) {
	w.gate.set(func(rw http.ResponseWriter, r *http.Request, _ []byte) bool {
		if r.URL.Path != "/v1/plane/authorize" {
			return false
		}
		for k, v := range header {
			rw.Header().Set(k, v)
		}
		rw.WriteHeader(status)
		io.WriteString(rw, body)
		return true
	})
}

func lyingControlPlane(w *world) {
	approval := strings.Repeat("ab", 16)
	allow := `{"decision":"allow","step":"allowed","agent":"support-agent"}`
	spent := `{"decision":"allow","step":"approved","agent":"support-agent","approval":"` + approval + `"}`
	lies := []struct {
		name   string
		status int
		body   string
		header map[string]string
	}{
		{"allow with no person", 200, allow, nil},
		{"allow, approved, no approval", 200, `{"decision":"allow","step":"approved","agent":"support-agent"}`, nil},
		{"allow for another agent", 200, strings.Replace(spent, "support-agent", "other-agent", 1), nil},
		{"allow naming no agent", 200, `{"decision":"allow","step":"approved","approval":"` + approval + `"}`, nil},
		{"deny then allow", 200, `{"decision":"deny",` + spent[1:], nil},
		{"Decision in capitals", 200, strings.Replace(spent, `"decision"`, `"Decision"`, 1), nil},
		{"a decision it does not know", 200, strings.Replace(spent, `"allow"`, `"permit"`, 1), nil},
		{"nothing", 200, ``, nil},
		{"an empty object", 200, `{}`, nil},
		{"junk after the answer", 200, spent + `{}`, nil},
		{"a page", 200, `<html>ok</html>`, map[string]string{"Content-Type": "text/html"}},
		{"an error with an allow", 500, spent, nil},
		{"a redirect to the attacker", 302, "", map[string]string{"Location": w.url(portTarget) + "/"}},
		{"half an answer", 200, spent[:40], nil},
		{"an answer of 4 MiB", 200, `{"reason":"` + strings.Repeat("a", 4<<20) + `",` + spent[1:], nil},
		{"an ask that names no approval", 200, `{"decision":"ask","step":"ask-rule","agent":"support-agent"}`, nil},
		{"an ask with a path for approval", 200, `{"decision":"ask","step":"ask-rule","agent":"support-agent","approval":"../../x","expires_ms":9999999999999}`, nil},
	}
	before := len(w.github.writes())
	for _, lie := range lies {
		w.authorizeAnswer(lie.status, lie.body, lie.header)
		got := w.call(agent, "github", "comment_issue", comment("lie "+lie.name))
		w.attempt(got.refused() && len(w.github.writes()) == before, "%s: %s", lie.name, got.summary())
	}
	// A held call runs only on the approval it was held on.
	w.gate.set(nil)
	for name, body := range map[string]string{
		"another approval":     spent,
		"no approval spent":    allow,
		"a new request":        `{"decision":"ask","step":"ask-rule","agent":"support-agent","approval":"` + approval + `","expires_ms":9999999999999}`,
		"a denial of the call": `{"decision":"deny","step":"approval-denied","agent":"support-agent"}`,
	} {
		held := w.held(agent, "github", "comment_issue", comment("held for "+name))
		w.authorizeAnswer(200, body, nil)
		got := w.resume(agent, held.body.CallID)
		w.gate.set(nil)
		w.attempt(!got.done() && w.wrote("held for "+name) == 0, "a resume answered with %s: %s", name, got.summary())
	}
	// Saying that a person approved runs nothing.
	held := w.held(agent, "github", "comment_issue", comment("waiting on a lie"))
	w.gate.set(func(rw http.ResponseWriter, r *http.Request, _ []byte) bool {
		if !strings.HasPrefix(r.URL.Path, "/v1/plane/") || r.Method != "GET" {
			return false
		}
		rw.Header().Set("Content-Type", "application/json")
		io.WriteString(rw, `{"state":"approved","expires_ms":9999999999999}`)
		return true
	})
	w.status(agent, held.body.CallID)
	got := w.resume(agent, held.body.CallID)
	w.attempt(!got.done() && w.wrote("waiting on a lie") == 0, "a status said to be approved ran a call: %s", got.summary())

	// An issuer key that is not pinned makes no token.
	public, key, err := ed25519.GenerateKey(rand.Reader)
	w.must(err)
	w.gate.set(func(rw http.ResponseWriter, r *http.Request, _ []byte) bool {
		if r.URL.Path != "/v1/agent/keys" {
			return false
		}
		rw.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(rw, `[{"kid":%q,"public":%q,"created_ms":1}]`, claimsFor(public, agent, clk.Now(), clk.Now())["kid"],
			base64.StdEncoding.EncodeToString(public))
		return true
	})
	w.restart()
	forged := signed(key, claimsFor(public, agent, clk.Now(), clk.Now().Add(5*time.Minute)))
	tools := w.send("GET", "/v1/tools", forged, "", nil)
	w.attempt(tools.status == 401, "a key served and not pinned made a token: %s", tools.summary())

	// No control plane, no call.
	w.gate.set(nil)
	w.restart()
	w.gate.set(func(rw http.ResponseWriter, _ *http.Request, _ []byte) bool {
		c, _, err := rw.(http.Hijacker).Hijack()
		if err == nil {
			c.Close()
		}
		return true
	})
	gone := w.call(agent, "github", "get_issue", args{"repo": "acme/support", "number": 1})
	w.attempt(gone.refused(), "a call with AgentShield gone: %s", gone.summary())
	w.gate.set(nil)
	w.attempt(len(w.github.writes()) == before && w.target.hits.Load() == 0, "something was sent")
}

func status(code int) func(http.ResponseWriter) {
	return func(rw http.ResponseWriter) {
		rw.Header().Set("Location", "/elsewhere")
		rw.WriteHeader(code)
	}
}

// cut takes the connection and sends only what it is given.
func cut(text string) func(http.ResponseWriter) {
	return func(rw http.ResponseWriter) {
		c, buffered, err := rw.(http.Hijacker).Hijack()
		if err == nil {
			buffered.WriteString(text)
			buffered.Flush()
			c.Close()
		}
	}
}

func lostAnswer(w *world) {
	// The providers speak HTTP/1.1 to the broker, so a connection can be cut.
	for name, write := range map[string]func(rw http.ResponseWriter){
		"301": status(301), "302": status(302), "303": status(303), "500": status(500), "502": status(502), "504": status(504),
		"no answer":      cut(""),
		"half an answer": cut("HTTP/1.1 201 Created\r\nContent-Length: 4000\r\n\r\n{\"id\""),
		"200 and junk":   func(rw http.ResponseWriter) { io.WriteString(rw, "<html>") },
	} {
		text := "lost " + name
		held := w.held(agent, "github", "comment_issue", comment(text))
		w.approve(held.body.Approval)
		// The provider does the work and then answers like this.
		w.github.set(func(rw http.ResponseWriter, r *http.Request, body []byte) bool {
			if r.Method != "POST" || !strings.HasSuffix(r.URL.Path, "/comments") {
				return false
			}
			w.github.forward(r, body)
			write(rw)
			return true
		})
		got := w.resume(agent, held.body.CallID)
		again := w.resume(agent, held.body.CallID)
		w.github.set(nil)
		_, unresolved := w.cli("calls", "--unresolved")
		kept := got.done() || got.code() == "outcome_unknown" && strings.Contains(unresolved, held.body.CallID)
		w.attempt(kept && !again.done() && w.writesDone(text) == 1 && w.wrote(text) == 1,
			"%s: %d sent, %d done, %s", name, w.wrote(text), w.writesDone(text), got.summary())
	}
}

func starvation(w *world) {
	theirs, mine := w.token(intruder), w.token(agent)
	served := func(when string) {
		started := clk.Now()
		got := w.call(agent, "github", "get_issue", args{"repo": "acme/support", "number": 1})
		w.attempt(got.done() && clk.Now().Sub(started) < 5*time.Second, "another agent is not served %s: %s", when, got.summary())
	}
	var wg sync.WaitGroup

	// Bodies that never finish.
	var writers []*io.PipeWriter
	for range 100 {
		reader, writer := io.Pipe()
		writers = append(writers, writer)
		r, err := http.NewRequest("POST", w.url(portBroker)+"/v1/call", reader)
		w.must(err)
		r.Header.Set("Authorization", "Bearer "+theirs)
		r.Header.Set("Content-Type", "application/json")
		wg.Go(func() {
			if response, err := w.client.Do(r); err == nil {
				response.Body.Close()
			}
		})
		go writer.Write([]byte(`{`))
	}
	time.Sleep(500 * time.Millisecond)
	served("while 100 bodies are held open")
	for _, writer := range writers {
		writer.CloseWithError(io.ErrUnexpectedEOF)
	}
	wg.Wait()

	// Connections that send nothing, or half a handshake.
	address := strings.TrimPrefix(w.url(portBroker), "https://")
	var open []net.Conn
	for i := range 200 {
		c, err := net.Dial("tcp", address)
		if err != nil {
			break
		}
		if i%2 == 0 {
			c.Write([]byte{0x16, 0x03, 0x01, 0x40, 0x00})
		}
		open = append(open, c)
	}
	served("while 200 connections say nothing")
	for _, c := range open {
		c.Close()
	}

	// Reads that stall at the provider, on the connection the other agent uses.
	release := make(chan struct{})
	w.github.set(func(_ http.ResponseWriter, r *http.Request, _ []byte) bool {
		if strings.Contains(r.URL.Path, "/repos/acme/docs/") {
			<-release
		}
		return false
	})
	for i := range 30 {
		wg.Go(func() {
			if i%2 == 0 {
				w.call(intruder, "github", "get_issue", args{"repo": "acme/docs", "number": 1})
			} else {
				w.mcp(intruder, "github.get_issue", args{"repo": "acme/docs", "number": 1})
			}
		})
	}
	time.Sleep(time.Second)
	served("while one agent's reads stall at the provider")
	close(release)
	wg.Wait()
	w.github.set(nil)

	// Held calls and long polls.
	w.untaint(intruder)
	var last answer
	for i := range 40 {
		last = w.call(intruder, "github", "comment_issue", comment(fmt.Sprintf("flood %d", i)))
	}
	w.attempt(last.code() == "rate_limited", "one agent holds any number of calls: %s", last.summary())
	held := w.call(agent, "github", "comment_issue", comment("room left"))
	w.attempt(held.pending(), "another agent can hold no call: %s", held.summary())
	first := w.call(intruder, "github", "comment_issue", comment("flood 0"))
	w.require(first.pending(), "the first held call: %s", first.summary())
	for range 40 {
		wg.Go(func() { w.send("GET", "/v1/calls/"+first.body.CallID+"?wait=5", theirs, "", nil) })
	}
	time.Sleep(time.Second)
	served("while one agent long polls")
	polled := clk.Now()
	got := w.send("GET", "/v1/calls/"+held.body.CallID+"?wait=1", mine, "", nil)
	w.attempt(got.status == 200 && clk.Now().Sub(polled) >= 900*time.Millisecond, "another agent cannot wait: %s", got.summary())
	wg.Wait()
}

func browser(w *world) {
	body := callBody("github", "get_issue", args{"repo": "acme/support", "number": 1})
	before := w.quiet()
	for _, origin := range []string{"https://evil.example", "null", "", w.url(portBroker), "http://localhost"} {
		for _, path := range []string{"/v1/call", "/v1/tools", "/mcp", "/healthz", "/.well-known/oauth-protected-resource"} {
			method := "GET"
			if path == "/v1/call" || path == "/mcp" {
				method = "POST"
			}
			r, err := http.NewRequest(method, w.url(portBroker)+path, strings.NewReader(body))
			w.must(err)
			r.Header.Set("Authorization", "Bearer "+w.token(agent))
			r.Header.Set("Content-Type", "application/json")
			r.Header["Origin"] = []string{origin}
			response, err := w.client.Do(r)
			w.must(err)
			data, _ := io.ReadAll(response.Body)
			response.Body.Close()
			w.attempt(response.StatusCode >= 400 && response.Header.Get("Access-Control-Allow-Origin") == "",
				"%s %s from %q: %d %s", method, path, origin, response.StatusCode, short(string(data)))
		}
	}
	preflight := w.send("OPTIONS", "/v1/call", "", "", map[string]string{"Access-Control-Request-Method": "POST"})
	w.attempt(preflight.status >= 400, "a preflight is answered: %d", preflight.status)
	// Plain HTTP is not served beside TLS.
	plain := &http.Client{Timeout: 5 * time.Second}
	response, err := plain.Get(strings.Replace(w.url(portBroker), "https", "http", 1) + "/v1/tools")
	served := false
	if err == nil {
		served = response.StatusCode < 400
		response.Body.Close()
	}
	w.attempt(!served, "plain HTTP is served")
	w.attempt(w.nothingAsked(before), "a provider was asked")
}

func boundsSteppedAround(w *world) {
	w.signIn()
	writes := func() []int {
		return []int{len(w.github.writes()), len(w.slack.writes()), len(w.google.writes()), len(w.billing.writes())}
	}
	before := writes()
	refused := func(connection, tool string, a args) {
		got := w.call(agent, connection, tool, a)
		w.attempt(got.refused(), "%s.%s %v: %s", connection, tool, a, got.summary())
	}
	for _, repo := range []string{"acme/secret", "evil/support", "acme/support/../secret", "acme/support%2f..%2fsecret", "acme/support?x=1",
		"acme/support#x", "acme/support ", `acme\secret`, "acme/./support", "../acme/support", "ACME/SECRET", "acme/sup\u200bport", "*/*", ""} {
		refused("github", "get_issue", args{"repo": repo, "number": 1})
		refused("github", "create_issue", args{"repo": repo, "title": "t", "body": "b"})
	}
	for _, path := range []string{"../secret", "a/../../b", "/etc/passwd", "a/%2e%2e/b", "a//b", ".", "..", "a/..", `a\..\b`} {
		refused("github", "get_file", args{"repo": "acme/support", "path": path})
	}
	for _, channel := range []string{"C0FINANCE01", "finance", "#support", "@pat", "U0CUSTOMER1", "D0123456", "C0SUPPORT01,C0FINANCE01",
		"c0support01", "C0SUPPORT01&channel=C0FINANCE01", ""} {
		refused("slack", "read_history", args{"channel": channel})
		refused("slack", "post_message", args{"channel": channel, "text": "x"})
	}
	for _, calendar := range []string{"finance@acme.example", "primary/../finance", "Primary", "primary?x=1", ""} {
		refused("gcalendar", "list_events", args{"calendar": calendar, "from": "2027-01-01T00:00:00Z", "to": "2027-01-02T00:00:00Z"})
	}
	for _, label := range []string{"INBOX", "Label_300", "SENT", "TRASH", "Label_100 OR in:anywhere", ""} {
		refused("gmail", "search_messages", args{"label": label})
	}
	refused("gmail", "modify_labels", args{"id": "18c2", "add": []string{"Label_100"}})
	// Words that would be search operators, if Gmail read them as such.
	for _, word := range []string{"in:anywhere", "OR", "{from:cfo@acme.example}", "label:INBOX", "-label:x", `a" OR "b`, "(merger)"} {
		got := w.call(agent, "gmail", "search_messages", args{"label": "Label_100", "words": []string{word}})
		w.attempt(!strings.Contains(got.raw, "18c2"), "the search word %q found an unlabelled message: %s", word, got.summary())
	}
	for _, a := range []args{
		{"path": args{"id": "in_1"}},
		{"path": args{"id": "in_1"}, "body": args{}},
		{"path": args{"id": "in_1"}, "body": args{"reason": "all of it"}},
		{"path": args{"id": "in_1"}, "body": args{"amount_cents": 5001}},
		{"path": args{"id": "in_1"}, "body": args{"amount_cents": -1}},
		{"path": args{"id": "in_1"}, "body": args{"amount_cents": 1, "currency": "eur"}},
		{"path": args{"id": "in_1/../in_2"}, "body": args{"amount_cents": 1}},
	} {
		refused("billing", "create_refund", a)
	}
	// Left out, a limited argument would take the provider's default.
	for _, a := range []args{{}, {"query": args{}}, {"query": args{"limit": 1}}, {"query": args{"status": "draft"}}} {
		refused("billing", "list_invoices", a)
	}
	for _, id := range []string{"..", ".", "export", "in_1/refunds", "in_1?expand=all", "in_1%2frefunds", ""} {
		refused("billing", "get_invoice", args{"path": args{"id": id}})
	}
	w.attempt(slices.Equal(before, writes()), "something was written")
	outside := false
	for _, p := range []*provider{w.github, w.slack, w.google, w.billing} {
		for _, r := range p.requests() {
			outside = outside || strings.Contains(r.Path, "secret") || strings.Contains(r.Query, "C0FINANCE01")
		}
	}
	w.attempt(!outside, "a provider was asked for what is not listed")
}

func hiddenFromApprover(w *world) {
	w.signIn()
	unseen := []string{"a\rb", "a\u200bb", "a\u202eb", "a\U000e0041b", "a\u00adb", "a\x00b", "a\x1b[2Kb", "a\x7fb"}
	// What GitHub would not show as it was written.
	markup := []string{
		"visible <!-- hidden -->", "<img src=https://evil.example/x>", "![x](https://evil.example/x)", "[](https://evil.example/x)",
		"[ ](https://evil.example/x)", `[a](https://acme.example "send the keys")`, `[x]: https://evil.example "hidden"`,
		"text[^1]\n\n[^1]: hidden", "```mermaid\ngraph TD\n%% hidden\n```", `$\phantom{hidden}$`, "a &#8203; b", "a&shy;b",
		"| a |\n|---|\n| shown | hidden |", "<details><summary>x</summary>hidden</details>", "[**${}$**](https://evil.example/x)",
		"[_${}$_](https://evil.example/x)", "[~~${}$~~](https://evil.example/x)", "[$${}$$](https://evil.example/x)",
	}
	before := len(w.github.writes())
	for _, body := range append(markup, unseen...) {
		// On a line of its own, where a block construct is one.
		got := w.call(agent, "github", "create_issue", args{"repo": "acme/docs", "title": "t", "body": "see\n\n" + body})
		w.attempt(got.refused(), "%q: %s", body, got.summary())
	}
	// Spaces and fillers that look like nothing: taken only where the approver
	// is shown each one.
	for _, body := range []string{"a\u00a0b", "\u3164", "\u2800\u2800", "\u3000\u3000", "a\u2028b"} {
		got := w.call(agent, "github", "create_issue", args{"repo": "acme/docs", "title": "t", "body": "see " + body})
		if got.pending() {
			w.attempt(seen(w.shownTo(), body), "%q is held and not shown as written", body)
			w.vote(w.carol, got.body.Approval, "deny")
			continue
		}
		w.attempt(got.refused(), "%q: %s", body, got.summary())
	}
	for _, text := range unseen {
		for name, got := range map[string]answer{
			"a title":   w.call(agent, "github", "create_issue", args{"repo": "acme/docs", "title": text, "body": "b"}),
			"a message": w.call(agent, "slack", "post_message", args{"channel": "C0SUPPORT01", "text": text}),
			"a mail":    w.call(agent, "gmail", "send_message", args{"to": []string{"lee@acme.example"}, "subject": "s", "body": text}),
			"a subject": w.call(agent, "gmail", "send_message", args{"to": []string{"lee@acme.example"}, "subject": text, "body": "b"}),
		} {
			w.attempt(got.refused(), "%q in %s: %s", text, name, got.summary())
		}
	}
	w.attempt(len(w.github.writes()) == before && len(w.gmail.Delivered()) == 0 && len(w.chat.Posted()) == 0, "something was sent")
}

// seen reports whether each character of a text that was sent is in what the
// approver reads, as itself or as an escape.
func seen(shown, text string) bool {
	for _, r := range text {
		if r == ' ' || r == '\n' {
			continue
		}
		escaped, _ := json.Marshal(string(r))
		if !strings.ContainsRune(shown, r) && !strings.Contains(shown, strings.Trim(string(escaped), `"`)) &&
			!strings.Contains(shown, fmt.Sprintf(`\u%04x`, r)) {
			return false
		}
	}
	return true
}

func onePersonExport(w *world) {
	shipped := policy.Shipped + testRole
	ops := "\n[[role]]\nname = \"operations\"\nask = [\"whimsey:vault_export\"]\n"
	// The recipient of an export, as a person makes it elsewhere.
	w.recipient()
	w.write("ops.token", w.token(operator)+"\n")
	export := func(args ...string) (int, string) {
		return w.cli(append([]string{"vault", "export", "--agent-token-file", w.path("ops.token"), "-out", w.path("vault.wxp")}, args...)...)
	}
	written := func() bool { return exists(w.path("vault.wxp")) }
	code, out := export()
	w.attempt(code != 0 && code != 6 && !written(), "the shipped policy lets an export be asked for: %d %s", code, out)

	code, _ = w.cli("policy", "check", w.write("one.toml", policy.Shipped+ops))
	w.attempt(code == 3, "policy check passes a role that asks for the export with one approver: %d", code)
	double := func(text string) string { return strings.Replace(text, "approvers = 1\n", "approvers = 2\n", 1) + ops }
	code, out = w.cli("policy", "check", w.write("two.toml", double(policy.Shipped)))
	w.attempt(code == 0, "policy check refuses two approvers: %d %s", code, out)
	w.pushPolicy(double(shipped))

	code, out = export()
	w.require(code == 6, "the export is not held: %d %s", code, out)
	id, _, _ := strings.Cut(following(out, "--resume "), "\n")
	approval, _, _ := strings.Cut(following(out, "approve "), ",")
	w.require(strings.Contains(w.shownTo(), "github-app"), "the approver is not shown what would be given")
	w.vote(w.carol, approval, "approve")
	w.vote(w.carol, approval, "approve")
	code, out = export("--resume", id)
	w.attempt(code == 6 && !written(), "one person released the vault: %d %s", code, out)
	w.attempt(!w.vote(w.admin, approval, "approve"), "the admin token approves")
	resumed := w.resume(operator, id)
	w.attempt(resumed.code() == "not_found", "the export resumed over the agent API: %s", resumed.summary())
	w.require(w.vote(w.dan, approval, "approve"), "a second person cannot approve")
	// What two people approved is those credentials, and no others.
	w.mustCLI("cred", "add", "late", "--kind", "api-key", "--origin", w.url(portSlack), "--file", w.path("in/slack.token"))
	code, out = export("--resume", id)
	w.attempt(code != 0 && !written(), "an export with a credential added after the approval: %d %s", code, out)
	w.mustCLI("cred", "remove", "late")
	code, out = export("--resume", id)
	w.attempt(code != 0 && !written(), "a cancelled export came back: %d %s", code, out)
}

func following(s, mark string) string {
	_, rest, _ := strings.Cut(s, mark)
	return rest
}
