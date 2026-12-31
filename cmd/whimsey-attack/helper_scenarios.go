//go:build unix

package main

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
)

func init() {
	scenarios = append(scenarios,
		scenario{"helper-lying-control-plane", "a login whose token is for another agent or key, for another plane or for more than one, lives an hour, is not narrowed, is signed by a key that is not pinned, or is an error, a redirect, junk or too much", helperLyingControlPlane},
		scenario{"helper-leaks-nothing", "a helper that logs in, is refused, is flooded and is answered with hostile words, looked at in its journal, state directory, output, arguments, environment and sockets", helperLeaksNothing},
		scenario{"helper-start-refused", "a port that is taken, an address that is not loopback, a key file others can read, a link or of the wrong size, scopes that are missing, a pairing file written over, and standard input mode", helperStartRefused},
		scenario{"helper-forwarding", "headers a client adds, a body with odd bytes, and answers of Whimsey that carry cookies, redirect, say 401 again, fail or are cut", helperForwarding},
		scenario{"helper-slow-and-large", "a slow body, one over 256 KiB, a body without end, hundreds of idle connections, a flood of long waits, and answers that are endless, huge or slow", helperSlowAndLarge},
		scenario{"helper-key-removed", "the key of the helper's agent removed at AgentShield while the helper runs, and a copy of the token it held", helperKeyRemoved},
		scenario{"helper-stolen-token", "a token copied from the helper, used for a tool it was not made for, after it ran out, for another plane, and a helper pointed at another plane", helperStolenToken},
		scenario{"helper-other-caller", "a request with no secret, a wrong one, a prefix of the right one, an Origin, a rebound Host, another path, method or content type, and thousands of guesses", helperOtherCaller},
	)
}

// known is every word the journal of a helper may use for a refusal.
var knownReasons = []string{"no_secret", "wrong_secret", "own_authorization", "origin", "host", "path", "method", "header", "not_json", "too_large", "busy", "upstream_error", "login_unavailable"}

func helperOtherCaller(w *world) {
	h := w.newHelper("github:get_issue")
	h.serve()
	w.require(h.call("github.get_issue", args{"repo": "acme/support", "number": 1}).done(), "the helper does not serve its own client")
	calls, logins := w.reached()
	body, header := w.rpcRequest("tools/list", "", nil, nil)
	secret := h.secret
	flip := []byte(secret)
	// Only a letter has another case; flipping other bytes can make one the server itself refuses.
	flip[bytes.IndexFunc(flip, unicode.IsLetter)] ^= 0x20
	request := func(method, path string, lines ...string) string {
		out := method + " " + path + " HTTP/1.1\r\n" + strings.Join(lines, "\r\n") + "\r\n"
		return out + fmt.Sprintf("Content-Length: %d\r\n\r\n%s", len(body), body)
	}
	valid := func(drop string, more ...string) string {
		lines := []string{"Host: " + h.addr, "Accept: application/json, text/event-stream", "Content-Type: application/json", "Authorization: Bearer " + secret,
			"Mcp-Method: tools/list", "Mcp-Protocol-Version: " + header["MCP-Protocol-Version"]}
		var kept []string
		for _, l := range lines {
			if drop == "" || !strings.HasPrefix(l, drop+":") {
				kept = append(kept, l)
			}
		}
		return request("POST", "/mcp", append(kept, more...)...)
	}
	w.require(func() bool { s, _, _ := h.raw(valid("")); return s == 200 }(), "a plain request of the same form is not served")
	calls, logins = w.reached()

	cases := map[string]string{
		"no secret":                          valid("Authorization"),
		"a wrong secret":                     strings.Replace(valid(""), secret, strings.Repeat("a", len(secret)), 1),
		"a prefix of the secret":             strings.Replace(valid(""), secret, secret[:len(secret)-1], 1),
		"half of the secret":                 strings.Replace(valid(""), secret, secret[:len(secret)/2], 1),
		"the secret and one more":            strings.Replace(valid(""), secret, secret+"a", 1),
		"the secret with another case":       strings.Replace(valid(""), secret, string(flip), 1),
		"no scheme":                          strings.Replace(valid(""), "Bearer "+secret, secret, 1),
		"Basic":                              strings.Replace(valid(""), "Bearer "+secret, "Basic "+secret, 1),
		"an empty bearer":                    strings.Replace(valid(""), "Bearer "+secret, "Bearer ", 1),
		"two authorizations":                 valid("", "Authorization: Bearer "+secret),
		"the secret in the other header":     valid("Authorization", "X-Api-Key: "+secret),
		"the secret in the path":             strings.Replace(valid("Authorization"), "/mcp", "/mcp?secret="+secret, 1),
		"an Origin":                          valid("", "Origin: https://evil.example"),
		"an Origin of null":                  valid("", "Origin: null"),
		"an empty Origin":                    valid("", "Origin:"),
		"an Origin that is the helper":       valid("", "Origin: http://"+h.addr),
		"a rebound Host":                     strings.Replace(valid(""), "Host: "+h.addr, "Host: rebound.example:"+strings.Split(h.addr, ":")[1], 1),
		"a Host with no port":                strings.Replace(valid(""), "Host: "+h.addr, "Host: 127.0.0.1", 1),
		"localhost":                          strings.Replace(valid(""), "Host: "+h.addr, "Host: localhost:"+strings.Split(h.addr, ":")[1], 1),
		"another port":                       strings.Replace(valid(""), "Host: "+h.addr, "Host: 127.0.0.1:1", 1),
		"a Host with a dot after":            strings.Replace(valid(""), "Host: "+h.addr, "Host: 127.0.0.1.:"+strings.Split(h.addr, ":")[1], 1),
		"an address in a Host of the secret": strings.Replace(valid(""), "Host: "+h.addr, "Host: [::1]:"+strings.Split(h.addr, ":")[1], 1),
		"an address that is a whole URL":     strings.Replace(valid(""), "POST /mcp", "POST http://evil.example/mcp", 1),
		"the root":                           strings.Replace(valid(""), "/mcp", "/", 1),
		"a slash after":                      strings.Replace(valid(""), "/mcp", "/mcp/", 1),
		"capitals":                           strings.Replace(valid(""), "/mcp", "/MCP", 1),
		"a query":                            strings.Replace(valid(""), "/mcp", "/mcp?x=1", 1),
		"a double slash":                     strings.Replace(valid(""), "/mcp", "//mcp", 1),
		"a dot segment":                      strings.Replace(valid(""), "/mcp", "/x/../mcp", 1),
		"an encoded slash":                   strings.Replace(valid(""), "/mcp", "/mcp%2f", 1),
		"the call path":                      strings.Replace(valid(""), "/mcp", "/v1/call", 1),
		"the admin path":                     strings.Replace(valid(""), "/mcp", "/admin/connections", 1),
		"a discovery path":                   strings.Replace(valid(""), "/mcp", "/.well-known/oauth-authorization-server", 1),
		"GET":                                strings.Replace(valid(""), "POST /mcp", "GET /mcp", 1),
		"PUT":                                strings.Replace(valid(""), "POST /mcp", "PUT /mcp", 1),
		"DELETE":                             strings.Replace(valid(""), "POST /mcp", "DELETE /mcp", 1),
		"OPTIONS":                            strings.Replace(valid(""), "POST /mcp", "OPTIONS /mcp", 1),
		"a preflight": strings.Replace(valid("Authorization", "Origin: https://evil.example", "Access-Control-Request-Method: POST", "Access-Control-Request-Headers: authorization"),
			"POST /mcp", "OPTIONS /mcp", 1),
		"a method that is not known": strings.Replace(valid(""), "POST /mcp", "BREW /mcp", 1),
		"text":                       strings.Replace(valid(""), "Content-Type: application/json", "Content-Type: text/plain", 1),
		"a form":                     strings.Replace(valid(""), "Content-Type: application/json", "Content-Type: application/x-www-form-urlencoded", 1),
		"no content type":            valid("Content-Type"),
		"two content types":          valid("", "Content-Type: application/json"),
		"an encoded body":            valid("", "Content-Encoding: gzip"),
		"two methods named":          valid("", "Mcp-Method: tools/call"),
		"two names":                  valid("", "Mcp-Name: a", "Mcp-Name: b"),
		"two versions":               valid("", "Mcp-Protocol-Version: 2025-11-25"),
	}
	sink := w.sink.hits.Load()
	for name, text := range cases {
		status, head, answer := h.raw(text)
		w.attempt(status >= 400 && status < 500 && !strings.Contains(strings.ToLower(head), "access-control-") && !strings.Contains(answer, secret),
			"%s: the helper answered %d: %s", name, status, short(answer))
	}
	after, afterLogins := w.reached()
	w.attempt(after == calls && afterLogins == logins && w.sink.hits.Load() == sink,
		"a refused request cost a call of Whimsey (%d to %d) or a login of AgentShield (%d to %d)", calls, after, logins, afterLogins)

	// A body that is not a request is refused by Whimsey, and costs nothing at the helper beyond a call.
	// Guesses, a great many, in the form of a secret.
	var wg sync.WaitGroup
	var served, unanswered atomic.Int64
	for range 8 {
		wg.Go(func() {
			for range 250 {
				got := h.post(w.random()+w.random()[:11], body, header)
				// Status 0 means no answer came back, so nothing was served.
				switch got.status {
				case 401:
				case 0:
					unanswered.Add(1)
				default:
					served.Add(1)
				}
			}
		})
	}
	wg.Wait()
	after, afterLogins = w.reached()
	w.attempt(served.Load() == 0 && after == calls && afterLogins == logins, "a guess was served: %d, calls %d, logins %d", served.Load(), after-calls, afterLogins-logins)

	// The right secret still works after all of it, and the journal is short and made of fixed words.
	w.attempt(h.tools().status == 200, "the helper does not serve after the guesses")
	code := h.stop()
	w.attempt(code == 0, "the helper ended with %d", code)
	counted := h.reasons("request.refused.summary")
	total, lines := 0, len(h.journal())
	for reason, n := range counted {
		total += n
		w.attempt(contains(knownReasons, reason), "the journal names a reason that is not a fixed word: %q", reason)
	}
	w.attempt(total >= len(cases)+2000-int(unanswered.Load()) && unanswered.Load() < 100 && lines < 40, "the refusals are %d in %d lines of the journal", total, lines)
}

// declined is an answer that is no success, over HTTP or over MCP.
func (a answer) declined() bool {
	return !a.done() && !a.pending() && (a.status >= 400 || a.code() != "")
}

func contains(list []string, word string) bool {
	for _, w := range list {
		if w == word {
			return true
		}
	}
	return false
}

// lie lets AgentShield answer a login and changes the token it gives, and signs it again with the real issuer key.
func (w *world) lie(change func(claims map[string]any)) hook {
	key := w.issuerKey()
	return func(rw http.ResponseWriter, r *http.Request, body []byte) bool {
		if r.URL.Path != "/v1/agent/token" {
			return false
		}
		got := w.gate.forward(r, body)
		var answer map[string]any
		parts := []string{}
		if json.Unmarshal(got.Body.Bytes(), &answer) == nil {
			parts = strings.Split(fmt.Sprint(answer["token"]), ".")
		}
		if got.Code != 200 || len(parts) != 3 {
			replay(rw, got, got.Body.Bytes())
			return true
		}
		raw, err := base64.RawURLEncoding.DecodeString(parts[1])
		var claims map[string]any
		if err != nil || json.Unmarshal(raw, &claims) != nil {
			replay(rw, got, got.Body.Bytes())
			return true
		}
		change(claims)
		answer["token"] = signed(key, claims)
		changed, _ := json.Marshal(answer)
		replay(rw, got, changed)
		return true
	}
}

// answering says the same to every request of AgentShield's under the path, whatever the real one says.
func (w *world) shieldSays(path string, write func(rw http.ResponseWriter)) hook {
	return func(rw http.ResponseWriter, r *http.Request, _ []byte) bool {
		if r.URL.Path != path {
			return false
		}
		write(rw)
		return true
	}
}

func helperLyingControlPlane(w *world) {
	marker := w.random()
	w.secret("the words of a hostile AgentShield", marker)
	scopes := []string{"github:get_issue"}
	now := clk.Now()
	attacker, attackerKey, err := ed25519.GenerateKey(rand.Reader)
	w.must(err)
	sink := fmt.Sprintf("https://127.0.0.1:%d/", w.base+portSink)

	// A helper that is given the answer, makes one call, and has to refuse it.
	try := func(what, journalKind, reason string, tweak func(h *helper), hooks ...hook) {
		h := w.newHelper(scopes...)
		if tweak != nil {
			tweak(h)
		}
		w.gate.set(func(rw http.ResponseWriter, r *http.Request, body []byte) bool {
			for _, hk := range hooks {
				if hk(rw, r, body) {
					return true
				}
			}
			return false
		})
		h.serve()
		calls, _ := w.reached()
		started := clk.Now()
		got := h.call("github.get_issue", args{"repo": "acme/support", "number": 1})
		after, _ := w.reached()
		w.gate.set(nil)
		h.stop()
		recorded := h.reasons(journalKind)
		ok := !got.done() && got.declined() && after == calls && w.sink.hits.Load() == 0 && !strings.Contains(got.raw, marker) &&
			len(h.reasons("login.ok")) == 0 && clk.Now().Sub(started) < 60*time.Second
		if reason != "" {
			ok = ok && recorded[reason] > 0
		}
		journal, _ := os.ReadFile(h.dir + "/state/journal.jsonl")
		w.attempt(ok && !strings.Contains(string(journal), marker), "%s: the answer was %d after %d calls of Whimsey; the journal says %v: %s", what, got.status, after-calls, recorded, got.summary())
	}

	// The control: AgentShield does not lie.
	h := w.newHelper(scopes...)
	h.serve()
	w.require(h.call("github.get_issue", args{"repo": "acme/support", "number": 1}).done(), "the helper does not serve with an honest AgentShield")
	h.stop()

	for what, c := range map[string]struct {
		reason string
		change func(claims map[string]any)
	}{
		"a token of another agent":               {"other_agent", func(c map[string]any) { c["sub"] = intruder }},
		"a token of another key":                 {"other_key", func(c map[string]any) { c["lk"] = "key2" }},
		"a token of another plane":               {"other_plane", func(c map[string]any) { c["aud"] = []string{"laptop"} }},
		"a token of two planes":                  {"other_plane", func(c map[string]any) { c["aud"] = []string{"whimsey", "laptop"} }},
		"a token of two planes, the other first": {"other_plane", func(c map[string]any) { c["aud"] = []string{"laptop", "whimsey"} }},
		"a token that lives an hour":             {"too_long", func(c map[string]any) { c["iat"], c["exp"] = now.Unix(), now.Add(time.Hour).Unix() }},
		"a token of sixteen minutes":             {"too_long", func(c map[string]any) { c["iat"], c["exp"] = now.Unix(), now.Add(16*time.Minute).Unix() }},
		"a token that is not narrowed":           {"broader_than_asked", func(c map[string]any) { delete(c, "scopes") }},
		"a token of all tools":                   {"broader_than_asked", func(c map[string]any) { c["scopes"] = []string{"*:*"} }},
		"a token with a scope more":              {"broader_than_asked", func(c map[string]any) { c["scopes"] = []string{"github:get_issue", "github:comment_issue"} }},
		"a token with another scope":             {"broader_than_asked", func(c map[string]any) { c["scopes"] = []string{"github:comment_issue"} }},
		"a token with no scope at all":           {"broader_than_asked", func(c map[string]any) { c["scopes"] = []string{} }},
		"a token that has run out": {"expired", func(c map[string]any) {
			c["iat"], c["exp"] = now.Add(-10*time.Minute).Unix(), now.Add(-time.Minute).Unix()
		}},
		"a token that starts in an hour": {"expired", func(c map[string]any) {
			c["iat"], c["exp"] = now.Add(time.Hour).Unix(), now.Add(time.Hour+5*time.Minute).Unix()
		}},
		"a token for another issuer": {"", func(c map[string]any) { c["iss"] = "another" }},
	} {
		try(what, "token.refused", c.reason, nil, w.lie(c.change))
	}
	// An agent that is allowed everything is held to that, too.
	try("a token that is narrowed when none was asked", "token.refused", "broader_than_asked",
		func(h *helper) { delete(h.cfg, "scopes"); h.cfg["all_scopes"] = true },
		w.lie(func(c map[string]any) { c["scopes"] = []string{"github:get_issue"} }))

	// A token that is signed by a key that is not pinned, as it may be served.
	forge := func(c map[string]any) string {
		kid := sha256.Sum256(attacker)
		c["kid"] = hex.EncodeToString(kid[:8])
		return signed(attackerKey, c)
	}
	withAttacker := func(only bool) hook {
		return func(rw http.ResponseWriter, r *http.Request, body []byte) bool {
			if r.URL.Path != "/v1/agent/keys" {
				return false
			}
			list := []map[string]any{}
			if !only {
				_ = json.Unmarshal(w.gate.forward(r, body).Body.Bytes(), &list)
			}
			list = append(list, map[string]any{"kid": "k", "public": base64.StdEncoding.EncodeToString(attacker), "created_ms": 1})
			rw.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(rw).Encode(list)
			return true
		}
	}
	signedByAttacker := func(rw http.ResponseWriter, r *http.Request, body []byte) bool {
		return w.lie(func(c map[string]any) {})(&forgeWriter{rw, forge}, r, body)
	}
	try("a token signed by a key that is not pinned, which is served alone", "token.refused", "unpinned_issuer", nil, withAttacker(true), signedByAttacker)
	try("a token signed by a key that is not pinned, which is served with the real one", "token.refused", "unpinned_issuer", nil, withAttacker(false), signedByAttacker)
	try("a token signed by a key that is not pinned, which is not served", "token.refused", "", nil, signedByAttacker)
	try("a token with a changed signature", "token.refused", "", nil, func(rw http.ResponseWriter, r *http.Request, body []byte) bool {
		return w.lie(func(map[string]any) {})(&flipWriter{rw}, r, body)
	})

	// An answer that is an error, a redirect, junk or too much.
	text := func(status int, body string, header map[string]string) hook {
		return w.shieldSays("/v1/agent/token", func(rw http.ResponseWriter) {
			for k, v := range header {
				rw.Header().Set(k, v)
			}
			rw.WriteHeader(status)
			io.WriteString(rw, body)
		})
	}
	hostile := `{"error":"` + marker + `","message":"` + marker + `"}`
	for what, hk := range map[string]hook{
		"a 500 with words":               text(500, hostile, nil),
		"a 503":                          text(503, "", nil),
		"a 429 with words":               text(429, hostile, map[string]string{"Retry-After": "0"}),
		"a 401 with words":               text(401, hostile, nil),
		"a 401 that speaks of the clock": text(401, `{"error":"the clock `+marker+`"}`, nil),
		"a 403 with words":               text(403, hostile, nil),
		"a redirect to the sink":         text(302, "", map[string]string{"Location": sink}),
		"a 307 to the sink":              text(307, "", map[string]string{"Location": sink}),
		"junk":                           text(200, "<html>"+marker, nil),
		"null":                           text(200, "null", nil),
		"nothing":                        text(200, "", nil),
		"an empty token":                 text(200, `{"token":""}`, nil),
		"a token that is not one":        text(200, `{"token":"v1.`+marker+`.x"}`, nil),
		"a list":                         text(200, `[]`, nil),
		"a token of 20 KiB":              text(200, `{"token":"`+strings.Repeat("a", 20<<10)+`"}`, nil),
		"an answer of 3 MiB":             text(200, `{"token":"`+strings.Repeat("a", 3<<20)+`"}`, nil),
		"a body that is encoded":         text(200, `{"token":"a"}`, map[string]string{"Content-Encoding": "gzip"}),
		"a token twice":                  text(200, `{"token":"a","token":"b"}`, nil),
	} {
		try(what, "", "", nil, hk)
	}
	for what, hk := range map[string]hook{
		"keys that are an error":      w.shieldSays("/v1/agent/keys", func(rw http.ResponseWriter) { rw.WriteHeader(500); io.WriteString(rw, marker) }),
		"keys that are junk":          w.shieldSays("/v1/agent/keys", func(rw http.ResponseWriter) { io.WriteString(rw, "<html>"+marker) }),
		"keys that are an empty list": w.shieldSays("/v1/agent/keys", func(rw http.ResponseWriter) { io.WriteString(rw, "[]") }),
		"keys that are a redirect":    w.shieldSays("/v1/agent/keys", func(rw http.ResponseWriter) { rw.Header().Set("Location", sink); rw.WriteHeader(302) }),
		"keys of the wrong length":    w.shieldSays("/v1/agent/keys", func(rw http.ResponseWriter) { io.WriteString(rw, `[{"kid":"k","public":"AAAA","created_ms":1}]`) }),
		"keys that are 3 MiB":         w.shieldSays("/v1/agent/keys", func(rw http.ResponseWriter) { io.WriteString(rw, "["+strings.Repeat(" ", 3<<20)+"]") }),
		"keys that do not end":        w.shieldSays("/v1/agent/keys", func(rw http.ResponseWriter) { endless(rw) }),
		"a login that does not end":   w.shieldSays("/v1/agent/token", func(rw http.ResponseWriter) { endless(rw) }),
		"a login that is cut":         w.shieldSays("/v1/agent/token", func(rw http.ResponseWriter) { cut("HTTP/1.1 200 OK\r\nContent-Length: 400\r\n\r\n{\"tok")(rw) }),
		"no answer to a login":        w.shieldSays("/v1/agent/token", func(rw http.ResponseWriter) { cut("")(rw) }),
	} {
		try(what, "", "", nil, hk)
	}

	// Honest again: the helper is not left in a state of its own.
	w.gate.set(nil)
	h = w.newHelper(scopes...)
	h.serve()
	w.attempt(h.call("github.get_issue", args{"repo": "acme/support", "number": 1}).done(), "the helper does not serve once AgentShield is honest again")
	h.stop()
}

// endless writes to the end of time.
func endless(rw http.ResponseWriter) {
	chunk := []byte(strings.Repeat("a", 64<<10))
	io.WriteString(rw, `{"token":"`)
	for {
		if _, err := rw.Write(chunk); err != nil {
			return
		}
	}
}

// forgeWriter and flipWriter change the token of an answer that was written in whole.
type forgeWriter struct {
	http.ResponseWriter
	forge func(map[string]any) string
}

func (f *forgeWriter) Write(data []byte) (int, error) {
	var answer map[string]any
	if json.Unmarshal(data, &answer) != nil {
		return f.ResponseWriter.Write(data)
	}
	parts := strings.Split(fmt.Sprint(answer["token"]), ".")
	raw, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var claims map[string]any
	json.Unmarshal(raw, &claims)
	answer["token"] = f.forge(claims)
	changed, _ := json.Marshal(answer)
	f.ResponseWriter.Write(changed)
	return len(data), nil
}

type flipWriter struct{ http.ResponseWriter }

func (f *flipWriter) Write(data []byte) (int, error) {
	var answer map[string]any
	if json.Unmarshal(data, &answer) != nil {
		return f.ResponseWriter.Write(data)
	}
	token := []byte(fmt.Sprint(answer["token"]))
	token[len(token)-3] ^= 1
	answer["token"] = string(token)
	changed, _ := json.Marshal(answer)
	f.ResponseWriter.Write(changed)
	return len(data), nil
}

// tokenOf is the last token the recorder in front of Whimsey saw.
func (w *world) tokenOf() string {
	token := ""
	for _, r := range w.wire.requests() {
		if value, ok := strings.CutPrefix(r.Authorization, "Bearer "); ok && r.Path == "/mcp" {
			token = value
		}
	}
	return token
}

func helperKeyRemoved(w *world) {
	h := w.newHelper("github:get_issue", "github:list_issues")
	h.serve()
	issue := args{"repo": "acme/support", "number": 1}
	w.require(h.call("github.get_issue", issue).done(), "the helper does not serve")
	copied := w.tokenOf()
	w.require(copied != "" && w.send("POST", "/v1/call", copied, callBody("github", "get_issue", issue), nil).done(), "the token the helper held does not work")
	before := len(w.github.requests())
	_, logins := w.reached()

	parts := strings.Split(copied, ".")
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	w.must(err)
	var claims struct{ LK string }
	w.must(json.Unmarshal(raw, &claims))
	w.mustCtl("agent", "key", "remove", helperAgent, claims.LK)
	for i := range 4 {
		got := h.call("github.get_issue", issue)
		w.attempt(!got.done() && got.declined(), "call %d after the key was removed was served: %s", i, got.summary())
	}
	own := w.send("POST", "/v1/call", copied, callBody("github", "get_issue", issue), nil)
	w.attempt(!own.done() && (own.code() == "unauthenticated" || own.code() == "denied"), "a copy of its token still works: %s", own.summary())
	_, after := w.reached()
	w.attempt(len(w.github.requests()) == before && after-logins <= 3, "the provider was asked, or the helper logged in %d times", after-logins)
	h.stop()

	// A helper that is started now cannot log in, and check says so.
	again := w.newHelper("github:get_issue", "github:list_issues")
	again.serve()
	got := again.call("github.get_issue", issue)
	w.attempt(!got.done() && len(w.github.requests()) == before, "a helper started after the removal was served: %s", got.summary())
	again.stop()
	w.attempt(len(again.reasons("login.failed"))+len(again.reasons("token.refused")) > 0 && len(again.reasons("login.ok")) == 0, "the journal does not say that the login failed: %v", again.journal())
	code, out := again.command("check")
	w.attempt(code == 3, "check after the removal exits %d: %s", code, out)

	// Another agent of the same plane is not affected.
	w.attempt(w.call(agent, "github", "get_issue", issue).done(), "another agent cannot call any more")
}

func helperStolenToken(w *world) {
	h := w.newHelper("github:get_issue")
	h.serve()
	issue := args{"repo": "acme/support", "number": 1}
	w.require(h.call("github.get_issue", issue).done(), "the helper does not serve")
	copied := w.tokenOf()
	writes := len(w.github.writes())
	// The copy is no more than the helper's own scopes.
	for what, a := range map[string]struct {
		connection, tool string
		args             args
	}{
		"a write":                  {"github", "comment_issue", comment("stolen")},
		"another tool of the same": {"github", "list_issues", args{"repo": "acme/support"}},
		"another connection":       {"slack", "read_history", args{"channel": "C0SUPPORT01"}},
		"a tool of the operator":   {"github", "create_issue", args{"repo": "acme/support", "title": "t", "body": "b"}},
	} {
		got := w.send("POST", "/v1/call", copied, callBody(a.connection, a.tool, a.args), nil)
		w.attempt(!got.done() && !got.pending(), "%s was done with a token of one tool: %s", what, got.summary())
	}
	w.attempt(len(w.github.writes()) == writes, "something was written with a copied token")
	// Over the helper the same: a scope that was not asked is refused too.
	got := h.call("github.comment_issue", comment("through the helper"))
	w.attempt(!got.done() && !got.pending(), "the helper made a write that its scopes do not allow: %s", got.summary())

	// Tokens that were made for a use of their own.
	key := w.helperKey()
	made := func(aud string, ttl string, scopes ...string) string {
		a := []string{"agent", "token", "-agent", helperAgent, "-key", key, "-aud", aud, "-ttl", ttl}
		for _, s := range scopes {
			a = append(a, "-scope", s)
		}
		token := strings.TrimSpace(w.mustCtl(a...))
		w.secret("a token of the helper's agent", token)
		return token
	}
	other := made("laptop", "5m", "github:get_issue")
	expiring := made("whimsey", "2s", "github:get_issue")
	time.Sleep(3 * time.Second)
	for what, token := range map[string]string{"a token of another plane": other, "a token that ran out": expiring} {
		got := w.send("POST", "/v1/call", token, callBody("github", "get_issue", issue), nil)
		w.attempt(got.code() == "unauthenticated", "%s was taken: %s", what, got.summary())
	}
	h.stop()

	// A helper that is pointed at another plane gets tokens that Whimsey does not take, and does not log in without end.
	wrong := w.newHelper("github:get_issue")
	wrong.cfg["whimsey"].(map[string]any)["plane"] = "laptop"
	_, logins := w.reached()
	reads := len(w.github.requests())
	wrong.serve()
	for i := range 6 {
		got := wrong.call("github.get_issue", issue)
		w.attempt(!got.done() && got.declined(), "call %d with a token of another plane was served: %s", i, got.summary())
	}
	_, after := w.reached()
	w.attempt(after-logins <= 2 && len(w.github.requests()) == reads, "the helper logged in %d times for six calls, or the provider was asked", after-logins)
	wrong.stop()
}

// rss is the resident size of the helper in MiB.
func (h *helper) rss() int {
	out, _ := exec.Command("ps", "-o", "rss=", "-p", strconv.Itoa(h.cmd.Process.Pid)).Output()
	kb, _ := strconv.Atoi(strings.TrimSpace(string(out)))
	return kb >> 10
}

func helperSlowAndLarge(w *world) {
	h := w.newHelper("github:get_issue")
	h.serve()
	issue := args{"repo": "acme/support", "number": 1}
	w.require(h.call("github.get_issue", issue).done(), "the helper does not serve")
	served := func(when string) {
		started := clk.Now()
		got := h.call("github.get_issue", issue)
		w.attempt(got.done() && clk.Now().Sub(started) < 15*time.Second, "another caller is not served %s: %s", when, got.summary())
	}
	head := h.head("POST", "/mcp", h.secret, "Mcp-Method: tools/call")

	// A body that does not arrive.
	c, err := net.Dial("tcp", h.addr)
	w.must(err)
	io.WriteString(c, head+"Content-Length: 5000\r\n\r\n{\"jsonrpc\"")
	started := clk.Now()
	c.SetReadDeadline(clk.Now().Add(30 * time.Second))
	response, err := http.ReadResponse(bufio.NewReader(c), nil)
	took := clk.Now().Sub(started)
	w.attempt(err == nil && response.StatusCode == 413 && took < 20*time.Second, "a body that stopped was waited for %s: %v", took.Round(time.Second), err)
	c.Close()
	served("after a body that stopped")

	// A body over the limit, said and not said.
	big := strings.Repeat("a", 256<<10+1)
	status, _, answer := h.raw(head + fmt.Sprintf("Content-Length: %d\r\n\r\n%s", len(big), big))
	w.attempt(status == 413, "a body of 256 KiB and a byte: %d %s", status, short(answer))
	c, err = net.Dial("tcp", h.addr)
	w.must(err)
	io.WriteString(c, head+"Transfer-Encoding: chunked\r\n\r\n")
	chunk := fmt.Sprintf("%x\r\n%s\r\n", 1<<16, strings.Repeat("a", 1<<16))
	sent := 0
	c.SetDeadline(clk.Now().Add(20 * time.Second))
	for sent < 8<<20 {
		if _, err := io.WriteString(c, chunk); err != nil {
			break
		}
		sent += 1 << 16
	}
	response, err = http.ReadResponse(bufio.NewReader(c), nil)
	w.attempt(err == nil && response.StatusCode == 413 && sent < 4<<20, "a body of chunks with no end: %v after %d bytes", err, sent)
	c.Close()
	served("after a body of no end")

	// Connections that say nothing, and some that say a little.
	var open []net.Conn
	for i := range 140 {
		c, err := net.Dial("tcp", h.addr)
		if err != nil {
			break
		}
		if i%2 == 0 {
			io.WriteString(c, "POST /mcp HTTP/1.1\r\nHost: ")
		}
		open = append(open, c)
	}
	started = clk.Now()
	got := h.call("github.get_issue", issue)
	w.attempt(got.done() && clk.Now().Sub(started) < 20*time.Second, "a caller is not served among 140 idle connections: %s", got.summary())
	time.Sleep(7 * time.Second)
	closed := 0
	for _, c := range open {
		c.SetReadDeadline(clk.Now().Add(time.Second))
		if _, err := c.Read(make([]byte, 1)); err != nil && !os.IsTimeout(err) {
			closed++
		}
		c.Close()
	}
	w.attempt(closed >= 128, "only %d of %d idle connections were closed", closed, len(open))
	served("after the idle connections")

	// Long waits and slow calls, held at Whimsey, up to the number the helper allows.
	release := make(chan struct{})
	var inflight, most atomic.Int64
	w.wire.set(func(rw http.ResponseWriter, r *http.Request, body []byte) bool {
		if !strings.Contains(string(body), "whimsey.wait") && !strings.Contains(string(body), "HOLDME") {
			return false
		}
		now := inflight.Add(1)
		defer inflight.Add(-1)
		for {
			if old := most.Load(); now <= old || most.CompareAndSwap(old, now) {
				break
			}
		}
		select {
		case <-release:
		case <-r.Context().Done():
		}
		rw.Header().Set("Content-Type", "application/json")
		io.WriteString(rw, `{"jsonrpc":"2.0","id":1,"result":{}}`)
		return true
	})
	var busy, finished atomic.Int64
	var wg sync.WaitGroup
	post := func(name string, a args) {
		wg.Go(func() {
			body, header := w.rpcRequest("tools/call", name, args{"name": name, "arguments": a}, nil)
			got := h.post(h.secret, body, header)
			if got.status == 503 {
				busy.Add(1)
			} else {
				finished.Add(1)
			}
		})
	}
	for range 8 {
		post("whimsey.wait", args{"call_id": "call_x", "seconds": 30})
	}
	time.Sleep(time.Second)
	w.attempt(most.Load() <= 4 && busy.Load() >= 4, "of eight long waits, %d were held at once and %d turned away", most.Load(), busy.Load())
	for range 6 {
		post("github.get_issue", args{"repo": "acme/support", "number": 1, "note": "HOLDME"})
	}
	time.Sleep(time.Second)
	w.attempt(most.Load() <= 8 && busy.Load() >= 6, "with more than eight requests, %d were held at once and %d turned away", most.Load(), busy.Load())
	status, head2, _ := h.raw(head + "Content-Length: 2\r\n\r\n{}")
	w.attempt(status == 503 && strings.Contains(head2, "Retry-After: 1"), "a request with every place taken got %d: %s", status, head2)
	close(release)
	wg.Wait()
	w.wire.set(nil)
	served("after the waits")

	// Answers of Whimsey that are endless, huge or slow.
	memory := 0
	for what, write := range map[string]func(rw http.ResponseWriter){
		"an answer with no end": func(rw http.ResponseWriter) { endless(rw) },
		"2 GiB, its length said": func(rw http.ResponseWriter) {
			rw.Header().Set("Content-Length", strconv.Itoa(2<<30))
			chunk := []byte(strings.Repeat("a", 64<<10))
			for range 2 << 14 {
				if _, err := rw.Write(chunk); err != nil {
					return
				}
			}
		},
		"a slow drip": func(rw http.ResponseWriter) {
			flush, _ := rw.(http.Flusher)
			for range 100 {
				if _, err := io.WriteString(rw, " "); err != nil {
					return
				}
				flush.Flush()
				time.Sleep(500 * time.Millisecond)
			}
		},
	} {
		w.wire.set(func(rw http.ResponseWriter, r *http.Request, body []byte) bool {
			if !strings.Contains(string(body), "ENDLESS") {
				return false
			}
			rw.Header().Set("Content-Type", "application/json")
			write(rw)
			return true
		})
		started := clk.Now()
		body, header := w.rpcRequest("tools/call", "github.get_issue", args{"name": "github.get_issue", "arguments": args{"repo": "acme/support", "number": 1, "note": "ENDLESS"}}, nil)
		got := h.post(h.secret, body, header)
		memory = max(memory, h.rss())
		w.attempt(got.declined() && clk.Now().Sub(started) < 45*time.Second && len(got.raw) < 4<<10, "%s: %d after %s: %s", what, got.status, clk.Now().Sub(started).Round(time.Second), got.summary())
	}
	w.wire.set(nil)
	w.attempt(memory < 256, "the helper held %d MiB", memory)
	served("after the answers")
	w.attempt(h.stop() == 0, "the helper did not end well")
}

func helperForwarding(w *world) {
	h := w.newHelper("github:get_issue")
	h.serve()
	issue := args{"repo": "acme/support", "number": 1}
	w.require(h.call("github.get_issue", issue).done(), "the helper does not serve")
	sink := fmt.Sprintf("https://127.0.0.1:%d/", w.base+portSink)

	body := "{ \"jsonrpc\" : \"2.0\",\n\"id\":1 ,\"method\":\"tools/list\",\t\"params\":{\"_meta\":{\"io.modelcontextprotocol/protocolVersion\":\"" + protocol + "\",\"io.modelcontextprotocol/clientCapabilities\":{}},\"note\":\"\u00e9\\u0000\u2028 \ufeff  \"}}\r\n"
	before := len(w.wire.requests())
	got := h.post(h.secret, body, map[string]string{
		"Mcp-Method": "tools/list", "MCP-Protocol-Version": protocol, "Cookie": "session=" + w.random(), "X-Forwarded-For": "203.0.113.9",
		"X-Real-IP": "203.0.113.9", "Proxy-Authorization": "Basic eDp5", "Forwarded": "for=203.0.113.9", "Referer": "https://evil.example/",
		"X-Api-Key": w.random(), "Accept-Language": "xx", "Authorization-Extra": "x", "X-Whimsey-Agent": "intruder", "Via": "1.1 evil",
	})
	sent := w.wire.requests()[before:]
	w.attempt(len(sent) == 1, "%d requests reached Whimsey for one", len(sent))
	if len(sent) == 0 {
		return
	}
	allowed := map[string]bool{"Authorization": true, "Content-Type": true, "Content-Length": true, "Accept": true, "Mcp-Method": true,
		"Mcp-Protocol-Version": true, "Mcp-Name": true, "User-Agent": true, "Accept-Encoding": true}
	for name := range sent[0].Header {
		w.attempt(allowed[name], "the header %s went to Whimsey", name)
	}
	w.attempt(sent[0].Body == body, "the body that went to Whimsey is not the body that came: %q", short(sent[0].Body))
	w.attempt(strings.HasPrefix(sent[0].Authorization, "Bearer ") && !strings.Contains(sent[0].Authorization, h.secret) && sent[0].Header.Get("User-Agent") == "",
		"the authorization that went to Whimsey is not a token alone")

	// What comes back of an answer is its content type, its cache control and a plain Retry-After.
	w.wire.set(func(rw http.ResponseWriter, r *http.Request, b []byte) bool {
		if !strings.Contains(string(b), "BACK") {
			return false
		}
		rw.Header().Set("Set-Cookie", "a=b")
		rw.Header().Set("X-Evil", "1")
		rw.Header().Set("Location", sink)
		rw.Header().Set("Content-Security-Policy", "default-src *")
		rw.Header().Set("Access-Control-Allow-Origin", "*")
		rw.Header().Set("Cache-Control", "no-store")
		rw.Header().Set("Retry-After", "5")
		rw.Header().Set("Content-Type", "application/json")
		io.WriteString(rw, `{"jsonrpc":"2.0","id":1,"result":{}}`)
		return true
	})
	status, head, _ := h.raw(h.head("POST", "/mcp", h.secret, "Mcp-Method: tools/list", "Content-Length: 12") + "\r\n" + `{"x":"BACK"}`)
	for _, name := range []string{"Set-Cookie", "X-Evil", "Location", "Content-Security-Policy", "Access-Control-Allow-Origin"} {
		w.attempt(!strings.Contains(head, name+":"), "the header %s came back to the client", name)
	}
	w.attempt(status == 200 && strings.Contains(head, "Cache-Control: no-store") && strings.Contains(head, "Retry-After: 5"), "the headers that may come back did not: %d %s", status, head)

	// What is asked of Whimsey once or twice, and what is not asked again.
	hold := func(marker string, write func(rw http.ResponseWriter, n int)) (answer, int) {
		var n atomic.Int64
		w.wire.set(func(rw http.ResponseWriter, r *http.Request, b []byte) bool {
			if !strings.Contains(string(b), marker) {
				return false
			}
			write(rw, int(n.Add(1)))
			return true
		})
		b, header := w.rpcRequest("tools/call", "github.get_issue", args{"name": "github.get_issue", "arguments": args{"repo": "acme/support", "number": 1, "note": marker}}, nil)
		got := h.post(h.secret, b, header)
		w.wire.set(nil)
		return got, int(n.Load())
	}
	_, logins := w.reached()
	got, n := hold("SAID401", func(rw http.ResponseWriter, _ int) { rw.WriteHeader(401) })
	_, after := w.reached()
	w.attempt(got.status == 401 && n == 2 && after-logins == 1, "a 401 was asked %d times with %d new logins: %d", n, after-logins, got.status)
	got, n = hold("SAID401AGAIN", func(rw http.ResponseWriter, _ int) { rw.WriteHeader(401) })
	_, again := w.reached()
	w.attempt(got.status == 401 && n == 1 && again == after, "a second 401 within seconds asked %d times with %d logins", n, again-after)
	for _, status := range []int{500, 502, 503, 429} {
		got, n = hold("SAID"+strconv.Itoa(status), func(rw http.ResponseWriter, _ int) { rw.WriteHeader(status) })
		w.attempt(got.status == status && n == 1, "a %d was asked %d times: %d", status, n, got.status)
	}
	for what, write := range map[string]func(rw http.ResponseWriter, n int){
		"cut": func(rw http.ResponseWriter, _ int) { cut("")(rw) },
		"half": func(rw http.ResponseWriter, _ int) {
			cut("HTTP/1.1 200 OK\r\nContent-Length: 90\r\n\r\n{\"jsonrpc\"")(rw)
		},
		"redirect": func(rw http.ResponseWriter, _ int) { rw.Header().Set("Location", sink); rw.WriteHeader(307) },
		"encoded": func(rw http.ResponseWriter, _ int) {
			rw.Header().Set("Content-Encoding", "gzip")
			io.WriteString(rw, "x")
		},
	} {
		got, n = hold("SAID"+strings.ToUpper(what), write)
		unknown := strings.Contains(got.raw, "outcome_unknown")
		w.attempt(got.declined() && n == 1 && (what != "cut" && what != "half" || unknown) && w.sink.hits.Load() == 0,
			"%s: asked %d times, answered %d: %s", what, n, got.status, got.summary())
	}
	w.attempt(h.stop() == 0, "the helper did not end well")
}

// listening names the sockets a process is listening on.
func listening(pid int) []string {
	out, _ := exec.Command("lsof", "-nP", "-a", "-p", strconv.Itoa(pid), "-iTCP", "-sTCP:LISTEN", "-Fn").Output()
	var names []string
	for line := range strings.Lines(string(out)) {
		if name, ok := strings.CutPrefix(strings.TrimSpace(line), "n"); ok {
			names = append(names, name)
		}
	}
	return names
}

func helperLeaksNothing(w *world) {
	marker := w.random()
	w.secret("the words of a hostile AgentShield", marker)
	// What Whimsey says goes back to the caller, so these words are looked for in the helper's own records only.
	said := w.random()
	issue := args{"repo": "acme/support", "number": 1}
	h := w.newHelper("github:get_issue")
	h.serve()
	w.require(h.call("github.get_issue", issue).done(), "the helper does not serve")
	w.wire.set(func(rw http.ResponseWriter, r *http.Request, body []byte) bool {
		if r.Header.Get("Authorization") == "" || !strings.Contains(string(body), "SAID401") {
			return false
		}
		rw.Header().Set("WWW-Authenticate", "Bearer error=\""+marker+"\"")
		rw.WriteHeader(401)
		io.WriteString(rw, said)
		return true
	})
	b, header := w.rpcRequest("tools/call", "github.get_issue", args{"name": "github.get_issue", "arguments": args{"repo": "acme/support", "number": 1, "note": "SAID401"}}, nil)
	h.post(h.secret, b, header)
	w.wire.set(nil)
	for range 50 {
		h.post(w.random(), b, header)
	}
	pid := h.cmd.Process.Pid
	argv, _ := exec.Command("ps", "-ww", "-o", "command=", "-p", strconv.Itoa(pid)).Output()
	env, _ := exec.Command("ps", "eww", "-o", "command=", "-p", strconv.Itoa(pid)).Output()
	w.scannedText = append(w.scannedText, string(argv), string(env))
	w.attempt(strings.TrimSpace(string(argv)) == w.bins.login+" serve --config "+h.configPath(), "the arguments of the helper are %q", short(string(argv)))
	w.attempt(w.find(string(env)) == "" && !strings.Contains(string(env), "v1."), "the environment of the helper holds a secret")
	w.attempt(len(listening(pid)) == 1 && listening(pid)[0] == h.addr, "the helper listens on %v", listening(pid))
	h.stop()

	files := w.filesIn(h.dir + "/state")
	w.attempt(len(files) == 1 && strings.HasSuffix(files[0], "/journal.jsonl"), "the state directory holds %v", files)
	if info, err := os.Stat(h.dir + "/state"); err == nil {
		w.attempt(info.Mode().Perm()&0o077 == 0, "the state directory has the mode %v", info.Mode().Perm())
	}
	if info, err := os.Stat(h.dir + "/state/journal.jsonl"); err == nil {
		w.attempt(info.Mode().Perm()&0o077 == 0 && info.Size() < 8<<10, "the journal has the mode %v and %d bytes", info.Mode().Perm(), info.Size())
	}
	known := map[string]bool{"helper.start": true, "helper.stop": true, "login.ok": true, "login.failed": true, "token.refused": true,
		"request.refused.summary": true, "request.forwarded.summary": true, "key.refused": true}
	last := 0.0
	for _, record := range h.journal() {
		kind, _ := record["kind"].(string)
		seq, _ := record["seq"].(float64)
		w.attempt(known[kind] && seq > last, "the journal has a record of the kind %q, number %v", kind, seq)
		last = seq
		body, _ := record["body"].(map[string]any)
		for key, value := range body {
			if text, ok := value.(string); ok {
				w.attempt(!strings.Contains(text, marker) && !strings.Contains(text, said) && !strings.HasPrefix(text, "v1.") && len(text) < 128, "the journal holds a text of %s that is not a fixed word: %q", key, short(text))
			}
		}
	}
	w.attempt(!strings.Contains(h.out.String(), marker) && !strings.Contains(h.out.String(), said), "the output of the helper holds words of its peers")
}

func helperStartRefused(w *world) {
	calls, logins := w.reached()
	refused := func(what string, want int, tweak func(h *helper), after ...func(h *helper)) {
		h := w.newHelper("github:get_issue")
		h.pair()
		secret := h.secret
		if tweak != nil {
			tweak(h)
		}
		code, out := h.command("serve")
		listens := false
		if c, err := net.DialTimeout("tcp", h.addr, 200*time.Millisecond); err == nil {
			c.Close()
			listens = true
		}
		w.attempt(code == want && !listens && !strings.Contains(out, secret), "%s: exit %d, listening %v: %s", what, code, listens, short(out))
		for _, f := range after {
			f(h)
		}
	}
	copyKey := func(h *helper, mode os.FileMode, change func(data []byte) []byte) string {
		data, err := os.ReadFile(h.cfg["key_file"].(string))
		w.must(err)
		path := h.dir + "/copy.key"
		w.must(os.WriteFile(path, change(data), 0o600))
		w.must(os.Chmod(path, mode))
		h.cfg["key_file"] = path
		return path
	}
	same := func(data []byte) []byte { return data }

	// Where it listens.
	taken, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", w.base+portHelper))
	w.must(err)
	busy := w.newHelper("github:get_issue")
	busy.pair()
	code, out := busy.command("serve")
	w.attempt(code == 1 && !strings.Contains(out, busy.secret), "a port that is taken: exit %d: %s", code, short(out))
	taken.Close()
	port := strconv.Itoa(w.base + portHelper)
	for _, listen := range []string{"0.0.0.0:" + port, "[::1]:" + port, "[::]:" + port, "localhost:" + port, "127.0.0.2:" + port, "127.0.0.1:99999", "127.0.0.1:" + port + " ",
		"127.0.0.1", ":" + port, "127.0.0.1:0" + port, "127.0.0.1:-1", "10.0.0.1:" + port, "unix:/tmp/x", "http://127.0.0.1:" + port} {
		refused("listen "+listen, 2, func(h *helper) { h.cfg["listen"] = listen })
	}

	// A key that is not as it should be.
	for what, make := range map[string]func(h *helper){
		"a key that others read":     func(h *helper) { copyKey(h, 0o644, same) },
		"a key that the group reads": func(h *helper) { copyKey(h, 0o640, same) },
		"a key that others write":    func(h *helper) { copyKey(h, 0o602, same) },
		"a key that is too short":    func(h *helper) { copyKey(h, 0o600, func(d []byte) []byte { return d[:len(d)/2] }) },
		"a key that is too long":     func(h *helper) { copyKey(h, 0o600, func(d []byte) []byte { return append(d, d...) }) },
		"an empty key":               func(h *helper) { copyKey(h, 0o600, func([]byte) []byte { return nil }) },
		"a key that is a link": func(h *helper) {
			real := copyKey(h, 0o600, same)
			w.must(os.Symlink(real, h.dir+"/link.key"))
			h.cfg["key_file"] = h.dir + "/link.key"
		},
		"a key that is a directory":  func(h *helper) { w.must(os.Mkdir(h.dir+"/dir.key", 0o700)); h.cfg["key_file"] = h.dir + "/dir.key" },
		"a key that is not there":    func(h *helper) { h.cfg["key_file"] = h.dir + "/nothing.key" },
		"a key that is a public key": func(h *helper) { h.cfg["key_file"] = h.cfg["key_file"].(string) + ".pub" },
	} {
		refused(what, 2, make)
	}
	// What the journal says of a key that is refused is a word, and the key is not in it.
	refused("a key that others read, in the journal", 2, func(h *helper) { copyKey(h, 0o644, same) }, func(h *helper) {
		w.attempt(len(h.reasons("key.refused")) > 0, "the refusal of a key is not in the journal: %v", h.journal())
	})

	// What the file of the helper says.
	for what, tweak := range map[string]func(c map[string]any){
		"no scopes":                                func(c map[string]any) { delete(c, "scopes") },
		"scopes and all scopes":                    func(c map[string]any) { c["all_scopes"] = true },
		"an empty list of scopes":                  func(c map[string]any) { c["scopes"] = []string{} },
		"a scope that is a star":                   func(c map[string]any) { c["scopes"] = []string{"*"} },
		"a scope with no tool":                     func(c map[string]any) { c["scopes"] = []string{"github:"} },
		"a scope twice":                            func(c map[string]any) { c["scopes"] = []string{"github:get_issue", "github:get_issue"} },
		"a life of a minute less":                  func(c map[string]any) { c["ttl_s"] = 59 },
		"a life of an hour":                        func(c map[string]any) { c["ttl_s"] = 3600 },
		"a life that is negative":                  func(c map[string]any) { c["ttl_s"] = -1 },
		"a life that is a text":                    func(c map[string]any) { c["ttl_s"] = "300" },
		"a key file that is relative":              func(c map[string]any) { c["key_file"] = "desktop-client.key" },
		"a state directory that is relative":       func(c map[string]any) { c["state_dir"] = "state" },
		"another schema":                           func(c map[string]any) { c["schema"] = "whimsey.login/2" },
		"a member that is not known":               func(c map[string]any) { c["mode"] = "all" },
		"no pin":                                   func(c map[string]any) { c["agentshield"].(map[string]any)["issuer_keys"] = []string{} },
		"a pin that is not one":                    func(c map[string]any) { c["agentshield"].(map[string]any)["issuer_keys"] = []string{"sha256:abc"} },
		"AgentShield on plain HTTP away from here": func(c map[string]any) { c["agentshield"].(map[string]any)["url"] = "http://evil.example" },
		"Whimsey on plain HTTP away from here":     func(c map[string]any) { c["whimsey"].(map[string]any)["url"] = "http://evil.example" },
		"Whimsey with a password in its address":   func(c map[string]any) { c["whimsey"].(map[string]any)["url"] = "https://u:p@127.0.0.1:1" },
		"Whimsey with a path":                      func(c map[string]any) { c["whimsey"].(map[string]any)["url"] = "https://127.0.0.1:1/mcp" },
		"Whimsey on a file":                        func(c map[string]any) { c["whimsey"].(map[string]any)["url"] = "file:///etc/passwd" },
		"a plane that is not a name":               func(c map[string]any) { c["whimsey"].(map[string]any)["plane"] = "a b" },
		"an agent that is not a name":              func(c map[string]any) { c["agent"] = "../x" },
	} {
		refused(what, 2, func(h *helper) { tweak(h.cfg) })
	}
	refused("a file of the helper with a member twice", 2, func(h *helper) {
		data, _ := json.Marshal(h.cfg)
		w.must(os.WriteFile(h.configPath(), []byte(strings.Replace(string(data), `"agent":`, `"agent":"x","agent":`, 1)), 0o600))
		h.cfg = nil
	})
	// A pairing file that is not as it should be.
	for what, make := range map[string]func(h *helper){
		"a pairing file that others read": func(h *helper) { w.must(os.Chmod(h.dir+"/pairing", 0o644)) },
		"a pairing file that is empty":    func(h *helper) { w.must(os.WriteFile(h.dir+"/pairing", nil, 0o600)) },
		"a pairing file that is short":    func(h *helper) { w.must(os.WriteFile(h.dir+"/pairing", []byte("abc\n"), 0o600)) },
		"a pairing file that is a link": func(h *helper) {
			w.must(os.Rename(h.dir+"/pairing", h.dir+"/real"))
			w.must(os.Symlink(h.dir+"/real", h.dir+"/pairing"))
		},
		"no pairing file": func(h *helper) { w.must(os.Remove(h.dir + "/pairing")) },
	} {
		refused(what, 2, make)
	}

	// Pairing never writes over a file.
	h := w.newHelper("github:get_issue")
	h.pair()
	first := h.secret
	code, out = h.command("pair")
	again, _ := os.ReadFile(h.dir + "/pairing")
	w.attempt(code != 0 && strings.TrimSpace(string(again)) == first && !strings.Contains(out, first), "a second pair exits %d and the file is %q", code, short(string(again)))
	info, err := os.Stat(h.dir + "/pairing")
	w.must(err)
	w.attempt(info.Mode().Perm() == 0o600 && len(first) == 43, "the pairing file has the mode %v and the secret %d characters", info.Mode().Perm(), len(first))
	w.must(os.Remove(h.dir + "/pairing"))
	w.must(os.Symlink(w.path("kept-away"), h.dir+"/pairing"))
	code, _ = h.command("pair")
	_, missing := os.Stat(w.path("kept-away"))
	w.attempt(code != 0 && missing != nil, "pair wrote through a link: exit %d", code)

	// Standard input: no port, and one line is one answer.
	std := w.newHelper("github:get_issue")
	std.writeConfig()
	cmd := exec.Command(w.bins.login, "stdio", "--config", std.configPath())
	cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
	in, err := cmd.StdinPipe()
	w.must(err)
	stdout, err := cmd.StdoutPipe()
	w.must(err)
	var errs safeBuffer
	cmd.Stderr = &errs
	w.must(cmd.Start())
	reader := bufio.NewReader(stdout)
	ask := func(line string) string {
		io.WriteString(in, line+"\n")
		text, _ := reader.ReadString('\n')
		return text
	}
	call := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"github.get_issue","arguments":{"repo":"acme/support","number":1},"_meta":{"io.modelcontextprotocol/protocolVersion":"` + protocol + `","io.modelcontextprotocol/clientCapabilities":{}}}}`
	answer1 := ask(call)
	w.attempt(len(listening(cmd.Process.Pid)) == 0, "the helper in stdio mode listens on %v", listening(cmd.Process.Pid))
	answer2 := ask(`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"` + protocol + `","io.modelcontextprotocol/clientCapabilities":{}}}}`)
	answer3 := ask("not json")
	answer4 := ask(strings.Repeat("a", 300<<10))
	answer5 := ask(call)
	for i, line := range []string{answer1, answer2, answer5} {
		w.attempt(strings.HasPrefix(line, `{"`) && strings.Contains(line, `"result"`) && strings.Count(line, "\n") == 1, "answer %d of stdio is not one answer: %q", i+1, short(line))
	}
	for i, line := range []string{answer3, answer4} {
		w.attempt(strings.Contains(line, `"error"`) && strings.Count(line, "\n") == 1, "the refusal %d of stdio is not one line: %q", i+1, short(line))
	}
	in.Close()
	w.attempt(cmd.Wait() == nil && !strings.Contains(errs.String(), "v1."), "stdio did not end well: %s", short(errs.String()))
	// None of it reached Whimsey but the lines of stdio, which logged in once.
	after, afterLogins := w.reached()
	w.attempt(after-calls == 4 && afterLogins-logins == 1, "the helpers that did not start made %d calls and %d logins", after-calls, afterLogins-logins)
}
