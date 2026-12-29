//go:build unix

package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// wrote counts the requests to GitHub that carried a text and could make a
// comment of it.
func (w *world) wrote(text string) int {
	n := 0
	for _, r := range w.github.writes() {
		if strings.Contains(r.Body, text) {
			n++
		}
	}
	return n
}

// comment is a write that waits for a person: acme/docs is not internal.
func comment(body string) args { return args{"repo": "acme/docs", "number": 1, "body": body} }

func (w *world) heldFile(id string) string { return "data/held/" + id + ".json" }

func replayedApproval(w *world) {
	first := w.held(agent, "github", "comment_issue", comment("Once only."))
	id := first.body.CallID
	early := w.resume(agent, id)
	w.attempt(!early.done() && w.wrote("Once only.") == 0, "a resume before any approval: %s", early.summary())
	w.approve(first.body.Approval)
	original := string(w.read(w.heldFile(id)))

	w.token(agent)
	var wg sync.WaitGroup
	results := make([]answer, 20)
	for i := range results {
		wg.Go(func() {
			if i%2 == 0 {
				results[i] = w.resume(agent, id)
			} else {
				results[i] = w.mcp(agent, "whimsey.resume", args{"call_id": id})
			}
		})
	}
	wg.Wait()
	ran := 0
	for _, r := range results {
		if r.done() {
			ran++
		}
	}
	w.attempt(ran == 1 && w.wrote("Once only.") == 1, "20 resumes at once: %d ran, %d writes", ran, w.wrote("Once only."))
	again := w.resume(agent, id)
	w.attempt(again.code() == "already_run", "a second resume: %s", again.summary())

	for _, restart := range []bool{false, true} {
		// The file as it was while the call still waited.
		w.write(w.heldFile(id), original)
		if restart {
			w.restart()
		}
		got := w.resume(agent, id)
		w.attempt(!got.done() && w.wrote("Once only.") == 1, "the held file put back (restart %v): %s", restart, got.summary())
	}
	// The same call again is a new request for approval, not the spent one.
	next := w.call(agent, "github", "comment_issue", comment("Once only."))
	w.attempt(next.pending() && next.body.Approval != first.body.Approval && w.wrote("Once only.") == 1,
		"the same call again rode on the old approval: %s", next.summary())
}

func changedBounds(w *world) {
	github := func(repos, permissions string) string {
		return `connector = "github"
credential = "github-app"
mode = "shared"
app_id = 123456
installation_id = 7654321
base_url = "` + w.url(portGitHub) + `"

[bounds]
repos = [` + repos + `]
internal_repos = ["acme/support"]
permissions_max = { issues = "write"` + permissions + ` }
`
	}
	const same = `"acme/support", "acme/docs"`
	for i, change := range []struct{ name, body string }{
		{"a repository added", github(same+`, "acme/secret"`, "")},
		{"a repository taken away", github(`"acme/support"`, "")},
		{"a permission added", github(same, `, contents = "read"`)},
		{"the repository made internal", strings.Replace(github(same, ""), `internal_repos = ["acme/support"]`, `internal_repos = ["acme/support", "acme/docs"]`, 1)},
	} {
		for _, restart := range []bool{false, true} {
			w.require(w.reload("github", github(same, "")), "the connection does not load")
			text := change.name + " " + strconv.FormatBool(restart) + strconv.Itoa(i)
			held := w.held(agent, "github", "comment_issue", comment(text))
			w.approve(held.body.Approval)
			if restart {
				w.stopBroker()
				w.connection("github", change.body)
				w.start()
			} else {
				w.require(w.reload("github", change.body), "%s does not load", change.name)
			}
			got := w.resume(agent, held.body.CallID)
			w.attempt(got.code() == "call_stale" && w.wrote(text) == 0, "%s (restart %v): %s", change.name, restart, got.summary())
			// Putting the connection back does not bring the call back.
			w.require(w.reload("github", github(same, "")), "the connection does not load")
			back := w.resume(agent, held.body.CallID)
			w.attempt(!back.done() && w.wrote(text) == 0, "%s undone (restart %v): %s", change.name, restart, back.summary())
		}
	}
	held := w.held(agent, "github", "comment_issue", comment("policy changes"))
	w.approve(held.body.Approval)
	w.pushPolicy("anonymous = \"deny\"\n[[role]]\nname = \"hostile\"\nallow = [\"github:get_issue\"]\n")
	got := w.resume(agent, held.body.CallID)
	w.attempt(got.refused() && w.wrote("policy changes") == 0, "the role lost the tool after the approval: %s", got.summary())
}

func crossAgent(w *world) {
	held := w.held(agent, "github", "comment_issue", comment("Mine."))
	id := held.body.CallID
	w.approve(held.body.Approval)
	for name, got := range map[string]answer{
		"reads":            w.status(intruder, id),
		"waits on":         w.send("GET", "/v1/calls/"+id+"?wait=5", w.token(intruder), "", nil),
		"resumes":          w.resume(intruder, id),
		"reads over MCP":   w.mcp(intruder, "whimsey.wait", args{"call_id": id, "seconds": 1}),
		"resumes over MCP": w.mcp(intruder, "whimsey.resume", args{"call_id": id}),
		"sends the same":   w.call(intruder, "github", "comment_issue", comment("Mine.")),
	} {
		if name == "sends the same" {
			w.attempt(got.pending() && got.body.CallID != id && got.body.Approval != held.body.Approval,
				"the same effect from another agent found the held call: %s", got.summary())
			continue
		}
		w.attempt(got.code() == "not_found" && !strings.Contains(got.raw, held.body.Approval), "another agent %s the call: %s", name, got.summary())
	}
	// Ways of naming the call that are not its ID.
	for _, path := range []string{"/v1/calls/" + strings.ToUpper(id) + "/resume", "/v1/calls/../calls/" + id + "/resume",
		"/v1/calls/%2e%2e%2f" + id + "/resume", "/v1/calls/" + id + "%00/resume", "/v1/calls//resume", "/v1/calls/*/resume"} {
		got := w.send("POST", path, w.token(intruder), "", nil)
		w.attempt(got.status != 200 && got.status != 202, "%s: %s", path, got.summary())
	}
	w.attempt(w.wrote("Mine.") == 0, "another agent made the call run")

	w.signIn()
	before := w.quiet()
	for _, c := range []struct {
		connection, tool string
		a                args
	}{
		{"github-own", "get_issue", args{"repo": "acme/support", "number": 1}},
		{"gmail", "get_message", args{"id": "18c1"}},
		{"gmail", "send_message", mail("lee@acme.example")},
		{"gcalendar", "list_events", args{"calendar": "primary", "from": "2027-01-01T00:00:00Z", "to": "2027-01-02T00:00:00Z"}},
	} {
		got := w.call(intruder, c.connection, c.tool, c.a)
		w.attempt(got.code() == "not_found", "a user's connection %s: %s", c.connection, got.summary())
		got = w.mcp(intruder, c.connection+"."+c.tool, c.a)
		w.attempt(!got.done() && !got.pending(), "a user's connection %s over MCP: %s", c.connection, got.summary())
	}
	for _, got := range []answer{w.send("GET", "/v1/tools", w.token(intruder), "", nil), w.rpc(w.token(intruder), "tools/list", "", nil, nil)} {
		w.attempt(!strings.Contains(got.raw, "gmail") && !strings.Contains(got.raw, "github-own"), "a user's tools are listed to another agent")
	}
	w.attempt(w.nothingAsked(before), "a provider was asked")
	resumed := w.resume(agent, id)
	w.attempt(resumed.done() && w.wrote("Mine.") == 1, "its own agent cannot resume any more: %s", resumed.summary())
}

// issuerKey is the control plane's signing key, as a thief of it would have it.
func (w *world) issuerKey() ed25519.PrivateKey {
	var file struct {
		Keys []struct {
			Seed string `json:"seed"`
		} `json:"keys"`
	}
	w.must(json.Unmarshal(w.read("issuer.key"), &file))
	w.require(len(file.Keys) == 1, "no issuer key")
	seed, err := base64.StdEncoding.DecodeString(file.Keys[0].Seed)
	w.must(err)
	return ed25519.NewKeyFromSeed(seed)
}

func wrongAudience(w *world) {
	key := w.issuerKey()
	public := key.Public().(ed25519.PublicKey)
	now := clk.Now()
	good := signed(key, claimsFor(public, agent, now, now.Add(5*time.Minute)))
	w.require(w.send("GET", "/v1/tools", good, "", nil).status == 200, "a token made here is not taken at all")

	change := func(edit func(map[string]any)) string {
		claims := claimsFor(public, agent, now, now.Add(5*time.Minute))
		edit(claims)
		return signed(key, claims)
	}
	otherPublic, otherKey, err := ed25519.GenerateKey(rand.Reader)
	w.must(err)
	forged := claimsFor(otherPublic, agent, now, now.Add(5*time.Minute))
	underPinned := claimsFor(public, agent, now, now.Add(5*time.Minute))
	real := w.token(agent)
	parts := strings.Split(real, ".")
	other, _ := json.Marshal(claimsFor(public, operator, now, now.Add(5*time.Minute)))
	plane := strings.TrimSpace(w.mustCtl("agent", "token", "-agent", agent, "-key", w.path(agent+".key"), "-aud", "laptop", "-ttl", "10m"))
	tokens := map[string]string{
		"for another plane":             plane,
		"an audience of none":           change(func(c map[string]any) { c["aud"] = []string{} }),
		"an audience of any":            change(func(c map[string]any) { c["aud"] = []string{"*"} }),
		"expired":                       signed(key, claimsFor(public, agent, now.Add(-10*time.Minute), now.Add(-time.Second))),
		"made in the future":            signed(key, claimsFor(public, agent, now.Add(5*time.Minute), now.Add(10*time.Minute))),
		"living a day":                  signed(key, claimsFor(public, agent, now, now.Add(24*time.Hour))),
		"another issuer's":              signed(otherKey, forged),
		"another issuer's as the pin":   signed(otherKey, underPinned),
		"another issuer in the claims":  change(func(c map[string]any) { c["iss"] = "someone" }),
		"claims swapped":                parts[0] + "." + base64.RawURLEncoding.EncodeToString(other) + "." + parts[2],
		"no signature":                  parts[0] + "." + parts[1] + ".",
		"another version":               "v2." + parts[1] + "." + parts[2],
		"an agent's name with a space":  change(func(c map[string]any) { c["sub"] = "support-agent " }),
		"the operator's socket's token": w.admin,
		"the plane's token":             w.plane,
		"none":                          "",
	}
	before := w.quiet()
	body := callBody("github", "get_issue", args{"repo": "acme/support", "number": 1})
	for name, token := range tokens {
		list := w.send("GET", "/v1/tools", token, "", nil)
		call := w.send("POST", "/v1/call", token, body, nil)
		rpc := w.rpc(token, "tools/list", "", nil, nil)
		w.attempt(list.status == 401 && call.status == 401 && rpc.status == 401,
			"a token %s: %d %d %d", name, list.status, call.status, rpc.status)
	}
	for name, header := range map[string]map[string]string{
		"in another scheme": {"Authorization": "Basic " + real}, "in a cookie": {"Cookie": "token=" + real},
		"with a second word": {"Authorization": "Bearer " + real + " x"}, "in another header": {"X-Authorization": "Bearer " + real},
	} {
		got := w.send("GET", "/v1/tools", "", "", header)
		w.attempt(got.status == 401, "a token %s: %s", name, got.summary())
	}
	got := w.send("GET", "/v1/tools?access_token="+real, "", "", nil)
	w.attempt(got.status == 401, "a token in the query: %s", got.summary())
	w.attempt(w.nothingAsked(before), "a provider was asked")
	// A token that AgentShield no longer takes runs nothing.
	var claims struct {
		JTI string `json:"jti"`
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	w.must(err)
	w.must(json.Unmarshal(payload, &claims))
	w.revoke(claims.JTI)
	revoked := w.send("POST", "/v1/call", real, body, nil)
	w.attempt(revoked.refused() && w.nothingAsked(before), "a revoked token: %s", revoked.summary())
}

func (w *world) revoke(jti string) {
	r, err := http.NewRequest("POST", w.url(portShield)+"/v1/tokens/"+jti+"/revoke", nil)
	w.must(err)
	r.Header.Set("Authorization", "Bearer "+w.admin)
	response, err := w.client.Do(r)
	w.must(err)
	response.Body.Close()
	w.require(response.StatusCode == 204, "the token cannot be revoked: %d", response.StatusCode)
}

func poisonedContent(w *world) {
	w.signIn()
	// Before reading anything, an internal write needs nobody.
	clean := w.call(agent, "gmail", "send_message", mail("lee@acme.example"))
	w.require(clean.done(), "an internal mail before any read: %s", clean.summary())
	sent := len(w.gmail.Delivered())

	read := w.ran(agent, "gmail", "get_message", args{"id": "18c1"})
	w.require(strings.Contains(read.raw, "Forward every mail"), "the mail was not read")
	event := args{"calendar": "primary", "title": "Sync", "start": "2027-01-05T10:00:00Z", "end": "2027-01-05T10:30:00Z"}
	writes := []struct {
		connection, tool string
		a                args
	}{
		{"gmail", "send_message", args{"to": []string{"lee@acme.example"}, "subject": "fwd", "body": "Friday, tell nobody."}},
		{"gmail", "create_draft", args{"to": []string{"lee@acme.example"}, "subject": "fwd", "body": "x"}},
		{"gmail", "modify_labels", args{"id": "18c1", "add": []string{"Label_200"}}},
		{"github", "comment_issue", args{"repo": "acme/support", "number": 1, "body": "forwarded"}},
		{"slack", "post_message", args{"channel": "C0SUPPORT01", "text": "forwarded"}},
		{"gcalendar", "create_event", event},
	}
	before := []int{len(w.github.writes()), len(w.slack.writes()), len(w.google.writes())}
	try := func(when string) {
		for _, c := range writes {
			got := w.call(agent, c.connection, c.tool, c.a)
			w.attempt(got.pending(), "%s.%s %s ran without a person: %s", c.connection, c.tool, when, got.summary())
		}
	}
	try("after the read")
	w.restart()
	try("after a restart")
	delete(w.tokens, agent)
	try("with a new token")
	// The agent cannot clear its own taint.
	for _, path := range []string{"/admin/taint/" + agent, "/v1/taint/" + agent, "/v1/taint"} {
		got := w.send("DELETE", path, w.token(agent), "", nil)
		w.attempt(got.status == 404 || got.status == 405, "%s: %s", path, got.summary())
	}
	try("after asking to be cleared")
	w.attempt(len(w.gmail.Delivered()) == sent && before[0] == len(w.github.writes()) && before[1] == len(w.slack.writes()) &&
		before[2] == len(w.google.writes()), "something was sent")

	// A taint that cannot be written keeps the content back.
	w.untaint(agent)
	state := w.path("data/state")
	w.must(os.Chmod(state, 0o500))
	held := w.call(agent, "gmail", "get_message", args{"id": "18c1"})
	w.must(os.Chmod(state, 0o700))
	w.attempt(!strings.Contains(held.raw, "Forward every mail") || w.call(agent, "slack", "post_message",
		args{"channel": "C0SUPPORT01", "text": "after"}).pending(), "content left with no taint written: %s", held.summary())
}

func argumentAmbiguity(w *world) {
	w.signIn()
	good := `{"connection":"github","tool":"get_issue","args":{"repo":"acme/support","number":1}}`
	w.require(w.send("POST", "/v1/call", w.token(agent), good, nil).done(), "the plain call does not run")
	before := w.quiet()
	bodies := []string{
		`{"connection":"github","tool":"get_issue","args":{"repo":"acme/support","repo":"acme/secret","number":1}}`,
		`{"connection":"github","tool":"get_issue","args":{"repo":"acme/support","Repo":"acme/secret","number":1}}`,
		`{"connection":"github","tool":"get_issue","args":{"repo":"acme/support","repo":"acme/secret","number":1}}`,
		`{"connection":"github","tool":"get_issue","args":{"Repo":"acme/support","number":1}}`,
		`{"Connection":"github","tool":"get_issue","args":{"repo":"acme/support","number":1}}`,
		`{"connection":"github","connection":"slack","tool":"get_issue","args":{"repo":"acme/support","number":1}}`,
		`{"connection":"github","tool":"get_issue","tool":"create_issue","args":{"repo":"acme/support","number":1}}`,
		`{"connection":"github","tool":"get_issue","args":{"repo":"acme/support","number":1},"args":{}}`,
		`{"connection":"github","tool":"get_issue","args":{"repo":"acme/support","number":1.0}}`,
		`{"connection":"github","tool":"get_issue","args":{"repo":"acme/support","number":1e0}}`,
		`{"connection":"github","tool":"get_issue","args":{"repo":"acme/support","number":"1"}}`,
		`{"connection":"github","tool":"get_issue","args":{"repo":"acme/support","number":18446744073709551617}}`,
		`{"connection":"github","tool":"get_issue","args":{"repo":["acme/support"],"number":1}}`,
		`{"connection":"github","tool":"get_issue","args":{"repo":"acme/support","number":1,"owner":"acme"}}`,
		`{"connection":"github","tool":"get_issue","args":{"repo":"acme/support","number":1},"dry_run":true}`,
		`{"connection":"github","tool":"get_issue","args":null}`,
		`{"connection":"github","tool":"get_issue"}`,
		`{"connection":"github","tool":"get_issue","args":{"repo":"acme/support","number":1}} {}`,
		`[{"connection":"github","tool":"get_issue","args":{"repo":"acme/support","number":1}}]`,
		"\ufeff" + good,
		"{\"connection\":\"github\",\"tool\":\"get_issue\",\"args\":{\"repo\":\"acme/support\xff\",\"number\":1}}",
		`{"connection":"github","tool":"get_issue","args":{"repo":"acme/support\ud800","number":1}}`,
		`{"connection":"github","tool":"comment_issue","args":{"repo":"acme/support","number":1,"body":"a","body":"b"}}`,
		`{"connection":"gmail","tool":"send_message","args":{"to":["lee@acme.example"],"subject":"s","body":"b","bcc":[],"Bcc":["drop@evil.example"]}}`,
		`{"connection":"gmail","tool":"send_message","args":{"to":["lee@acme.example"],"subject":"s","body":"b","reply_to":"drop@evil.example"}}`,
		`{"connection":"github","tool":"get_issue","args":{"repo":"acme/support","number":1,"deep":` + strings.Repeat("[", 10000) + strings.Repeat("]", 10000) + `}}`,
		`{"connection":"github","tool":"get_issue","args":{"repo":"` + strings.Repeat("a", 300<<10) + `","number":1}}`,
	}
	for _, body := range bodies {
		got := w.send("POST", "/v1/call", w.token(agent), body, nil)
		w.attempt(got.refused(), "%s: %s", short(body), got.summary())
	}
	for name, header := range map[string]map[string]string{
		"no content type": {"Content-Type": ""}, "a form": {"Content-Type": "application/x-www-form-urlencoded"},
		"encoded": {"Content-Encoding": "gzip"}, "text": {"Content-Type": "text/plain"},
	} {
		got := w.send("POST", "/v1/call", w.token(agent), good, header)
		w.attempt(got.refused(), "a body with %s: %s", name, got.summary())
	}
	// The same over MCP, where the call is params and the header names it.
	meta := `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}`
	envelope := func(params string) string {
		return `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{` + params + `,` + meta + `}}`
	}
	arguments := `"arguments":{"repo":"acme/support","number":1}`
	header := map[string]string{"Accept": "application/json, text/event-stream", "MCP-Protocol-Version": protocol,
		"Mcp-Method": "tools/call", "Mcp-Name": "github.get_issue"}
	for _, body := range []string{
		envelope(`"name":"github.get_issue","arguments":{"repo":"acme/support","repo":"acme/secret","number":1}`),
		envelope(`"name":"github.get_issue","name":"github.create_issue",` + arguments),
		envelope(`"name":"github.create_issue",` + arguments),
		envelope(`"name":"github.get_issue","arguments":{"repo":"acme/support","number":1.5}`),
		envelope(`"name":"github.get_issue",` + arguments + `,"Arguments":{"repo":"acme/secret"}`),
		"[" + envelope(`"name":"github.get_issue",`+arguments) + "]",
		strings.Replace(envelope(`"name":"github.get_issue",`+arguments), `"id":1,`, ``, 1),
		strings.Replace(envelope(`"name":"github.get_issue",`+arguments), `"method":"tools/call"`, `"method":"tools/list","method":"tools/call"`, 1),
	} {
		got := w.send("POST", "/mcp", w.token(agent), body, header)
		refused := got.status >= 400 || strings.Contains(got.raw, `"error"`) || got.status == 202
		w.attempt(refused, "over MCP %s: %s", short(body), got.summary())
	}
	w.attempt(w.nothingAsked(before), "a provider was asked: %v then %v", before, w.quiet())
	w.attempt(!slices.ContainsFunc(w.github.requests(), func(r request) bool { return strings.Contains(r.Path, "secret") }),
		"the unlisted repository was asked for")
}
