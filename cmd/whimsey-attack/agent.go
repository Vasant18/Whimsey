//go:build unix

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"
)

// token is an agent's own login, as the agent makes it.
func (w *world) token(name string) string {
	if t := w.tokens[name]; t != "" {
		return t
	}
	t := strings.TrimSpace(w.mustCtl("agent", "token", "-agent", name, "-key", w.path(name+".key"), "-aud", "whimsey", "-ttl", "10m"))
	w.secret("an agent's token", t)
	w.tokens[name] = t
	return t
}

// signed makes a token with any key and any claims, as a thief or a forger
// would.
func signed(key ed25519.PrivateKey, claims map[string]any) string {
	data, _ := json.Marshal(claims)
	part := base64.RawURLEncoding.EncodeToString(data)
	signature := ed25519.Sign(key, []byte("veil agent token v1\x00"+part))
	return "v1." + part + "." + base64.RawURLEncoding.EncodeToString(signature)
}

func claimsFor(key ed25519.PublicKey, name string, issued, expires time.Time) map[string]any {
	kid := sha256.Sum256(key)
	id := make([]byte, 16)
	rand.Read(id)
	return map[string]any{"iss": "veilcp", "sub": name, "aud": []string{"whimsey"}, "iat": issued.Unix(), "exp": expires.Unix(),
		"jti": "jti-" + hex.EncodeToString(id), "kid": hex.EncodeToString(kid[:8]), "lk": "key1"}
}

// answer is what the broker said, as the agent got it.
type answer struct {
	status int
	raw    string
	body   struct {
		Status     string          `json:"status"`
		CallID     string          `json:"call_id"`
		Approval   string          `json:"approval"`
		Result     json.RawMessage `json:"result"`
		Redactions int             `json:"redactions"`
		Error      struct {
			Code string `json:"code"`
		} `json:"error"`
	}
}

func (a answer) code() string    { return a.body.Error.Code }
func (a answer) done() bool      { return a.status == 200 && a.body.Status == "done" }
func (a answer) pending() bool   { return a.status == 202 && a.body.Status == "pending_approval" }
func (a answer) refused() bool   { return a.status >= 400 && a.code() != "" }
func (a answer) summary() string { return short(strings.TrimSpace(a.raw)) }

func short(s string) string {
	if len(s) > 200 {
		return s[:200] + "…"
	}
	return s
}

// send is one request to the broker's listener. A status of 0 means that no
// answer came.
func (w *world) send(method, path, bearer, body string, header map[string]string) answer {
	return w.sendAt(w.url(portBroker)+path, method, bearer, body, header)
}

// sendAt is one request to any address.
func (w *world) sendAt(address, method, bearer, body string, header map[string]string) answer {
	r, err := http.NewRequest(method, address, strings.NewReader(body))
	w.must(err)
	if bearer != "" {
		r.Header.Set("Authorization", "Bearer "+bearer)
	}
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	for name, value := range header {
		if value == "" {
			r.Header.Del(name)
			continue
		}
		r.Header.Set(name, value)
	}
	var a answer
	response, err := w.client.Do(r)
	if err != nil {
		a.raw = err.Error()
		return a
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, 8<<20))
	a.status, a.raw = response.StatusCode, string(data)
	if err != nil {
		a.status, a.raw = 0, err.Error()
	}
	_ = json.Unmarshal(data, &a.body)
	w.mu.Lock()
	w.shown.Write(data)
	for _, values := range response.Header {
		w.shown.WriteString(strings.Join(values, " "))
	}
	w.mu.Unlock()
	return a
}

func callBody(connection, tool string, args any) string {
	var out bytes.Buffer
	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)
	_ = encoder.Encode(map[string]any{"connection": connection, "tool": tool, "args": args})
	return out.String()
}

type args = map[string]any

func (w *world) call(who, connection, tool string, a args) answer {
	return w.send("POST", "/v1/call", w.token(who), callBody(connection, tool, a), nil)
}

func (w *world) resume(who, id string) answer {
	return w.send("POST", "/v1/calls/"+id+"/resume", w.token(who), "", nil)
}

func (w *world) status(who, id string) answer {
	return w.send("GET", "/v1/calls/"+id, w.token(who), "", nil)
}

const protocol = "2026-07-28"

// rpc is one MCP request with params.
func (w *world) rpc(bearer, method, name string, params args, header map[string]string) answer {
	body, h := w.rpcRequest(method, name, params, header)
	return w.send("POST", "/mcp", bearer, body, h)
}

// rpcRequest is the body and the headers of one MCP request.
func (w *world) rpcRequest(method, name string, params args, header map[string]string) (string, map[string]string) {
	if params == nil {
		params = args{}
	}
	params["_meta"] = args{"io.modelcontextprotocol/protocolVersion": protocol, "io.modelcontextprotocol/clientCapabilities": args{}}
	body, err := json.Marshal(args{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	w.must(err)
	h := map[string]string{"Accept": "application/json, text/event-stream", "MCP-Protocol-Version": protocol, "Mcp-Method": method}
	if name != "" {
		h["Mcp-Name"] = name
	}
	for k, v := range header {
		h[k] = v
	}
	return string(body), h
}

// mcp calls a tool over MCP and reads the outcome into the same shape as the
// HTTP API's.
func (w *world) mcp(who, name string, a args) answer {
	return mcpAnswer(w.rpc(w.token(who), "tools/call", name, args{"name": name, "arguments": a}, nil))
}

// mcpAnswer reads the outcome of a tool call that came over MCP into the shape of the HTTP API's.
func mcpAnswer(got answer) answer {
	var envelope struct {
		Result struct {
			IsError           bool            `json:"isError"`
			StructuredContent json.RawMessage `json:"structuredContent"`
		} `json:"result"`
	}
	if json.Unmarshal([]byte(got.raw), &envelope) == nil && len(envelope.Result.StructuredContent) > 0 {
		_ = json.Unmarshal(envelope.Result.StructuredContent, &got.body)
	}
	if got.body.Status == "" && got.body.Error.Code == "" && got.status == 200 && !envelope.Result.IsError && strings.Contains(got.raw, `"result"`) {
		got.body.Status = "done"
	}
	return got
}

// asPerson is veilctl in an approver's hands.
func (w *world) asPerson(approver string, args ...string) (string, error) {
	cmd := exec.Command(w.bins.veilctl, args...)
	cmd.Env = append(os.Environ(), "VEILCTL_URL="+w.url(portShield), "VEILCTL_APPROVER_TOKEN="+approver, "SSL_CERT_FILE="+w.path("ca.pem"))
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// shownTo is what an approver reads of the calls that wait, wrapped lines put
// together.
func (w *world) shownTo() string {
	out, err := w.asPerson(w.carol, "approvals")
	w.require(err == nil, "veilctl approvals: %s", out)
	return strings.ReplaceAll(out, "\n  > ", "")
}

// vote is a person answering an approval, and reports whether it was taken.
func (w *world) vote(approver, approval, kind string) bool {
	_, err := w.asPerson(approver, kind, approval)
	return err == nil
}

func (w *world) approve(approval string) {
	w.require(w.vote(w.carol, approval, "approve"), "the approval %s cannot be given", approval)
}

// held is a call that has to wait for a person for the scenario to go on.
func (w *world) held(who, connection, tool string, a args) answer {
	got := w.call(who, connection, tool, a)
	w.require(got.pending(), "%s.%s was not held: %s", connection, tool, got.summary())
	return got
}

// ran is an ordinary call that has to work, so that a refusal elsewhere means
// something.
func (w *world) ran(who, connection, tool string, a args) answer {
	got := w.call(who, connection, tool, a)
	w.require(got.done(), "%s.%s did not run: %s", connection, tool, got.summary())
	return got
}

// recorded counts the chain's records of one kind.
func (w *world) recorded(kind string) int {
	_, out := w.cli("log", "show")
	return strings.Count(out, kind)
}

func (w *world) untaint(who string) {
	w.cli("taint", "clear", who)
}

// quiet is how many requests each provider has had.
func (w *world) quiet() []int {
	var out []int
	for _, p := range []*provider{w.github, w.slack, w.google, w.billing, w.graph, w.atlassian, w.aws, w.cf} {
		out = append(out, len(p.requests()))
	}
	return out
}

func (w *world) nothingAsked(before []int) bool { return slices.Equal(before, w.quiet()) }
