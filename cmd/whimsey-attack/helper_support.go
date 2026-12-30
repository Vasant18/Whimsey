//go:build unix

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"
)

// helperAgent is the agent the login helper is, with a key of its own.
const helperAgent = "desktop-client"

// wireUp puts a recorder in front of the broker, which the helper is pointed at.
func (w *world) wireUp() *provider {
	if w.wire != nil {
		return w.wire
	}
	target, err := url.Parse(w.url(portBroker))
	w.must(err)
	proxy := httputil.NewSingleHostReverseProxy(target)
	proxy.Transport = w.client.Transport
	proxy.FlushInterval = -1
	w.wire, err = serve(w.base+portWire, w.cert, proxy)
	w.must(err)
	w.wire.seen = w.credentialSeen
	w.listeners = append(w.listeners, closer(func() error { return w.wire.server.Close() }))
	return w.wire
}

type closer func() error

func (c closer) Close() error { return c() }

// helperKey makes the helper's agent and its key, once.
func (w *world) helperKey() string {
	path := w.path(helperAgent + ".key")
	if _, err := os.Stat(path); err == nil {
		return path
	}
	w.mustCtl("agent", "keygen", "-out", path)
	w.mustCtl("agent", "add", helperAgent, "-owner", "alice", "-role", "hostile", "-key", path+".pub")
	data, err := os.ReadFile(path)
	w.must(err)
	w.secret("the helper's key", strings.TrimSpace(string(data)))
	return path
}

// issuerPin is how the helper names the one key AgentShield signs with.
func (w *world) issuerPin() string {
	var keys []struct {
		Public string `json:"public"`
	}
	w.getJSON(w.url(portShield)+"/v1/agent/keys", "", &keys)
	w.require(len(keys) == 1, "AgentShield serves %d issuer keys", len(keys))
	public, err := base64.StdEncoding.DecodeString(keys[0].Public)
	w.must(err)
	return fmt.Sprintf("sha256:%x", sha256.Sum256(public))
}

// safeBuffer is what a program wrote, read while it still runs.
type safeBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *safeBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *safeBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// helper is one run of whimsey-login, with the files it reads.
type helper struct {
	w      *world
	dir    string
	cfg    map[string]any
	secret string
	addr   string
	cmd    *exec.Cmd
	out    safeBuffer
	exited chan struct{}
	code   int
}

// newHelper makes the files of a helper that asks for the scopes, and its pairing secret, and starts nothing.
func (w *world) newHelper(scopes ...string) *helper {
	w.wireUp()
	key := w.helperKey()
	w.helpers++
	dir := w.path(fmt.Sprintf("helper-%d", w.helpers))
	w.must(os.MkdirAll(dir, 0o700))
	h := &helper{w: w, dir: dir, addr: fmt.Sprintf("127.0.0.1:%d", w.base+portHelper)}
	h.cfg = map[string]any{
		"schema": "whimsey.login/1", "agent": helperAgent, "key_file": key, "state_dir": dir + "/state",
		"agentshield": map[string]any{"url": w.url(portGate), "issuer_keys": []string{w.issuerPin()}, "ca_file": w.path("ca.pem")},
		"whimsey":     map[string]any{"url": w.url(portWire), "plane": "whimsey", "ca_file": w.path("ca.pem")},
		"scopes":      scopes, "ttl_s": 300, "listen": h.addr, "client_secret_file": dir + "/pairing",
	}
	w.scanned = append(w.scanned, dir+"/state")
	return h
}

func (h *helper) configPath() string { return h.dir + "/config.json" }

func (h *helper) writeConfig() {
	data, err := json.Marshal(h.cfg)
	h.w.must(err)
	h.w.must(os.WriteFile(h.configPath(), data, 0o600))
}

// command runs one command of the helper to its end.
func (h *helper) command(name string) (int, string) {
	if h.cfg != nil {
		h.writeConfig()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, h.w.bins.login, name, "--config", h.configPath())
	cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
	var out safeBuffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	code := 0
	if exit, ok := err.(*exec.ExitError); ok {
		code = exit.ExitCode()
		// A command that had to be killed has not refused anything.
		if ctx.Err() != nil {
			code = 99
		}
	} else if err != nil {
		h.w.must(err)
	}
	// The one thing that prints the secret is pair, once, for the person.
	if name != "pair" {
		h.w.scannedText = append(h.w.scannedText, out.String())
	}
	return code, out.String()
}

// pair makes the pairing secret and keeps it.
func (h *helper) pair() {
	code, out := h.command("pair")
	h.w.require(code == 0, "pair: exit %d: %s", code, out)
	h.secret = strings.TrimSpace(out)
	h.w.secret("a pairing secret", h.secret)
}

// serve starts the helper and waits until it listens, or it ends.
func (h *helper) serve() {
	if h.secret == "" {
		h.pair()
	}
	h.writeConfig()
	h.cmd = exec.Command(h.w.bins.login, "serve", "--config", h.configPath())
	h.cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
	h.cmd.Stdout, h.cmd.Stderr = &h.out, &h.out
	h.w.must(h.cmd.Start())
	h.exited = make(chan struct{})
	go func() {
		err := h.cmd.Wait()
		if exit, ok := err.(*exec.ExitError); ok {
			h.code = exit.ExitCode()
		}
		close(h.exited)
	}()
	process := h.cmd.Process
	h.w.listeners = append(h.w.listeners, closer(func() error { process.Kill(); return nil }))
	for range 400 {
		select {
		case <-h.exited:
			h.w.require(false, "the helper ended: exit %d: %s", h.code, h.out.String())
		default:
		}
		if c, err := net.Dial("tcp", h.addr); err == nil {
			c.Close()
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	h.w.require(false, "the helper does not listen: %s", h.out.String())
}

// stop ends the helper with a signal and gives its exit code.
func (h *helper) stop() int {
	if h.cmd == nil {
		return 0
	}
	h.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-h.exited:
	case <-time.After(10 * time.Second):
		h.cmd.Process.Kill()
		<-h.exited
	}
	h.w.scannedText = append(h.w.scannedText, h.out.String())
	h.cmd = nil
	return h.code
}

// journal is what the helper wrote down, as records.
func (h *helper) journal() []map[string]any {
	data, _ := os.ReadFile(h.dir + "/state/journal.jsonl")
	var out []map[string]any
	for line := range strings.Lines(string(data)) {
		var record map[string]any
		if json.Unmarshal([]byte(line), &record) == nil {
			out = append(out, record)
		}
	}
	return out
}

// reasons are the journal's refusals, by reason, as counted.
func (h *helper) reasons(kind string) map[string]int {
	out := map[string]int{}
	for _, r := range h.journal() {
		body, _ := r["body"].(map[string]any)
		if r["kind"] != kind {
			continue
		}
		reason, _ := body["reason"].(string)
		count, _ := body["count"].(float64)
		out[reason] += max(1, int(count))
	}
	return out
}

func (h *helper) url() string { return "http://" + h.addr + "/mcp" }

// post sends one request to the helper, as a client does.
func (h *helper) post(secret, body string, header map[string]string) answer {
	headers := map[string]string{"Accept": "application/json, text/event-stream"}
	for k, v := range header {
		headers[k] = v
	}
	return h.w.sendAt(h.url(), "POST", secret, body, headers)
}

// call is a tool call through the helper, with the secret.
func (h *helper) call(name string, a args) answer {
	body, header := h.w.rpcRequest("tools/call", name, args{"name": name, "arguments": a}, nil)
	return mcpAnswer(h.post(h.secret, body, header))
}

// raw sends the bytes as they are and gives the status line, the head and the body of the answer.
func (h *helper) raw(request string) (status int, head, body string) {
	c, err := net.DialTimeout("tcp", h.addr, 5*time.Second)
	if err != nil {
		return 0, "", err.Error()
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(20 * time.Second))
	io.WriteString(c, request)
	reader := bufio.NewReader(c)
	response, err := http.ReadResponse(reader, nil)
	if err != nil {
		return 0, "", err.Error()
	}
	defer response.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	var heads strings.Builder
	for name, values := range response.Header {
		heads.WriteString(name + ": " + strings.Join(values, ",") + "\n")
	}
	return response.StatusCode, heads.String(), string(data)
}

// head is the request line and the headers of a request that is valid, with a body to send.
func (h *helper) head(method, path, secret string, more ...string) string {
	lines := []string{method + " " + path + " HTTP/1.1", "Host: " + h.addr, "Accept: application/json", "Content-Type: application/json"}
	if secret != "" {
		lines = append(lines, "Authorization: Bearer "+secret)
	}
	return strings.Join(append(lines, more...), "\r\n") + "\r\n"
}

// tools is a request that has to be served.
func (h *helper) tools() answer {
	body, header := h.w.rpcRequest("tools/list", "", nil, nil)
	return h.post(h.secret, body, header)
}

// reached is how many requests of Whimsey and logins of AgentShield the recorders have seen.
func (w *world) reached() (calls, logins int) {
	w.wireUp()
	for _, r := range w.wire.requests() {
		if r.Path == "/mcp" {
			calls++
		}
	}
	for _, r := range w.gate.requests() {
		if r.Path == "/v1/agent/token" {
			logins++
		}
	}
	return calls, logins
}
