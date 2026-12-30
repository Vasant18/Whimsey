//go:build unix

package login

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Vasant18/whimsey/internal/clock"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/testkit/loginworld"
)

var epoch = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

// world is a helper with the AgentShield and Whimsey stand-ins it talks to.
type world struct {
	t       testing.TB
	shield  *loginworld.Shield
	whimsey *loginworld.Whimsey
	key     loginworld.Pair
	clk     *clock.Manual
	cfg     Config
	secret  string
	h       *Helper
	addr    string
	// seen is every body the helper answered with, for the search for secrets.
	mu   sync.Mutex
	seen [][]byte
}

func newWorld(t testing.TB, change ...func(*Config)) *world {
	t.Helper()
	clk := clock.NewManual(epoch)
	shield := loginworld.NewShield(t, clk)
	key := loginworld.NewKey(t)
	shield.AddAgent(loginworld.Agent, key.Public)
	w := &world{t: t, shield: shield, whimsey: loginworld.NewWhimsey(t, shield), key: key, clk: clk}
	dir := t.TempDir()
	w.cfg = Config{
		Agent: loginworld.Agent, KeyFile: key.File, StateDir: filepath.Join(dir, "state"),
		ShieldURL: shield.URL, IssuerKeys: []string{shield.Pin()}, WhimseyURL: w.whimsey.URL, Plane: loginworld.Plane,
		Scopes: []string{"github:get_issue", "github:list_issues"}, TTLSeconds: 300,
		Listen: "127.0.0.1:0", ClientSecretFile: filepath.Join(dir, "pairing"),
	}
	for _, c := range change {
		if c != nil {
			c(&w.cfg)
		}
	}
	secret, err := Pair(w.cfg.ClientSecretFile)
	if err != nil {
		t.Fatal(err)
	}
	w.secret = secret
	return w
}

func (w *world) options() Options {
	return Options{Config: w.cfg, Clock: w.clk, BodyTimeout: 300 * time.Millisecond, HeaderTimeout: time.Second}
}

func (w *world) helper() *Helper {
	w.t.Helper()
	h, err := New(w.options())
	if err != nil {
		w.t.Fatal(err)
	}
	w.t.Cleanup(h.Close)
	w.h = h
	return h
}

// serve starts the helper on a port of its own and returns its address.
func (w *world) serve() string {
	w.t.Helper()
	h := w.helper()
	ln, err := h.Listen()
	if err != nil {
		w.t.Fatal(err)
	}
	w.addr = ln.Addr().String()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- h.Serve(ctx, ln) }()
	w.t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			w.t.Errorf("serve: %v", err)
		}
	})
	return w.addr
}

var rpcList = `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`

// reply is an answer of the helper.
type reply struct {
	status int
	header http.Header
	body   []byte
}

// errorCode is the code of the API error in a JSON-RPC answer of the helper.
func (r reply) errorCode() model.Code {
	var m struct {
		Error struct {
			Code int `json:"code"`
			Data struct {
				Error struct {
					Code model.Code `json:"code"`
					ID   string     `json:"id"`
				} `json:"error"`
			} `json:"data"`
		} `json:"error"`
	}
	if json.Unmarshal(r.body, &m) != nil || m.Error.Code != 1000 {
		return ""
	}
	return m.Error.Data.Error.Code
}

type opt func(*http.Request)

func header(name string, values ...string) opt {
	return func(r *http.Request) { r.Header[name] = values }
}

func host(h string) opt { return func(r *http.Request) { r.Host = h } }

func without(name string) opt { return func(r *http.Request) { r.Header.Del(name) } }

func method(m string) opt { return func(r *http.Request) { r.Method = m } }

func path(p string) opt {
	return func(r *http.Request) { r.URL.Path, r.URL.RawPath = p, "" }
}

var noKeepAlive = &http.Client{
	Transport:     &http.Transport{DisableKeepAlives: true},
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	Timeout:       20 * time.Second,
}

// post is a good request of a client that holds the pairing secret, changed by opts.
func (w *world) post(body string, opts ...opt) reply {
	w.t.Helper()
	req, err := http.NewRequest("POST", "http://"+w.addr+"/mcp", strings.NewReader(body))
	if err != nil {
		w.t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+w.secret)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("MCP-Protocol-Version", "2026-07-28")
	req.Header.Set("Mcp-Method", "tools/list")
	for _, o := range opts {
		o(req)
	}
	return w.do(req)
}

func (w *world) do(req *http.Request) reply {
	w.t.Helper()
	resp, err := noKeepAlive.Do(req)
	if err != nil {
		w.t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		w.t.Fatal(err)
	}
	w.mu.Lock()
	w.seen = append(w.seen, body)
	w.mu.Unlock()
	return reply{resp.StatusCode, resp.Header, body}
}

// raw sends bytes as they are and reads the answer.
func (w *world) raw(request string) reply {
	w.t.Helper()
	conn, err := net.DialTimeout("tcp", w.addr, 5*time.Second)
	if err != nil {
		w.t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(conn, strings.ReplaceAll(request, "{ADDR}", w.addr)); err != nil {
		w.t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufioReader(conn), nil)
	if err != nil {
		w.t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return reply{resp.StatusCode, resp.Header, body}
}

// nothingHappened is the proof of a refusal: Whimsey heard nothing and AgentShield saw no login.
func (w *world) nothingHappened(what string) {
	w.t.Helper()
	if n := len(w.whimsey.Requests()); n != 0 {
		w.t.Errorf("%s: %d requests reached Whimsey", what, n)
	}
	if n := len(w.shield.Logins()); n != 0 {
		w.t.Errorf("%s: %d logins", what, n)
	}
}

func (w *world) journal() []record { return readJournal(w.t, w.cfg.StateDir) }

type record struct {
	Seq    int            `json:"seq"`
	TimeMs int64          `json:"time_ms"`
	Kind   string         `json:"kind"`
	Body   map[string]any `json:"body"`
}

func readJournal(t testing.TB, dir string) []record {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "journal.jsonl"))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	var out []record
	for _, line := range bytes.Split(bytes.TrimSuffix(data, []byte("\n")), []byte("\n")) {
		var r record
		dec := json.NewDecoder(bytes.NewReader(line))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&r); err != nil {
			t.Fatalf("a journal line is not a record: %q: %v", line, err)
		}
		out = append(out, r)
	}
	return out
}

func kinds(records []record) []string {
	var out []string
	for _, r := range records {
		out = append(out, r.Kind)
	}
	return out
}

func (w *world) logins() int { return len(w.shield.Logins()) }

func clockAt(t time.Time) clock.Clock { return clock.NewManual(t) }

func contextWithCancel() (context.Context, context.CancelFunc) {
	return context.WithCancel(context.Background())
}

func ctx() context.Context { return context.Background() }
