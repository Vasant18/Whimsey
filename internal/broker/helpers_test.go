//go:build unix

package broker

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Vasant18/whimsey/internal/chain"
	"github.com/Vasant18/whimsey/internal/clock"
	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/connector/github"
	"github.com/Vasant18/whimsey/internal/fakegithub"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/schema"
	"github.com/Vasant18/whimsey/internal/shield"
	"github.com/Vasant18/whimsey/internal/token"
	"github.com/Vasant18/whimsey/internal/vault"
)

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

var appKey = sync.OnceValue(func() *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return k
})

func appPEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "RSA " + "PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(appKey())})
}

// The key of the second connector, built at run time.
var toolKey = "tk-" + strings.Repeat("Qz7w", 8)

func document(t testing.TB, fields map[string]any) []byte {
	t.Helper()
	out, err := json.Marshal(fields)
	must(t, err)
	return out
}

// plane stands in for AgentShield: it asks where a floor or taint says so,
// keeps one approval for one agent and tree, and spends it once.
type plane struct {
	mu    sync.Mutex
	clock clock.Clock
	// decide, if set, answers instead.
	decide    func(agent token.Claims, tree []byte) (shield.Decision, error)
	approvals map[string]*approval // by agent and tree
	trees     [][]byte
	next      int
}

type approval struct {
	id      string
	state   shield.State
	expires int64
}

func (p *plane) Authorize(_ context.Context, agent token.Claims, tree []byte) (shield.Decision, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.trees = append(p.trees, slices.Clone(tree))
	if p.decide != nil {
		return p.decide(agent, tree)
	}
	ctx, effect, err := model.ParseCallTree(tree)
	if err != nil {
		return shield.Decision{}, err
	}
	key := agent.Agent + "\x00" + string(tree)
	if a := p.approvals[key]; a != nil && a.state != shield.Used {
		switch a.state {
		case shield.Approved:
			a.state = shield.Used
			return shield.Decision{Action: shield.Run, Step: "approved", Approval: a.id}, nil
		case shield.Denied:
			return shield.Decision{Step: "approval-denied"}, &model.Error{Code: model.CodeApprovalDenied, Message: "a person denied the call", Step: "approval-denied"}
		}
		return shield.Decision{Action: shield.Hold, Step: "rule", Approval: a.id, ExpiresMs: a.expires}, nil
	}
	if ctx.Floor != model.FloorAsk && !(ctx.Tainted && effect.Risk != model.RiskRead) {
		return shield.Decision{Action: shield.Run, Step: "role"}, nil
	}
	p.next++
	a := &approval{id: fmt.Sprintf("%032x", p.next), state: shield.Pending, expires: p.clock.Now().Add(10 * time.Minute).UnixMilli()}
	p.approvals[key] = a
	return shield.Decision{Action: shield.Hold, Step: "plane-ask", Approval: a.id, ExpiresMs: a.expires}, nil
}

func (p *plane) find(id string) *approval {
	for _, a := range p.approvals {
		if a.id == id {
			return a
		}
	}
	return nil
}

func (p *plane) Wait(_ context.Context, id string, _ time.Duration) (shield.Status, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if a := p.find(id); a != nil {
		return shield.Status{State: a.state, ExpiresMs: a.expires}, nil
	}
	return shield.Status{}, &model.Error{Code: model.CodeControlPlaneRefused, Message: "no such approval"}
}

func (p *plane) set(t testing.TB, id string, state shield.State) {
	t.Helper()
	p.mu.Lock()
	defer p.mu.Unlock()
	a := p.find(id)
	if a == nil {
		t.Fatalf("no approval %s", id)
	}
	a.state = state
}

func (p *plane) answer(f func(token.Claims, []byte) (shield.Decision, error)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.decide = f
}

func (p *plane) asked() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.trees)
}

// server is a TLS server that records what reaches it.
type server struct {
	*httptest.Server
	mu    sync.Mutex
	seen  []string // method, path and body
	reply func(w http.ResponseWriter, r *http.Request) bool
}

func (s *server) requests() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.seen)
}

func (s *server) answer(f func(w http.ResponseWriter, r *http.Request) bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reply = f
}

func newServer(t testing.TB, h http.Handler) *server {
	s := &server{}
	s.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(strings.NewReader(string(body)))
		s.mu.Lock()
		s.seen = append(s.seen, r.Method+" "+r.URL.Path+" "+string(body))
		reply := s.reply
		s.mu.Unlock()
		if reply == nil || !reply(w, r) {
			h.ServeHTTP(w, r)
		}
	}))
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.StartTLS()
	t.Cleanup(s.Close)
	return s
}

func (s *server) ca() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw})
}

// fake is a second connector, with a tool of each risk.
type fake struct {
	// check, if set, is asked each time an effect is checked again.
	check func(model.Effect) error
	as    string // the connector it stands for
}

func (f *fake) Name() string { return f.as }
func (*fake) Version() int   { return 1 }

func (f *fake) Tools(connector.Connection) ([]connector.Tool, error) {
	var out []connector.Tool
	for name, risk := range map[string]model.Risk{"peek": model.RiskRead, "poke": model.RiskWrite, "purge": model.RiskIrreversible} {
		args, err := schema.Compile(schema.Schema{Type: schema.Object, Required: []string{"text"}, Properties: map[string]*schema.Schema{
			"text":   {Type: schema.String, MaxLength: new(200000)},
			"inside": {Type: schema.Boolean},
		}})
		if err != nil {
			return nil, err
		}
		out = append(out, &fakeTool{f, name, risk, args})
	}
	return out, nil
}

type fakeTool struct {
	of   *fake
	name string
	risk model.Risk
	args *schema.Compiled
}

func (t *fakeTool) Info() connector.Info {
	return connector.Info{
		Name: t.name, Version: 1, Risk: t.risk, Description: "a tool of the tests", Args: t.args,
		EffectKeys: []string{"text"}, ContentKeys: []string{"text"}, ResultFields: []string{"text"},
		ContentTypes: []string{"application/json"}, TrustedResult: t.risk != model.RiskRead,
	}
}

func (t *fakeTool) Render(args schema.Value, c connector.Connection) (model.Effect, error) {
	text, _ := args.Get("text").Text()
	inside, _ := args.Get("inside").Bool()
	return model.Effect{Tool: t.name, ToolVersion: 1, Risk: t.risk, External: t.risk != model.RiskRead && !inside,
		Fields: map[string]any{"text": text}}, nil
}

func (t *fakeTool) Check(e model.Effect, _ connector.Connection) error {
	if t.of.check != nil {
		return t.of.check(e)
	}
	return nil
}

func (t *fakeTool) Build(e model.Effect) (model.Request, error) {
	data, err := json.Marshal(map[string]any{"text": e.Fields["text"]})
	return model.Request{Method: "POST", Path: []model.Segment{model.Lit("things"), model.Arg(t.name)},
		Header: map[string]string{"Content-Type": "application/json"}, Body: data}, err
}

func (t *fakeTool) Filter(r model.Response) (connector.Result, error) {
	var in struct {
		Text   string `json:"text"`
		Unsure bool   `json:"unsure"`
	}
	if err := json.Unmarshal(r.Body, &in); err != nil {
		return connector.Result{}, errors.New("not JSON")
	}
	// As a provider that answers 200 and says the work may have been done.
	if in.Unsure {
		return connector.Result{}, &model.Error{Code: model.CodeOutcomeUnknown, Message: "it may have been done"}
	}
	return connector.Result{Data: map[string]any{"text": in.Text}}, nil
}

type world struct {
	t       testing.TB
	clock   *clock.Manual
	data    string
	keyFile string
	github  *fakegithub.Server
	gh      *server
	things  *server
	plane   *plane
	fake    *fake
	b       *Broker
	options Options
	links   []Link

	mu   sync.Mutex
	logs []string

	issuer   ed25519.PrivateKey
	verifier *token.Verifier
}

func start(t testing.TB, change ...func(*Options)) *world {
	t.Helper()
	root := t.TempDir()
	w := &world{t: t, data: filepath.Join(root, "data"), keyFile: filepath.Join(root, "kek"),
		clock: clock.NewManual(time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)), fake: &fake{as: "openapi"}}
	w.plane = &plane{clock: w.clock, approvals: map[string]*approval{}}

	w.github = fakegithub.New(fakegithub.App{ID: 123456, InstallationID: 7654321, Key: &appKey().PublicKey, Account: "acme",
		Permissions: map[string]string{"issues": "write", "contents": "write", "pull_requests": "write"}}, w.clock)
	for _, name := range []string{"support", "docs"} {
		w.github.Add(name, fakegithub.Repo{Branches: []string{"main", "fix"}, Issues: []fakegithub.Issue{
			{Number: 1, Title: "Login fails", Body: "It says no.", State: "open", Author: "pat"},
		}})
	}
	w.gh = newServer(t, w.github)
	w.things = newServer(t, http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Content-Type", "application/json")
		io.WriteString(rw, `{"text":"a thing"}`)
	}))

	public, issuer, err := ed25519.GenerateKey(nil)
	must(t, err)
	w.issuer = issuer
	w.verifier, err = token.NewVerifier("whimsey", []string{token.Fingerprint(public)}, w.clock)
	must(t, err)
	w.verifier.SetKeys([]token.Key{{Public: public}})

	registry, err := connector.NewRegistry(github.New(), w.fake, &fake{as: "gmail"})
	must(t, err)
	w.options = Options{DataDir: w.data, Clock: w.clock, Shield: w.plane, Registry: registry,
		Log: func(line string) { w.mu.Lock(); w.logs = append(w.logs, line); w.mu.Unlock() }}
	for _, f := range change {
		f(&w.options)
	}
	_, err = Init(w.options, vault.KeyOptions{Source: vault.SourceKeyFile, KeyFile: w.keyFile}, nil)
	must(t, err)

	w.links = []Link{
		{Connection: connector.Connection{
			Name: "github", Version: "0123456789abcdef", Connector: "github", Credential: "app", Mode: connector.ModeShared,
			BaseURL: w.gh.URL, AppID: 123456, InstallationID: 7654321,
			Bounds: connector.Bounds{Repos: []string{"acme/support", "acme/docs"}, InternalRepos: []string{"acme/support"},
				PermissionsMax: map[string]string{"issues": "write", "contents": "read", "pull_requests": "write"}},
		}, CA: w.gh.ca()},
		{Connection: connector.Connection{
			Name: "things", Version: "fedcba9876543210", Connector: "openapi", Credential: "tool-key", Mode: connector.ModeShared,
			BaseURL: w.things.URL, Auth: connector.Auth{Kind: "bearer"},
		}, CA: w.things.ca()},
	}
	w.open()
	private := []string{"127.0.0.1/32"}
	_, err = w.b.CredentialAdd("app", vault.KindAppKey, []string{w.gh.URL}, private, document(t, map[string]any{"pem": string(appPEM())}))
	must(t, err)
	_, err = w.b.CredentialAdd("tool-key", vault.KindAPIKey, []string{w.things.URL}, private, document(t, map[string]any{"value": toolKey}))
	must(t, err)
	return w
}

// open starts the broker on the data directory and unseals it.
func (w *world) open() {
	w.t.Helper()
	b, err := New(w.options)
	must(w.t, err)
	w.b = b
	w.t.Cleanup(b.Close)
	must(w.t, b.SetConnections(w.links))
	must(w.t, b.UnsealKeyFile(w.keyFile))
}

func (w *world) restart() {
	w.t.Helper()
	w.b.Close()
	w.open()
}

// kill leaves the directory as a process that died would, and starts again.
func (w *world) kill() {
	w.t.Helper()
	w.b.closed.Store(true)
	w.b.lock.Close()
	w.open()
}

var tokenIDs sync.Map

// claims logs an agent in, as AgentShield would, and verifies the token.
func (w *world) claims(agent string, scopes ...string) token.Claims {
	w.t.Helper()
	public := w.issuer.Public().(ed25519.PublicKey)
	now := w.clock.Now().Unix()
	body := map[string]any{"iss": "veilcp", "sub": agent, "aud": []string{"whimsey"}, "iat": now, "exp": now + 300,
		"jti": fmt.Sprintf("jti-%s", model.NewHexID()), "kid": token.KeyID(public), "lk": "key1"}
	if scopes != nil {
		body["scopes"] = scopes
	}
	data, err := json.Marshal(body)
	must(w.t, err)
	part := base64.RawURLEncoding.EncodeToString(data)
	signature := ed25519.Sign(w.issuer, []byte("veil agent token v1\x00"+part))
	claims, err := w.verifier.Verify("v1." + part + "." + base64.RawURLEncoding.EncodeToString(signature))
	must(w.t, err)
	return claims
}

func callBody(t testing.TB, conn, tool string, args map[string]any) []byte {
	t.Helper()
	return document(t, map[string]any{"connection": conn, "tool": tool, "args": args})
}

const agent = "support-agent"

func (w *world) call(conn, tool string, args map[string]any) (Outcome, error) {
	w.t.Helper()
	return w.b.Call(context.Background(), w.claims(agent), callBody(w.t, conn, tool, args))
}

func (w *world) resume(id string) (Outcome, error) {
	w.t.Helper()
	return w.b.Resume(context.Background(), w.claims(agent), id)
}

// comment is a write; on docs it is external and waits for a person.
func comment(repo, body string) map[string]any {
	return map[string]any{"repo": repo, "number": 1, "body": body}
}

// held makes an external write that waits.
func (w *world) held(body string) Outcome {
	w.t.Helper()
	out, err := w.call("github", "comment_issue", comment("acme/docs", body))
	must(w.t, err)
	if !out.Pending || out.Approval == "" || out.ExpiresMs == 0 {
		w.t.Fatalf("not held: %+v", out)
	}
	return out
}

func code(err error) model.Code {
	var e *model.Error
	if errors.As(err, &e) {
		return e.Code
	}
	if err != nil {
		return "not a model error: " + model.Code(err.Error())
	}
	return ""
}

func wantCode(t testing.TB, err error, want model.Code) {
	t.Helper()
	if got := code(err); got != want {
		t.Fatalf("code %q, want %q (%v)", got, want, err)
	}
}

// comments counts the comments GitHub received.
func (w *world) comments() int {
	n := 0
	for _, e := range w.github.Ledger() {
		if e.Method == "POST" && strings.HasSuffix(e.Path, "/comments") {
			n++
		}
	}
	return n
}

// sent is every request a provider received.
func (w *world) sent() int { return len(w.gh.requests()) + len(w.things.requests()) }

func (w *world) records(kind chain.Kind) []string {
	w.t.Helper()
	var out []string
	_, err := chain.Verify(w.data, chain.Options{Each: func(r chain.Record) error {
		if kind == "" || r.Kind == kind {
			out = append(out, string(r.Kind)+" "+r.Body)
		}
		return nil
	}})
	must(w.t, err)
	return out
}

// breakTaint makes the taint file one that cannot be written over.
func breakTaint(t testing.TB, w *world) {
	t.Helper()
	path := filepath.Join(w.data, stateDir, taintName)
	must(t, os.RemoveAll(path))
	must(t, os.Mkdir(path, 0o700))
}
