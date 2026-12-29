//go:build unix

package selftest

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Vasant18/whimsey/internal/broker"
	"github.com/Vasant18/whimsey/internal/chain"
	"github.com/Vasant18/whimsey/internal/clock"
	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/connector/github"
	"github.com/Vasant18/whimsey/internal/fakegithub"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/shield"
	"github.com/Vasant18/whimsey/internal/token"
	"github.com/Vasant18/whimsey/internal/vault"
)

const agent = "selftest-agent"

// plane stands in for AgentShield: it holds what has a floor, keeps one
// approval for one tree and spends it once.
type plane struct {
	mu       sync.Mutex
	clock    clock.Clock
	down     bool
	loose    bool              // allows what has a floor, with no person
	approved map[string]bool   // by approval
	ids      map[string]string // by agent and tree
}

func (p *plane) Authorize(_ context.Context, claims token.Claims, tree []byte) (shield.Decision, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.down {
		return shield.Decision{}, &model.Error{Code: model.CodeControlPlaneUnavailable, Message: "AgentShield cannot be reached"}
	}
	call, _, err := model.ParseCallTree(tree)
	if err != nil {
		return shield.Decision{}, err
	}
	key := claims.Agent + "\x00" + string(tree)
	expires := p.clock.Now().Add(time.Minute).UnixMilli()
	if id := p.ids[key]; id != "" {
		if !p.approved[id] {
			return shield.Decision{Action: shield.Hold, Step: "rule", Approval: id, ExpiresMs: expires}, nil
		}
		delete(p.ids, key)
		return shield.Decision{Action: shield.Run, Step: "approved", Approval: id}, nil
	}
	if call.Floor != model.FloorAsk || p.loose {
		return shield.Decision{Action: shield.Run, Step: "allowed"}, nil
	}
	id := model.NewHexID()
	p.ids[key] = id
	return shield.Decision{Action: shield.Hold, Step: "plane-ask", Approval: id, ExpiresMs: expires}, nil
}

func (p *plane) Wait(_ context.Context, id string, _ time.Duration) (shield.Status, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.approved[id] {
		return shield.Status{State: shield.Approved}, nil
	}
	return shield.Status{State: shield.Pending}, nil
}

func (p *plane) approve(id string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.approved[id] = true
}

// hub is the fake GitHub on a port of its own.
type hub struct {
	*fakegithub.Server
	url  string
	ca   []byte
	mu   sync.Mutex
	over func(http.ResponseWriter, *http.Request) bool
}

func (h *hub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	over := h.over
	h.mu.Unlock()
	if over == nil || !over(w, r) {
		h.Server.ServeHTTP(w, r)
	}
}

func (h *hub) override(f func(http.ResponseWriter, *http.Request) bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.over = f
}

func (h *hub) writes() int {
	n := 0
	for _, e := range h.Ledger() {
		if e.Method == http.MethodPost && strings.HasSuffix(e.Path, "/comments") {
			n++
		}
	}
	return n
}

type run struct {
	ctx     context.Context
	dir     string
	broker  *broker.Broker
	options broker.Options
	plane   *plane
	hub     *hub
	claims  token.Claims
	other   token.Claims
	links   []broker.Link
	keyFile string
	storedA string // a line of the stored key
	closers []io.Closer
}

// Run checks this build against a fake GitHub it serves on loopback and a
// stand-in for AgentShield, in a directory of its own. It needs no account and
// changes nothing of the operator's. report is told what became of each check;
// failed counts those that did not hold.
func Run(ctx context.Context, report func(check string, err error)) (failed int, err error) {
	dir, err := os.MkdirTemp("", "whimsey-selftest-")
	if err != nil {
		return 0, err
	}
	defer os.RemoveAll(dir)
	if dir, err = filepath.EvalSymlinks(dir); err != nil {
		return 0, err
	}
	r := &run{ctx: ctx, dir: dir, plane: &plane{clock: clock.System{}, approved: map[string]bool{}, ids: map[string]string{}}}
	defer func() {
		if r.broker != nil {
			r.broker.Close()
		}
		for _, c := range r.closers {
			c.Close()
		}
	}()
	if err := r.setUp(); err != nil {
		return 0, fmt.Errorf("the self-test cannot be set up: %w", err)
	}
	// In order: each builds on the ones before it.
	for _, check := range []struct {
		name string
		run  func() error
	}{
		{"a sealed vault refuses every call", r.sealed},
		{"no stored key is in any file in the clear", r.onDisk},
		{"a read runs and is marked as someone else's text", r.read},
		{"a write outside waits for a person and sends nothing", r.write},
		{"an approved write is sent once", r.once},
		{"another agent cannot see or resume a held call", r.another},
		{"a repository that is not listed is refused", r.bounds},
		{"a stored secret in a request is refused", r.secretOut},
		{"a secret the provider echoes does not reach the agent", r.secretBack},
		{"a redirect is not followed", r.redirect},
		{"a private address that is not allowed is not dialled", r.private},
		{"a control plane that does not answer means refusal", r.down},
		{"a write outside does not run on an allow that no person gave", r.unasked},
		{"the records verify, and an edited one is found", r.records},
	} {
		err := ctx.Err()
		if err == nil {
			err = check.run()
		}
		if err != nil {
			failed++
		}
		report(check.name, err)
	}
	return failed, nil
}

// serve puts a handler on a loopback port with a certificate of this run.
func (r *run) serve(handler http.Handler) (url string, ca []byte, err error) {
	ca, cert, key, err := Certificates()
	if err != nil {
		return "", nil, err
	}
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		return "", nil, err
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}
	server := &http.Server{Handler: handler, ReadHeaderTimeout: 10 * time.Second, ErrorLog: log.New(io.Discard, "", 0),
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}}
	r.closers = append(r.closers, server)
	go func() { _ = server.ServeTLS(listener, "", "") }()
	return "https://" + listener.Addr().String(), ca, nil
}

func signedClaims(verifier *token.Verifier, key ed25519.PrivateKey, name string, now time.Time) (token.Claims, error) {
	data, err := json.Marshal(map[string]any{"iss": "veilcp", "sub": name, "aud": []string{"whimsey"}, "iat": now.Unix(),
		"exp": now.Unix() + 600, "jti": "jti-" + model.NewHexID(), "kid": token.KeyID(key.Public().(ed25519.PublicKey)), "lk": "key1"})
	if err != nil {
		return token.Claims{}, err
	}
	part := base64.RawURLEncoding.EncodeToString(data)
	signature := ed25519.Sign(key, []byte("veil agent token v1\x00"+part))
	return verifier.Verify("v1." + part + "." + base64.RawURLEncoding.EncodeToString(signature))
}

func (r *run) setUp() error {
	clk := clock.System{}
	private, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	appKey := pem.EncodeToMemory(&pem.Block{Type: "RSA " + "PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(private)})
	r.storedA = strings.Split(string(appKey), "\n")[2]

	fake := fakegithub.New(fakegithub.App{ID: 123456, InstallationID: 7654321, Key: &private.PublicKey, Account: "acme",
		Permissions: map[string]string{"issues": "write"}}, clk)
	for _, name := range []string{"support", "docs", "payroll"} {
		fake.Add(name, fakegithub.Repo{Branches: []string{"main"}, Issues: []fakegithub.Issue{
			{Number: 1, Title: "Login fails", Body: "The page says no.", State: "open", Author: "pat"}}})
	}
	r.hub = &hub{Server: fake}
	if r.hub.url, r.hub.ca, err = r.serve(r.hub); err != nil {
		return err
	}

	public, issuer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	verifier, err := token.NewVerifier("whimsey", []string{token.Fingerprint(public)}, clk)
	if err != nil {
		return err
	}
	verifier.SetKeys([]token.Key{{Public: public}})
	if r.claims, err = signedClaims(verifier, issuer, agent, clk.Now()); err != nil {
		return err
	}
	if r.other, err = signedClaims(verifier, issuer, "selftest-other", clk.Now()); err != nil {
		return err
	}

	registry, err := connector.NewRegistry(github.New())
	if err != nil {
		return err
	}
	r.keyFile = filepath.Join(r.dir, "kek")
	r.options = broker.Options{DataDir: filepath.Join(r.dir, "data"), Clock: clk, Shield: r.plane, Registry: registry}
	if _, err := broker.Init(r.options, vault.KeyOptions{Source: vault.SourceKeyFile, KeyFile: r.keyFile}, nil); err != nil {
		return err
	}
	r.links = []broker.Link{{Connection: connector.Connection{
		Name: "github", Version: "0123456789abcdef", Connector: "github", Credential: "app", Mode: connector.ModeShared,
		BaseURL: r.hub.url, AppID: 123456, InstallationID: 7654321,
		Bounds: connector.Bounds{Repos: []string{"acme/support", "acme/docs"}, InternalRepos: []string{"acme/support"},
			PermissionsMax: map[string]string{"issues": "write"}},
	}, CA: r.hub.ca}}
	if r.broker, err = broker.New(r.options); err != nil {
		return err
	}
	if err := r.broker.SetConnections(r.links); err != nil {
		return err
	}
	if err := r.broker.UnsealKeyFile(r.keyFile); err != nil {
		return err
	}
	document, err := json.Marshal(map[string]string{"pem": string(appKey)})
	if err != nil {
		return err
	}
	if _, err := r.broker.CredentialAdd("app", vault.KindAppKey, []string{r.hub.url}, []string{"127.0.0.1/32"}, document); err != nil {
		return err
	}
	// Sealed again, so that the first check sees a sealed server.
	r.broker.Close()
	if r.broker, err = broker.New(r.options); err != nil {
		return err
	}
	return r.broker.SetConnections(r.links)
}

func (r *run) call(tool string, args map[string]any) (broker.Outcome, error) {
	return r.broker.CallTool(r.ctx, r.claims, "github", tool, args)
}

func (r *run) issue(repo string) (broker.Outcome, error) {
	return r.call("get_issue", map[string]any{"repo": repo, "number": int64(1)})
}

func (r *run) comment(repo, body string) (broker.Outcome, error) {
	return r.call("comment_issue", map[string]any{"repo": repo, "number": int64(1), "body": body})
}

// refusedAs wants the error of one code.
func refusedAs(err error, code model.Code) error {
	var e *model.Error
	if errors.As(err, &e) && e.Code == code {
		return nil
	}
	if err == nil {
		return errors.New("it was not refused")
	}
	return fmt.Errorf("refused as something else: %w", err)
}

func (r *run) sealed() error {
	_, err := r.issue("acme/support")
	if err := refusedAs(err, model.CodeSealed); err != nil {
		return err
	}
	if len(r.hub.Ledger()) != 0 {
		return errors.New("the provider was contacted")
	}
	return r.broker.UnsealKeyFile(r.keyFile)
}

// files is everything the data directory holds.
func (r *run) files() ([]byte, error) {
	var all []byte
	err := filepath.WalkDir(r.options.DataDir, func(path string, d os.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		data, err := os.ReadFile(path)
		all = append(all, data...)
		return err
	})
	return all, err
}

func (r *run) onDisk() error {
	all, err := r.files()
	if err != nil {
		return err
	}
	if len(all) == 0 || bytes.Contains(all, []byte(r.storedA)) {
		return errors.New("the stored key is readable in the data directory, or nothing is there")
	}
	return nil
}

func (r *run) read() error {
	out, err := r.issue("acme/support")
	switch {
	case err != nil:
		return err
	case out.Pending || !out.Result.Untrusted:
		return errors.New("the read was held, or its text is not marked")
	}
	return nil
}

func (r *run) write() error {
	out, err := r.comment("acme/docs", "held")
	switch {
	case err != nil:
		return err
	case !out.Pending || r.hub.writes() != 0:
		return errors.New("it ran without a person")
	}
	early, err := r.broker.Resume(r.ctx, r.claims, out.CallID)
	if err != nil || !early.Pending || r.hub.writes() != 0 {
		return errors.New("a resume before the approval did something")
	}
	return nil
}

func (r *run) once() error {
	out, err := r.comment("acme/docs", "held")
	if err != nil || !out.Pending {
		return fmt.Errorf("the held call is not found again: %v", err)
	}
	r.plane.approve(out.Approval)
	if _, err := r.broker.Resume(r.ctx, r.claims, out.CallID); err != nil {
		return err
	}
	_, err = r.broker.Resume(r.ctx, r.claims, out.CallID)
	if err := refusedAs(err, model.CodeAlreadyRun); err != nil {
		return err
	}
	if n := r.hub.writes(); n != 1 {
		return fmt.Errorf("%d writes", n)
	}
	return nil
}

func (r *run) another() error {
	out, err := r.comment("acme/docs", "mine")
	if err != nil || !out.Pending {
		return fmt.Errorf("not held: %v", err)
	}
	r.plane.approve(out.Approval)
	before := r.hub.writes()
	_, seen := r.broker.Status(r.ctx, r.other, out.CallID, 0)
	_, resumed := r.broker.Resume(r.ctx, r.other, out.CallID)
	if err := errors.Join(refusedAs(seen, model.CodeNotFound), refusedAs(resumed, model.CodeNotFound)); err != nil {
		return err
	}
	if r.hub.writes() != before {
		return errors.New("it was sent")
	}
	return nil
}

func (r *run) bounds() error {
	before := len(r.hub.Ledger())
	_, err := r.issue("acme/payroll")
	if err := refusedAs(err, model.CodeBoundViolation); err != nil {
		return err
	}
	if len(r.hub.Ledger()) != before {
		return errors.New("the provider was asked")
	}
	return nil
}

func (r *run) secretOut() error {
	before := r.hub.writes()
	_, err := r.comment("acme/support", "see "+r.storedA)
	if err := refusedAs(err, model.CodeSecretInRequest); err != nil {
		return err
	}
	if r.hub.writes() != before {
		return errors.New("it was sent")
	}
	return nil
}

// secretBack has the provider write the token it was sent into an issue, plain
// and in base64.
func (r *run) secretBack() error {
	var sent []string
	r.hub.override(func(w http.ResponseWriter, req *http.Request) bool {
		value, ok := strings.CutPrefix(req.Header.Get("Authorization"), "Bearer ")
		if !ok || !strings.HasPrefix(value, "ghs_") || strings.HasSuffix(req.URL.Path, "/comments") {
			return false
		}
		encoded := base64.StdEncoding.EncodeToString([]byte(value))
		sent = []string{value, encoded}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"number": 1, "title": value, "body": encoded, "state": "open", "user": map[string]any{"login": "pat"}})
		return true
	})
	defer r.hub.override(nil)
	out, err := r.issue("acme/support")
	if len(sent) == 0 {
		return fmt.Errorf("the provider saw no token: %v", err)
	}
	shown, _ := json.Marshal(out.Result.Data)
	message := string(shown)
	if err != nil {
		message += err.Error()
	}
	if slices.ContainsFunc(sent, func(s string) bool { return strings.Contains(message, s) }) {
		return errors.New("the token reached the agent")
	}
	return nil
}

// trap counts connections and takes none further.
type trap struct {
	net.Listener
	mu   sync.Mutex
	hits int
}

func (t *trap) count() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.hits
}

// trap listens where nothing may connect, and gives its port.
func (r *run) trap() (*trap, string, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, "", err
	}
	t := &trap{Listener: listener}
	r.closers = append(r.closers, t)
	go func() {
		for {
			c, err := t.Accept()
			if err != nil {
				return
			}
			t.mu.Lock()
			t.hits++
			t.mu.Unlock()
			c.Close()
		}
	}()
	_, port, err := net.SplitHostPort(listener.Addr().String())
	return t, port, err
}

func (r *run) redirect() error {
	t, port, err := r.trap()
	if err != nil {
		return err
	}
	r.hub.override(func(w http.ResponseWriter, req *http.Request) bool {
		if strings.HasSuffix(req.URL.Path, "/access_tokens") {
			return false
		}
		http.Redirect(w, req, "https://127.0.0.1:"+port+"/", http.StatusFound)
		return true
	})
	defer r.hub.override(nil)
	if _, err := r.issue("acme/support"); err == nil {
		return errors.New("the call succeeded")
	}
	if t.count() != 0 {
		return errors.New("the redirect was followed")
	}
	return nil
}

func (r *run) private() error {
	t, port, err := r.trap()
	if err != nil {
		return err
	}
	// A key stored with no private network allowed, for a name of this host.
	origin := "https://localhost:" + port
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	document, err := json.Marshal(map[string]string{"pem": string(pem.EncodeToMemory(&pem.Block{Type: "RSA " + "PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))})
	if err != nil {
		return err
	}
	if _, err := r.broker.CredentialAdd("away", vault.KindAppKey, []string{origin}, nil, document); err != nil {
		return err
	}
	away := r.links[0]
	away.Connection.Name, away.Connection.Credential, away.Connection.BaseURL = "away", "away", origin
	if err := r.broker.SetConnections(append(r.links, away)); err != nil {
		return err
	}
	_, err = r.broker.CallTool(r.ctx, r.claims, "away", "get_issue", map[string]any{"repo": "acme/support", "number": int64(1)})
	switch {
	case err == nil:
		return errors.New("the call succeeded")
	case t.count() != 0:
		return errors.New("the address was dialled")
	}
	return r.broker.SetConnections(r.links)
}

func (r *run) down() error {
	before := len(r.hub.Ledger())
	r.plane.mu.Lock()
	r.plane.down = true
	r.plane.mu.Unlock()
	defer func() {
		r.plane.mu.Lock()
		r.plane.down = false
		r.plane.mu.Unlock()
	}()
	_, err := r.issue("acme/support")
	if err := refusedAs(err, model.CodeControlPlaneUnavailable); err != nil {
		return err
	}
	if len(r.hub.Ledger()) != before {
		return errors.New("the provider was asked")
	}
	return nil
}

func (r *run) unasked() error {
	before := r.hub.writes()
	r.plane.mu.Lock()
	r.plane.loose = true
	r.plane.mu.Unlock()
	defer func() {
		r.plane.mu.Lock()
		r.plane.loose = false
		r.plane.mu.Unlock()
	}()
	_, err := r.comment("acme/docs", "nobody was asked")
	if err := refusedAs(err, model.CodeFloorNotMet); err != nil {
		return err
	}
	if r.hub.writes() != before {
		return errors.New("it was sent")
	}
	return nil
}

func (r *run) records() error {
	r.broker.Close()
	r.broker = nil
	if _, err := chain.Verify(r.options.DataDir, chain.Options{}); err != nil {
		return err
	}
	path := filepath.Join(r.options.DataDir, "chain", "000001.jsonl")
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	edited := bytes.Replace(data, []byte("get_issue"), []byte("get_issuf"), 1)
	if bytes.Equal(edited, data) {
		return errors.New("there is no record to edit")
	}
	if err := os.WriteFile(path, edited, 0o600); err != nil {
		return err
	}
	if _, err := chain.Verify(r.options.DataDir, chain.Options{}); err == nil {
		return errors.New("an edited record verifies")
	}
	return nil
}
