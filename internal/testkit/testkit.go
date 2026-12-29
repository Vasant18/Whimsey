//go:build unix

// Package testkit sets up a whole broker for the tests of the edge: a real
// vault and chain, a fake GitHub, a stand-in control plane and real tokens.
// Only tests import it.
package testkit

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/Vasant18/whimsey/internal/broker"
	"github.com/Vasant18/whimsey/internal/clock"
	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/connector/github"
	"github.com/Vasant18/whimsey/internal/fakegithub"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/shield"
	"github.com/Vasant18/whimsey/internal/token"
	"github.com/Vasant18/whimsey/internal/vault"
)

// Agent is the agent of most tests.
const Agent = "support-agent"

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

// AppPEM is the fake GitHub App's private key, made for this run.
func AppPEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "RSA " + "PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(appKey())})
}

// Plane asks a person wherever a call has a floor, and spends an approval once.
type Plane struct {
	mu       sync.Mutex
	approved map[string]shield.State // by approval
	ids      map[string]string       // by agent and tree
}

func (p *Plane) Authorize(_ context.Context, agent token.Claims, tree []byte) (shield.Decision, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	ctx, _, err := model.ParseCallTree(tree)
	if err != nil {
		return shield.Decision{}, err
	}
	key := agent.Agent + "\x00" + string(tree)
	expires := time.Now().Add(10 * time.Minute).UnixMilli()
	if id := p.ids[key]; id != "" && p.approved[id] != shield.Used {
		if p.approved[id] == shield.Approved {
			p.approved[id] = shield.Used
			return shield.Decision{Action: shield.Run, Step: "approved", Approval: id}, nil
		}
		return shield.Decision{Action: shield.Hold, Step: "rule", Approval: id, ExpiresMs: expires}, nil
	}
	if ctx.Floor != model.FloorAsk {
		return shield.Decision{Action: shield.Run, Step: "role"}, nil
	}
	id := model.NewHexID()
	p.ids[key], p.approved[id] = id, shield.Pending
	return shield.Decision{Action: shield.Hold, Step: "plane-ask", Approval: id, ExpiresMs: expires}, nil
}

func (p *Plane) Wait(_ context.Context, id string, _ time.Duration) (shield.Status, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return shield.Status{State: p.approved[id]}, nil
}

// Approve is what a person does with veilctl.
func (p *Plane) Approve(id string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.approved[id] = shield.Approved
}

// Issuer signs AgentShield tokens.
type Issuer struct {
	key    ed25519.PrivateKey
	Public ed25519.PublicKey
}

// NewIssuer makes an issuer key.
func NewIssuer(t testing.TB) Issuer {
	public, key, err := ed25519.GenerateKey(nil)
	must(t, err)
	return Issuer{key, public}
}

// Token is a token for one agent, good for five minutes.
func (i Issuer) Token(t testing.TB, agent string) string {
	t.Helper()
	now := time.Now().Unix()
	data, err := json.Marshal(map[string]any{"iss": "veilcp", "sub": agent, "aud": []string{"whimsey"}, "iat": now,
		"exp": now + 300, "jti": "jti-" + model.NewHexID(), "kid": token.KeyID(i.Public), "lk": "key1"})
	must(t, err)
	part := base64.RawURLEncoding.EncodeToString(data)
	signature := ed25519.Sign(i.key, []byte("veil agent token v1\x00"+part))
	return "v1." + part + "." + base64.RawURLEncoding.EncodeToString(signature)
}

// World is a broker with one GitHub connection, unsealed.
type World struct {
	Broker   *broker.Broker
	Options  broker.Options
	Links    []broker.Link
	Plane    *Plane
	Issuer   Issuer
	Verifier *token.Verifier
	GitHub   *fakegithub.Server
	// GitHubURL is where the fake listens, and CA its certificate.
	GitHubURL string
	CA        []byte
	DataDir   string
	KeyFile   string
}

// New sets up a world. Writes to acme/docs are external and wait for a person;
// writes to acme/support are not.
func New(t testing.TB, change ...func(*broker.Options)) *World {
	t.Helper()
	root := t.TempDir()
	w := &World{DataDir: filepath.Join(root, "data"), KeyFile: filepath.Join(root, "kek"), Issuer: NewIssuer(t),
		Plane: &Plane{approved: map[string]shield.State{}, ids: map[string]string{}}}
	clk := clock.System{}
	w.GitHub = fakegithub.New(fakegithub.App{ID: 123456, InstallationID: 7654321, Key: &appKey().PublicKey, Account: "acme",
		Permissions: map[string]string{"issues": "write", "contents": "read", "pull_requests": "write"}}, clk)
	for _, name := range []string{"support", "docs"} {
		w.GitHub.Add(name, fakegithub.Repo{Branches: []string{"main"}, Issues: []fakegithub.Issue{
			{Number: 1, Title: "Login fails", Body: "It says no.", State: "open", Author: "pat"},
		}})
	}
	server := httptest.NewUnstartedServer(w.GitHub)
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	t.Cleanup(server.Close)
	w.GitHubURL = server.URL
	w.CA = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})

	var err error
	w.Verifier, err = token.NewVerifier("whimsey", []string{token.Fingerprint(w.Issuer.Public)}, clk)
	must(t, err)
	w.Verifier.SetKeys([]token.Key{{Public: w.Issuer.Public}})
	registry, err := connector.NewRegistry(github.New())
	must(t, err)
	w.Options = broker.Options{DataDir: w.DataDir, Clock: clk, Shield: w.Plane, Registry: registry}
	for _, f := range change {
		f(&w.Options)
	}
	_, err = broker.Init(w.Options, vault.KeyOptions{Source: vault.SourceKeyFile, KeyFile: w.KeyFile}, nil)
	must(t, err)
	w.Links = []broker.Link{{Connection: connector.Connection{
		Name: "github", Version: "0123456789abcdef", Connector: "github", Credential: "app", Mode: connector.ModeShared,
		BaseURL: server.URL, AppID: 123456, InstallationID: 7654321,
		Bounds: connector.Bounds{Repos: []string{"acme/support", "acme/docs"}, InternalRepos: []string{"acme/support"},
			PermissionsMax: map[string]string{"issues": "write"}},
	}, CA: w.CA}}
	w.Broker, err = broker.New(w.Options)
	must(t, err)
	t.Cleanup(w.Broker.Close)
	must(t, w.Broker.SetConnections(w.Links))
	must(t, w.Broker.UnsealKeyFile(w.KeyFile))
	document, err := json.Marshal(map[string]string{"pem": string(AppPEM())})
	must(t, err)
	_, err = w.Broker.CredentialAdd("app", vault.KindAppKey, []string{server.URL}, []string{"127.0.0.1/32"}, document)
	must(t, err)
	return w
}

// Comment is the body of a call that comments on an issue.
func Comment(repo, text string) string {
	return fmt.Sprintf(`{"connection":"github","tool":"comment_issue","args":{"repo":%q,"number":1,"body":%q}}`, repo, text)
}

// Writes counts what GitHub accepted as a comment.
func (w *World) Writes() int {
	n := 0
	for _, e := range w.GitHub.Ledger() {
		if e.Method == http.MethodPost && e.Status == http.StatusCreated && filepath.Base(e.Path) == "comments" {
			n++
		}
	}
	return n
}
