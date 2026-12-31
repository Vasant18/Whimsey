//go:build unix

package mint

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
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
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Vasant18/whimsey/internal/clock"
	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/egress"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/statefs"
	"github.com/Vasant18/whimsey/internal/vault"
)

// Test secrets are built at run time.
func filler(prefix string) string { return prefix + "-" + strings.Repeat("q9", 10) }

var appKey = sync.OnceValues(func() (*rsa.PrivateKey, []byte) {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return k, pem.EncodeToMemory(&pem.Block{Type: "RSA " + "PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)})
})

type request struct {
	method, path, body string
	header             http.Header
}

// world is a vault, a clock and one stub that plays every provider.
type world struct {
	t     testing.TB
	vault *vault.Vault
	clock *clock.Manual
	stub  *httptest.Server
	ca    []byte
	m     *Minter

	mu      sync.Mutex
	list    []request
	events  []string
	token   func(w http.ResponseWriter, r *http.Request, body string) // the token endpoint
	api     func(w http.ResponseWriter, r *http.Request)
	failing string // which journal call fails
}

func (w *world) RefreshStart(name string, from int64) error {
	return w.journal(fmt.Sprintf("start %s %d", name, from), "start")
}

func (w *world) RefreshDone(name string, from, to int64) error {
	return w.journal(fmt.Sprintf("done %s %d %d", name, from, to), "done")
}

func (w *world) journal(event, kind string) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.failing == kind {
		return errors.New("disk full")
	}
	w.events = append(w.events, event)
	return nil
}

func (w *world) record(event string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.events = append(w.events, event)
}

func (w *world) history() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.events)
}

// requests are those whose path holds part.
func (w *world) requests(part string) []request {
	w.mu.Lock()
	defer w.mu.Unlock()
	var found []request
	for _, r := range w.list {
		if strings.Contains(r.path, part) {
			found = append(found, r)
		}
	}
	return found
}

func newWorld(t testing.TB) *world {
	t.Helper()
	w := &world{t: t, clock: clock.NewManual(time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))}
	base := t.TempDir()
	data := filepath.Join(base, "data")
	d, err := statefs.Create(data)
	must(t, err)
	lock, err := d.Lock()
	must(t, err)
	d.Close()
	t.Cleanup(func() { lock.Close() })
	opts := vault.KeyOptions{Source: vault.SourceKeyFile, KeyFile: filepath.Join(base, "key")}
	_, err = vault.Init(data, lock, w.clock, opts, func(vault.Shares) error { return nil })
	must(t, err)
	w.vault, err = vault.Open(data, lock, w.clock)
	must(t, err)
	t.Cleanup(func() { w.vault.Close() })
	must(t, w.vault.UnsealKeyFile(opts.KeyFile))

	w.token = w.github(nil)
	w.stub = httptest.NewUnstartedServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		w.mu.Lock()
		w.list = append(w.list, request{r.Method, r.URL.EscapedPath(), string(body), r.Header.Clone()})
		token, api := w.token, w.api
		w.mu.Unlock()
		if strings.Contains(r.URL.Path, "/app/") || r.URL.Path == "/token" {
			token(rw, r, string(body))
		} else if api != nil {
			api(rw, r)
		}
	}))
	w.stub.Config.ErrorLog = log.New(io.Discard, "", 0)
	w.stub.StartTLS()
	t.Cleanup(w.stub.Close)
	w.ca = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: w.stub.Certificate().Raw})
	w.m = New(w.vault, egress.New(egress.Options{Timeout: 30 * time.Second}), w.clock, w)
	return w
}

func (w *world) handle(token func(http.ResponseWriter, *http.Request, string)) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.token = token
}

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func (w *world) add(name string, kind vault.Kind, document map[string]any) {
	w.t.Helper()
	b, err := json.Marshal(document)
	must(w.t, err)
	_, err = w.vault.Add(name, kind, []string{w.stub.URL}, []string{"127.0.0.0/8"}, b)
	must(w.t, err)
}

func (w *world) addAppKey() {
	_, p := appKey()
	w.add("app", vault.KindAppKey, map[string]any{"pem": string(p)})
}

func (w *world) refreshDocument(refresh string) map[string]any {
	return map[string]any{
		"client_id": "client-1", "client_secret": filler("cs"), "refresh_token": refresh,
		"token_url": w.stub.URL + "/token", "scopes": []string{"mail.read"},
	}
}

func (w *world) addRefresh() {
	w.add("google", vault.KindOAuthRefresh, w.refreshDocument(filler("rt-old")))
}

func (w *world) storedRefresh() string {
	var got string
	must(w.t, w.vault.Use("google", func(c vault.Credential) error {
		got = string(c.RefreshToken.Reveal())
		return nil
	}))
	return got
}

// narrowed is GitHub's answer to a request for a token, as asked.
func narrowed(asked map[string]any, value string, expires time.Time) map[string]any {
	name := asked["repositories"].([]any)[0].(string)
	permissions := map[string]any{"metadata": "read"}
	for k, v := range asked["permissions"].(map[string]any) {
		permissions[k] = v
	}
	return map[string]any{
		"token": value, "expires_at": expires.Format(time.RFC3339), "permissions": permissions,
		"repository_selection": "selected",
		"repositories":         []any{map[string]any{"id": 1, "name": name, "full_name": "acme/" + name}},
	}
}

// github mints a numbered token; change may alter the answer.
func (w *world) github(change func(map[string]any)) func(http.ResponseWriter, *http.Request, string) {
	n := 0
	return func(rw http.ResponseWriter, _ *http.Request, body string) {
		var asked map[string]any
		if json.Unmarshal([]byte(body), &asked) != nil {
			rw.WriteHeader(400)
			return
		}
		w.mu.Lock()
		n++
		answer := narrowed(asked, filler(fmt.Sprintf("it%d", n)), w.clock.Now().Add(time.Hour))
		w.mu.Unlock()
		if change != nil {
			change(answer)
		}
		rw.WriteHeader(201)
		json.NewEncoder(rw).Encode(answer)
	}
}

// oauth answers a token request with status and body.
func oauth(status int, body string) func(http.ResponseWriter, *http.Request, string) {
	return func(rw http.ResponseWriter, _ *http.Request, _ string) {
		rw.WriteHeader(status)
		io.WriteString(rw, body)
	}
}

func grantBody(access, refresh string) string {
	m := map[string]any{"access_token": access, "token_type": "Bearer", "expires_in": 3600}
	if refresh != "" {
		m["refresh_token"] = refresh
	}
	b, _ := json.Marshal(m)
	return string(b)
}

// verifyJWT checks the App JWT as GitHub would and returns its claims.
func verifyJWT(t testing.TB, authorization string) map[string]any {
	t.Helper()
	token, ok := strings.CutPrefix(authorization, "Bearer ")
	parts := strings.Split(token, ".")
	if !ok || len(parts) != 3 {
		t.Fatalf("not a JWT: %q", authorization)
	}
	key, _ := appKey()
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	must(t, err)
	must(t, rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, digest[:], signature))
	read := func(s string) map[string]any {
		b, err := base64.RawURLEncoding.DecodeString(s)
		must(t, err)
		var m map[string]any
		must(t, json.Unmarshal(b, &m))
		return m
	}
	if h := read(parts[0]); h["alg"] != "RS256" || h["typ"] != "JWT" || len(h) != 2 {
		t.Fatalf("header %v", h)
	}
	return read(parts[1])
}

func connection(w *world, connectorName, credential string) connector.Connection {
	return connector.Connection{
		Name: "conn", Connector: connectorName, Credential: credential, Mode: connector.ModeShared,
		BaseURL: w.stub.URL,
	}
}

func (w *world) githubCall() Call {
	c := connection(w, "github", "app")
	c.AppID, c.InstallationID = 123456, 7654321
	c.Bounds = connector.Bounds{
		Repos:          []string{"acme/support", "acme/docs"},
		PermissionsMax: map[string]string{"issues": "write", "contents": "read", "pull_requests": "write"},
	}
	return Call{
		Connection: c, CA: w.ca, Repository: "acme/support", Rights: []string{"issues:read"},
		Request: model.Request{Method: "GET", ReadOnly: true, Path: []model.Segment{model.Lit("repos"), model.Arg("acme"), model.Arg("support"), model.Lit("issues")}},
	}
}

func (w *world) gmailCall() Call {
	return Call{
		Connection: connection(w, "gmail", "google"), CA: w.ca,
		Request: model.Request{Method: "GET", ReadOnly: true, Path: []model.Segment{model.Lit("messages")}},
	}
}

func (w *world) send(c Call) error {
	_, err := w.m.Send(context.Background(), c)
	return err
}

func code(err error) model.Code {
	var m *model.Error
	var e *egress.Error
	switch {
	case errors.As(err, &m):
		return m.Code
	case errors.As(err, &e):
		return e.Code
	}
	return ""
}

func form(t testing.TB, body string) url.Values {
	t.Helper()
	v, err := url.ParseQuery(body)
	must(t, err)
	return v
}
