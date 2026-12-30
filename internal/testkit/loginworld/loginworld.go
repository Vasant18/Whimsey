//go:build unix

// Package loginworld is what the tests of the login helper talk to: a stand-in
// AgentShield that checks the signature of every login and keeps a ledger, a
// stand-in Whimsey that keeps a ledger of what it received, and a sink that
// should never hear anything. Only tests import it.
package loginworld

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Vasant18/whimsey/internal/clock"
	"github.com/Vasant18/whimsey/internal/token"
)

const (
	loginDomain = "veil agent login v1\x00"
	tokenDomain = "veil agent token v1\x00"
	// Plane is the audience of the tokens the stand-in makes.
	Plane = "whimsey"
	Agent = "desktop-client"
)

// Pair is an agent key made for one test.
type Pair struct {
	Public ed25519.PublicKey
	Seed   []byte
	File   string
}

// NewKey makes an agent key and writes its file as `veilctl agent keygen` does.
func NewKey(t testing.TB) Pair {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "agent.key")
	if err := os.WriteFile(file, []byte(base64.StdEncoding.EncodeToString(priv.Seed())+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return Pair{pub, priv.Seed(), file}
}

// KeyID is how AgentShield names an agent key.
func KeyID(pub ed25519.PublicKey) string { return token.KeyID(pub) }

// LoginRecord is a login the stand-in AgentShield received.
type LoginRecord struct {
	Agent, KeyID, Nonce string
	TimeMs              int64
	Scopes, Aud         []string
	TTL                 int
	// Signed is true when the signature checks under the login domain and the
	// key of the agent.
	Signed bool
	Raw    []byte
	// Authorization is what the request carried in that header: nothing, for a login.
	Authorization string
}

// Shield is a stand-in AgentShield: /v1/agent/token and /v1/agent/keys.
type Shield struct {
	*httptest.Server
	Clock clock.Clock

	// Hooks of a test: each may be set before the first request.
	Mutate  func(claims map[string]any) // change the claims before they are signed
	Rogue   ed25519.PrivateKey          // sign tokens with this key instead of the issuer's
	Fail    func(*http.Request) (int, string)
	Granted func(scope string) bool // nil grants every scope
	// ExtraKeys are served beside the issuer's.
	ExtraKeys []ed25519.PublicKey

	issuer ed25519.PrivateKey
	public ed25519.PublicKey

	mu     sync.Mutex
	agents map[string]map[string]ed25519.PublicKey
	nonces map[string]bool
	logins []LoginRecord
	keys   int
}

// NewShield starts a stand-in AgentShield on a port of its own. A nil clock is
// the system's.
func NewShield(t testing.TB, clk clock.Clock) *Shield {
	t.Helper()
	if clk == nil {
		clk = clock.System{}
	}
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	s := &Shield{Clock: clk, issuer: priv, public: pub, agents: map[string]map[string]ed25519.PublicKey{}, nonces: map[string]bool{}}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/agent/token", s.login)
	mux.HandleFunc("GET /v1/agent/keys", s.serveKeys)
	s.Server = httptest.NewServer(mux)
	t.Cleanup(s.Close)
	return s
}

// Pin is what an operator pins: the fingerprint of the issuer key.
func (s *Shield) Pin() string { return token.Fingerprint(s.public) }

// IssuerPublic is the public key that signs tokens.
func (s *Shield) IssuerPublic() ed25519.PublicKey { return s.public }

// AddAgent lets a key log in as an agent.
func (s *Shield) AddAgent(name string, pub ed25519.PublicKey) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.agents[name] == nil {
		s.agents[name] = map[string]ed25519.PublicKey{}
	}
	s.agents[name][KeyID(pub)] = pub
}

// RemoveKey is `veilctl agent key remove`: the key can log in no more.
func (s *Shield) RemoveKey(name string, pub ed25519.PublicKey) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.agents[name], KeyID(pub))
}

// Logins is the ledger of logins, in order.
func (s *Shield) Logins() []LoginRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.logins)
}

// KeyReads is how many times the issuer keys were asked for.
func (s *Shield) KeyReads() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.keys
}

func reply(w http.ResponseWriter, status int, body any) {
	data, _ := json.Marshal(body)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	w.Write(data)
}

func (s *Shield) serveKeys(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.keys++
	s.mu.Unlock()
	if s.Fail != nil {
		if status, body := s.Fail(r); status != 0 {
			w.WriteHeader(status)
			io.WriteString(w, body)
			return
		}
	}
	type key struct {
		KID       string `json:"kid"`
		Public    string `json:"public"`
		CreatedMs int64  `json:"created_ms"`
		RetiredMs int64  `json:"retired_ms"`
	}
	out := []key{}
	for _, pub := range append([]ed25519.PublicKey{s.public}, s.ExtraKeys...) {
		out = append(out, key{token.KeyID(pub), base64.StdEncoding.EncodeToString(pub), 1, 0})
	}
	reply(w, http.StatusOK, out)
}

type loginBody struct {
	Request   string `json:"request"`
	Signature string `json:"signature"`
}

type loginRequest struct {
	Agent  string   `json:"agent"`
	KeyID  string   `json:"key_id"`
	TimeMs int64    `json:"time_ms"`
	Nonce  string   `json:"nonce"`
	Scopes []string `json:"scopes,omitempty"`
	Aud    []string `json:"aud,omitempty"`
	TTL    int      `json:"ttl_s,omitempty"`
}

func (s *Shield) login(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if s.Fail != nil {
		if status, text := s.Fail(r); status != 0 {
			w.WriteHeader(status)
			io.WriteString(w, text)
			return
		}
	}
	var l loginBody
	var req loginRequest
	if json.Unmarshal(body, &l) != nil {
		reply(w, 400, map[string]string{"error": "not a login"})
		return
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(l.Request)
	if err != nil || json.Unmarshal(raw, &req) != nil {
		reply(w, 400, map[string]string{"error": "not a login request"})
		return
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(l.Signature)
	if err != nil {
		reply(w, 400, map[string]string{"error": "not a signature"})
		return
	}
	s.mu.Lock()
	pub := s.agents[req.Agent][req.KeyID]
	signed := pub != nil && ed25519.Verify(pub, append([]byte(loginDomain), raw...), sig)
	s.logins = append(s.logins, LoginRecord{req.Agent, req.KeyID, req.Nonce, req.TimeMs, req.Scopes, req.Aud, req.TTL, signed, raw, r.Header.Get("Authorization")})
	used := s.nonces[req.KeyID+"/"+req.Nonce]
	if signed {
		s.nonces[req.KeyID+"/"+req.Nonce] = true
	}
	s.mu.Unlock()
	now := s.Clock.Now()
	switch {
	case !signed:
		reply(w, 401, map[string]string{"error": "login refused"})
		return
	case now.Sub(time.UnixMilli(req.TimeMs)).Abs() > time.Minute:
		reply(w, 401, map[string]string{"error": "the agent's clock is more than 1m0s from the control plane's"})
		return
	case used:
		reply(w, 401, map[string]string{"error": "this login was used before, or the key logs in too often"})
		return
	}
	for _, scope := range req.Scopes {
		if s.Granted != nil && !s.Granted(scope) {
			reply(w, 403, map[string]string{"error": "the agent's roles do not grant " + scope})
			return
		}
	}
	ttl := time.Duration(req.TTL) * time.Second
	if ttl == 0 {
		ttl = 5 * time.Minute
	}
	id := make([]byte, 16)
	rand.Read(id)
	claims := map[string]any{"iss": "veilcp", "sub": req.Agent, "roles": []string{}, "aud": req.Aud,
		"iat": now.Unix(), "exp": now.Add(ttl).Unix(), "jti": hex.EncodeToString(id), "kid": token.KeyID(s.public), "lk": req.KeyID}
	if len(req.Scopes) > 0 {
		claims["scopes"] = req.Scopes
	}
	if s.Mutate != nil {
		s.Mutate(claims)
	}
	key := s.issuer
	if s.Rogue != nil {
		key = s.Rogue
	}
	tok := Sign(key, claims)
	exp, _ := claims["exp"].(int64)
	reply(w, 200, map[string]any{"token": tok, "jti": claims["jti"], "expires_ms": exp * 1000})
}

// Sign makes a token with a key, from the claims as they are.
func Sign(key ed25519.PrivateKey, claims map[string]any) string {
	payload, _ := json.Marshal(claims)
	part := base64.RawURLEncoding.EncodeToString(payload)
	return "v1." + part + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, []byte(tokenDomain+part)))
}

// Received is one request that reached the stand-in Whimsey or the sink.
type Received struct {
	Method, RequestURI, Host, Path string
	Header                         http.Header
	Body                           []byte
	Bearer                         string
}

// Whimsey is a stand-in for /mcp that keeps a ledger.
type Whimsey struct {
	*httptest.Server
	// Verifier, when set, answers 401 to a token it does not accept.
	Verifier *token.Verifier
	// Reply, when set, answers instead of the default; it returns true if it did.
	Reply func(w http.ResponseWriter, r *Received) bool
	// Reject answers the next n requests with 401, whatever their token.
	Reject int

	mu   sync.Mutex
	seen []Received
}

// NewWhimsey starts a stand-in that checks tokens as Whimsey does, against the
// issuer of the shield.
func NewWhimsey(t testing.TB, shield *Shield) *Whimsey {
	t.Helper()
	w := &Whimsey{}
	if shield != nil {
		v, err := token.NewVerifier(Plane, []string{shield.Pin()}, shield.Clock)
		if err != nil {
			t.Fatal(err)
		}
		v.SetKeys([]token.Key{{Public: shield.IssuerPublic()}})
		w.Verifier = v
	}
	w.Server = httptest.NewServer(http.HandlerFunc(w.serve))
	t.Cleanup(w.Close)
	return w
}

// SetReply changes Reply while requests may still be in flight, as a test of a
// connection that was dropped or timed out must.
func (w *Whimsey) SetReply(f func(w http.ResponseWriter, r *Received) bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.Reply = f
}

// StartTLS makes the stand-in serve TLS, and returns the CA in PEM.
func (w *Whimsey) StartTLS(t testing.TB) []byte {
	t.Helper()
	w.Server.Close()
	w.Server = httptest.NewUnstartedServer(http.HandlerFunc(w.serve))
	w.Server.StartTLS()
	t.Cleanup(w.Server.Close)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: w.Server.Certificate().Raw})
}

// Requests is the ledger.
func (w *Whimsey) Requests() []Received {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.seen)
}

func receive(r *http.Request) *Received {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	bearer, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	return &Received{r.Method, r.RequestURI, r.Host, r.URL.Path, r.Header.Clone(), body, bearer}
}

func (w *Whimsey) serve(rw http.ResponseWriter, r *http.Request) {
	rec := receive(r)
	w.mu.Lock()
	w.seen = append(w.seen, *rec)
	reject := w.Reject > 0
	if reject {
		w.Reject--
	}
	reply := w.Reply
	w.mu.Unlock()
	if reply != nil && reply(rw, rec) {
		return
	}
	if reject {
		unauthenticated(rw)
		return
	}
	if w.Verifier != nil {
		if _, err := w.Verifier.Verify(rec.Bearer); err != nil {
			unauthenticated(rw)
			return
		}
	}
	var m struct {
		ID json.RawMessage `json:"id"`
	}
	json.Unmarshal(rec.Body, &m)
	// Headers the helper must not pass on.
	rw.Header().Set("Set-Cookie", "session=1")
	rw.Header().Set("Mcp-Session-Id", "s1")
	rw.Header().Set("X-Whimsey-Debug", "1")
	rw.Header().Set("WWW-Authenticate", "Bearer")
	rw.Header().Set("Cache-Control", "no-store")
	if m.ID == nil {
		rw.WriteHeader(http.StatusAccepted)
		return
	}
	rw.Header().Set("Content-Type", "application/json")
	rw.Write([]byte(`{"jsonrpc":"2.0","id":` + string(m.ID) + `,"result":{"ok":true}}`))
}

func unauthenticated(rw http.ResponseWriter) {
	rw.Header().Set("Content-Type", "application/json")
	rw.WriteHeader(http.StatusUnauthorized)
	rw.Write([]byte(`{"jsonrpc":"2.0","id":null,"error":{"code":1000,"message":"no valid token","data":{"error":{"code":"unauthenticated","message":"no valid token","id":"err_0"}}}}`))
}

// Sink is a server that nothing should ever reach.
type Sink struct {
	*httptest.Server
	mu   sync.Mutex
	seen []Received
}

func NewSink(t testing.TB) *Sink {
	t.Helper()
	s := &Sink{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := receive(r)
		s.mu.Lock()
		s.seen = append(s.seen, *rec)
		s.mu.Unlock()
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *Sink) Requests() []Received {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.seen)
}

// CertPEM is the certificate of a TLS test server.
func CertPEM(s *httptest.Server) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw})
}

// NewIssuerKey makes a key of another issuer, to sign a token with.
func NewIssuerKey(t testing.TB) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}
