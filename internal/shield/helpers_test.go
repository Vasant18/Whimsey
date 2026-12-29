package shield

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Vasant18/whimsey/internal/clock"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/token"
)

var planeToken = "plane-" + strings.Repeat("p", 26)

type request struct {
	method, path, query, auth string
	body                      []byte
}

// stub is a control plane that answers what the test says.
type stub struct {
	*httptest.Server
	mu     sync.Mutex
	seen   []request
	handle http.HandlerFunc
}

func newStub(t testing.TB, handle http.HandlerFunc) *stub {
	t.Helper()
	s := &stub{handle: handle}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		s.mu.Lock()
		s.seen = append(s.seen, request{r.Method, r.URL.Path, r.URL.RawQuery, r.Header.Get("Authorization"), body})
		s.mu.Unlock()
		s.handle(w, r)
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *stub) requests() []request {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]request(nil), s.seen...)
}

func says(status int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		io.WriteString(w, body)
	}
}

func client(t testing.TB, url string) *Client {
	t.Helper()
	c, err := New(Config{URL: url, PlaneToken: planeToken, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// agent returns claims the token package made, the only kind that carry a token.
func agent(t testing.TB) token.Claims {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	v, err := token.NewVerifier("whimsey", []string{token.Fingerprint(pub)}, clock.NewManual(now))
	if err != nil {
		t.Fatal(err)
	}
	v.SetKeys([]token.Key{{Public: pub}})
	payload, err := json.Marshal(map[string]any{"iss": "veilcp", "sub": "support-bot", "roles": []string{}, "aud": []string{"whimsey"},
		"iat": now.Unix(), "exp": now.Unix() + 300, "jti": strings.Repeat("a", 32), "kid": token.KeyID(pub), "lk": "key1"})
	if err != nil {
		t.Fatal(err)
	}
	body := base64.RawURLEncoding.EncodeToString(payload)
	sig := ed25519.Sign(priv, []byte("veil agent token v1\x00"+body))
	c, err := v.Verify("v1." + body + "." + base64.RawURLEncoding.EncodeToString(sig))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func tree(t testing.TB, floor model.Floor) []byte {
	t.Helper()
	out, err := model.CallTree(
		model.Context{Connection: "gmail-support", ConnectionVersion: "9c1f04d2a7b35e60", Floor: floor},
		model.Effect{Tool: "send_message", ToolVersion: 1, Risk: model.RiskWrite, External: true,
			Fields: map[string]any{"body": "a <b> & c\u2028", "to": []any{"pat@customer.example"}}})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func pemOf(s *httptest.Server) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw})
}

func background() context.Context { return context.Background() }
