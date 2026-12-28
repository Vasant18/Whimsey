package egress

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/vault"
)

// seen is one request a stub provider received.
type seen struct {
	method, host, path, query, body string
	header                          http.Header
}

type stub struct {
	*httptest.Server
	ca []byte

	mu   sync.Mutex
	list []seen
}

func (s *stub) requests() []seen {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]seen(nil), s.list...)
}

func (s *stub) port() string {
	u, _ := url.Parse(s.URL)
	return u.Port()
}

// newStub is a TLS provider on a port of 127.0.0.1 that the system chose.
func newStub(t testing.TB, handle http.HandlerFunc) *stub {
	t.Helper()
	s := &stub{}
	s.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := new(strings.Builder)
		buf := make([]byte, 4096)
		for {
			n, err := r.Body.Read(buf)
			body.Write(buf[:n])
			if err != nil {
				break
			}
		}
		s.mu.Lock()
		s.list = append(s.list, seen{r.Method, r.Host, r.URL.EscapedPath(), r.URL.RawQuery, body.String(), r.Header.Clone()})
		s.mu.Unlock()
		if handle != nil {
			handle(w, r)
		}
	}))
	s.Config.ErrorLog = discardLog()
	s.StartTLS()
	t.Cleanup(s.Close)
	s.ca = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw})
	return s
}

func (s *stub) target() Target { return Target{BaseURL: s.URL, RootCAs: s.ca} }

var loopback = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}

// key is a test value built at run time.
func key() string { return "test-" + strings.Repeat("k7", 12) }

// kept is a test's one vault and the entries already in it.
type kept struct {
	v     *vault.Vault
	names map[string]string
}

var vaults sync.Map // testing.TB to *kept

// stored adds an api-key sealed to the origins and runs f with it opened.
func stored(t testing.TB, origins, private []string, value string, f func(vault.Credential)) {
	t.Helper()
	k, ok := vaults.Load(t)
	if !ok {
		k = &kept{testVault(t), map[string]string{}}
		vaults.Store(t, k)
		t.Cleanup(func() { vaults.Delete(t) })
	}
	e := k.(*kept)
	entry := fmt.Sprintf("%q %q %q", origins, private, value)
	name, ok := e.names[entry]
	if !ok {
		name = "api" + strconv.Itoa(len(e.names))
		document, err := json.Marshal(map[string]string{"value": value})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.v.Add(name, vault.KindAPIKey, origins, private, document); err != nil {
			t.Fatal(err)
		}
		e.names[entry] = name
	}
	if err := e.v.Use(name, func(c vault.Credential) error { f(c); return nil }); err != nil {
		t.Fatal(err)
	}
}

func get(path ...string) model.Request {
	r := model.Request{Method: "GET", ReadOnly: true}
	for _, p := range path {
		r.Path = append(r.Path, model.Arg(p))
	}
	return r
}

var bearer = connector.Auth{Kind: "bearer"}

// send sends with a key sealed to the stub and to loopback.
func send(t testing.TB, c *Client, s *stub, r model.Request) (reply Reply, err error) {
	t.Helper()
	stored(t, []string{s.URL}, []string{"127.0.0.0/8"}, key(), func(cred vault.Credential) {
		reply, err = c.Send(context.Background(), "conn", s.target(), r, cred, bearer)
	})
	return reply, err
}
