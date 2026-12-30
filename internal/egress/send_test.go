//go:build unix

package egress

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/vault"
)

func TestCredentialOnlyToSealedOrigin(t *testing.T) {
	sealed := newStub(t, nil)
	other := newStub(t, nil)
	c := New(Options{})
	port := sealed.port()
	for name, origins := range map[string][]string{
		"another port":      {other.URL},
		"another host":      {"https://api.example:" + port},
		"a name for it":     {"https://localhost:" + port},
		"the default port":  {"https://127.0.0.1"},
		"plain http":        {"http://127.0.0.1:" + port},
		"a longer host":     {"https://127.0.0.10:" + port},
		"two, neither this": {"https://api.example", other.URL},
	} {
		stored(t, origins, []string{"127.0.0.0/8"}, key(), func(cred vault.Credential) {
			_, err := c.Send(context.Background(), "conn", sealed.target(), get("x"), cred, bearer)
			if !errors.Is(err, ErrOrigin) || sent(err) {
				t.Errorf("%s: %v", name, err)
			}
			token := NewToken([]byte(key()), SealedBy(cred))
			if _, err := c.SendToken(context.Background(), "conn", sealed.target(), get("x"), token); !errors.Is(err, ErrOrigin) {
				t.Errorf("%s with a minted token: %v", name, err)
			}
			_, err = c.Exchange(context.Background(), Exchange{Conn: "conn", URL: sealed.URL + "/token", RootCAs: sealed.ca, Sealed: SealedBy(cred), Body: []byte("x=1")})
			if !errors.Is(err, ErrOrigin) {
				t.Errorf("%s at a token endpoint: %v", name, err)
			}
		})
	}
	if _, err := c.SendToken(context.Background(), "conn", sealed.target(), get("x"), Token{}); err == nil {
		t.Error("a token that was never made is sent")
	}
	if _, err := c.SendToken(context.Background(), "conn", sealed.target(), get("x"), NewToken([]byte(key()), Sealed{})); !errors.Is(err, ErrOrigin) {
		t.Error("a token sealed to nothing is sent")
	}
	if n := len(sealed.requests()) + len(other.requests()); n != 0 {
		t.Fatalf("%d requests reached a provider", n)
	}
	stored(t, []string{"https://api.example", sealed.URL}, []string{"127.0.0.0/8"}, key(), func(cred vault.Credential) {
		if _, err := c.Send(context.Background(), "conn", sealed.target(), get("x"), cred, bearer); err != nil {
			t.Fatal(err)
		}
	})
}

func TestASealedOriginMayBeSpelledWithItsDefaultPort(t *testing.T) {
	for _, origin := range []string{"https://api.test", "https://api.test:443"} {
		c := New(Options{})
		made := &attempts{}
		c.dial, c.lookup = made.dial, answers("1.1.1.1")
		stored(t, []string{origin}, nil, key(), func(cred vault.Credential) {
			_, err := c.Send(context.Background(), "conn", Target{BaseURL: "https://api.test:443"}, get("x"), cred, bearer)
			if !errors.Is(err, ErrConnect) || len(made.list) != 1 {
				t.Errorf("%s: %v, dialled %v", origin, err, made.list)
			}
		})
	}
}

func sent(err error) bool {
	var e *Error
	return errors.As(err, &e) && e.Sent
}

func TestTheSealedRangesAreWhatMayBeDialled(t *testing.T) {
	s := newStub(t, nil)
	for _, private := range [][]string{nil, {}, {"10.0.0.0/8"}, {"::1/128"}} {
		stored(t, []string{s.URL}, private, key(), func(cred vault.Credential) {
			_, err := New(Options{}).Send(context.Background(), "conn", s.target(), get("x"), cred, bearer)
			if !errors.Is(err, ErrAddress) || sent(err) {
				t.Errorf("with %v sealed: %v", private, err)
			}
		})
	}
	if len(s.requests()) != 0 {
		t.Fatal("a loopback provider was reached without its range sealed")
	}
}

func TestTheCredentialGoesOnTheRequest(t *testing.T) {
	s := newStub(t, nil)
	c := New(Options{})
	stored(t, []string{s.URL}, []string{"127.0.0.0/8"}, key(), func(cred vault.Credential) {
		for _, a := range []connector.Auth{bearer, {Kind: "header", Name: "X-Api-Key"}, {Kind: "header", Name: "Authorization"}, {Kind: "basic", Username: "svc"}, {Kind: "basic"}} {
			if _, err := c.Send(context.Background(), "conn", s.target(), get("x"), cred, a); err != nil {
				t.Fatalf("%+v: %v", a, err)
			}
		}
		if _, err := c.SendToken(context.Background(), "conn", s.target(), get("x"), NewToken([]byte("minted-"+key()), SealedBy(cred))); err != nil {
			t.Fatal(err)
		}
	})
	basic := func(user string) string {
		return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+key()))
	}
	want := []struct{ name, value string }{
		{"Authorization", "Bearer " + key()}, {"X-Api-Key", key()}, {"Authorization", key()},
		{"Authorization", basic("svc")}, {"Authorization", basic("")}, {"Authorization", "Bearer minted-" + key()},
	}
	got := s.requests()
	if len(got) != len(want) {
		t.Fatalf("%d requests", len(got))
	}
	for i, w := range want {
		if v := got[i].header.Values(w.name); len(v) != 1 || v[0] != w.value {
			t.Errorf("request %d: %s is %q", i, w.name, v)
		}
		if i == 1 && got[i].header.Get("Authorization") != "" {
			t.Error("a key sent in its own header is also sent as Authorization")
		}
	}
}

func TestAuthThatIsRefused(t *testing.T) {
	s := newStub(t, nil)
	c := New(Options{})
	stored(t, []string{s.URL}, []string{"127.0.0.0/8"}, key(), func(cred vault.Credential) {
		for _, a := range []connector.Auth{
			{}, {Kind: "Bearer"}, {Kind: "client-credentials"}, {Kind: "header"},
			{Kind: "header", Name: "Host"}, {Kind: "header", Name: "host"}, {Kind: "header", Name: "Cookie"},
			{Kind: "header", Name: "Content-Length"}, {Kind: "header", Name: "Transfer-Encoding"},
			{Kind: "header", Name: "Proxy-Authorization"}, {Kind: "header", Name: "Connection"},
			{Kind: "header", Name: "Accept"}, {Kind: "header", Name: "X Key"}, {Kind: "header", Name: "X-Key:\r\nHost"},
			{Kind: "basic", Username: "a:b"}, {Kind: "basic", Username: "a\nb"},
			{Kind: "bearer", Name: "X-Api-Key"}, {Kind: "bearer", Username: "u"},
		} {
			if _, err := c.Send(context.Background(), "conn", s.target(), get("x"), cred, a); !errors.Is(err, ErrRefused) {
				t.Errorf("%+v: %v", a, err)
			}
		}
		// Only a static key goes on a request as it is.
		for _, kind := range []vault.Kind{vault.KindAppKey, vault.KindOAuthRefresh, vault.KindOAuthClient, vault.KindSigningKey, ""} {
			other := cred
			other.Kind = kind
			if _, err := c.Send(context.Background(), "conn", s.target(), get("x"), other, bearer); !errors.Is(err, ErrCredential) {
				t.Errorf("kind %q: %v", kind, err)
			}
		}
	})
	var kept vault.Credential
	stored(t, []string{s.URL}, []string{"127.0.0.0/8"}, key(), func(cred vault.Credential) { kept = cred })
	if _, err := c.Send(context.Background(), "conn", s.target(), get("x"), kept, bearer); !errors.Is(err, ErrCredential) {
		t.Errorf("a key that was wiped: %v", err)
	}
	if len(s.requests()) != 0 {
		t.Fatal("a refused call reached the provider")
	}
}

func TestNoArgumentChoosesHost(t *testing.T) {
	s := newStub(t, nil)
	c := New(Options{})
	hostile := []string{
		"@evil.example", "evil.example:443", "https:", "a?host=evil.example", "a#b", "..a", "a..",
		";x=1", "a b", "a&b=c", "%2e%2e", "ü", "a+b", "[::1]", "$HOST", "a,b",
	}
	for _, h := range hostile {
		before := len(s.requests())
		r := get("repos", h, "end")
		r.Query = url.Values{"q": {h}, h: {"v"}}
		_, err := send(t, c, s, r)
		if strings.Contains(h, "%") {
			if !errors.Is(err, ErrRefused) {
				t.Errorf("%q: %v", h, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%q: %v", h, err)
			continue
		}
		got := s.requests()[before]
		parts := strings.Split(got.path, "/")
		if len(parts) != 4 || parts[1] != "repos" || parts[3] != "end" || got.host != strings.TrimPrefix(s.URL, "https://") {
			t.Errorf("%q: host %q path %q", h, got.host, got.path)
			continue
		}
		if strings.ContainsAny(parts[2], "@:?#;&=+$,[] ") {
			t.Errorf("%q is not percent-encoded: %q", h, parts[2])
		}
		if back, err := url.PathUnescape(parts[2]); err != nil || back != h {
			t.Errorf("%q arrives as %q", h, parts[2])
		}
		q, err := url.ParseQuery(got.query)
		if err != nil || q.Get("q") != h || q.Get(h) != "v" || len(q) > 2 {
			t.Errorf("%q: query %q", h, got.query)
		}
	}
	before := len(s.requests())
	for name, change := range map[string]func(*model.Request){
		"a slash":             func(r *model.Request) { r.Path = []model.Segment{model.Arg("a/b")} },
		"a double slash":      func(r *model.Request) { r.Path = []model.Segment{model.Arg("//evil.example")} },
		"a parent":            func(r *model.Request) { r.Path = []model.Segment{model.Arg("..")} },
		"a backslash":         func(r *model.Request) { r.Path = []model.Segment{model.Arg(`a\b`)} },
		"a literal with more": func(r *model.Request) { r.Path = []model.Segment{model.Lit("a?b")} },
		"no path":             func(r *model.Request) { r.Path = nil },
		"Host":                func(r *model.Request) { r.Header = map[string]string{"Host": "evil.example"} },
		"host":                func(r *model.Request) { r.Header = map[string]string{"host": "evil.example"} },
		"Authorization":       func(r *model.Request) { r.Header = map[string]string{"Authorization": "x"} },
		"Cookie":              func(r *model.Request) { r.Header = map[string]string{"Cookie": "a=b"} },
		"X-Forwarded-Host":    func(r *model.Request) { r.Header = map[string]string{"X-Forwarded-Host": "evil.example"} },
		"Connection":          func(r *model.Request) { r.Header = map[string]string{"Connection": "upgrade"} },
		"a line in a value":   func(r *model.Request) { r.Header = map[string]string{"Accept": "a\r\nHost: evil.example"} },
		"CONNECT":             func(r *model.Request) { r.Method = "CONNECT"; r.ReadOnly = false },
		"TRACE":               func(r *model.Request) { r.Method = "TRACE"; r.ReadOnly = false },
		"a body on a GET":     func(r *model.Request) { r.Body = []byte("x") },
		"a huge body":         func(r *model.Request) { r.Method, r.ReadOnly, r.Body = "POST", false, make([]byte, maxRequestBody+1) },
		"a huge query":        func(r *model.Request) { r.Query = url.Values{"q": {strings.Repeat("a", maxURL)}} },
	} {
		r := get("x")
		change(&r)
		if _, err := send(t, c, s, r); !errors.Is(err, ErrRefused) || sent(err) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if len(s.requests()) != before {
		t.Fatal("a refused request reached the provider")
	}
}

func TestTheRequestIsSentAsAsked(t *testing.T) {
	s := newStub(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Retry-After", "30")
		w.WriteHeader(429)
		io.WriteString(w, `{"ok":false}`)
	})
	r := model.Request{
		Method: "POST", Path: []model.Segment{model.Lit("repos"), model.Arg("acme"), model.Lit("issues")},
		Query: url.Values{"b": {"2"}, "a": {"1"}}, Body: []byte(`{"title":"t"}`),
		Header: map[string]string{"accept": "application/vnd.github+json", "Content-Type": "application/json", "X-GitHub-Api-Version": "2022-11-28"},
	}
	target := s.target()
	target.BaseURL += "/api/v3/"
	var reply Reply
	stored(t, []string{s.URL}, []string{"127.0.0.0/8"}, key(), func(cred vault.Credential) {
		var err error
		if reply, err = New(Options{}).Send(context.Background(), "conn", target, r, cred, bearer); err != nil {
			t.Fatal(err)
		}
	})
	got := s.requests()[0]
	if got.method != "POST" || got.path != "/api/v3/repos/acme/issues" || got.query != "a=1&b=2" || got.body != `{"title":"t"}` {
		t.Errorf("sent %+v", got)
	}
	if got.header.Get("Accept") != "application/vnd.github+json" || got.header.Get("X-Github-Api-Version") != "2022-11-28" ||
		got.header.Get("User-Agent") != "whimsey" || got.header.Get("Accept-Encoding") != "identity" || got.header.Get("Cookie") != "" {
		t.Errorf("headers %v", got.header)
	}
	if reply.Status != 429 || reply.ContentType != "application/json" || string(reply.Body) != `{"ok":false}` || reply.RetryAfterS != 30 || reply.Echoed {
		t.Errorf("reply %+v", reply)
	}
}

func TestRetryAfterIsBounded(t *testing.T) {
	for in, want := range map[string]int64{"": 0, "0": 0, "-5": 0, "5": 5, "999999999999999999999": 0, "86401": 86400, "Wed, 21 Oct 2026 07:28:00 GMT": 0} {
		if got := retryAfter(in); got != want {
			t.Errorf("%q: %d", in, got)
		}
	}
}

func TestNoRedirectNoNextLink(t *testing.T) {
	elsewhere := newStub(t, nil)
	var status atomic.Int64
	var s *stub
	s = newStub(t, func(w http.ResponseWriter, r *http.Request) {
		if code := int(status.Load()); code != 200 {
			w.Header().Set("Location", elsewhere.URL+"/taken")
			if r.URL.Query().Get("same") != "" {
				w.Header().Set("Location", "/again")
			}
			w.WriteHeader(code)
			return
		}
		w.Header().Set("Link", "<"+s.URL+`/page2>; rel="next", <`+elsewhere.URL+`/p>; rel="next"`)
		w.Header().Set("Refresh", "0; url="+elsewhere.URL)
		fmt.Fprintf(w, `{"next":%q}`, elsewhere.URL+"/next")
	})
	c := New(Options{})
	for _, code := range []int{300, 301, 302, 303, 304, 305, 307, 308} {
		for _, same := range []string{"", "1"} {
			status.Store(int64(code))
			before := len(s.requests())
			r := get("x")
			r.Query = url.Values{"same": {same}}
			reply, err := send(t, c, s, r)
			if !errors.Is(err, ErrRedirect) || reply.Status != 0 || len(reply.Body) != 0 || strings.Contains(err.Error(), "taken") {
				t.Errorf("%d: %+v %v", code, reply, err)
			}
			if n := len(s.requests()) - before; n != 1 {
				t.Errorf("%d: %d requests", code, n)
			}
		}
	}
	status.Store(200)
	before := len(s.requests())
	if _, err := send(t, c, s, get("x")); err != nil {
		t.Fatal(err)
	}
	if len(s.requests()) != before+1 || len(elsewhere.requests()) != 0 {
		t.Fatalf("followed: %d more here, %d elsewhere", len(s.requests())-before-1, len(elsewhere.requests()))
	}
}

func TestHugeResponseBounded(t *testing.T) {
	const most = 1 << 16
	chunk := []byte(strings.Repeat("a", 4096))
	var mode atomic.Value
	release := make(chan struct{})
	s := newStub(t, func(w http.ResponseWriter, r *http.Request) {
		f := w.(http.Flusher)
		switch mode.Load() {
		case "endless":
			for r.Context().Err() == nil {
				if _, err := w.Write(chunk); err != nil {
					return
				}
			}
		case "declared":
			w.Header().Set("Content-Length", "2147483648")
			w.Write(chunk)
		case "exactly":
			w.Write([]byte(strings.Repeat("a", most)))
		case "one over":
			w.Write([]byte(strings.Repeat("a", most+1)))
		case "drip":
			for r.Context().Err() == nil {
				w.Write([]byte("a"))
				f.Flush()
				select {
				case <-time.After(20 * time.Millisecond):
				case <-release:
					return
				}
			}
		case "stall":
			select {
			case <-r.Context().Done():
			case <-release:
			}
		case "headers":
			for i := range 2000 {
				w.Header().Set(fmt.Sprintf("X-%d", i), strings.Repeat("h", 100))
			}
		case "gzip":
			w.Header().Set("Content-Encoding", "gzip")
			w.Write([]byte("\x1f\x8b\x08\x00"))
		case "short":
			w.Header().Set("Content-Length", "100")
			w.Write([]byte("cut"))
		}
	})
	t.Cleanup(func() { close(release) })
	c := New(Options{MaxResponse: most})
	for name, want := range map[string]error{
		"endless": ErrTooLarge, "declared": ErrTransport, "exactly": nil, "one over": ErrTooLarge,
		"drip": ErrTransport, "stall": ErrTransport, "headers": ErrTransport, "gzip": ErrEncoding, "short": ErrTransport,
	} {
		mode.Store(name)
		// Only these two end by the deadline; it leaves a busy machine time to
		// connect first.
		c.timeout = 30 * time.Second
		if name == "drip" || name == "stall" {
			c.timeout = 3 * time.Second
		}
		start := time.Now()
		reply, err := send(t, c, s, get("x"))
		if took := time.Since(start); took > 25*time.Second {
			t.Errorf("%s: took %v", name, took)
		}
		if want == nil {
			if err != nil || len(reply.Body) != most {
				t.Errorf("%s: %d bytes, %v", name, len(reply.Body), err)
			}
			continue
		}
		if !errors.Is(err, want) && !(name == "declared" && errors.Is(err, ErrTooLarge)) {
			t.Errorf("%s: %v", name, err)
		}
		if len(reply.Body) != 0 || !sent(err) {
			t.Errorf("%s: %d bytes kept, sent %v", name, len(reply.Body), sent(err))
		}
		// An answer was accepted by the provider, so the status is known.
		var e *Error
		if errors.As(err, &e) && (name == "endless" || name == "drip") && e.Status != 200 {
			t.Errorf("%s: status %d", name, e.Status)
		}
	}
}

func TestTheDefaultsAreBounded(t *testing.T) {
	for _, o := range []Options{{}, {Timeout: -1, MaxResponse: -1, PerConnection: -1}} {
		c := New(o)
		if c.timeout != defaultTimeout || c.maxResponse != defaultMaxResponse || c.perConnection != defaultPerConnection {
			t.Errorf("%+v: %v %d %d", o, c.timeout, c.maxResponse, c.perConnection)
		}
	}
}

func TestEachConnectionHasALimit(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	s := newStub(t, func(_ http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/hold" {
			entered <- struct{}{}
			<-release
		}
	})
	c := New(Options{PerConnection: 2})
	stored(t, []string{s.URL}, []string{"127.0.0.0/8"}, key(), func(cred vault.Credential) {
		call := func(conn, path string) error {
			_, err := c.Send(context.Background(), conn, s.target(), get(path), cred, bearer)
			return err
		}
		done := make(chan error)
		for range 2 {
			go func() { done <- call("a", "hold") }()
			<-entered
		}
		if err := call("a", "x"); !errors.Is(err, ErrBusy) || sent(err) {
			t.Errorf("a third call at once: %v", err)
		}
		if err := call("b", "x"); err != nil {
			t.Errorf("another connection: %v", err)
		}
		close(release)
		for range 2 {
			if err := <-done; err != nil {
				t.Error(err)
			}
		}
		for range 5 {
			if err := call("a", "x"); err != nil {
				t.Fatalf("after they ended: %v", err)
			}
		}
	})
}

func TestTLS(t *testing.T) {
	s := newStub(t, nil)
	private := []string{"127.0.0.0/8"}
	c := New(Options{})
	c.lookup = answers("127.0.0.1")
	try := func(target Target) error {
		var err error
		stored(t, []string{strings.TrimSuffix(target.BaseURL, "/")}, private, key(), func(cred vault.Credential) {
			_, err = c.Send(context.Background(), "conn", target, get("x"), cred, bearer)
		})
		return err
	}
	// A CA file with nothing in it never falls back to the system's roots.
	for _, ca := range [][]byte{{}, []byte("not a certificate")} {
		if err := try(Target{BaseURL: s.URL, RootCAs: ca}); !errors.Is(err, ErrRefused) {
			t.Errorf("CA file %q: %v", ca, err)
		}
	}
	for name, target := range map[string]Target{
		"the system roots": {BaseURL: s.URL},
		// The certificate is for 127.0.0.1 and example.com only.
		"another name": {BaseURL: "https://api.test:" + s.port(), RootCAs: s.ca},
	} {
		if err := try(target); err == nil || sent(err) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := try(Target{BaseURL: "https://example.com:" + s.port(), RootCAs: s.ca}); err != nil {
		t.Errorf("a name the certificate holds: %v", err)
	}
	for _, version := range []uint16{tls.VersionTLS10, tls.VersionTLS11} {
		old := newStub(t, nil)
		old.TLS.MinVersion, old.TLS.MaxVersion = version, version
		if err := try(old.target()); !errors.Is(err, ErrConnect) || len(old.requests()) != 0 {
			t.Errorf("TLS %x: %v", version, err)
		}
	}
	if len(s.requests()) != 1 {
		t.Fatalf("%d requests", len(s.requests()))
	}
}

// Go reads the proxy variables once in a process, so this runs in its own.
func TestNoProxyIsUsed(t *testing.T) {
	const alone = "WHIMSEY_PROXY_TEST"
	if os.Getenv(alone) == "" {
		child := exec.Command(os.Args[0], "-test.run=^TestNoProxyIsUsed$", "-test.v")
		child.Env = append(os.Environ(), alone+"=1", "NO_PROXY=", "no_proxy=")
		out, err := child.CombinedOutput()
		if err != nil || !strings.Contains(string(out), "--- PASS: TestNoProxyIsUsed") {
			t.Fatalf("%v\n%s", err, out)
		}
		return
	}
	proxy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	for _, name := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "ALL_PROXY"} {
		t.Setenv(name, "http://"+proxy.Addr().String())
	}
	s := newStub(t, nil)
	c := New(Options{Timeout: 20 * time.Second})
	c.lookup = answers("127.0.0.1")
	stored(t, []string{"https://example.com:" + s.port()}, []string{"127.0.0.0/8"}, key(), func(cred vault.Credential) {
		if _, err := c.Send(context.Background(), "conn", Target{BaseURL: "https://example.com:" + s.port(), RootCAs: s.ca}, get("x"), cred, bearer); err != nil {
			t.Fatal(err)
		}
	})
	if len(s.requests()) != 1 {
		t.Fatalf("%d requests", len(s.requests()))
	}
}

// Every error text is written here: a provider must not put anything into a
// log, least of all the credential it was just given.
func TestErrorsHoldNoProviderText(t *testing.T) {
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	s := newStub(t, nil)
	listener := tls.NewListener(raw, s.TLS)
	answer := make(chan string, 1)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			buf := make([]byte, 4096)
			conn.Read(buf)
			io.WriteString(conn, <-answer)
			conn.Close()
		}
	}()
	base := "https://" + raw.Addr().String()
	for _, a := range []string{
		"HTTP/1.1 " + key() + "\r\n\r\n",
		"not http " + key() + "\r\n\r\n",
		"HTTP/1.1 200 OK\r\n" + key() + "\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Length: " + key() + "\r\n\r\n",
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: " + key() + "\r\n\r\n",
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + key() + "\r\n",
		"HTTP/1.1 302 Found\r\nLocation: " + key() + "\r\n\r\n",
	} {
		answer <- a
		stored(t, []string{base}, []string{"127.0.0.0/8"}, key(), func(cred vault.Credential) {
			_, err := New(Options{Timeout: 20 * time.Second}).Send(context.Background(), "conn", Target{BaseURL: base, RootCAs: s.ca}, get("x"), cred, bearer)
			if err == nil {
				t.Errorf("%q: no error", a)
				return
			}
			for e := err; e != nil; e = errors.Unwrap(e) {
				if s := fmt.Sprintf("%s %v %+v %#v", e, e, e, e); strings.Contains(s, "k7k7") {
					t.Errorf("%q: %s", a, s)
				}
			}
		})
	}
}

func TestAnEchoedCredentialIsTakenOut(t *testing.T) {
	var echo func(r *http.Request) string
	s := newStub(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; echo="+r.Header.Get("X-Api-Key"))
		io.WriteString(w, "you sent "+echo(r)+" to us")
	})
	// The first six bytes encode to "+" and "/", where the base64 alphabets differ.
	secret := "~~~???" + key() + "?="
	forms := map[string]func() string{
		"plain":         func() string { return secret },
		"base64":        func() string { return base64.StdEncoding.EncodeToString([]byte(secret)) },
		"base64 no pad": func() string { return base64.RawStdEncoding.EncodeToString([]byte(secret)) },
		"base64url":     func() string { return base64.URLEncoding.EncodeToString([]byte(secret)) },
		"raw base64url": func() string { return base64.RawURLEncoding.EncodeToString([]byte(secret)) },
		"query":         func() string { return url.QueryEscape(secret) },
		"path":          func() string { return url.PathEscape(secret) },
		"in JSON":       func() string { b, _ := json.Marshal(secret); return strings.ReplaceAll(string(b), "/", `\/`) },
		"basic":         func() string { return base64.StdEncoding.EncodeToString([]byte("svc:" + secret)) },
	}
	for name, form := range forms {
		for _, a := range []connector.Auth{bearer, {Kind: "header", Name: "X-Api-Key"}, {Kind: "basic", Username: "svc"}} {
			if name == "basic" && a.Kind != "basic" {
				continue
			}
			echo = func(*http.Request) string { return form() }
			stored(t, []string{s.URL}, []string{"127.0.0.0/8"}, secret, func(cred vault.Credential) {
				reply, err := New(Options{}).Send(context.Background(), "conn", s.target(), get("x"), cred, a)
				if err != nil {
					t.Fatal(err)
				}
				all := string(reply.Body) + reply.ContentType
				if !reply.Echoed || strings.Contains(all, "k7k7") || strings.Contains(all, form()) || !strings.Contains(all, "you sent ") {
					t.Errorf("%s as %s: echoed %v, %q", name, a.Kind, reply.Echoed, all)
				}
			})
		}
	}
}

// A marker longer than what it replaces would let an answer grow with each
// pass, so nothing that short is ever sent.
func TestAShortTokenIsNotSent(t *testing.T) {
	s := newStub(t, func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, strings.Repeat("e", 64)) })
	c := New(Options{})
	stored(t, []string{s.URL}, []string{"127.0.0.0/8"}, key(), func(cred vault.Credential) {
		for _, short := range []string{"e", "1234567"} {
			token := NewToken([]byte(short), SealedBy(cred))
			if _, err := c.SendToken(context.Background(), "conn", s.target(), get("x"), token); !errors.Is(err, ErrCredential) {
				t.Errorf("%q: %v", short, err)
			}
		}
		// The shortest that is sent cannot make an answer longer.
		reply, err := c.SendToken(context.Background(), "conn", s.target(), get("x"), NewToken([]byte("eeeeeeee"), SealedBy(cred)))
		if err != nil || len(reply.Body) != 64 || !reply.Echoed {
			t.Errorf("%d bytes, %v", len(reply.Body), err)
		}
	})
	if len(s.requests()) != 1 {
		t.Fatalf("%d requests", len(s.requests()))
	}
}

func TestOneAuthorisationAtATokenEndpoint(t *testing.T) {
	s := newStub(t, nil)
	stored(t, []string{s.URL}, []string{"127.0.0.0/8"}, key(), func(cred vault.Credential) {
		for name, x := range map[string]Exchange{
			"both":               {Bearer: []byte("b"), BasicUser: "u"},
			"a key with no user": {BasicKey: "k"},
		} {
			x.Conn, x.URL, x.RootCAs, x.Sealed = "conn", s.URL+"/token", s.ca, SealedBy(cred)
			if _, err := New(Options{}).Exchange(context.Background(), x); !errors.Is(err, ErrRefused) {
				t.Errorf("%s: %v", name, err)
			}
		}
	})
	if len(s.requests()) != 0 {
		t.Fatal("sent")
	}
}

// A token exchange is a POST, or a GET that names who a token is for, and
// nothing else.
func TestATokenExchangeIsOnlyAPostOrAGet(t *testing.T) {
	s := newStub(t, nil)
	stored(t, []string{s.URL}, []string{"127.0.0.0/8"}, key(), func(cred vault.Credential) {
		for _, method := range []string{"DELETE", "PUT", "PATCH", "CONNECT", "TRACE", "get", "POST ", "HEAD"} {
			x := Exchange{Method: method, Conn: "conn", URL: s.URL + "/token", RootCAs: s.ca, Sealed: SealedBy(cred)}
			if _, err := New(Options{}).Exchange(context.Background(), x); !errors.Is(err, ErrRefused) {
				t.Errorf("%q: %v", method, err)
			}
		}
		for _, method := range []string{"", "POST", "GET"} {
			x := Exchange{Method: method, Conn: "conn", URL: s.URL + "/token", RootCAs: s.ca, Sealed: SealedBy(cred)}
			if _, err := New(Options{}).Exchange(context.Background(), x); err != nil {
				t.Errorf("%q: %v", method, err)
			}
		}
	})
	want := []string{"POST", "POST", "GET"}
	got := s.requests()
	if len(got) != len(want) {
		t.Fatalf("%d requests", len(got))
	}
	for i, r := range got {
		if r.method != want[i] {
			t.Errorf("request %d is a %s, want a %s", i, r.method, want[i])
		}
	}
}

func TestTokensCannotBePrinted(t *testing.T) {
	token := NewToken([]byte(key()), Sealed{origins: []string{"https://a.example"}})
	holder := struct {
		T Token
		p Token
	}{token, token}
	var log strings.Builder
	slog.New(slog.NewTextHandler(&log, nil)).Info("x", "t", token, "h", holder)
	slog.New(slog.NewJSONHandler(&log, nil)).Info("x", "t", token, "h", holder)
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
		fmt.Fprintf(&log, verb+" "+verb+" "+verb, token, &token, holder)
	}
	if _, err := json.Marshal(token); err == nil {
		t.Error("a token is serialised")
	}
	encoded := fmt.Sprintf("%x", key())
	if strings.Contains(log.String(), "k7k7") || strings.Contains(log.String(), encoded) || strings.Contains(log.String(), "107 55") {
		t.Error(log.String())
	}
}

func TestATokenKeepsItsOwnCopy(t *testing.T) {
	value := []byte(key())
	cred := vault.Credential{Origins: []string{"https://a.example"}}
	token := NewToken(value, SealedBy(cred))
	clear(value)
	cred.Origins[0] = "https://evil.example"
	if string(token.open()) != key() || token.sealed.origins[0] != "https://a.example" {
		t.Error("the caller can change a token after it was made")
	}
}
