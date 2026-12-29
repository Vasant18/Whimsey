package shield

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/base64"
	"encoding/pem"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/token"
)

const allowed = `{"decision":"allow","step":"allowed","reason":"r","agent":"support-bot"}`

func TestFailures(t *testing.T) {
	a := agent(t)
	stall := func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(3 * time.Second):
		}
	}
	for _, c := range []struct {
		name   string
		handle http.HandlerFunc
		want   model.Code
	}{
		{"a bad plane token", says(401, allowed), model.CodeControlPlaneRefused},
		{"a bad request", says(400, allowed), model.CodeControlPlaneRefused},
		{"not found", says(404, allowed), model.CodeControlPlaneRefused},
		{"another success", says(201, allowed), model.CodeControlPlaneRefused},
		{"no content", says(204, ""), model.CodeControlPlaneRefused},
		{"a server error", says(500, allowed), model.CodeControlPlaneUnavailable},
		{"a gateway error", says(502, allowed), model.CodeControlPlaneUnavailable},
		{"tokens off", says(501, allowed), model.CodeControlPlaneUnavailable},
		{"silence", stall, model.CodeControlPlaneUnavailable},
		{"a body that stalls", func(w http.ResponseWriter, r *http.Request) {
			io.WriteString(w, allowed[:10])
			w.(http.Flusher).Flush()
			stall(w, r)
		}, model.CodeControlPlaneUnavailable},
		{"a body shorter than it says", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", strconv.Itoa(len(allowed)+10))
			io.WriteString(w, allowed)
		}, model.CodeControlPlaneRefused},
		{"a broken connection", func(w http.ResponseWriter, _ *http.Request) {
			panic(http.ErrAbortHandler)
		}, model.CodeControlPlaneUnavailable},
		{"an endless answer", func(w http.ResponseWriter, r *http.Request) {
			for r.Context().Err() == nil {
				if _, err := io.WriteString(w, strings.Repeat(" ", 1<<10)); err != nil {
					return
				}
			}
		}, model.CodeControlPlaneRefused},
		{"a compressed answer", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Encoding", "gzip")
			io.WriteString(w, allowed)
		}, model.CodeControlPlaneRefused},
		{"a huge header", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("X-Big", strings.Repeat("a", 64<<10))
			io.WriteString(w, allowed)
		}, model.CodeControlPlaneUnavailable},
	} {
		s := newStub(t, c.handle)
		// Only a stall is about time. The rest must not fail on a busy machine.
		timeout := 10 * time.Second
		if c.name == "silence" || c.name == "a body that stalls" {
			timeout = 500 * time.Millisecond
		}
		cl, err := New(Config{URL: s.URL, PlaneToken: planeToken, Timeout: timeout})
		if err != nil {
			t.Fatal(err)
		}
		d, err := cl.Authorize(background(), a, tree(t, model.FloorNone))
		if d.Action != Refuse || codeOf(err) != c.want {
			t.Errorf("%s: action %d, %v", c.name, d.Action, err)
		}
		// An authorize call can spend an approval, so it is made once.
		if n := len(s.requests()); n != 1 {
			t.Errorf("%s: %d requests", c.name, n)
		}
	}
}

func TestNoServer(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	url := "http://" + l.Addr().String()
	l.Close()
	c := client(t, url)
	a := agent(t)
	if d, err := c.Authorize(background(), a, tree(t, model.FloorNone)); d.Action != Refuse || codeOf(err) != model.CodeControlPlaneUnavailable {
		t.Errorf("authorize: %d %v", d.Action, err)
	}
	if st, err := c.Wait(background(), approval, time.Second); st.State != "" || codeOf(err) != model.CodeControlPlaneUnavailable {
		t.Errorf("wait: %+v %v", st, err)
	}
	if keys, err := c.Keys(background()); keys != nil || codeOf(err) != model.CodeControlPlaneUnavailable {
		t.Errorf("keys: %v %v", keys, err)
	}
	gone, cancel := context.WithCancel(background())
	cancel()
	if d, err := c.Authorize(gone, a, tree(t, model.FloorNone)); d.Action != Refuse || err == nil {
		t.Errorf("cancelled: %d %v", d.Action, err)
	}
}

func TestARedirectIsNotFollowed(t *testing.T) {
	elsewhere := newStub(t, says(200, allowed))
	for _, status := range []int{301, 302, 303, 307, 308} {
		s := newStub(t, func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, elsewhere.URL+r.URL.Path, status)
		})
		d, err := client(t, s.URL).Authorize(background(), agent(t), tree(t, model.FloorNone))
		if d.Action != Refuse || codeOf(err) != model.CodeControlPlaneRefused {
			t.Errorf("%d: action %d, %v", status, d.Action, err)
		}
	}
	if n := len(elsewhere.requests()); n != 0 {
		t.Errorf("%d requests followed a redirect", n)
	}
}

func TestWait(t *testing.T) {
	s := newStub(t, says(200, `{"status":"approved","approval":"`+approval+`","expires_ms":7,"approvers":"carol"}`))
	st, err := client(t, s.URL).Wait(background(), approval, 5*time.Second)
	got := s.requests()[0]
	if err != nil || st.State != Approved || st.ExpiresMs != 7 || got.method != "GET" ||
		got.path != "/v1/plane/approvals/"+approval || got.query != "wait=5" || got.auth != "Bearer "+planeToken {
		t.Errorf("%+v %v %+v", st, err, got)
	}

	s = newStub(t, says(200, `{"status":"denied","approval":"`+approval+`","expires_ms":7,"note":"no"}`))
	if st, err := client(t, s.URL).Wait(background(), approval, time.Minute); err != nil || st.State != Denied {
		t.Errorf("%+v %v", st, err)
	}

	for d, want := range map[time.Duration][]string{
		-time.Second: {"wait=0"}, 0: {"wait=0"}, 30 * time.Second: {"wait=30"},
		45 * time.Second: {"wait=30", "wait=15"}, time.Hour: {"wait=30", "wait=30"},
	} {
		s := newStub(t, says(200, `{"status":"pending","approval":"`+approval+`","expires_ms":7}`))
		st, err := client(t, s.URL).Wait(background(), approval, d)
		var queries []string
		for _, r := range s.requests() {
			queries = append(queries, r.query)
		}
		if err != nil || st.State != Pending || strings.Join(queries, " ") != strings.Join(want, " ") {
			t.Errorf("%s: %+v %v %v", d, st, err, queries)
		}
	}

	for name, body := range map[string]string{
		"an unknown state": `{"status":"granted","approval":"` + approval + `","expires_ms":7}`,
		"no state":         `{"approval":"` + approval + `","expires_ms":7}`,
		"another request":  `{"status":"approved","approval":"fedcba9876543210","expires_ms":7}`,
		"no request":       `{"status":"approved","expires_ms":7}`,
		"an unknown key":   `{"status":"approved","approval":"` + approval + `","expires_ms":7,"run":true}`,
	} {
		s := newStub(t, says(200, body))
		if st, err := client(t, s.URL).Wait(background(), approval, 0); st.State != "" || codeOf(err) != model.CodeControlPlaneRefused {
			t.Errorf("%s: %+v %v", name, st, err)
		}
	}

	s = newStub(t, says(200, `{}`))
	c := client(t, s.URL)
	for _, id := range []string{"", "..", "../../v1/agents", approval + "/x", approval + "?wait=1", approval + "\n", "0123456789ABCDEF", "abc"} {
		if _, err := c.Wait(background(), id, 0); codeOf(err) != model.CodeInternal {
			t.Errorf("%q: %v", id, err)
		}
	}
	if len(s.requests()) != 0 {
		t.Errorf("a bad ID was sent: %+v", s.requests())
	}
}

func TestKeys(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	key := base64.StdEncoding.EncodeToString(pub)
	one := `{"kid":"` + token.KeyID(pub) + `","public":"` + key + `","created_ms":5}`
	old := `{"kid":"` + token.KeyID(pub) + `","public":"` + key + `","created_ms":5,"retired_ms":9000}`
	s := newStub(t, says(200, "["+one+","+old+"]\n"))
	keys, err := client(t, s.URL).Keys(background())
	if err != nil || len(keys) != 2 || !keys[0].Public.Equal(pub) || !keys[0].Retired.IsZero() || !keys[1].Retired.Equal(time.UnixMilli(9000)) {
		t.Fatalf("%v %v", keys, err)
	}
	// Anyone may read the keys, so the plane token is not sent for them.
	if got := s.requests()[0]; got.method != "GET" || got.path != "/v1/agent/keys" || got.auth != "" {
		t.Errorf("%+v", got)
	}
	for name, body := range map[string]string{
		"not a list": one, "a short key": `[{"kid":"a","public":"AAAA","created_ms":5}]`,
		"bad base64": `[{"kid":"a","public":"!!","created_ms":5}]`, "no key": `[{"kid":"a","created_ms":5}]`,
		"a negative retirement": strings.Replace("["+old+"]", "9000", "-1", 1),
		"one bad of two":        "[" + one + `,{"kid":"a","public":"AAAA","created_ms":5}]`,
		"an unknown field":      "[" + strings.TrimSuffix(one, "}") + `,"seed":"x"}]`,
		"too large":             "[" + strings.Repeat(one+",", 20000) + one + "]",
	} {
		s := newStub(t, says(200, body))
		if keys, err := client(t, s.URL).Keys(background()); keys != nil || codeOf(err) != model.CodeControlPlaneRefused {
			t.Errorf("%s: %d keys, %v", name, len(keys), err)
		}
	}
}

func TestConfig(t *testing.T) {
	ok := Config{URL: "https://shield.acme.example:8790", PlaneToken: planeToken}
	for name, change := range map[string]func(*Config){
		"plain HTTP to another host":      func(c *Config) { c.URL = "http://shield.acme.example:8790" },
		"plain HTTP to a private address": func(c *Config) { c.URL = "http://10.0.0.1:8790" },
		"plain HTTP to every address":     func(c *Config) { c.URL = "http://0.0.0.0:8790" },
		"plain HTTP to a name":            func(c *Config) { c.URL = "http://localhost:8790" },
		"a look-alike":                    func(c *Config) { c.URL = "http://127.0.0.1.example.com" },
		"another scheme":                  func(c *Config) { c.URL = "ftp://127.0.0.1" },
		"no scheme":                       func(c *Config) { c.URL = "shield.acme.example:8790" },
		"no host":                         func(c *Config) { c.URL = "https://:8790" },
		"a password":                      func(c *Config) { c.URL = "https://a:b@shield.acme.example" },
		"a path":                          func(c *Config) { c.URL = "https://shield.acme.example/x" },
		"a query":                         func(c *Config) { c.URL = "https://shield.acme.example?a=1" },
		"an empty query":                  func(c *Config) { c.URL = "https://shield.acme.example?" },
		"a fragment":                      func(c *Config) { c.URL = "https://shield.acme.example#a" },
		"no URL":                          func(c *Config) { c.URL = "" },
		"no token":                        func(c *Config) { c.PlaneToken = "" },
		"a short token":                   func(c *Config) { c.PlaneToken = "short" },
		"a token with a newline":          func(c *Config) { c.PlaneToken = planeToken + "\n" },
		"a token with a return":           func(c *Config) { c.PlaneToken = planeToken + "\r" },
		"a token with a space":            func(c *Config) { c.PlaneToken = planeToken + " x" },
		"an empty CA file":                func(c *Config) { c.CA = []byte{} },
		"a CA file with no certificate":   func(c *Config) { c.CA = []byte("hello") },
	} {
		c := ok
		change(&c)
		if _, err := New(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for _, url := range []string{ok.URL, ok.URL + "/", "http://127.0.0.1:8790", "http://[::1]:8790", "https://10.0.0.1"} {
		c := ok
		c.URL = url
		if _, err := New(c); err != nil {
			t.Errorf("%s: %v", url, err)
		}
	}
	c, err := New(ok)
	if err != nil {
		t.Fatal(err)
	}
	if c.timeout != 5*time.Second || c.http.Transport.(*http.Transport).Proxy != nil {
		t.Errorf("timeout %s, or a proxy is used", c.timeout)
	}
}

func TestTLSIsChecked(t *testing.T) {
	a := agent(t)
	s := httptest.NewUnstartedServer(says(200, allowed))
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.StartTLS()
	defer s.Close()
	for name, ca := range map[string][]byte{
		"the system's roots":  nil,
		"another certificate": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: otherCertificate(t)}),
	} {
		c, err := New(Config{URL: s.URL, PlaneToken: planeToken, CA: ca})
		if err != nil {
			t.Fatal(err)
		}
		if d, err := c.Authorize(background(), a, tree(t, model.FloorNone)); d.Action != Refuse || codeOf(err) != model.CodeControlPlaneUnavailable {
			t.Errorf("%s: %d %v", name, d.Action, err)
		}
	}
	old := httptest.NewUnstartedServer(says(200, allowed))
	old.Config.ErrorLog = log.New(io.Discard, "", 0)
	old.TLS = &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11}
	old.StartTLS()
	defer old.Close()
	before, err := New(Config{URL: old.URL, PlaneToken: planeToken, CA: pemOf(old)})
	if err != nil {
		t.Fatal(err)
	}
	if d, err := before.Authorize(background(), a, tree(t, model.FloorNone)); d.Action != Refuse || codeOf(err) != model.CodeControlPlaneUnavailable {
		t.Errorf("TLS 1.1: %d %v", d.Action, err)
	}
	c, err := New(Config{URL: s.URL, PlaneToken: planeToken, CA: pemOf(s)})
	if err != nil {
		t.Fatal(err)
	}
	if d, err := c.Authorize(background(), a, tree(t, model.FloorNone)); err != nil || d.Action != Run {
		t.Errorf("the right certificate: %d %v", d.Action, err)
	}
}
