//go:build unix

package agentlogin

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/testkit/loginworld"
)

func code(err error) model.Code {
	var e *model.Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

func ready(t testing.TB, change ...func(*Config)) (*rig, *Client, Token) {
	t.Helper()
	r := newRig(t, change...)
	c := r.client(t)
	tok, err := c.Login(ctx())
	if err != nil {
		t.Fatal(err)
	}
	return r, c, tok
}

func TestForwardSendsTheBodyAsReceivedAndOnlyListedHeaders(t *testing.T) {
	r, c, tok := ready(t)
	body := []byte("  {\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}\r\n\xff\x00 ")
	header := http.Header{
		"Content-Type": {"application/json"}, "Accept": {"application/json, text/event-stream"},
		"Mcp-Protocol-Version": {"2026-07-28"}, "Mcp-Method": {"tools/list"}, "Mcp-Name": {"name"},
		"Authorization": {"Bearer pairing-secret"}, "Cookie": {"a=b"}, "Origin": {"https://page.example"},
		"X-Forwarded-For": {"203.0.113.9"}, "Mcp-Session-Id": {"s9"}, "User-Agent": {"hostile"}, "X-Anything": {"1"},
		"Proxy-Authorization": {"Basic x"}, "Content-Encoding": {"gzip"}, "Transfer-Encoding": {"chunked"}, "Connection": {"close"},
	}
	if _, err := c.Forward(ctx(), tok, Request{Body: body, Header: header}); err != nil {
		t.Fatal(err)
	}
	got := r.whimsey.Requests()
	if len(got) != 1 {
		t.Fatalf("%d requests", len(got))
	}
	if !bytes.Equal(got[0].Body, body) {
		t.Errorf("the body changed: %q", got[0].Body)
	}
	allowed := []string{"Content-Type", "Accept", "Mcp-Protocol-Version", "Mcp-Method", "Mcp-Name", "Authorization", "Content-Length"}
	for name, values := range got[0].Header {
		if !slices.Contains(allowed, name) {
			t.Errorf("the header %s was sent: %v", name, values)
		}
	}
	for _, name := range allowed[:5] {
		if !slices.Equal(got[0].Header.Values(name), header.Values(name)) {
			t.Errorf("%s: %v", name, got[0].Header.Values(name))
		}
	}
	if got[0].Bearer == "" || got[0].Bearer == "pairing-secret" || strings.Contains(got[0].Header.Get("Authorization"), "pairing") {
		t.Errorf("Authorization: %q", got[0].Header.Get("Authorization"))
	}
}

func TestForwardReturnsOnlyAPlainAnswer(t *testing.T) {
	r, c, tok := ready(t)
	send := func() (Response, error) {
		return c.Forward(ctx(), tok, Request{Body: []byte(`{}`), Header: http.Header{}})
	}

	r.whimsey.Reply = func(w http.ResponseWriter, _ *loginworld.Received) bool {
		h := w.Header()
		h.Set("Content-Type", "application/json")
		h.Set("Cache-Control", "no-store")
		h.Set("Retry-After", "7")
		h.Set("Set-Cookie", "a=b")
		h.Set("WWW-Authenticate", "Bearer")
		h.Set("X-Powered-By", "x")
		h.Set("Mcp-Session-Id", "s")
		h.Set("Access-Control-Allow-Origin", "*")
		w.WriteHeader(503)
		io.WriteString(w, `{"a":1}`)
		return true
	}
	resp, err := send()
	if err != nil || resp.Status != 503 || string(resp.Body) != `{"a":1}` {
		t.Fatalf("%+v %v", resp, err)
	}
	names := []string{}
	for name := range resp.Header {
		names = append(names, name)
	}
	slices.Sort(names)
	if !slices.Equal(names, []string{"Cache-Control", "Content-Type", "Retry-After"}) {
		t.Errorf("headers %v", names)
	}

	for _, value := range []string{"Wed, 21 Oct 2026 07:28:00 GMT", "-1", "1e3", "999999", "86401", "90000", "00007", "7 7", "0x7", ""} {
		r.whimsey.Reply = func(w http.ResponseWriter, _ *loginworld.Received) bool {
			w.Header()["Retry-After"] = []string{value}
			w.Header().Set("Content-Type", strings.Repeat("a", 300))
			return true
		}
		resp, err := send()
		if err != nil || resp.Header.Get("Retry-After") != "" || resp.Header.Get("Content-Type") != "" {
			t.Errorf("%q: %v %v", value, resp.Header, err)
		}
	}

	big := func(n int) func(http.ResponseWriter, *loginworld.Received) bool {
		return func(w http.ResponseWriter, _ *loginworld.Received) bool {
			w.Header().Set("Content-Type", "application/json")
			w.Write(bytes.Repeat([]byte("a"), n))
			return true
		}
	}
	r.whimsey.Reply = big(MaxAnswer)
	if resp, err := send(); err != nil || len(resp.Body) != MaxAnswer {
		t.Errorf("an answer of exactly the limit: %d %v", len(resp.Body), err)
	}
	r.whimsey.Reply = big(MaxAnswer + 1)
	if _, err := send(); code(err) != model.CodeUpstreamError {
		t.Errorf("one byte over: %v", err)
	}
	r.whimsey.Reply = func(w http.ResponseWriter, _ *loginworld.Received) bool {
		w.Header().Set("Content-Encoding", "gzip")
		w.Write([]byte("x"))
		return true
	}
	if _, err := send(); code(err) != model.CodeUpstreamError {
		t.Errorf("an encoded answer: %v", err)
	}
	for _, status := range []int{301, 302, 303, 304, 307, 308} {
		r.whimsey.Reply = func(w http.ResponseWriter, _ *loginworld.Received) bool {
			w.Header().Set("Location", "/elsewhere")
			w.WriteHeader(status)
			return true
		}
		if _, err := send(); code(err) != model.CodeUpstreamError {
			t.Errorf("%d: %v", status, err)
		}
	}
	r.whimsey.Reply = func(w http.ResponseWriter, _ *loginworld.Received) bool {
		w.WriteHeader(http.StatusAccepted)
		return true
	}
	if resp, err := send(); err != nil || resp.Status != 202 || len(resp.Body) != 0 {
		t.Errorf("an answer with no body: %+v %v", resp, err)
	}
}

func TestForwardSaysWhatMayHaveRun(t *testing.T) {
	r, c, tok := ready(t)
	send := func() error {
		_, err := c.Forward(ctx(), tok, Request{Body: []byte(`{"id":1}`), Header: http.Header{}, Timeout: 3 * time.Second})
		return err
	}

	// Nothing was sent when the connection could not be made.
	r.whimsey.Close()
	if err := send(); code(err) != model.CodeUpstreamError {
		t.Errorf("a server that is gone: %v", err)
	}

	r2, c2, tok2 := ready(t)
	done := make(chan struct{})
	defer close(done)
	send2 := func() error {
		_, err := c2.Forward(ctx(), tok2, Request{Body: []byte(`{"id":1}`), Header: http.Header{}, Timeout: 3 * time.Second})
		return err
	}
	cases := map[string]func(http.ResponseWriter, *loginworld.Received) bool{
		"a connection dropped after the body": func(w http.ResponseWriter, _ *loginworld.Received) bool {
			conn, _, _ := w.(http.Hijacker).Hijack()
			conn.Close()
			return true
		},
		"no answer in time": func(w http.ResponseWriter, _ *loginworld.Received) bool {
			select {
			case <-done:
			case <-time.After(30 * time.Second):
			}
			return true
		},
		"an answer cut short": func(w http.ResponseWriter, _ *loginworld.Received) bool {
			w.Header().Set("Content-Length", "100")
			w.Write([]byte("part"))
			conn, _, _ := w.(http.Hijacker).Hijack()
			conn.Close()
			return true
		},
	}
	for name, reply := range cases {
		r2.whimsey.SetReply(reply)
		if err := send2(); code(err) != model.CodeOutcomeUnknown {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestForwardCarriesTheTokenOverTLSToTheNamedCA(t *testing.T) {
	r := newRig(t)
	ca := r.whimsey.StartTLS(t)
	otherCA := selfSigned(t)
	for name, tc := range map[string]struct {
		ca   []byte
		fail bool
	}{"its CA": {ca, false}, "no CA": {nil, true}, "another CA": {otherCA, true}} {
		r.cfg.Whimsey = Destination{URL: r.whimsey.URL, CA: tc.ca}
		c := r.client(t)
		tok, err := c.Login(ctx())
		if err != nil {
			t.Fatal(err)
		}
		before := len(r.whimsey.Requests())
		_, err = c.Forward(ctx(), tok, Request{Body: []byte(`{}`), Header: http.Header{}})
		if (err != nil) != tc.fail {
			t.Errorf("%s: %v", name, err)
		}
		if tc.fail && len(r.whimsey.Requests()) != before {
			t.Errorf("%s: a request got through", name)
		}
	}
}

// selfSigned is the certificate of a CA that signed nothing here.
func selfSigned(t testing.TB) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "other"}, NotBefore: epoch.Add(-time.Hour),
		NotAfter: epoch.Add(24 * 365 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// TLS older than 1.2 is not spoken to either destination.
func TestAnOldTLSServerIsNotSpokenTo(t *testing.T) {
	old := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte(`[]`)) }))
	old.TLS = &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11}
	old.Config.ErrorLog = log.New(io.Discard, "", 0)
	old.StartTLS()
	defer old.Close()
	ca := loginworld.CertPEM(old)
	// The same server answers over TLS 1.2 when it is allowed to.
	modern := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte(`[]`)) }))
	defer modern.Close()
	for name, tc := range map[string]struct {
		url  string
		ca   []byte
		fail bool
	}{"TLS 1.1": {old.URL, ca, true}, "TLS 1.3": {modern.URL, loginworld.CertPEM(modern), false}} {
		r := newRig(t)
		r.cfg.Shield = Destination{URL: tc.url, CA: tc.ca}
		c := r.client(t)
		_, err := c.issuerKeys(ctx())
		if (err != nil) != tc.fail {
			t.Errorf("%s: %v", name, err)
		}
	}
}
