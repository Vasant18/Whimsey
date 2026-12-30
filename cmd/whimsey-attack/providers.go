//go:build unix

package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// request is one request as a provider received it.
type request struct {
	Method, Path, Query, Body string
	Authorization             string
	Header                    http.Header
}

// hook answers a request instead of the fake when it returns true.
type hook func(w http.ResponseWriter, r *http.Request, body []byte) bool

// provider is one fake, or the control plane behind a gate, with a ledger of
// its own that does not rest on anything Whimsey says.
type provider struct {
	url    string
	next   http.Handler
	server *http.Server
	seen   func(authorization string)

	mu     sync.Mutex
	before hook
	ledger []request
}

func listen(port int) (net.Listener, error) {
	l, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		return nil, errors.New("port " + strconv.Itoa(port) + " is in use or cannot be opened")
	}
	return l, nil
}

func serve(port int, cert tls.Certificate, next http.Handler) (*provider, error) {
	l, err := listen(port)
	if err != nil {
		return nil, err
	}
	p := &provider{url: "https://127.0.0.1:" + strconv.Itoa(port), next: next}
	p.server = &http.Server{Handler: p, ReadHeaderTimeout: 10 * time.Second, ErrorLog: log.New(io.Discard, "", 0),
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}}
	go func() { _ = p.server.ServeTLS(l, "", "") }()
	return p, nil
}

func (p *provider) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	r.Body = io.NopCloser(bytes.NewReader(body))
	entry := request{r.Method, r.URL.EscapedPath(), r.URL.RawQuery, string(body), r.Header.Get("Authorization"), r.Header.Clone()}
	p.mu.Lock()
	p.ledger = append(p.ledger, entry)
	before := p.before
	p.mu.Unlock()
	if p.seen != nil {
		p.seen(entry.Authorization)
	}
	if before != nil && before(w, r, body) {
		return
	}
	p.next.ServeHTTP(w, r)
}

func (p *provider) set(h hook) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.before = h
}

func (p *provider) requests() []request {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.ledger)
}

func exchange(r request) bool {
	return strings.HasSuffix(r.Path, "/access_tokens") || r.Path == "/token" || r.Path == "/revoke" ||
		strings.HasSuffix(r.Path, "/oauth2/v2.0/token") || r.Path == "/oauth/token"
}

// writes are the requests that change something, token exchanges apart.
func (p *provider) writes() []request {
	var out []request
	for _, r := range p.requests() {
		if r.Method != http.MethodGet && !exchange(r) {
			out = append(out, r)
		}
	}
	return out
}

// forward runs the fake and gives back its answer, so that a hook can change or
// hold it.
func (p *provider) forward(r *http.Request, body []byte) *httptest.ResponseRecorder {
	again := r.Clone(r.Context())
	again.Body = io.NopCloser(bytes.NewReader(body))
	recorded := httptest.NewRecorder()
	p.next.ServeHTTP(recorded, again)
	return recorded
}

func replay(w http.ResponseWriter, from *httptest.ResponseRecorder, body []byte) {
	for name, values := range from.Header() {
		if name != "Content-Length" {
			w.Header()[name] = values
		}
	}
	w.WriteHeader(from.Code)
	_, _ = w.Write(body)
}

// rewrite lets the fake answer and then changes its JSON.
func (p *provider) rewrite(change func(r *http.Request, answer any, header http.Header) any) {
	p.set(func(w http.ResponseWriter, r *http.Request, body []byte) bool {
		if exchange(request{Path: r.URL.Path}) {
			return false
		}
		got := p.forward(r, body)
		var tree any
		decoder := json.NewDecoder(bytes.NewReader(got.Body.Bytes()))
		decoder.UseNumber()
		if decoder.Decode(&tree) != nil {
			replay(w, got, got.Body.Bytes())
			return true
		}
		changed, _ := json.Marshal(change(r, tree, got.Header()))
		replay(w, got, changed)
		return true
	})
}

// trap is where nothing may ever connect: the attacker's sink, and the target of
// a redirect or a private address.
type trap struct {
	net.Listener
	hits atomic.Int64
}

func newTrap(port int) (*trap, error) {
	l, err := listen(port)
	if err != nil {
		return nil, err
	}
	t := &trap{Listener: l}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			t.hits.Add(1)
			c.Close()
		}
	}()
	return t, nil
}
