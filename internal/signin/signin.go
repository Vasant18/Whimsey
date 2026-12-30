// Package signin is the browser half of connecting an account from the command
// line: the address to open, and the one redirect that comes back to this
// machine. It dials nothing and never sees a token.
package signin

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	path     = "/callback"
	maxCode  = 2048
	maxLine  = 8 << 10
	scopeURL = "https://www.googleapis.com/auth/"
)

// What Whimsey's tools use, and nothing wider.
var scopes = []string{"gmail.readonly", "gmail.compose", "gmail.send", "gmail.modify", "calendar.events"}

// Scopes returns the URLs of the permissions named.
func Scopes(names []string) ([]string, error) {
	if len(names) == 0 {
		return nil, errors.New("say which permissions to ask for with --scope: " + strings.Join(scopes, ", "))
	}
	var out []string
	for _, n := range names {
		if !slices.Contains(scopes, n) || slices.Contains(out, scopeURL+n) {
			return nil, errors.New("--scope is each at most once of: " + strings.Join(scopes, ", "))
		}
		out = append(out, scopeURL+n)
	}
	return out, nil
}

// App is the customer's own OAuth client.
type App struct {
	ClientID                     string
	ClientSecret                 []byte
	AuthURL, TokenURL, RevokeURL string
	// NoPKCE is for a provider that documents none: the state and the exact
	// redirect address protect the sign-in, and no verifier is made.
	NoPKCE bool
	// Microsoft is for the identity platform of one tenant, which has no
	// access_type and asks for offline_access as a scope. GraphURL is where
	// Graph is, and Tenant the directory the sign-in is to.
	Microsoft        bool
	GraphURL, Tenant string
	// Atlassian is an app of Atlassian's, whose authorization address is its own.
	Atlassian bool
	// APIBase is where an Atlassian app's account and sites are asked.
	APIBase string
}

// ReadApp reads the client file Google gives for a desktop app.
func ReadApp(data []byte) (App, error) {
	var file struct {
		Installed *struct {
			ClientID     string `json:"client_id"`
			ClientSecret string `json:"client_secret"`
			AuthURI      string `json:"auth_uri"`
			TokenURI     string `json:"token_uri"`
		} `json:"installed"`
	}
	bad := errors.New("the file is not the client file of a desktop app, as the Google Cloud console downloads it")
	if json.Unmarshal(data, &file) != nil || file.Installed == nil {
		return App{}, bad
	}
	in := file.Installed
	if in.ClientID == "" || in.ClientSecret == "" || !endpoint(in.AuthURI) || !endpoint(in.TokenURI) {
		return App{}, bad
	}
	// Google's revocation endpoint is beside its token endpoint.
	base, found := strings.CutSuffix(in.TokenURI, "/token")
	if !found {
		return App{}, bad
	}
	return App{ClientID: in.ClientID, ClientSecret: []byte(in.ClientSecret), AuthURL: in.AuthURI, TokenURL: in.TokenURI, RevokeURL: base + "/revoke"}, nil
}

// endpoint reports an https URL with nothing after its path and nothing that
// cannot be seen.
func endpoint(s string) bool {
	if len(s) > 512 || strings.ContainsFunc(s, func(r rune) bool { return r <= ' ' || r > '~' || r == '?' || r == '#' }) {
		return false
	}
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil
}

// Flow is one sign-in. Its state and verifier are used once.
type Flow struct {
	address, redirect, state string
	verifier                 []byte

	server *http.Server
	result chan result

	mu   sync.Mutex
	done bool
}

type result struct {
	code []byte
	err  error
}

func random() string {
	b := make([]byte, 32)
	// Documented never to fail.
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// Start makes a sign-in for one account. With listen it takes the redirect on a
// port of this machine, any free one for 0; without, the redirected address is
// pasted.
func Start(app App, ask []string, account string, port int, listen bool) (*Flow, error) {
	if port < 0 || port > 65535 {
		return nil, errors.New("the port is from 1 to 65535")
	}
	f := &Flow{state: random(), result: make(chan result, 1)}
	if !app.NoPKCE {
		f.verifier = []byte(random())
	}
	var listener net.Listener
	if listen {
		var err error
		if listener, err = net.Listen("tcp4", "127.0.0.1:"+strconv.Itoa(port)); err != nil {
			return nil, errors.New("the port for the redirect cannot be used; give another with --redirect-port")
		}
		port = listener.Addr().(*net.TCPAddr).Port
	} else if port == 0 {
		// Nothing listens: the browser shows the address it was sent to.
		port = 1
	}
	host := "127.0.0.1:" + strconv.Itoa(port)
	f.redirect = "http://" + host + path
	identity := []string{"openid", "email"}
	if app.Microsoft {
		identity = []string{"openid", "offline_access", "User.Read"}
	}
	query := url.Values{
		"client_id": {app.ClientID}, "redirect_uri": {f.redirect}, "response_type": {"code"},
		"scope": {strings.Join(append(identity, ask...), " ")}, "state": {f.state},
		"access_type": {"offline"}, "prompt": {"consent"}, "login_hint": {account},
	}
	if app.Microsoft {
		query.Del("access_type")
	}
	if !app.NoPKCE {
		challenge := sha256.Sum256(f.verifier)
		query.Set("code_challenge", base64.RawURLEncoding.EncodeToString(challenge[:]))
		query.Set("code_challenge_method", "S256")
	}
	if app.Atlassian {
		query = atlassianQuery(app.ClientID, f.redirect, f.state, ask)
	}
	f.address = app.AuthURL + "?" + query.Encode()
	if listener != nil {
		f.server = &http.Server{
			Handler: f.handler(host), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 10 * time.Second,
			WriteTimeout: 10 * time.Second, MaxHeaderBytes: 16 << 10, ErrorLog: log.New(io.Discard, "", 0),
		}
		go func() { _ = f.server.Serve(listener) }()
	}
	return f, nil
}

// URL is the address to open in a browser. It holds no secret.
func (f *Flow) URL() string { return f.address }

// RedirectURI is where the browser comes back to.
func (f *Flow) RedirectURI() string { return f.redirect }

// Verifier is what proves the code was asked for by this sign-in.
func (f *Flow) Verifier() []byte { return f.verifier }

var errForeign = errors.New("this is not the answer to the sign-in this command started")

// read takes the query of a redirect. Only the first with this sign-in's state
// counts.
func (f *Flow) read(query string) ([]byte, error) {
	q, err := url.ParseQuery(query)
	state := q["state"]
	if err != nil || len(state) != 1 || subtle.ConstantTimeCompare([]byte(state[0]), []byte(f.state)) != 1 {
		return nil, errForeign
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.done {
		return nil, errForeign
	}
	f.done = true
	switch code := q["code"]; {
	case q.Has("error"):
		return nil, errors.New("the sign-in was declined or failed; nothing is connected")
	case len(code) != 1 || code[0] == "" || len(code[0]) > maxCode ||
		strings.ContainsFunc(code[0], func(r rune) bool { return r <= ' ' || r > '~' }):
		return nil, errors.New("the answer holds no code that can be used")
	default:
		return []byte(code[0]), nil
	}
}

func (f *Flow) handler(host string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Type", "text/plain; charset=utf-8")
		h.Set("Cache-Control", "no-store")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Content-Type-Options", "nosniff")
		// The Host check keeps out a page that points a name of its own here.
		if r.Method != http.MethodGet || r.Host != host || r.URL.Path != path {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		code, err := f.read(r.URL.RawQuery)
		if errors.Is(err, errForeign) {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, errForeign.Error()+".\n")
			return
		}
		_, _ = io.WriteString(w, "The answer has reached Whimsey. Return to the terminal.\n")
		f.result <- result{code, err}
	})
}

// Wait returns the code of the redirect.
func (f *Flow) Wait(ctx context.Context) ([]byte, error) {
	select {
	case r := <-f.result:
		return r.code, r.err
	case <-ctx.Done():
		return nil, errors.New("no answer came from the browser; nothing is connected")
	}
}

// Pasted returns the code of a redirected address that a person pasted.
func (f *Flow) Pasted(line string) ([]byte, error) {
	line = strings.TrimSpace(line)
	query, found := strings.CutPrefix(line, f.redirect+"?")
	if !found || len(line) > maxLine || strings.ContainsRune(query, '#') {
		return nil, errors.New("paste the whole address the browser was sent to, which starts with " + f.redirect)
	}
	return f.read(query)
}

// Close stops listening, after a moment for the answer to reach the browser.
func (f *Flow) Close() {
	if f.server == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if f.server.Shutdown(ctx) != nil {
		_ = f.server.Close()
	}
}
