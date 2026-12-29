// Package fakegoogle is a Google for tests and demos, written from the public
// documentation: the OAuth endpoints of a desktop app, and the parts of Gmail
// and Calendar that Whimsey calls. It holds a token to its scopes, records
// every request, and keeps what each recipient and attendee would get. It signs
// no one in: consent is given at once. It is stricter than Google in one way: a
// parameter it does not know is refused. It is not part of the broker, which
// never imports it.
package fakegoogle

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Vasant18/whimsey/internal/clock"
)

const (
	scopePrefix = "https://www.googleapis.com/auth/"
	lifetime    = time.Hour
)

// App is the customer's OAuth client and the account that consents.
type App struct{ ClientID, ClientSecret, Account string }

// Entry is one request as it arrived, without its Authorization header, and the
// status it was answered with.
type Entry struct {
	Method, Path, Query, Body string
	Header                    http.Header
	Status                    int
}

type grant struct{ scopes []string }

type code struct {
	grant
	challenge, redirect string
}

type access struct {
	grant   *grant
	expires time.Time
}

// Server is the fake. It is safe for concurrent use.
type Server struct {
	app   App
	clock clock.Clock

	mu      sync.Mutex
	codes   map[string]code
	refresh map[string]*grant
	tokens  map[string]access
	ledger  []Entry
	rotate  bool
	// Consent gives only these scopes, if set.
	consent []string

	messages    []*Message
	delivered   []Delivered
	drafts      []Delivered
	calendars   map[string][]Event
	invitations []Invitation
	sequence    int
}

// New makes a fake with an empty mailbox and no calendar.
func New(app App, clk clock.Clock) *Server {
	return &Server{app: app, clock: clk, codes: map[string]code{}, refresh: map[string]*grant{}, tokens: map[string]access{},
		calendars: map[string][]Event{}}
}

// Rotate makes every refresh give a new refresh token and end the old one.
func (s *Server) Rotate() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rotate = true
}

// Consent makes the next sign-ins grant only these scopes, whatever is asked.
func (s *Server) Consent(scopes ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.consent = scopes
}

// Grant gives a refresh token for the scopes, as named after the last "/".
func (s *Server) Grant(names ...string) string {
	g := &grant{}
	for _, n := range names {
		g.scopes = append(g.scopes, scopePrefix+n)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	token := "1//" + random()
	s.refresh[token] = g
	return token
}

// Ledger is every request, in order.
func (s *Server) Ledger() []Entry {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.ledger)
}

func random() string {
	b := make([]byte, 24)
	rand.Read(b)
	return hex.EncodeToString(b)
}

type answer struct {
	status int
	body   any
}

func ok(body any) answer { return answer{200, body} }

func failed(status int, reason string) answer {
	return answer{status, map[string]any{"error": map[string]any{"code": status, "message": reason}}}
}

func refused(reason string) answer { return answer{400, map[string]any{"error": reason}} }

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4<<20))
	if err != nil {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	header := r.Header.Clone()
	header.Del("Authorization")
	entry := Entry{Method: r.Method, Path: r.URL.EscapedPath(), Query: r.URL.RawQuery, Body: string(body), Header: header}
	if r.URL.Path == "/token" || r.URL.Path == "/revoke" {
		// A ledger keeps no token.
		entry.Body = ""
	}
	if r.Method == http.MethodGet && r.URL.Path == "/o/oauth2/v2/auth" {
		to, a := s.authorize(r.URL.Query())
		if to != "" {
			entry.Status = http.StatusFound
			s.ledger = append(s.ledger, entry)
			http.Redirect(w, r, to, http.StatusFound)
			return
		}
		s.write(w, entry, a)
		return
	}
	s.write(w, entry, s.route(r, body))
}

func (s *Server) write(w http.ResponseWriter, entry Entry, a answer) {
	entry.Status = a.status
	s.ledger = append(s.ledger, entry)
	w.Header().Set("Content-Type", "application/json; charset=UTF-8")
	w.WriteHeader(a.status)
	_ = json.NewEncoder(w).Encode(a.body)
}

func (s *Server) route(r *http.Request, body []byte) answer {
	path := r.URL.EscapedPath()
	switch {
	case r.Method == http.MethodPost && path == "/token":
		return s.token(r, body)
	case r.Method == http.MethodPost && path == "/revoke":
		return s.revoke(r, body)
	case strings.HasPrefix(path, "/gmail/v1/users/me/"):
		return s.gmail(r, strings.Split(strings.TrimPrefix(path, "/gmail/v1/users/me/"), "/"), body)
	case strings.HasPrefix(path, "/calendar/v3/calendars/"):
		return s.calendar(r, strings.Split(strings.TrimPrefix(path, "/calendar/v3/calendars/"), "/"), body)
	}
	return failed(404, "Not Found")
}

// known reports whether a query holds only these parameters, each once.
func known(q url.Values, names ...string) bool {
	for name, values := range q {
		if !slices.Contains(names, name) || len(values) != 1 {
			return false
		}
	}
	return true
}

// allowed checks the access token and that it has one of the scopes.
func (s *Server) allowed(r *http.Request, names ...string) (answer, bool) {
	token, found := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	a, issued := s.tokens[token]
	if !found || !issued || !s.clock.Now().Before(a.expires) {
		return failed(401, "Invalid Credentials"), false
	}
	for _, n := range names {
		if slices.Contains(a.grant.scopes, scopePrefix+n) {
			return answer{}, true
		}
	}
	return failed(403, "Request had insufficient authentication scopes."), false
}

// strict reads one JSON object with no field that into does not have.
func strict(r *http.Request, body []byte, into any) bool {
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(body))
	d.DisallowUnknownFields()
	if d.Decode(into) != nil {
		return false
	}
	_, err := d.Token()
	return err == io.EOF
}

func (s *Server) next() string {
	s.sequence++
	return strconv.FormatInt(0x18c2f0a000000000+int64(s.sequence), 16)
}

func (s *Server) authorize(q url.Values) (string, answer) {
	bad := func(why string) (string, answer) { return "", refused(why) }
	if !known(q, "client_id", "redirect_uri", "response_type", "scope", "state", "code_challenge", "code_challenge_method",
		"access_type", "prompt", "login_hint") {
		return bad("invalid_request")
	}
	redirect, err := url.Parse(q.Get("redirect_uri"))
	switch {
	case q.Get("client_id") != s.app.ClientID:
		return bad("invalid_client")
	case err != nil || redirect.Scheme != "http" || redirect.Hostname() != "127.0.0.1" || redirect.RawQuery != "":
		return bad("redirect_uri_mismatch")
	case q.Get("response_type") != "code" || q.Get("state") == "" || q.Get("access_type") != "offline":
		return bad("invalid_request")
	case q.Get("code_challenge_method") != "S256" || len(q.Get("code_challenge")) != 43:
		return bad("invalid_request")
	}
	scopes := strings.Fields(q.Get("scope"))
	for i, v := range scopes {
		if v == "email" {
			scopes[i] = scopePrefix + "userinfo.email"
		}
	}
	if s.consent != nil {
		scopes = slices.Clone(s.consent)
	}
	value := "4/0" + random()
	s.codes[value] = code{grant{scopes}, q.Get("code_challenge"), q.Get("redirect_uri")}
	redirect.RawQuery = url.Values{"code": {value}, "state": {q.Get("state")}, "scope": {strings.Join(scopes, " ")}}.Encode()
	return redirect.String(), answer{}
}

func (s *Server) issue(g *grant) map[string]any {
	token := "ya29." + random()
	s.tokens[token] = access{g, s.clock.Now().Add(lifetime)}
	return map[string]any{
		"access_token": token, "expires_in": int(lifetime.Seconds()) - 1, "token_type": "Bearer",
		"scope": strings.Join(g.scopes, " "),
	}
}

// idToken says who consented. It is not signed: the broker reads it from the
// token endpoint itself.
func (s *Server) idToken() string {
	claims, _ := json.Marshal(map[string]any{"aud": s.app.ClientID, "email": s.app.Account, "email_verified": true})
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"none"}`)) + "." + enc(claims) + "." + enc([]byte("unsigned"))
}

func (s *Server) token(r *http.Request, body []byte) answer {
	form, err := url.ParseQuery(string(body))
	if err != nil || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
		return refused("invalid_request")
	}
	if form.Get("client_id") != s.app.ClientID || form.Get("client_secret") != s.app.ClientSecret {
		return answer{401, map[string]any{"error": "invalid_client"}}
	}
	switch form.Get("grant_type") {
	case "authorization_code":
		if !known(form, "grant_type", "code", "code_verifier", "client_id", "client_secret", "redirect_uri") {
			return refused("invalid_request")
		}
		c, issued := s.codes[form.Get("code")]
		delete(s.codes, form.Get("code"))
		sum := sha256.Sum256([]byte(form.Get("code_verifier")))
		if !issued || base64.RawURLEncoding.EncodeToString(sum[:]) != c.challenge || form.Get("redirect_uri") != c.redirect {
			return refused("invalid_grant")
		}
		g := &grant{c.scopes}
		out := s.issue(g)
		refresh := "1//" + random()
		s.refresh[refresh] = g
		out["refresh_token"] = refresh
		if slices.Contains(c.scopes, "openid") {
			out["id_token"] = s.idToken()
		}
		return ok(out)
	case "refresh_token":
		if !known(form, "grant_type", "refresh_token", "client_id", "client_secret") {
			return refused("invalid_request")
		}
		old := form.Get("refresh_token")
		g, issued := s.refresh[old]
		if !issued {
			return refused("invalid_grant")
		}
		out := s.issue(g)
		if s.rotate {
			delete(s.refresh, old)
			next := "1//" + random()
			s.refresh[next] = g
			out["refresh_token"] = next
		}
		return ok(out)
	}
	return refused("unsupported_grant_type")
}

// revoke ends the grant of a token, every token of it included.
func (s *Server) revoke(r *http.Request, body []byte) answer {
	form, err := url.ParseQuery(string(body))
	if err != nil || !known(form, "token") {
		return refused("invalid_request")
	}
	g := s.refresh[form.Get("token")]
	if g == nil {
		return refused("invalid_token")
	}
	for k, v := range s.refresh {
		if v == g {
			delete(s.refresh, k)
		}
	}
	for k, v := range s.tokens {
		if v.grant == g {
			delete(s.tokens, k)
		}
	}
	return ok(map[string]any{})
}
