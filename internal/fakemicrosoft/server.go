// Package fakemicrosoft is a Microsoft 365 for tests and demos, written from the
// public documentation: the identity platform's endpoints for a code, a refresh
// and client credentials, and the parts of Graph mail and calendar that Whimsey
// calls. It holds a token to its permissions, narrows an application to the
// mailboxes of an Exchange role assignment, records every request, and keeps
// what each recipient and attendee would get. It signs no one in: consent is
// given at once. It is stricter than Microsoft in one way: a parameter it does
// not know is refused. It is not part of the broker, which never imports it.
package fakemicrosoft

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
	resource = "https://graph.microsoft.com/"
	lifetime = time.Hour
)

// App is the customer's registration in one tenant, and the person who consents.
type App struct{ ClientID, ClientSecret, Tenant, Account string }

// Entry is one request as it arrived, without its Authorization header, and the
// status it was answered with. ClientAuth says where a token request put its
// secret.
type Entry struct {
	Method, Path, Query, Body string
	Header                    http.Header
	ClientAuth                string
	Status                    int
}

type grant struct {
	scopes []string
	app    bool
}

type code struct {
	grant
	challenge, redirect string
}

type access struct {
	grant   *grant
	expires time.Time
}

type reach struct {
	from      time.Time
	mailboxes []string // nil: every mailbox of the tenant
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
	consent []string
	// What the ID token says as the tenant, when it is not the app's.
	otherTenant         string
	ignorePrefer, loose bool

	// An application's permissions as Entra ID has granted them, and what
	// Exchange limits them to, which a change reaches after Delay.
	roles []string
	reach []reach
	Delay time.Duration

	mailboxes   map[string]*mailbox
	delivered   []Delivered
	drafts      []Delivered
	invitations []Invitation
	sequence    int
}

// New makes a fake with the account's mailbox empty.
func New(app App, clk clock.Clock) *Server {
	s := &Server{app: app, clock: clk, codes: map[string]code{}, refresh: map[string]*grant{}, tokens: map[string]access{},
		mailboxes: map[string]*mailbox{}, reach: []reach{{}}}
	s.mailbox(app.Account)
	return s
}

// Consent makes the next sign-ins grant only these scopes, whatever is asked.
func (s *Server) Consent(scopes ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.consent = scopes
}

// OtherTenant makes ID tokens name another tenant than the one signed in to.
func (s *Server) OtherTenant(tenant string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.otherTenant = tenant
}

// IgnorePrefer makes Graph answer a body as HTML whatever the request prefers.
func (s *Server) IgnorePrefer() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ignorePrefer = true
}

// LooseCalendars makes an event answer from any calendar of the mailbox, as if
// the calendar in the path were not checked.
func (s *Server) LooseCalendars() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.loose = true
}

// Grant gives a refresh token for the account, for the permissions asked as
// "Mail.Read" and the like.
func (s *Server) Grant(names ...string) string {
	g := &grant{scopes: slices.Clone(names)}
	s.mu.Lock()
	defer s.mu.Unlock()
	token := "0.A" + random()
	s.refresh[token] = g
	return token
}

// Application gives the application these permissions in Entra ID, such as
// "Mail.Read": over every mailbox, until Scope narrows them.
func (s *Server) Application(permissions ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.roles = slices.Clone(permissions)
}

// Scope limits the application to these mailboxes, as an Exchange role
// assignment does, from Delay after now. With none it is closed to all.
func (s *Server) Scope(mailboxes ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	list := []string{}
	for _, m := range mailboxes {
		list = append(list, strings.ToLower(m))
	}
	s.reach = append(s.reach, reach{s.clock.Now().Add(s.Delay), list})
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

// failed is an answer of Graph.
func failed(status int, code, reason string) answer {
	return answer{status, map[string]any{"error": map[string]any{"code": code, "message": reason}}}
}

// refused is an answer of the identity platform.
func refused(status int, reason, description string) answer {
	return answer{status, map[string]any{"error": reason, "error_description": description}}
}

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
	if strings.Contains(r.URL.Path, "/oauth2/v2.0/") {
		// A ledger keeps no secret, and no code or token.
		entry.Body = ""
		entry.ClientAuth = clientAuth(r, body)
	}
	if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/authorize") {
		to, a := s.authorize(r.URL.Path, r.URL.Query())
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

func clientAuth(r *http.Request, body []byte) string {
	form, _ := url.ParseQuery(string(body))
	switch {
	case strings.HasPrefix(r.Header.Get("Authorization"), "Basic "):
		return "basic"
	case form.Has("client_secret"):
		return "body"
	}
	return ""
}

func (s *Server) write(w http.ResponseWriter, entry Entry, a answer) {
	entry.Status = a.status
	s.ledger = append(s.ledger, entry)
	if a.body == nil {
		w.WriteHeader(a.status)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(a.status)
	_ = json.NewEncoder(w).Encode(a.body)
}

func (s *Server) route(r *http.Request, body []byte) answer {
	path := r.URL.EscapedPath()
	switch {
	case r.Method == http.MethodPost && strings.HasSuffix(path, "/oauth2/v2.0/token"):
		return s.token(r, path, body)
	case strings.HasPrefix(path, "/v1.0/"):
		parts := strings.Split(strings.TrimPrefix(path, "/v1.0/"), "/")
		for i, p := range parts {
			unescaped, err := url.PathUnescape(p)
			if err != nil || unescaped == "" {
				return failed(400, "BadRequest", "Invalid request")
			}
			parts[i] = unescaped
		}
		return s.graph(r, parts, body)
	}
	return failed(404, "NotFound", "Not Found")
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
	return "AAMkAGI2" + strconv.FormatInt(0x18c2f0a000+int64(s.sequence), 16) + "-ZmQ="
}

// permission is a scope as named in a request, without the resource's address.
func permission(scope string) string { return strings.TrimPrefix(scope, resource) }

func (s *Server) authorize(path string, q url.Values) (string, answer) {
	bad := func(why string) (string, answer) { return "", refused(400, "invalid_request", why) }
	if path != "/"+s.app.Tenant+"/oauth2/v2.0/authorize" {
		return "", refused(400, "invalid_request", "AADSTS90002: the tenant was not found")
	}
	if !known(q, "client_id", "redirect_uri", "response_type", "scope", "state", "code_challenge", "code_challenge_method",
		"prompt", "login_hint", "response_mode") {
		return bad("AADSTS900144: a parameter is not known")
	}
	redirect, err := url.Parse(q.Get("redirect_uri"))
	switch {
	case q.Get("client_id") != s.app.ClientID:
		return "", refused(400, "unauthorized_client", "AADSTS700016: the application was not found in the tenant")
	case err != nil || redirect.Scheme != "http" || redirect.Hostname() != "127.0.0.1" || redirect.RawQuery != "":
		return bad("AADSTS50011: the redirect URI does not match")
	case q.Get("response_type") != "code" || q.Get("state") == "":
		return bad("AADSTS900144: the request is not complete")
	case q.Get("code_challenge_method") != "S256" || len(q.Get("code_challenge")) != 43:
		return bad("AADSTS9002325: proof key for code exchange is required")
	case q.Get("response_mode") != "" && q.Get("response_mode") != "query":
		return bad("AADSTS700025: only a query is served")
	}
	scopes := strings.Fields(q.Get("scope"))
	for i, v := range scopes {
		scopes[i] = permission(v)
	}
	if s.consent != nil {
		scopes = slices.Clone(s.consent)
	}
	value := "0." + random()
	s.codes[value] = code{grant{scopes: scopes}, q.Get("code_challenge"), q.Get("redirect_uri")}
	redirect.RawQuery = url.Values{"code": {value}, "state": {q.Get("state")}}.Encode()
	return redirect.String(), answer{}
}

// named writes a permission as the token response of Graph does.
func named(scopes []string) string {
	var out []string
	for _, v := range scopes {
		if !slices.Contains([]string{"openid", "profile", "email", "offline_access"}, v) {
			v = resource + v
		}
		out = append(out, v)
	}
	return strings.Join(out, " ")
}

func (s *Server) issue(g *grant) map[string]any {
	token := "eyJ0eXAiOiJKV1Qi." + random()
	s.tokens[token] = access{g, s.clock.Now().Add(lifetime)}
	scope := named(g.scopes)
	out := map[string]any{
		"access_token": token, "expires_in": int(lifetime.Seconds()) - 1, "ext_expires_in": int(lifetime.Seconds()) - 1,
		"token_type": "Bearer",
	}
	if !g.app {
		out["scope"] = scope
	}
	return out
}

// idToken says who consented and in which tenant. It is not signed: the broker
// reads it from the token endpoint itself.
func (s *Server) idToken() string {
	tenant := s.app.Tenant
	if s.otherTenant != "" {
		tenant = s.otherTenant
	}
	claims, _ := json.Marshal(map[string]any{
		"aud": s.app.ClientID, "iss": "https://login.microsoftonline.com/" + tenant + "/v2.0", "tid": tenant,
		"preferred_username": s.app.Account, "oid": "00000000-0000-4000-8000-0000000000aa", "sub": "AAAAAAAAAAAAAAAAAAAAAH", "ver": "2.0",
	})
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"none"}`)) + "." + enc(claims) + "." + enc([]byte("unsigned"))
}

// client reads the registration's secret from the body or a Basic header, one
// of them.
func (s *Server) client(r *http.Request, form url.Values) (answer, bool) {
	id, secret := form.Get("client_id"), form.Get("client_secret")
	if user, pass, basic := r.BasicAuth(); basic {
		if form.Has("client_secret") {
			return refused(400, "invalid_request", "AADSTS90023: the secret is given twice"), false
		}
		if id == "" {
			id = user
		}
		if user != id {
			return refused(401, "invalid_client", "AADSTS7000215: the client does not match"), false
		}
		secret = pass
	}
	if id != s.app.ClientID || secret != s.app.ClientSecret {
		return refused(401, "invalid_client", "AADSTS7000215: invalid client secret provided"), false
	}
	return answer{}, true
}

func (s *Server) token(r *http.Request, path string, body []byte) answer {
	if path != "/"+s.app.Tenant+"/oauth2/v2.0/token" {
		return refused(400, "invalid_request", "AADSTS90002: the tenant was not found")
	}
	form, err := url.ParseQuery(string(body))
	if err != nil || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
		return refused(400, "invalid_request", "AADSTS900144: the request body is not a form")
	}
	if a, valid := s.client(r, form); !valid {
		return a
	}
	invalid := func(why string) answer { return refused(400, "invalid_grant", "AADSTS70000: "+why) }
	switch form.Get("grant_type") {
	case "authorization_code":
		if !known(form, "grant_type", "code", "code_verifier", "client_id", "client_secret", "redirect_uri", "scope") {
			return refused(400, "invalid_request", "AADSTS900144: a parameter is not known")
		}
		c, issued := s.codes[form.Get("code")]
		delete(s.codes, form.Get("code"))
		sum := sha256.Sum256([]byte(form.Get("code_verifier")))
		if !issued || base64.RawURLEncoding.EncodeToString(sum[:]) != c.challenge || form.Get("redirect_uri") != c.redirect {
			return invalid("the code is not valid")
		}
		g := &grant{scopes: c.scopes}
		out := s.issue(g)
		if slices.Contains(c.scopes, "offline_access") {
			refresh := "0.A" + random()
			s.refresh[refresh] = g
			out["refresh_token"] = refresh
		}
		if slices.Contains(c.scopes, "openid") {
			out["id_token"] = s.idToken()
		}
		return ok(out)
	case "refresh_token":
		if !known(form, "grant_type", "refresh_token", "client_id", "client_secret", "scope") {
			return refused(400, "invalid_request", "AADSTS900144: a parameter is not known")
		}
		g, issued := s.refresh[form.Get("refresh_token")]
		if !issued {
			return invalid("the refresh token is not valid")
		}
		out := s.issue(g)
		// A refresh token is replaced on every use, and the old one still works.
		next := "0.A" + random()
		s.refresh[next] = g
		out["refresh_token"] = next
		return ok(out)
	case "client_credentials":
		if !known(form, "grant_type", "client_id", "client_secret", "scope") {
			return refused(400, "invalid_request", "AADSTS900144: a parameter is not known")
		}
		if form.Get("scope") != resource+".default" {
			return refused(400, "invalid_scope", "AADSTS70011: the scope must be the resource's .default")
		}
		return ok(s.issue(&grant{scopes: slices.Clone(s.roles), app: true}))
	}
	return refused(400, "unsupported_grant_type", "AADSTS70003: the grant type is not supported")
}
