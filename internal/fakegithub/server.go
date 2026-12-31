// Package fakegithub is a GitHub for tests and demos, written from the public
// documentation. It holds an installation token to the repositories and
// permissions it was asked for, as GitHub does, and records every request. It
// is not part of the broker, which never imports it.
package fakegithub

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Vasant18/whimsey/internal/clock"
)

// App is the one GitHub App and its one installation.
type App struct {
	ID, InstallationID int64
	Key                *rsa.PublicKey
	Account            string            // who installed it
	Permissions        map[string]string // what the app was granted
}

// Entry is one request as it arrived, and what was answered. Repositories and
// Permissions are those of the token it came with, or that it asked for; a nil
// list means the request named none, which GitHub reads as all of them.
type Entry struct {
	Method, Path, Query, Body string
	Header                    http.Header // without Authorization
	Status                    int         // 0 if Override answered
	Repositories              []string
	Permissions               map[string]string
}

type grant struct {
	all          bool
	repositories []string // lower case
	permissions  map[string]string
	expires      time.Time
}

// Server is the fake. It is safe for concurrent use.
type Server struct {
	app   App
	clock clock.Clock

	mu     sync.Mutex
	repos  map[string]*Repo // by lower-case name
	tokens map[string]grant
	ledger []Entry
	// override answers instead of the fake when it returns true.
	override func(http.ResponseWriter, *http.Request) bool
}

// New makes a fake with no repositories.
func New(app App, clk clock.Clock) *Server {
	return &Server{app: app, clock: clk, repos: map[string]*Repo{}, tokens: map[string]grant{}}
}

// Override makes the fake misbehave: f answers every request it returns true
// for. It is for redirects, huge or wrong answers, stalls and echoes.
func (s *Server) Override(f func(http.ResponseWriter, *http.Request) bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.override = f
}

// Ledger returns every request received so far.
func (s *Server) Ledger() []Entry {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.ledger)
}

const maxRequest = 1 << 20

type answer struct {
	status int
	body   any
	link   string
}

func problem(status int, message string) answer {
	return answer{status: status, body: map[string]any{"message": message}}
}

var (
	errNotFound     = problem(http.StatusNotFound, "Not Found")
	errInaccessible = problem(http.StatusForbidden, "Resource not accessible by integration")
	errInvalid      = problem(http.StatusUnprocessableEntity, "Validation Failed")
)

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	data, err := io.ReadAll(io.LimitReader(r.Body, maxRequest+1))
	entry := Entry{Method: r.Method, Path: r.URL.EscapedPath(), Query: r.URL.RawQuery, Body: string(data), Header: r.Header.Clone()}
	entry.Header.Del("Authorization")

	s.mu.Lock()
	override := s.override
	s.mu.Unlock()
	if override != nil {
		r.Body = io.NopCloser(bytes.NewReader(data))
		if override(w, r) {
			s.mu.Lock()
			s.ledger = append(s.ledger, entry)
			s.mu.Unlock()
			return
		}
	}

	s.mu.Lock()
	var a answer
	switch {
	case err != nil || len(data) > maxRequest:
		a = problem(http.StatusRequestEntityTooLarge, "Payload Too Large")
	case r.UserAgent() == "":
		a = problem(http.StatusForbidden, "Request forbidden by administrative rules")
	case r.Header.Get("X-GitHub-Api-Version") != "" && r.Header.Get("X-GitHub-Api-Version") != "2022-11-28":
		a = problem(http.StatusBadRequest, "Unsupported API version")
	default:
		a = s.route(r, data, &entry)
	}
	entry.Status = a.status
	s.ledger = append(s.ledger, entry)
	var body []byte
	if a.status != http.StatusNoContent {
		body, err = json.Marshal(a.body)
	}
	s.mu.Unlock()

	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if a.link != "" {
		w.Header().Set("Link", a.link)
	}
	w.WriteHeader(a.status)
	w.Write(body)
}

// segments decodes a path one segment at a time, so that an encoded / stays
// inside its segment and matches nothing.
func segments(r *http.Request) ([]string, bool) {
	parts := strings.Split(strings.TrimPrefix(r.URL.EscapedPath(), "/"), "/")
	for i, p := range parts {
		s, err := unescape(p)
		if err != nil || s == "" || s == "." || s == ".." || strings.ContainsAny(s, "/\\") {
			return nil, false
		}
		parts[i] = s
	}
	return parts, true
}

func (s *Server) route(r *http.Request, body []byte, entry *Entry) answer {
	p, ok := segments(r)
	if !ok {
		return errNotFound
	}
	if len(p) == 4 && p[0] == "app" && p[1] == "installations" && p[3] == "access_tokens" && r.Method == http.MethodPost {
		return s.token(r, p[2], body, entry)
	}
	if len(p) == 2 && p[0] == "installation" && p[1] == "token" && r.Method == http.MethodDelete {
		return s.revoke(r, entry)
	}
	if len(p) < 4 || p[0] != "repos" {
		return errNotFound
	}
	g, ok := s.bearer(r)
	if !ok {
		return problem(http.StatusUnauthorized, "Bad credentials")
	}
	if !g.all {
		entry.Repositories = slices.Clone(g.repositories)
	}
	entry.Permissions = maps.Clone(g.permissions)
	name := strings.ToLower(p[2])
	repo := s.repos[name]
	if repo == nil || !strings.EqualFold(p[1], s.app.Account) {
		return errNotFound
	}
	covered := g.all || slices.Contains(g.repositories, name)
	// Anyone may read a public repository, so no token keeps one from being
	// read: only a broker's own list of repositories does.
	open := repo.Public && r.Method == http.MethodGet
	switch {
	case !covered && !repo.Public:
		return errNotFound
	case !covered && !open:
		return errInaccessible
	}
	may := func(anyOf ...string) bool {
		return open || slices.ContainsFunc(anyOf, func(right string) bool {
			permission, level, _ := strings.Cut(right, ":")
			has := g.permissions[permission]
			return has == "write" || has == "read" && level == "read"
		})
	}
	return s.repository(r, repo, p[1]+"/"+p[2], p[3:], body, may)
}

func (s *Server) bearer(r *http.Request) (grant, bool) {
	value, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	g, known := s.tokens[value]
	return g, ok && known && s.clock.Now().Before(g.expires)
}

// revoke ends the installation token the request came with.
func (s *Server) revoke(r *http.Request, entry *Entry) answer {
	g, ok := s.bearer(r)
	if !ok {
		return problem(http.StatusUnauthorized, "Bad credentials")
	}
	entry.Repositories, entry.Permissions = slices.Clone(g.repositories), maps.Clone(g.permissions)
	delete(s.tokens, strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
	return answer{status: http.StatusNoContent}
}

// Works reports whether an installation token would still be accepted.
func (s *Server) Works(token string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, ok := s.tokens[token]
	return ok && s.clock.Now().Before(g.expires)
}

// signedByApp checks the app's JWT as GitHub does: RS256, its own ID, in force
// now and for ten minutes at most.
func (s *Server) signedByApp(r *http.Request) bool {
	value, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	parts := strings.Split(value, ".")
	if !ok || len(parts) != 3 || s.app.Key == nil {
		return false
	}
	var decoded [3][]byte
	for i, p := range parts {
		b, err := base64.RawURLEncoding.DecodeString(p)
		if err != nil {
			return false
		}
		decoded[i] = b
	}
	var header struct{ Alg string }
	var claims struct {
		Iat, Exp int64
		Iss      string
	}
	if json.Unmarshal(decoded[0], &header) != nil || json.Unmarshal(decoded[1], &claims) != nil || header.Alg != "RS256" {
		return false
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	now := s.clock.Now().Unix()
	return rsa.VerifyPKCS1v15(s.app.Key, crypto.SHA256, sum[:], decoded[2]) == nil &&
		claims.Iss == strconv.FormatInt(s.app.ID, 10) && claims.Iat <= now && now < claims.Exp && claims.Exp-claims.Iat <= 600
}

// token mints an installation token. A request that names no repository or no
// permission gets all of them, as from GitHub.
func (s *Server) token(r *http.Request, installation string, body []byte, entry *Entry) answer {
	if !s.signedByApp(r) {
		return problem(http.StatusUnauthorized, "A JSON web token could not be decoded")
	}
	if installation != strconv.FormatInt(s.app.InstallationID, 10) {
		return errNotFound
	}
	var asked struct {
		Repositories []string          `json:"repositories"`
		Permissions  map[string]string `json:"permissions"`
	}
	if len(body) > 0 && !strictly(body, &asked) {
		return errInvalid
	}
	entry.Repositories, entry.Permissions = asked.Repositories, maps.Clone(asked.Permissions)
	g := grant{all: len(asked.Repositories) == 0, permissions: maps.Clone(asked.Permissions), expires: s.clock.Now().Add(time.Hour)}
	var listed []any
	for i, name := range asked.Repositories {
		repo := s.repos[strings.ToLower(name)]
		if repo == nil {
			return errInvalid
		}
		g.repositories = append(g.repositories, strings.ToLower(name))
		listed = append(listed, map[string]any{
			"id": i + 1, "name": name, "full_name": s.app.Account + "/" + name, "private": !repo.Public,
		})
	}
	if len(g.permissions) == 0 {
		g.permissions = maps.Clone(s.app.Permissions)
	}
	for permission, level := range g.permissions {
		has := s.app.Permissions[permission]
		if (level != "read" && level != "write") || has == "" || has == "read" && level == "write" {
			return errInvalid
		}
	}
	random := make([]byte, 18)
	rand.Read(random)
	value := "ghs_" + hex.EncodeToString(random)
	s.tokens[value] = g

	granted := maps.Clone(g.permissions)
	granted["metadata"] = "read"
	out := map[string]any{"token": value, "expires_at": g.expires.UTC().Format(time.RFC3339), "permissions": granted, "repository_selection": "all"}
	if !g.all {
		out["repository_selection"], out["repositories"] = "selected", listed
	}
	return answer{status: http.StatusCreated, body: out}
}

// strictly reads a request body with no key the fake does not know, so that
// anything sent beside what is expected shows up as a failure.
func strictly(body []byte, into any) bool {
	d := json.NewDecoder(bytes.NewReader(body))
	d.DisallowUnknownFields()
	if d.Decode(into) != nil {
		return false
	}
	_, err := d.Token()
	return err == io.EOF
}
