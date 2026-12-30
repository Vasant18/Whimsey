// Package fakeatlassian is Atlassian Cloud for tests and demos, written from
// the public documentation: the sign-in and token service, the API gateway, and
// the Jira and Confluence calls the connectors use. It holds each account to
// its sites, projects and spaces, and each token to its scopes, as Atlassian
// does; it records every request, and says what a person would see of each
// stored document and whom it would notify. It is stricter than Atlassian in
// one way: a parameter, field or query form it does not know is refused. It is
// not part of the broker, which never imports it.
package fakeatlassian

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Vasant18/whimsey/internal/clock"
)

// App is the OAuth 2.0 (3LO) app: its client, and the one callback it has
// registered.
type App struct {
	ClientID, ClientSecret, Callback string
}

// Service is a service account with its own client, whose scopes are fixed when
// it is made.
type Service struct {
	ClientID, ClientSecret, Email string
	Scopes                        []string
}

// Reach is what an account can see on a site: project keys and space keys.
type Reach struct {
	Projects, Spaces []string
}

// Account is a person or service account. Sites maps a cloud ID to the
// account's reach there.
type Account struct {
	ID, Email, Name string
	Sites           map[string]Reach
}

// Project is a Jira project. A service project is a service desk, whose
// requests customers see.
type Project struct {
	Key, Name string
	Service   bool
}

// Space is a Confluence space.
type Space struct {
	ID, Key, Name string
}

// Comment is a comment on an issue or a page.
type Comment struct {
	ID, Author string
	Body       any
}

// Issue is a Jira issue. Its description and comments are documents as
// decoded JSON.
type Issue struct {
	Key, Type, Summary string
	Description        any
	Updated            time.Time
	Comments           []Comment
	Status             string
}

// Page is a Confluence page. Status is current unless it is meant to be
// something else.
type Page struct {
	ID, SpaceID, Title, Status, ParentID string
	Body                                 any
	Comments                             []Comment
}

// Stored is one document the fake kept, with what a person reads of it and
// whom it notifies. Raw is the document as it arrived.
type Stored struct {
	Kind, Site, Target string // kind: issue, issue comment, page or page comment
	Project, Space     string
	Title, Shown, Raw  string
	Notified, Linked   []string
}

// Entry is one request as it arrived, and what was answered. The body of a
// token request is not kept.
type Entry struct {
	Method, Path, Query, Body string
	Header                    http.Header // without Authorization
	Auth                      string      // bearer, basic or none
	Account                   string      // whose, or empty
	Status                    int
}

type grant struct {
	account  string
	scopes   []string
	sites    []string
	rotated  bool // the refresh token was used
	service  bool
	redirect string // the callback a code was sent to
	expiry   time.Time
}

type site struct {
	id       string
	projects map[string]Project
	spaces   map[string]Space
	issues   []*issue
	pages    []*Page
	count    int
	keys     map[string]int
	types    []string
}

// nextKey is the next key of a project, which counts from 1.
func (st *site) nextKey(project string) string {
	st.keys[project]++
	return project + "-" + itoa(st.keys[project])
}

type issue struct {
	Issue
	id      int
	project string
	earlier []string
}

// Server is the fake. It is safe for concurrent use.
type Server struct {
	app   App
	clock clock.Clock

	mu       sync.Mutex
	accounts map[string]*Account // by email
	services map[string]Service  // by client ID
	sites    map[string]*site
	apiKeys  map[string]apiKey
	codes    map[string]grant
	refresh  map[string]*grant
	access   map[string]*grant
	consent  struct {
		email string
		sites []string
	}
	grantedScopes []string
	hideEmail     bool
	ledger        []Entry
	stored        []Stored
	sequence      int
	sink          string
	override      func(http.ResponseWriter, *http.Request) bool
}

type apiKey struct {
	email  string
	scopes []string
}

// New makes a fake with no sites and no accounts.
func New(app App, clk clock.Clock) *Server {
	return &Server{
		app: app, clock: clk,
		accounts: map[string]*Account{}, services: map[string]Service{}, sites: map[string]*site{},
		apiKeys: map[string]apiKey{}, codes: map[string]grant{}, refresh: map[string]*grant{}, access: map[string]*grant{},
	}
}

// AddSite makes a site of the given cloud ID, with Jira issue types Task, Bug
// and Story.
func (s *Server) AddSite(cloud string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sites[cloud] = &site{id: cloud, projects: map[string]Project{}, spaces: map[string]Space{}, keys: map[string]int{}, types: []string{"Task", "Bug", "Story"}}
}

// AddProject puts a project on a site.
func (s *Server) AddProject(cloud string, p Project) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sites[cloud].projects[p.Key] = p
}

// AddSpace puts a space on a site.
func (s *Server) AddSpace(cloud string, sp Space) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sites[cloud].spaces[sp.Key] = sp
}

// AddAccount registers an account.
func (s *Server) AddAccount(a Account) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.accounts[a.Email] = &a
}

// AddService registers a service account's client.
func (s *Server) AddService(v Service) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.services[v.ClientID] = v
}

// AddAPIKey registers a scoped API token of an account.
func (s *Server) AddAPIKey(email, token string, scopes ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.apiKeys[token] = apiKey{email: email, scopes: scopes}
}

// Consent says who signs in at the next authorization, and to which sites.
func (s *Server) Consent(email string, cloud ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.consent.email, s.consent.sites = email, cloud
}

// GrantOnly makes every authorization grant exactly these scopes, whatever was
// asked for.
func (s *Server) GrantOnly(scopes ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.grantedScopes = scopes
}

// HideEmail makes /me leave out the account's email.
func (s *Server) HideEmail() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hideEmail = true
}

// GrantRefresh makes a refresh token for a person, valid for the given sites
// and scopes, as a sign-in would have.
func (s *Server) GrantRefresh(email string, cloud []string, scopes ...string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	token := s.random("rt")
	s.refresh[token] = &grant{account: email, scopes: scopes, sites: cloud}
	return token
}

// Sink makes the links in answers point at this address.
func (s *Server) Sink(address string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sink = address
}

// Override makes the fake misbehave: f answers every request it returns true
// for.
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

// Stored returns every document kept so far.
func (s *Server) Stored() []Stored {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.stored)
}

// Move gives an issue a key in another project, as Jira's move does: the old
// key still reaches the issue. It returns the new key.
func (s *Server) Move(cloud, key, project string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.sites[cloud]
	i := st.issue(key)
	i.earlier = append(i.earlier, i.Key)
	i.project = project
	i.Key = st.nextKey(project)
	return i.Key
}

// normal gives a document the shape it has after a trip through JSON.
func normal(v any) any {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	var out any
	if err := json.Unmarshal(b, &out); err != nil {
		panic(err)
	}
	return out
}

// MovePage puts a page in another space, as Confluence's move does.
func (s *Server) MovePage(cloud, id, spaceID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sites[cloud].page(id).SpaceID = spaceID
}

// AddIssue puts an issue in a project of a site and returns its key.
func (s *Server) AddIssue(cloud, project string, i Issue) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.sites[cloud]
	st.count++
	i.Description = normal(i.Description)
	for k := range i.Comments {
		i.Comments[k].Body = normal(i.Comments[k].Body)
	}
	n := &issue{Issue: i, id: 10000 + st.count, project: project}
	if n.Key == "" {
		n.Key = st.nextKey(project)
	}
	if n.Status == "" {
		n.Status = "To Do"
	}
	if n.Updated.IsZero() {
		n.Updated = s.clock.Now()
	}
	st.issues = append(st.issues, n)
	return n.Key
}

// AddPage puts a page on a site and returns its ID.
func (s *Server) AddPage(cloud string, p Page) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.sites[cloud]
	st.count++
	if p.ID == "" {
		p.ID = itoa(900000 + st.count)
	}
	if p.Status == "" {
		p.Status = "current"
	}
	p.Body = normal(p.Body)
	st.pages = append(st.pages, &p)
	return p.ID
}

func (s *Server) random(prefix string) string {
	s.sequence++
	return prefix + "-" + itoa(s.sequence) + "-" + strings.Repeat("x", 24)
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

const maxRequest = 1 << 20

// ServeHTTP records the request and answers it.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	data, err := io.ReadAll(io.LimitReader(r.Body, maxRequest+1))
	e := Entry{Method: r.Method, Path: r.URL.EscapedPath(), Query: r.URL.RawQuery, Body: string(data), Header: r.Header.Clone(), Auth: "none"}
	e.Header.Del("Authorization")
	switch {
	case strings.HasPrefix(r.Header.Get("Authorization"), "Bearer "):
		e.Auth = "bearer"
	case strings.HasPrefix(r.Header.Get("Authorization"), "Basic "):
		e.Auth = "basic"
	}
	if e.Path == "/oauth/token" {
		e.Body = ""
	}

	s.mu.Lock()
	override, at := s.override, len(s.ledger)
	s.ledger = append(s.ledger, e)
	s.mu.Unlock()
	if override != nil {
		r.Body = io.NopCloser(bytes.NewReader(data))
		if override(w, r) {
			return
		}
	}

	s.mu.Lock()
	status, body, location := 400, []byte(nil), ""
	if err == nil && len(data) <= maxRequest {
		var who string
		status, body, location, who = s.route(r, data)
		s.ledger[at].Account = who
	}
	s.ledger[at].Status = status
	s.mu.Unlock()

	if location != "" {
		w.Header().Set("Location", location)
	}
	w.Header().Set("Content-Type", "application/json;charset=UTF-8")
	w.WriteHeader(status)
	w.Write(body)
}

var (
	cloudID = regexp.MustCompile(`^[a-z0-9-]{1,64}$`)
	pathID  = regexp.MustCompile(`^[0-9]{1,19}$`)
)

func reply(status int, v any) (int, []byte, string, string) {
	body, err := json.Marshal(v)
	if err != nil {
		return 500, nil, "", ""
	}
	return status, body, "", ""
}

func unauthorized(message string) (int, []byte, string, string) {
	return reply(401, map[string]any{"code": 401, "message": message})
}

func (s *Server) route(r *http.Request, body []byte) (int, []byte, string, string) {
	path := r.URL.Path
	switch {
	case path == "/authorize":
		return s.authorize(r)
	case path == "/oauth/token":
		return s.token(r, body)
	case path == "/me":
		return s.me(r)
	case path == "/oauth/token/accessible-resources":
		return s.resources(r)
	}
	rest, ok := strings.CutPrefix(path, "/ex/")
	if !ok {
		// A site's own address: a token of the gateway is not accepted there.
		return unauthorized("Unauthorized")
	}
	parts := strings.SplitN(rest, "/", 3)
	if len(parts) != 3 || !cloudID.MatchString(parts[1]) || (parts[0] != "jira" && parts[0] != "confluence") {
		return reply(404, map[string]any{"message": "Not Found"})
	}
	return s.gateway(r, body, parts[0], parts[1], "/"+parts[2])
}
