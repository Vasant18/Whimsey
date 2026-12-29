// Package fakeapi is a billing service for tests and demos of the generic
// connector, with the OpenAPI document that describes it. It takes its one key
// as a bearer token, in X-Api-Key, as a basic password, or through client
// credentials, records every request, and refuses what its document does not
// describe. It is not part of the broker, which never imports it.
package fakeapi

import (
	"bytes"
	"crypto/subtle"
	_ "embed"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
)

//go:embed billing.openapi.json
var document []byte

// Document is the OpenAPI description of the fake.
func Document() []byte { return slices.Clone(document) }

// Keys are what a caller proves itself with. One left empty is never accepted.
type Keys struct {
	Key          string // bearer, X-Api-Key, or the password of User
	User         string
	ClientID     string
	ClientSecret string
	AccessToken  string // what the token endpoint hands out
}

// Invoice is one invoice, with a note no connection should let out.
type Invoice struct {
	ID           string   `json:"id"`
	Amount       int64    `json:"amount"`
	Status       string   `json:"status"`
	Customer     Customer `json:"customer"`
	InternalNote string   `json:"internal_note"`
}

// Customer is who an invoice is for.
type Customer struct {
	Name  string `json:"name"`
	Email string `json:"email"`
}

// Refund is money paid back.
type Refund struct {
	ID      string `json:"id"`
	Invoice string `json:"invoice"`
	Amount  int64  `json:"amount_cents"`
	Reason  string `json:"reason,omitempty"`
	Status  string `json:"status"`
}

// Entry is one request as it arrived, and the status answered.
type Entry struct {
	Method, Path, Query, Body string
	Header                    http.Header // without the key
	Status                    int
}

// Server is the fake. It is safe for concurrent use.
type Server struct {
	keys Keys

	mu       sync.Mutex
	invoices []Invoice
	refunds  []Refund
	ledger   []Entry
	// override answers instead of the fake when it returns true.
	override func(http.ResponseWriter, *http.Request) bool
}

// Override sets what answers before the fake does.
func (s *Server) Override(f func(http.ResponseWriter, *http.Request) bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.override = f
}

// New makes a fake with the given invoices.
func New(keys Keys, invoices ...Invoice) *Server {
	return &Server{keys: keys, invoices: slices.Clone(invoices)}
}

// Ledger is every request so far.
func (s *Server) Ledger() []Entry {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.ledger)
}

// Refunds are the refunds made.
func (s *Server) Refunds() []Refund {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.refunds)
}

// Invoices are the invoices that are left.
func (s *Server) Invoices() []Invoice {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.invoices)
}

func same(given, want string) bool {
	return want != "" && subtle.ConstantTimeCompare([]byte(given), []byte(want)) == 1
}

func (s *Server) allowed(r *http.Request) bool {
	user, password, basic := r.BasicAuth()
	bearer, isBearer := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	return basic && user == s.keys.User && same(password, s.keys.Key) ||
		isBearer && (same(bearer, s.keys.Key) || same(bearer, s.keys.AccessToken)) ||
		same(r.Header.Get("X-Api-Key"), s.keys.Key)
}

// ServeHTTP answers one request.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.override != nil && s.override(w, r) {
		return
	}
	status, answer := s.route(r, body)
	entry := Entry{Method: r.Method, Path: r.URL.EscapedPath(), Query: r.URL.RawQuery, Body: string(body), Header: r.Header.Clone(), Status: status}
	entry.Header.Del("Authorization")
	entry.Header.Del("X-Api-Key")
	// A client secret or a token is not kept.
	if r.URL.Path == "/oauth/token" {
		entry.Body = ""
	}
	s.ledger = append(s.ledger, entry)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if answer != nil {
		_ = json.NewEncoder(w).Encode(answer)
	}
}

func problem(status int, what string) (int, any) { return status, map[string]string{"error": what} }

func (s *Server) route(r *http.Request, body []byte) (int, any) {
	path := r.URL.EscapedPath()
	if r.Method == http.MethodPost && path == "/oauth/token" {
		user, password, ok := r.BasicAuth()
		if !ok || user != s.keys.ClientID || !same(password, s.keys.ClientSecret) {
			return problem(401, "invalid_client")
		}
		return 200, map[string]any{"access_token": s.keys.AccessToken, "token_type": "Bearer", "expires_in": 3600}
	}
	if !s.allowed(r) {
		return problem(401, "unauthorized")
	}
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	if len(parts) < 2 || parts[0] != "v1" || parts[1] != "invoices" {
		return problem(404, "not_found")
	}
	switch {
	case len(parts) == 2 && r.Method == http.MethodGet:
		return s.list(r)
	case len(parts) == 3 && parts[2] == "export" && r.Method == http.MethodGet:
		return 200, map[string]any{"data": s.invoices}
	}
	if len(parts) < 3 {
		return problem(404, "not_found")
	}
	i := slices.IndexFunc(s.invoices, func(v Invoice) bool { return v.ID == parts[2] })
	if i < 0 {
		return problem(404, "not_found")
	}
	switch {
	case len(parts) == 3 && r.Method == http.MethodGet:
		return 200, s.invoices[i]
	case len(parts) == 3 && r.Method == http.MethodDelete:
		if s.invoices[i].Status != "draft" {
			return problem(409, "not_a_draft")
		}
		s.invoices = slices.Delete(s.invoices, i, i+1)
		return 204, nil
	case len(parts) == 4 && parts[3] == "refunds" && r.Method == http.MethodPost:
		return s.refund(s.invoices[i], r.Header.Get("Content-Type"), body)
	}
	return problem(405, "method_not_allowed")
}

func (s *Server) list(r *http.Request) (int, any) {
	q := r.URL.Query()
	for name := range q {
		if name != "status" && name != "limit" {
			return problem(400, "unknown_parameter")
		}
	}
	limit := 100
	if given := q.Get("limit"); given != "" {
		n, err := strconv.Atoi(given)
		if err != nil || n < 1 || n > 100 {
			return problem(400, "bad_limit")
		}
		limit = n
	}
	out := []Invoice{}
	for _, v := range s.invoices {
		if status := q.Get("status"); (status == "" || v.Status == status) && len(out) < limit {
			out = append(out, v)
		}
	}
	return 200, map[string]any{"data": out}
}

func (s *Server) refund(v Invoice, contentType string, body []byte) (int, any) {
	if contentType != "application/json" {
		return problem(415, "not_json")
	}
	var in struct {
		Amount int64  `json:"amount_cents"`
		Reason string `json:"reason"`
	}
	d := json.NewDecoder(bytes.NewReader(body))
	d.DisallowUnknownFields()
	if d.Decode(&in) != nil || in.Amount < 1 || in.Amount > v.Amount {
		return problem(422, "bad_refund")
	}
	made := Refund{ID: "re_" + strconv.Itoa(len(s.refunds)+1), Invoice: v.ID, Amount: in.Amount, Reason: in.Reason, Status: "succeeded"}
	s.refunds = append(s.refunds, made)
	return 201, made
}
