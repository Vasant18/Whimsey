// Package server is the agent HTTP API. It authenticates every request with an
// AgentShield token and hands it to the broker. It has no way to approve a call.
package server

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/Vasant18/whimsey/internal/broker"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/safeout"
	"github.com/Vasant18/whimsey/internal/token"
)

const (
	// Requests being served at once, and of those, long polls.
	maxRequests = 64
	maxWaits    = 32
	maxHeader   = 16 << 10
	maxWait     = 60
)

// Broker is what a *broker.Broker does for the API.
type Broker interface {
	Tools(token.Claims) ([]broker.ToolInfo, error)
	Call(context.Context, token.Claims, []byte) (broker.Outcome, error)
	Status(context.Context, token.Claims, string, time.Duration) (broker.CallStatus, error)
	Resume(context.Context, token.Claims, string) (broker.Outcome, error)
	Ready() model.Code
	Unauthenticated()
}

// Verifier is what a *token.Verifier does.
type Verifier interface {
	Verify(string) (token.Claims, error)
}

// Options are what a server serves.
type Options struct {
	Broker   Broker
	Verifier Verifier
	// PublicURL and Issuer are named in the protected resource metadata.
	PublicURL, Issuer string
	// ControlPlane says why AgentShield cannot be used, or "".
	ControlPlane func() model.Code
	Log          func(string)
}

// Server is the agent API.
type Server struct {
	o        Options
	mux      *http.ServeMux
	requests chan struct{}
	waits    chan struct{}
}

// New makes a server.
func New(o Options) (*Server, error) {
	if o.Broker == nil || o.Verifier == nil {
		return nil, errors.New("server: a broker and a token verifier are needed")
	}
	if o.ControlPlane == nil {
		o.ControlPlane = func() model.Code { return "" }
	}
	if o.Log == nil {
		o.Log = func(string) {}
	}
	s := &Server{o: o, mux: http.NewServeMux(), requests: make(chan struct{}, maxRequests), waits: make(chan struct{}, maxWaits)}
	s.mux.HandleFunc("GET /v1/tools", s.agent(s.requests, s.tools))
	s.mux.HandleFunc("POST /v1/call", s.agent(s.requests, s.call))
	s.mux.HandleFunc("GET /v1/calls/{id}", s.status)
	s.mux.HandleFunc("POST /v1/calls/{id}/resume", s.agent(s.requests, s.resume))
	s.mux.HandleFunc("GET /healthz", s.health)
	s.mux.HandleFunc("GET /readyz", s.ready)
	s.mux.HandleFunc("GET /.well-known/oauth-protected-resource", s.metadata)
	s.mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		fail(w, &model.Error{Code: model.CodeNotFound, Message: "there is nothing at that path"})
	})
	return s, nil
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	defer func() {
		if p := recover(); p != nil {
			s.o.Log(safeout.Line("a request failed in Whimsey"))
			fail(w, &model.Error{Code: model.CodeInternal, Message: "a fault in Whimsey"})
		}
	}()
	if _, browser := r.Header["Origin"]; browser {
		fail(w, &model.Error{Code: model.CodeBadRequest, Message: "requests from a browser are not served"})
		return
	}
	s.mux.ServeHTTP(w, r)
}

type handler func(w http.ResponseWriter, r *http.Request, claims token.Claims)

// authenticate verifies the one bearer token of a request. Nothing is read from
// the query or a cookie.
func (s *Server) authenticate(w http.ResponseWriter, r *http.Request) (token.Claims, bool) {
	refused := func() (token.Claims, bool) {
		s.o.Broker.Unauthenticated()
		challenge := "Bearer"
		if s.o.PublicURL != "" {
			challenge += ` resource_metadata="` + strings.TrimRight(s.o.PublicURL, "/") + `/.well-known/oauth-protected-resource"`
		}
		w.Header().Set("WWW-Authenticate", challenge)
		fail(w, &model.Error{Code: model.CodeUnauthenticated, Message: "a valid AgentShield token is needed"})
		return token.Claims{}, false
	}
	values := r.Header.Values("Authorization")
	if len(values) != 1 {
		return refused()
	}
	scheme, tok, ok := strings.Cut(values[0], " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return refused()
	}
	claims, err := s.o.Verifier.Verify(tok)
	if err != nil {
		return refused()
	}
	return claims, true
}

// acquire takes a place, or answers that there is none.
func acquire(w http.ResponseWriter, places chan struct{}) (leave func(), ok bool) {
	select {
	case places <- struct{}{}:
		return func() { <-places }, true
	default:
		fail(w, &model.Error{Code: model.CodeBusy, Message: "too many requests at once", RetryAfterS: 1})
		return nil, false
	}
}

func (s *Server) agent(places chan struct{}, h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		claims, ok := s.authenticate(w, r)
		if !ok {
			return
		}
		leave, ok := acquire(w, places)
		if !ok {
			return
		}
		defer leave()
		h(w, r, claims)
	}
}

func write(w http.ResponseWriter, status int, body any) {
	data, err := json.Marshal(body)
	if err != nil {
		status, data = http.StatusInternalServerError, []byte(`{"error":{"code":"internal","message":"a fault in Whimsey","id":""}}`)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(data)
}

type errorBody struct {
	Code        model.Code `json:"code"`
	Message     string     `json:"message"`
	ID          string     `json:"id"`
	CallID      string     `json:"call_id,omitempty"`
	Step        string     `json:"step,omitempty"`
	Rule        string     `json:"rule,omitempty"`
	Field       string     `json:"field,omitempty"`
	RetryAfterS int64      `json:"retry_after_s,omitempty"`
}

// fail writes an error. Only a *model.Error's own words go out.
func fail(w http.ResponseWriter, err error) {
	var e *model.Error
	if !errors.As(err, &e) {
		e = &model.Error{Code: model.CodeInternal, Message: "a fault in Whimsey"}
	}
	if e.RetryAfterS > 0 {
		w.Header().Set("Retry-After", strconv.FormatInt(e.RetryAfterS, 10))
	}
	write(w, e.Code.Status(), map[string]errorBody{"error": {
		e.Code, e.Message, model.NewErrorID(), e.CallID, e.Step, e.Rule, e.Field, e.RetryAfterS,
	}})
}

type toolBody struct {
	Connection  string     `json:"connection"`
	Tool        string     `json:"tool"`
	Risk        model.Risk `json:"risk"`
	Description string     `json:"description"`
	ArgsSchema  any        `json:"args_schema"`
	Untrusted   bool       `json:"untrusted"`
	Maturity    string     `json:"maturity"`
}

func (s *Server) tools(w http.ResponseWriter, _ *http.Request, claims token.Claims) {
	tools, err := s.o.Broker.Tools(claims)
	if err != nil {
		fail(w, err)
		return
	}
	out := []toolBody{}
	for _, t := range tools {
		maturity := "early"
		if t.Info.Verified {
			maturity = "verified"
		}
		out = append(out, toolBody{t.Connection, t.Info.Name, t.Info.Risk, t.Info.Description, t.Info.Args, !t.Info.TrustedResult, maturity})
	}
	write(w, http.StatusOK, map[string]any{"tools": out})
}

type doneBody struct {
	Status     string   `json:"status"`
	CallID     string   `json:"call_id"`
	Result     any      `json:"result"`
	Untrusted  bool     `json:"untrusted"`
	Truncated  bool     `json:"truncated"`
	FullBytes  int      `json:"full_bytes,omitempty"`
	Redactions int      `json:"redactions,omitempty"`
	Notes      []string `json:"notes,omitempty"`
}

type pendingBody struct {
	Status    string `json:"status"`
	CallID    string `json:"call_id"`
	Approval  string `json:"approval"`
	ExpiresMs int64  `json:"expires_ms"`
}

func outcome(w http.ResponseWriter, out broker.Outcome, err error) {
	switch {
	case err != nil:
		fail(w, err)
	case out.Pending:
		write(w, http.StatusAccepted, pendingBody{"pending_approval", out.CallID, out.Approval, out.ExpiresMs})
	default:
		r := out.Result
		write(w, http.StatusOK, doneBody{"done", out.CallID, r.Data, r.Untrusted, r.Truncated, r.FullBytes, r.Redactions, r.Notes})
	}
}

func (s *Server) call(w http.ResponseWriter, r *http.Request, claims token.Claims) {
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || r.Header.Get("Content-Encoding") != "" {
		fail(w, &model.Error{Code: model.CodeBadRequest, Message: "the body is application/json, not encoded"})
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, broker.MaxBody))
	if err != nil {
		var large *http.MaxBytesError
		if errors.As(err, &large) {
			fail(w, &model.Error{Code: model.CodeTooLarge, Message: "the body is over " + strconv.Itoa(broker.MaxBody) + " bytes"})
			return
		}
		fail(w, &model.Error{Code: model.CodeBadRequest, Message: "the body did not arrive"})
		return
	}
	out, err := s.o.Broker.Call(r.Context(), claims, body)
	outcome(w, out, err)
}

func (s *Server) resume(w http.ResponseWriter, r *http.Request, claims token.Claims) {
	out, err := s.o.Broker.Resume(r.Context(), claims, r.PathValue("id"))
	outcome(w, out, err)
}

// status takes a place among the long polls if it waits, so that waiting agents
// leave room for calls.
func (s *Server) status(w http.ResponseWriter, r *http.Request) {
	seconds := 0
	if values, ok := r.URL.Query()["wait"]; ok {
		n, err := strconv.Atoi(values[0])
		if err != nil || len(values) != 1 || n < 0 || n > maxWait {
			fail(w, &model.Error{Code: model.CodeBadRequest, Message: "wait is a number of seconds from 0 to 60", Field: "wait"})
			return
		}
		seconds = n
	}
	places := s.requests
	if seconds > 0 {
		places = s.waits
	}
	s.agent(places, func(w http.ResponseWriter, r *http.Request, claims token.Claims) {
		got, err := s.o.Broker.Status(r.Context(), claims, r.PathValue("id"), time.Duration(seconds)*time.Second)
		if err != nil {
			fail(w, err)
			return
		}
		write(w, http.StatusOK, got)
	})(w, r)
}

func (s *Server) health(w http.ResponseWriter, _ *http.Request) {
	write(w, http.StatusOK, map[string]string{"status": "up"})
}

func (s *Server) ready(w http.ResponseWriter, _ *http.Request) {
	reason := s.o.Broker.Ready()
	if reason == "" {
		reason = s.o.ControlPlane()
	}
	if reason != "" {
		write(w, http.StatusServiceUnavailable, map[string]model.Code{"reason": reason})
		return
	}
	write(w, http.StatusOK, map[string]string{"status": "ready"})
}

func (s *Server) metadata(w http.ResponseWriter, _ *http.Request) {
	if s.o.PublicURL == "" {
		fail(w, &model.Error{Code: model.CodeNotFound, Message: "no public_url is configured"})
		return
	}
	write(w, http.StatusOK, map[string]any{
		"resource": s.o.PublicURL, "authorization_servers": []string{s.o.Issuer},
		"bearer_methods_supported": []string{"header"},
	})
}

// Listen opens the address. Without a certificate it must be a loopback one.
func Listen(address, certFile, keyFile string) (net.Listener, error) {
	var config *tls.Config
	if certFile != "" || keyFile != "" {
		certificate, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return nil, errors.New("server: the certificate and key cannot be loaded")
		}
		config = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{certificate}, NextProtos: []string{"h2", "http/1.1"}}
	} else if a, err := netip.ParseAddrPort(address); err != nil || !a.Addr().IsLoopback() {
		return nil, errors.New("server: plain HTTP is only served on a loopback address")
	}
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return nil, err
	}
	if config != nil {
		listener = tls.NewListener(listener, config)
	}
	return listener, nil
}

type lines func(string)

func (l lines) Write(p []byte) (int, error) {
	l(safeout.Line(strings.TrimRight(string(p), "\n")))
	return len(p), nil
}

// HTTP wraps a handler with the timeouts and limits every listener gets.
func HTTP(h http.Handler, logLine func(string)) *http.Server {
	if logLine == nil {
		logLine = func(string) {}
	}
	return &http.Server{
		Handler: h, MaxHeaderBytes: maxHeader,
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, IdleTimeout: time.Minute,
		// A call may wait for AgentShield, a token and a provider in turn.
		WriteTimeout: 3 * time.Minute,
		ErrorLog:     log.New(lines(logLine), "", 0),
	}
}
