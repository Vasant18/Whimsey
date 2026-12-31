// Package server is the agent HTTP API and the MCP endpoint. It authenticates
// every request with an AgentShield token and hands it to the broker. It has no
// way to approve a call.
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
	"sync"
	"time"

	"github.com/Vasant18/whimsey/internal/broker"
	"github.com/Vasant18/whimsey/internal/clock"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/safeout"
	"github.com/Vasant18/whimsey/internal/token"
)

const (
	// Requests being served at once, long polls apart, and how many of each one
	// agent may have.
	maxRequests = 64
	maxWaits    = 32
	agentShare  = 8
	agentWaits  = 4

	maxHeader = 16 << 10
	maxWait   = 60
	// How long a body may take to arrive.
	defaultBodyTimeout = 10 * time.Second
)

// Broker is what a *broker.Broker does for the API.
type Broker interface {
	Tools(token.Claims) ([]broker.ToolInfo, error)
	Call(context.Context, token.Claims, []byte) (broker.Outcome, error)
	CallTool(ctx context.Context, claims token.Claims, connection, tool string, args map[string]any) (broker.Outcome, error)
	Status(context.Context, token.Claims, string, time.Duration) (broker.CallStatus, error)
	Resume(context.Context, token.Claims, string) (broker.Outcome, error)
	Lease(ctx context.Context, claims token.Claims, connection string, body []byte) (broker.Outcome, error)
	LeaseTool(ctx context.Context, claims token.Claims, connection string, args map[string]any) (broker.Outcome, error)
	MayLease(token.Claims) bool
	Ready() model.Code
	Unauthenticated()
	BadRequest(agent string)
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
	Clock        clock.Clock
	// BodyTimeout is how long a request's body may take to arrive.
	BodyTimeout time.Duration
	// Version is named to MCP clients.
	Version string
}

// Server is the agent API.
type Server struct {
	o        Options
	mux      *http.ServeMux
	requests *pool
	waits    *pool
	own      []ownTool
	lease    ownTool // listed only to an agent that a grant names
}

// pool is the places for one kind of request, with a share for each agent.
type pool struct {
	places chan struct{}
	share  int

	mu   sync.Mutex
	held map[string]int
}

func newPool(places, share int) *pool {
	return &pool{places: make(chan struct{}, places), share: share, held: map[string]int{}}
}

// reserve counts a request against its agent, before anything of it is waited
// for.
func (p *pool) reserve(agent string) (leave func(), ok bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.held[agent] >= p.share {
		return nil, false
	}
	p.held[agent]++
	return func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.held[agent]--; p.held[agent] == 0 {
			delete(p.held, agent)
		}
	}, true
}

func (p *pool) take() (leave func(), ok bool) {
	select {
	case p.places <- struct{}{}:
		return func() { <-p.places }, true
	default:
		return nil, false
	}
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
	if o.Clock == nil {
		o.Clock = clock.System{}
	}
	if o.Version == "" {
		o.Version = "unknown"
	}
	if o.BodyTimeout <= 0 {
		o.BodyTimeout = defaultBodyTimeout
	}
	tools, err := ownTools()
	if err != nil {
		return nil, err
	}
	lease, err := leaseOwnTool()
	if err != nil {
		return nil, err
	}
	s := &Server{o: o, mux: http.NewServeMux(), requests: newPool(maxRequests, agentShare), waits: newPool(maxWaits, agentWaits), own: tools, lease: lease}
	s.mux.HandleFunc(mcpPath, s.mcp)
	s.mux.HandleFunc("GET /v1/tools", s.agent(s.requests, s.tools))
	s.mux.HandleFunc("POST /v1/call", s.agent(s.requests, s.call))
	s.mux.HandleFunc("GET /v1/calls/{id}", s.status)
	s.mux.HandleFunc("POST /v1/calls/{id}/resume", s.agent(s.requests, s.resume))
	s.mux.HandleFunc("POST /v1/connections/{connection}/lease", s.agent(s.requests, s.lend))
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
	refuse := fail
	if r.URL.Path == mcpPath {
		refuse = rpcFail
	}
	defer func() {
		if p := recover(); p != nil {
			s.o.Log(safeout.Line("a request failed in Whimsey"))
			refuse(w, &model.Error{Code: model.CodeInternal, Message: "a fault in Whimsey"})
		}
	}()
	if _, browser := r.Header["Origin"]; browser {
		e := &model.Error{Code: model.CodeBadRequest, Message: "requests from a browser are not served"}
		if r.URL.Path == mcpPath {
			// The protocol asks for 403.
			sendError(w, nil, &rpcError{status: http.StatusForbidden, code: codeRefused, message: e.Message, data: errorObject(e)})
			return
		}
		fail(w, e)
		return
	}
	s.mux.ServeHTTP(w, r)
}

type handler func(w http.ResponseWriter, r *http.Request, claims token.Claims, body []byte)

// authenticate verifies the one bearer token of a request. Nothing is read from
// the query or a cookie.
func (s *Server) authenticate(w http.ResponseWriter, r *http.Request, refuse func(http.ResponseWriter, error)) (token.Claims, bool) {
	refused := func() (token.Claims, bool) {
		s.o.Broker.Unauthenticated()
		unread(w)
		challenge := "Bearer"
		if s.o.PublicURL != "" {
			challenge += ` resource_metadata="` + strings.TrimRight(s.o.PublicURL, "/") + `/.well-known/oauth-protected-resource"`
		}
		w.Header().Set("WWW-Authenticate", challenge)
		refuse(w, &model.Error{Code: model.CodeUnauthenticated, Message: "a valid AgentShield token is needed"})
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

// unread marks a refusal of a request whose body was not read: the connection
// is closed, so that the answer does not wait for the rest of the body.
func unread(w http.ResponseWriter) { w.Header().Set("Connection", "close") }

func errBusy() *model.Error {
	return &model.Error{Code: model.CodeBusy, Message: "too many requests at once", RetryAfterS: 1}
}

// agent serves an authenticated request. It is counted against its agent first,
// its body is read next, and only then does it take one of the places everyone
// shares: a slow sender holds its own share and nothing else.
func (s *Server) agent(of *pool, h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		claims, ok := s.authenticate(w, r, fail)
		if !ok {
			return
		}
		leave, ok := of.reserve(claims.Agent)
		if !ok {
			unread(w)
			fail(w, errBusy())
			return
		}
		defer leave()
		body, err := s.read(w, r)
		if err != nil {
			unread(w)
			fail(w, err)
			return
		}
		free, ok := of.take()
		if !ok {
			fail(w, errBusy())
			return
		}
		defer free()
		h(w, r, claims, body)
	}
}

// read takes in a whole body, within the limit and the time.
func (s *Server) read(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	// With no body the server is already reading ahead, and a deadline would
	// end the request.
	if r.ContentLength == 0 {
		return nil, nil
	}
	deadline := http.NewResponseController(w)
	// A writer with no deadline, as in a test, is left without one.
	_ = deadline.SetReadDeadline(s.o.Clock.Now().Add(s.o.BodyTimeout))
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, broker.MaxBody))
	var large *http.MaxBytesError
	switch {
	case errors.As(err, &large):
		return nil, &model.Error{Code: model.CodeTooLarge, Message: "the body is over " + strconv.Itoa(broker.MaxBody) + " bytes"}
	case err != nil:
		return nil, &model.Error{Code: model.CodeBadRequest, Message: "the body did not arrive in time"}
	}
	_ = deadline.SetReadDeadline(time.Time{})
	return body, nil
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

// errorObject is an error as a caller sees it, over HTTP and MCP alike. Only a
// *model.Error's own words go out.
func errorObject(err error) map[string]errorBody {
	var e *model.Error
	if !errors.As(err, &e) {
		e = &model.Error{Code: model.CodeInternal, Message: "a fault in Whimsey"}
	}
	return map[string]errorBody{"error": {
		e.Code, e.Message, model.NewErrorID(), e.CallID, e.Step, e.Rule, e.Field, e.RetryAfterS,
	}}
}

func retryAfter(w http.ResponseWriter, seconds int64) {
	w.Header().Set("Retry-After", strconv.FormatInt(seconds, 10))
}

// fail writes an error of the HTTP API.
func fail(w http.ResponseWriter, err error) {
	object := errorObject(err)
	e := object["error"]
	if e.RetryAfterS > 0 {
		retryAfter(w, e.RetryAfterS)
	}
	write(w, e.Code.Status(), object)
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

func (s *Server) tools(w http.ResponseWriter, _ *http.Request, claims token.Claims, _ []byte) {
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

// jsonBody refuses a body that does not say it is plain JSON.
func jsonBody(r *http.Request) error {
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || r.Header.Get("Content-Encoding") != "" {
		return &model.Error{Code: model.CodeBadRequest, Message: "the body is application/json, not encoded"}
	}
	return nil
}

func (s *Server) call(w http.ResponseWriter, r *http.Request, claims token.Claims, body []byte) {
	if err := jsonBody(r); err != nil {
		fail(w, err)
		return
	}
	out, err := s.o.Broker.Call(r.Context(), claims, body)
	outcome(w, out, err)
}

func (s *Server) resume(w http.ResponseWriter, r *http.Request, claims token.Claims, _ []byte) {
	out, err := s.o.Broker.Resume(r.Context(), claims, r.PathValue("id"))
	outcome(w, out, err)
}

func (s *Server) lend(w http.ResponseWriter, r *http.Request, claims token.Claims, body []byte) {
	if err := jsonBody(r); err != nil {
		fail(w, err)
		return
	}
	out, err := s.o.Broker.Lease(r.Context(), claims, r.PathValue("connection"), body)
	outcome(w, out, err)
}

// status takes a place among the long polls if it waits, so that waiting agents
// leave room for calls.
func (s *Server) status(w http.ResponseWriter, r *http.Request) {
	seconds, bad := 0, false
	if values, ok := r.URL.Query()["wait"]; ok {
		n, err := strconv.Atoi(values[0])
		bad = err != nil || len(values) != 1 || n < 0 || n > maxWait
		if !bad {
			seconds = n
		}
	}
	places := s.requests
	if seconds > 0 {
		places = s.waits
	}
	s.agent(places, func(w http.ResponseWriter, r *http.Request, claims token.Claims, _ []byte) {
		if bad {
			fail(w, &model.Error{Code: model.CodeBadRequest, Message: "wait is a number of seconds from 0 to 60", Field: "wait"})
			return
		}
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
	// With "tcp", Go serves 0.0.0.0 on every IPv6 address as well.
	network := "tcp"
	if a, err := netip.ParseAddrPort(address); err == nil && a.Addr().Is4() {
		network = "tcp4"
	}
	listener, err := net.Listen(network, address)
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
