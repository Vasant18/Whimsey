//go:build unix

// Package login is the helper's whole behaviour: it listens on one loopback
// port, or reads standard input, holds the pairing secret and the journal, and
// puts the current token of its agent on each request it forwards.
package login

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/Vasant18/whimsey/internal/agentkey"
	"github.com/Vasant18/whimsey/internal/agentlogin"
	"github.com/Vasant18/whimsey/internal/clock"
	"github.com/Vasant18/whimsey/internal/model"
)

const (
	defaultBodyTimeout  = 10 * time.Second
	defaultSummaryEvery = time.Minute
	defaultForward      = 30 * time.Second
	maxCA               = 1 << 20

	// Requests at once, and of them how many long polls.
	maxRequests = 8
	maxLong     = 4
	// maxConns is the connections held open at once. A connection that sends
	// no request line and headers within the header timeout is closed.
	maxConns = 128
)

// listen is how the port is opened. Tests replace it.
var listen = net.Listen

// wall is the clock of sockets: a deadline on a connection is real time, whatever
// time the token logic is given.
var wall clock.Clock = clock.System{}

// Options is what a helper is made from.
type Options struct {
	Config Config
	Clock  clock.Clock
	// BodyTimeout is how long a body may take to arrive; 0 is 10 seconds.
	BodyTimeout time.Duration
	// SummaryEvery is how often requests are summarised; 0 is a minute.
	SummaryEvery time.Duration
	// HeaderTimeout is how long a connection may take to send its request line
	// and headers; 0 is 5 seconds.
	HeaderTimeout time.Duration
}

// Helper is one agent's login helper.
type Helper struct {
	cfg     Config
	opts    Options
	client  *agentlogin.Client
	journal *journal
	session *session

	pairing pairing
	paired  bool
	addr    string

	forwardTimeout time.Duration
	slots, longs   chan struct{}

	mu      sync.Mutex
	stop    chan struct{}
	started bool
	closed  bool
}

// New checks the configuration, opens the journal and reads the key. A refused
// key file is written to the journal and is an error of exit code 2. The pairing
// secret is read only where it is used.
func New(opts Options) (*Helper, error) {
	cfg := opts.Config.withDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if opts.Clock == nil {
		return nil, errors.New("login: a clock is needed")
	}
	if opts.BodyTimeout <= 0 {
		opts.BodyTimeout = defaultBodyTimeout
	}
	if opts.SummaryEvery <= 0 {
		opts.SummaryEvery = defaultSummaryEvery
	}
	if opts.HeaderTimeout <= 0 {
		opts.HeaderTimeout = 5 * time.Second
	}
	acfg := agentlogin.Config{
		Agent: cfg.Agent, KeyFile: cfg.KeyFile, Scopes: cfg.Scopes, AllScopes: cfg.AllScopes,
		TTL: time.Duration(cfg.TTLSeconds) * time.Second, Plane: cfg.Plane, IssuerPins: cfg.IssuerKeys, Clock: opts.Clock,
		Shield: agentlogin.Destination{URL: cfg.ShieldURL}, Whimsey: agentlogin.Destination{URL: cfg.WhimseyURL},
	}
	var err error
	if acfg.Shield.CA, err = readCA(cfg.ShieldCAFile); err != nil {
		return nil, err
	}
	if acfg.Whimsey.CA, err = readCA(cfg.WhimseyCAFile); err != nil {
		return nil, err
	}
	j, err := openJournal(cfg.StateDir, opts.Clock)
	if err != nil {
		return nil, exit(ExitUsage, fmt.Errorf("the state directory cannot be used: %w", pathError(err)))
	}
	client, err := agentlogin.New(acfg)
	if err != nil {
		var refusal *agentkey.Refusal
		if errors.As(err, &refusal) {
			j.write("key.refused", map[string]any{"reason": string(refusal.Reason)})
		}
		j.close()
		return nil, exit(ExitUsage, err)
	}
	h := &Helper{
		cfg: cfg, opts: opts, client: client, journal: j, forwardTimeout: defaultForward,
		slots: make(chan struct{}, maxRequests), longs: make(chan struct{}, maxLong), stop: make(chan struct{}),
	}
	h.session = &session{client: client, clk: opts.Clock, j: j}
	return h, nil
}

// readCA reads a CA file, which holds no secret; it may be a link.
func readCA(path string) ([]byte, error) {
	if path == "" {
		return nil, nil
	}
	f, err := os.OpenFile(path, os.O_RDONLY|0x4, 0) // O_NONBLOCK on both platforms
	if err != nil {
		return nil, exit(ExitUsage, fmt.Errorf("a CA file cannot be read: %w", pathError(err)))
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		return nil, exit(ExitUsage, errors.New("a CA file is not a regular file"))
	}
	data, err := io.ReadAll(io.LimitReader(f, maxCA+1))
	if err != nil || len(data) > maxCA {
		return nil, exit(ExitUsage, errors.New("a CA file cannot be read, or is over 1 MiB"))
	}
	return data, nil
}

// Close writes the last summary, overwrites the key and closes the journal. It
// is safe to call twice.
func (h *Helper) Close() {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return
	}
	h.closed = true
	h.mu.Unlock()
	h.journal.flush()
	h.client.Close()
	h.journal.close()
}

// begin writes the start record and starts the summaries.
func (h *Helper) begin(mode, listening string) error {
	h.mu.Lock()
	h.started = true
	h.mu.Unlock()
	err := h.journal.write("helper.start", map[string]any{
		"mode": mode, "agent": h.cfg.Agent, "key_id": h.client.KeyID(), "scopes": append([]string{}, h.cfg.Scopes...),
		"all_scopes": h.cfg.AllScopes, "ttl_s": h.cfg.TTLSeconds, "plane": h.cfg.Plane, "listen": listening,
	})
	go func() {
		tick := time.NewTicker(h.opts.SummaryEvery)
		defer tick.Stop()
		for {
			select {
			case <-tick.C:
				h.journal.flush()
			case <-h.stop:
				return
			}
		}
	}()
	return err
}

// end stops the summaries, writes the last one and says why the helper stopped.
func (h *Helper) end(reason string) {
	close(h.stop)
	h.journal.flush()
	h.journal.write("helper.stop", map[string]any{"reason": reason})
}

// Flush writes the summary of the requests so far.
func (h *Helper) Flush() { h.journal.flush() }

// Listen reads the pairing secret and opens the port, and nothing else.
func (h *Helper) Listen() (net.Listener, error) {
	if h.cfg.ClientSecretFile == "" {
		return nil, exit(ExitUsage, errors.New("serve needs client_secret_file"))
	}
	secret, err := readSecret(h.cfg.ClientSecretFile)
	if err != nil {
		return nil, err
	}
	h.pairing, h.paired = newPairing(secret), true
	if err := checkListen(h.cfg.Listen); err != nil {
		return nil, err
	}
	ln, err := listen("tcp4", h.cfg.Listen)
	if err != nil {
		return nil, exit(ExitFailed, fmt.Errorf("the port cannot be opened: %w", pathError(err)))
	}
	if tcp, ok := ln.Addr().(*net.TCPAddr); !ok || !tcp.IP.IsLoopback() {
		ln.Close()
		return nil, exit(ExitFailed, errors.New("the port is not on a loopback address"))
	}
	return ln, nil
}

// Serve serves /mcp on the listener until ctx ends.
func (h *Helper) Serve(ctx context.Context, ln net.Listener) error {
	if !h.paired {
		ln.Close()
		return errors.New("login: Serve follows Listen")
	}
	h.addr = ln.Addr().String()
	if err := h.begin("serve", h.addr); err != nil {
		ln.Close()
		return exit(ExitFailed, fmt.Errorf("the journal cannot be written: %w", pathError(err)))
	}
	ln = &limited{Listener: ln, slots: make(chan struct{}, maxConns), done: make(chan struct{})}
	srv := &http.Server{
		Handler: h, ReadHeaderTimeout: h.opts.HeaderTimeout, IdleTimeout: time.Minute, MaxHeaderBytes: 16 << 10,
		ErrorLog: log.New(io.Discard, "", 0),
	}
	failed := make(chan error, 1)
	go func() { failed <- srv.Serve(ln) }()
	select {
	case <-ctx.Done():
		shut, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if srv.Shutdown(shut) != nil {
			srv.Close()
		}
		h.end("signal")
		return nil
	case err := <-failed:
		h.end("error")
		return exit(ExitFailed, fmt.Errorf("the listener failed: %w", pathError(err)))
	}
}

// limited holds back accepting while maxConns connections are open, so that a
// local process that opens many cannot use up the descriptors the helper needs
// for its key, journal and logins. The others wait in the kernel's queue.
type limited struct {
	net.Listener
	slots chan struct{}
	done  chan struct{}
	once  sync.Once
}

func (l *limited) Accept() (net.Conn, error) {
	select {
	case l.slots <- struct{}{}:
	case <-l.done:
		return nil, net.ErrClosed
	}
	c, err := l.Listener.Accept()
	if err != nil {
		<-l.slots
		return nil, err
	}
	return &slotConn{Conn: c, release: sync.OnceFunc(func() { <-l.slots })}, nil
}

func (l *limited) Close() error {
	l.once.Do(func() { close(l.done) })
	return l.Listener.Close()
}

type slotConn struct {
	net.Conn
	release func()
}

func (c *slotConn) Close() error {
	c.release()
	return c.Conn.Close()
}

// refusal is a request the helper does not forward.
type refusal struct {
	status int
	code   model.Code
	reason string
	text   string
}

func (h *Helper) refuse(w http.ResponseWriter, r refusal) {
	h.journal.refuse(r.reason)
	e := &model.Error{Code: r.code, Message: r.text}
	if r.code == model.CodeBusy {
		e.RetryAfterS = 1
		w.Header().Set("Retry-After", "1")
	}
	h.answer(w, r.status, e)
}

func (h *Helper) answer(w http.ResponseWriter, status int, e *model.Error) {
	if e.RetryAfterS > 0 {
		w.Header().Set("Retry-After", fmt.Sprint(e.RetryAfterS))
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if status == http.StatusMethodNotAllowed {
		w.Header().Set("Allow", http.MethodPost)
	}
	w.WriteHeader(status)
	w.Write(rpcFailure(nil, e))
}

// ServeHTTP checks a request in the order of the page, before it does anything
// else: no login and no call is made for a request that fails a check.
func (h *Helper) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if bad := h.admitted(r); bad != nil {
		h.refuse(w, *bad)
		return
	}
	release, ok := h.take(h.slots)
	if !ok {
		h.refuse(w, refusal{http.StatusServiceUnavailable, model.CodeBusy, "busy", "too many requests at once"})
		return
	}
	defer release()
	body, bad := h.readBody(w, r)
	if bad != nil {
		h.refuse(w, *bad)
		return
	}
	msg := readMessage(body)
	if msg.long {
		release, ok := h.take(h.longs)
		if !ok {
			h.refuse(w, refusal{http.StatusServiceUnavailable, model.CodeBusy, "busy", "too many long waits at once"})
			return
		}
		defer release()
	}
	resp, err := h.forward(r.Context(), body, r.Header, msg.wait)
	if err != nil {
		h.answer(w, err.Code.Status(), err)
		return
	}
	for name, values := range resp.Header {
		w.Header()[name] = values
	}
	w.WriteHeader(resp.Status)
	w.Write(resp.Body)
}

// admitted runs the checks that need only the head of the request.
func (h *Helper) admitted(r *http.Request) *refusal {
	if bad := h.secretIs(r.Header.Values("Authorization")); bad != nil {
		return bad
	}
	if _, present := r.Header["Origin"]; present {
		return &refusal{http.StatusForbidden, model.CodeDenied, "origin", "requests from a browser are not served"}
	}
	if r.Host != h.addr {
		return &refusal{http.StatusBadRequest, model.CodeBadRequest, "host", "the Host header is not the address of this helper"}
	}
	if r.RequestURI != "/mcp" {
		return &refusal{http.StatusNotFound, model.CodeNotFound, "path", "only /mcp is served"}
	}
	if r.Method != http.MethodPost {
		return &refusal{http.StatusMethodNotAllowed, model.CodeBadRequest, "method", "only POST is served"}
	}
	for _, name := range []string{"Mcp-Method", "Mcp-Protocol-Version", "Mcp-Name", "Content-Type"} {
		if len(r.Header.Values(name)) > 1 {
			return &refusal{http.StatusBadRequest, model.CodeBadRequest, "header", "a header that is sent once is sent twice"}
		}
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || r.Header.Get("Content-Encoding") != "" {
		return &refusal{http.StatusBadRequest, model.CodeBadRequest, "not_json", "the body is application/json, not encoded"}
	}
	return nil
}

func (h *Helper) secretIs(values []string) *refusal {
	bad := func(reason string) *refusal {
		return &refusal{http.StatusUnauthorized, model.CodeUnauthenticated, reason, "the pairing secret is missing or wrong"}
	}
	switch len(values) {
	case 0:
		return bad("no_secret")
	case 1:
	default:
		return bad("own_authorization")
	}
	scheme, secret, found := strings.Cut(values[0], " ")
	if !found || !strings.EqualFold(scheme, "Bearer") || !h.pairing.accepts(secret) {
		return bad("wrong_secret")
	}
	return nil
}

// take takes a place without waiting.
func (h *Helper) take(places chan struct{}) (release func(), ok bool) {
	select {
	case places <- struct{}{}:
		var once sync.Once
		return func() { once.Do(func() { <-places }) }, true
	default:
		return nil, false
	}
}

// readBody reads the body within the size and the time.
func (h *Helper) readBody(w http.ResponseWriter, r *http.Request) ([]byte, *refusal) {
	tooLarge := &refusal{http.StatusRequestEntityTooLarge, model.CodeTooLarge, "too_large",
		fmt.Sprintf("the body is over %d bytes, or did not arrive in time", MaxBody)}
	if r.ContentLength == 0 {
		return nil, nil
	}
	control := http.NewResponseController(w)
	// With no deadline, as in a test that has no real connection, the read is not timed.
	_ = control.SetReadDeadline(wall.Now().Add(h.opts.BodyTimeout))
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxBody))
	if err != nil {
		return nil, tooLarge
	}
	_ = control.SetReadDeadline(time.Time{})
	return body, nil
}

// forward sends the body to Whimsey with the current token, and once more with a
// new one if Whimsey did not accept the first. Nothing else is sent twice.
func (h *Helper) forward(ctx context.Context, body []byte, header http.Header, wait int) (agentlogin.Response, *model.Error) {
	tok, err := h.session.token(ctx)
	if err != nil {
		return agentlogin.Response{}, h.loginError(err)
	}
	req := agentlogin.Request{Body: body, Header: header, Timeout: h.forwardTimeout + time.Duration(wait)*time.Second}
	resp, err := h.client.Forward(ctx, tok, req)
	retried := false
	if err == nil && resp.Status == http.StatusUnauthorized {
		var again agentlogin.Token
		var retry bool
		if again, retry, err = h.session.after401(ctx, tok); err != nil {
			return agentlogin.Response{}, h.loginError(err)
		} else if retry {
			retried = true
			resp, err = h.client.Forward(ctx, again, req)
		}
	}
	if err != nil {
		var e *model.Error
		if !errors.As(err, &e) {
			e = &model.Error{Code: model.CodeInternal, Message: "a fault in the helper"}
		}
		h.journal.refuse("upstream_error")
		return agentlogin.Response{}, e
	}
	h.journal.forwarded(len(body), len(resp.Body), retried)
	return resp, nil
}

// loginError is a token that could not be had, as an error of the API.
func (h *Helper) loginError(err error) *model.Error {
	var e *model.Error
	switch {
	case errors.As(err, &e):
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		e = &model.Error{Code: model.CodeControlPlaneUnavailable, Message: "the login did not finish"}
	default:
		e = &model.Error{Code: model.CodeControlPlaneUnavailable, Message: "AgentShield cannot be reached"}
	}
	h.journal.refuse("login_unavailable")
	return e
}
