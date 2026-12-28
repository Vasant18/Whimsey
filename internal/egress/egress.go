// Package egress is the only code that dials a provider. It builds the request,
// puts the credential on it, and sends it only to an origin sealed with that
// credential.
package egress

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/Vasant18/whimsey/internal/model"
)

const (
	defaultTimeout       = 30 * time.Second
	connectTimeout       = 10 * time.Second
	defaultMaxResponse   = 8 << 20
	defaultPerConnection = 8
	maxResponseHeader    = 64 << 10
	maxRequestBody       = 4 << 20
	maxURL               = 16 << 10
	maxRetryAfter        = 24 * 60 * 60
	// No shorter credential is sent, so taking one out of an answer never
	// makes the answer longer.
	minCredential = len(redacted)
)

// Why a call failed. Their texts, and every text added to them, are written
// here: nothing a provider or a resolver said is kept.
var (
	ErrRefused    = errors.New("the request is refused")
	ErrOrigin     = errors.New("the credential is not sealed to this origin")
	ErrAddress    = errors.New("the address is not one the credential may be sent to")
	ErrCredential = errors.New("the credential cannot be used this way")
	ErrBusy       = errors.New("too many calls on this connection")
	ErrConnect    = errors.New("the provider could not be reached")
	ErrTransport  = errors.New("the exchange with the provider failed")
	ErrRedirect   = errors.New("the provider answered with a redirect, which is not followed")
	ErrTooLarge   = errors.New("the answer is over the size limit")
	ErrEncoding   = errors.New("the answer is compressed, which is not read")
)

// Error is a failed call.
type Error struct {
	Code   model.Code
	Sent   bool // the provider may have received the request
	Status int  // set if the head of an answer arrived

	kind   error
	detail string
}

func (e *Error) Error() string {
	msg := "egress: " + e.kind.Error()
	if e.detail != "" {
		msg += ": " + e.detail
	}
	return msg
}

func (e *Error) Unwrap() error { return e.kind }

func fail(kind error, detail string) *Error {
	code := model.CodeUpstreamError
	switch kind {
	case ErrRefused:
		code = model.CodeBadRequest
	case ErrOrigin, ErrAddress, ErrCredential:
		code = model.CodeDenied
	case ErrBusy:
		code = model.CodeBusy
	}
	return &Error{Code: code, kind: kind, detail: detail}
}

// Options bound each call. A zero or negative value means the default.
type Options struct {
	Timeout       time.Duration // the whole call
	MaxResponse   int           // bytes of an answer's body
	PerConnection int           // calls at once on one connection
}

// Client sends calls. It keeps no connection, cookie or token between them, and
// uses no proxy.
type Client struct {
	connectTimeout time.Duration
	timeout        time.Duration
	maxResponse    int
	perConnection  int

	lookup func(ctx context.Context, host string) ([]netip.Addr, error)
	dial   func(ctx context.Context, network, address string) (net.Conn, error)

	mu   sync.Mutex
	busy map[string]int
}

// New makes a client.
func New(o Options) *Client {
	c := &Client{connectTimeout: connectTimeout, timeout: o.Timeout, maxResponse: o.MaxResponse, perConnection: o.PerConnection, busy: map[string]int{}}
	if c.timeout <= 0 {
		c.timeout = defaultTimeout
	}
	if c.maxResponse <= 0 {
		c.maxResponse = defaultMaxResponse
	}
	if c.perConnection <= 0 {
		c.perConnection = defaultPerConnection
	}
	c.lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
		return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	}
	c.dial = (&net.Dialer{}).DialContext
	return c
}

func (c *Client) enter(conn string) (leave func(), err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.busy[conn] >= c.perConnection {
		return nil, fail(ErrBusy, "")
	}
	c.busy[conn]++
	return func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.busy[conn]--; c.busy[conn] == 0 {
			delete(c.busy, conn)
		}
	}, nil
}
