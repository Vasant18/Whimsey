//go:build unix

package agentlogin

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/Vasant18/whimsey/internal/model"
)

// MaxAnswer is the most of an answer from Whimsey that is read. Whimsey makes
// none so large.
const MaxAnswer = 2 << 20

const defaultForward = 30 * time.Second

// Headers of a request that go to Whimsey, and of its answer that come back.
// Every other header stops at the helper.
var (
	sentHeaders = []string{"Content-Type", "Accept", "Mcp-Protocol-Version", "Mcp-Method", "Mcp-Name"}
	backHeaders = []string{"Content-Type", "Cache-Control"}
)

// Request is one POST to /mcp: the body as it came and the headers that may go
// with it. Only the listed headers are read from Header.
type Request struct {
	Body   []byte
	Header http.Header
	// Timeout bounds the whole exchange; 0 is 30 seconds.
	Timeout time.Duration
}

// Response is the answer of Whimsey: its status and body, and Content-Type,
// Cache-Control and Retry-After when they are plain.
type Response struct {
	Status int
	Header http.Header
	Body   []byte
}

// readBody notes that the connection started to take the body, which is the
// moment a call may have reached Whimsey.
type readBody struct {
	r    io.Reader
	read atomic.Bool
}

func (b *readBody) Read(p []byte) (int, error) {
	b.read.Store(true)
	return b.r.Read(p)
}

func upstream(what string) error {
	return &model.Error{Code: model.CodeUpstreamError, Message: what}
}

// Forward sends the request to the Whimsey of the configuration with the token
// as its bearer, and nowhere else. A redirect is an error. A request is never
// sent twice: if the connection ends after the body went out, the error says the
// call may have run.
func (c *Client) Forward(ctx context.Context, tok Token, r Request) (Response, error) {
	bearer := tok.claims.Bearer()
	if bearer == "" {
		return Response{}, &model.Error{Code: model.CodeInternal, Message: "a request without a token is not sent"}
	}
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = defaultForward
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	body := &readBody{r: bytes.NewReader(r.Body)}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseW+"/mcp", io.NopCloser(body))
	if err != nil {
		return Response{}, upstream("the request to Whimsey cannot be made")
	}
	req.ContentLength = int64(len(r.Body))
	for _, name := range sentHeaders {
		for _, v := range r.Header.Values(name) {
			req.Header.Add(name, v)
		}
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("User-Agent", "")
	maybeRan := func(what string) error {
		if body.read.Load() {
			return &model.Error{Code: model.CodeOutcomeUnknown, Message: what + "; the call may have run, so it is not sent again"}
		}
		return upstream("Whimsey cannot be reached")
	}
	resp, err := c.whimsey.Do(req)
	if err != nil {
		return Response{}, maybeRan("the connection to Whimsey ended after the request was sent")
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode < 200 || resp.StatusCode >= 300 && resp.StatusCode < 400:
		return Response{}, upstream("Whimsey answered with a status that is not served")
	case resp.Header.Get("Content-Encoding") != "":
		return Response{}, upstream("Whimsey's answer is encoded")
	}
	out, err := io.ReadAll(io.LimitReader(resp.Body, MaxAnswer+1))
	switch {
	case err != nil:
		return Response{}, maybeRan("Whimsey's answer was cut short")
	case len(out) > MaxAnswer:
		return Response{}, upstream("Whimsey's answer is over " + strconv.Itoa(MaxAnswer) + " bytes")
	}
	return Response{Status: resp.StatusCode, Header: plain(resp.Header), Body: out}, nil
}

// plain keeps the three headers that may go back, and only in a plain form.
func plain(h http.Header) http.Header {
	out := http.Header{}
	for _, name := range backHeaders {
		if v := h.Get(name); v != "" && len(v) <= 256 && visible(v) {
			out.Set(name, v)
		}
	}
	if v := h.Get("Retry-After"); len(v) >= 1 && len(v) <= 5 {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 && n <= 86400 && strconv.Itoa(n) == v {
			out.Set("Retry-After", v)
		}
	}
	return out
}

func visible(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}
