//go:build unix

package login

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/testkit/loginworld"
)

func TestOpenConnectionsAreLimitedAndIdleOnesAreClosed(t *testing.T) {
	w := newWorld(t)
	w.serve()
	var idle []net.Conn
	for range maxConns {
		c, err := net.Dial("tcp", w.addr)
		if err != nil {
			t.Fatal(err)
		}
		idle = append(idle, c)
	}
	defer func() {
		for _, c := range idle {
			c.Close()
		}
	}()
	extra, err := net.Dial("tcp", w.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer extra.Close()
	request := "POST /mcp HTTP/1.1\r\nHost: " + w.addr + "\r\nAuthorization: Bearer " + w.secret +
		"\r\nContent-Type: application/json\r\nContent-Length: " + fmt.Sprint(len(rpcList)) + "\r\nConnection: close\r\n\r\n" + rpcList
	if _, err := io.WriteString(extra, request); err != nil {
		t.Fatal(err)
	}
	extra.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if n, _ := extra.Read(make([]byte, 1)); n != 0 {
		t.Error("a connection past the limit was served while the others were open")
	}
	// The idle ones send no request line within the header timeout and are closed.
	extra.SetReadDeadline(time.Now().Add(10 * time.Second))
	resp, err := http.ReadResponse(bufioReader(extra), nil)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("after the idle connections were closed: %v %v", resp, err)
	}
	resp.Body.Close()
	for i, c := range idle {
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := c.Read(make([]byte, 1)); err == nil || strings.Contains(err.Error(), "timeout") {
			t.Fatalf("idle connection %d was not closed: %v", i, err)
		}
	}
	if got := w.post(rpcList); got.status != 200 {
		t.Errorf("a caller after the flood: %d", got.status)
	}
}

func TestAnOverlongAnswerIsRefusedAndCounted(t *testing.T) {
	w := newWorld(t)
	w.serve()
	w.whimsey.Reply = func(rw http.ResponseWriter, _ *loginworld.Received) bool {
		rw.Header().Set("Content-Type", "application/json")
		rw.Write([]byte(strings.Repeat("a", 2<<20+1)))
		return true
	}
	if got := w.post(rpcList); got.status != 502 || got.errorCode() != model.CodeUpstreamError {
		t.Errorf("%d %.80s", got.status, got.body)
	}
	w.h.Flush()
	var counted float64
	for _, r := range w.journal() {
		if r.Kind == "request.refused.summary" && r.Body["reason"] == "upstream_error" {
			counted += r.Body["count"].(float64)
		}
	}
	if counted != 1 {
		t.Errorf("the refusal was counted %v times", counted)
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

func TestAClientThatDoesNotReadIsNotFedMoreLines(t *testing.T) {
	w := newWorld(t)
	w.cfg.ClientSecretFile = ""
	h := w.helper()
	inR, inW := io.Pipe()
	gate := make(chan struct{})
	out := writerFunc(func(p []byte) (int, error) { <-gate; return len(p), nil })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- h.Stdio(ctx, inR, out) }()
	const lines = 500
	var sent atomic.Int32
	go func() {
		for i := 1; i <= lines; i++ {
			if _, err := fmt.Fprintf(inW, `{"jsonrpc":"2.0","id":%d,"method":"tools/list"}`+"\n", i); err != nil {
				return
			}
			sent.Add(1)
		}
		inW.Close()
	}()
	time.Sleep(500 * time.Millisecond)
	if n := sent.Load(); n > 2*maxRequests+8 {
		t.Errorf("%d lines were taken while no answer was read", n)
	}
	close(gate)
	select {
	case err := <-done:
		if err != nil || sent.Load() != lines {
			t.Errorf("%v, %d lines sent", err, sent.Load())
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the helper did not finish")
	}
}

func TestServeFollowsListen(t *testing.T) {
	w := newWorld(t)
	h := w.helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := h.Serve(ctx, ln); err == nil {
		t.Error("a listener that Listen did not open, and no pairing secret, was served")
	}
}

func TestTheLifeOfATokenIsHeldToTheLimitsByValidate(t *testing.T) {
	w := newWorld(t)
	for ttl, ok := range map[int]bool{59: false, 60: true, 300: true, 900: true, 901: false, -1: false} {
		c := w.cfg
		c.TTLSeconds = ttl
		if err := c.Validate(); (err == nil) != ok {
			t.Errorf("ttl_s %d: %v", ttl, err)
		}
	}
}
