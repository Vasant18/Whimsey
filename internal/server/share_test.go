//go:build unix

package server_test

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Vasant18/whimsey/internal/server"
	"github.com/Vasant18/whimsey/internal/testkit"
)

// stall sends a request whose body never ends.
func stall(t *testing.T, address, token string) net.Conn {
	t.Helper()
	return stallAt(t, address, "/v1/call", token)
}

func conns(c ...net.Conn) []net.Conn { return c }

func stallAt(t *testing.T, address, path, token string) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	fmt.Fprintf(conn, "POST %s HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer %s\r\nContent-Type: application/json\r\nContent-Length: 500\r\n\r\n{\"conn", path, token)
	return conn
}

// statuses waits up to wait for an answer on each, all at once; 0 is none.
func statuses(conns []net.Conn, wait time.Duration) []int {
	out := make([]int, len(conns))
	var wg sync.WaitGroup
	for i, conn := range conns {
		wg.Go(func() {
			conn.SetReadDeadline(time.Now().Add(wait))
			response, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				return
			}
			response.Body.Close()
			out[i] = response.StatusCode
		})
	}
	wg.Wait()
	return out
}

func TestOneAgentCannotTakeEveryPlace(t *testing.T) {
	a := setup(t)
	// Long enough that no stalled body is given up while the test looks.
	s, err := server.New(server.Options{Broker: a.w.Broker, Verifier: a.w.Verifier, BodyTimeout: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	listening := httptest.NewServer(s)
	t.Cleanup(listening.Close)
	address := listening.Listener.Addr().String()

	token := a.w.Issuer.Token(t, "greedy-agent")
	var mine []net.Conn
	for range 80 {
		mine = append(mine, stall(t, address, token))
	}
	waiting := 0
	for _, status := range statuses(mine, 3*time.Second) {
		switch status {
		case 0:
			waiting++
		case 503:
		default:
			t.Fatalf("status %d", status)
		}
	}
	if waiting != 8 {
		t.Errorf("one agent holds %d places", waiting)
	}
	// Nor do stalled bodies of many agents use up the places everyone shares.
	var theirs []net.Conn
	for i := range 9 {
		other := a.w.Issuer.Token(t, fmt.Sprintf("greedy-%d", i))
		for range 8 {
			theirs = append(theirs, stall(t, address, other))
		}
	}
	for _, status := range statuses(theirs, time.Second) {
		if status != 0 {
			t.Fatalf("status %d", status)
		}
	}
	// Another agent is served while they stall.
	request, err := http.NewRequest("POST", listening.URL+"/v1/call", strings.NewReader(testkit.Comment("acme/support", "served")))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer "+a.w.Issuer.Token(t, testkit.Agent))
	request.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 20 * time.Second}
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != 200 || a.w.Writes() != 1 {
		t.Fatalf("status %d, %d writes", response.StatusCode, a.w.Writes())
	}
}

func TestABodyThatDoesNotArriveIsGivenUp(t *testing.T) {
	a := setup(t)
	s, err := server.New(server.Options{Broker: a.w.Broker, Verifier: a.w.Verifier, BodyTimeout: 200 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	listening := httptest.NewServer(s)
	t.Cleanup(listening.Close)
	token := a.w.Issuer.Token(t, testkit.Agent)
	var stalled []net.Conn
	for range 8 {
		stalled = append(stalled, stall(t, listening.Listener.Addr().String(), token))
	}
	for _, status := range statuses(stalled, 10*time.Second) {
		if status != 400 {
			t.Error("not given up: ", status)
		}
	}
	// The deadline is the body's alone: a long poll is not cut by it.
	held := a.do(testkit.Agent, "POST", "/v1/call", testkit.Comment("acme/docs", "Waits."))
	request, err := http.NewRequest("POST", listening.URL+"/v1/calls/"+held.text("call_id")+"/resume", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	a.w.Plane.Approve(held.text("approval"))
	a.w.GitHub.Override(func(http.ResponseWriter, *http.Request) bool {
		time.Sleep(400 * time.Millisecond)
		return false
	})
	request.Header.Set("Authorization", "Bearer "+token)
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		body, _ := io.ReadAll(response.Body)
		t.Fatalf("a slow call with a body was cut: %d %s", response.StatusCode, body)
	}
}
