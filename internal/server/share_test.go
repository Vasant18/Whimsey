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
	"testing"
	"time"

	"github.com/Vasant18/whimsey/internal/server"
	"github.com/Vasant18/whimsey/internal/testkit"
)

// stall sends a request whose body never ends, and reports the status if one
// comes back at once.
func stall(t *testing.T, address, token string) (net.Conn, int) {
	t.Helper()
	conn, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	fmt.Fprintf(conn, "POST /v1/call HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer %s\r\nContent-Type: application/json\r\nContent-Length: 500\r\n\r\n{\"conn", token)
	conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	response, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		return conn, 0
	}
	response.Body.Close()
	return conn, response.StatusCode
}

func TestOneAgentCannotTakeEveryPlace(t *testing.T) {
	a := setup(t)
	listening := httptest.NewServer(a.s)
	t.Cleanup(listening.Close)
	address := listening.Listener.Addr().String()

	token := a.w.Issuer.Token(t, "greedy-agent")
	waiting := 0
	for range 80 {
		if _, status := stall(t, address, token); status == 0 {
			waiting++
		} else if status != 503 {
			t.Fatalf("status %d", status)
		}
	}
	if waiting > 8 {
		t.Errorf("one agent holds %d places", waiting)
	}
	// Nor do stalled bodies of many agents use up the places everyone shares.
	for i := range 9 {
		other := a.w.Issuer.Token(t, fmt.Sprintf("greedy-%d", i))
		for range 8 {
			if _, status := stall(t, address, other); status != 0 {
				t.Fatalf("status %d", status)
			}
		}
	}
	// Another agent is served while they stall.
	request, err := http.NewRequest("POST", listening.URL+"/v1/call", strings.NewReader(testkit.Comment("acme/support", "served")))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer "+a.w.Issuer.Token(t, testkit.Agent))
	request.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 5 * time.Second}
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
		conn, status := stall(t, listening.Listener.Addr().String(), token)
		if status != 0 {
			t.Fatal(status)
		}
		stalled = append(stalled, conn)
	}
	for _, conn := range stalled {
		conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		response, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatal("still waited for: ", err)
		}
		response.Body.Close()
		if response.StatusCode != 400 {
			t.Error(response.StatusCode)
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
