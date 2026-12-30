//go:build unix

package login

import (
	"net/http"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/testkit/loginworld"
)

func down(w *world) {
	w.shield.Fail = func(*http.Request) (int, string) { return 503, "" }
}

func up(w *world) { w.shield.Fail = nil }

func bearers(w *world) []string {
	var out []string
	for _, r := range w.whimsey.Requests() {
		out = append(out, r.Bearer)
	}
	return out
}

func TestRenewalComesBeforeExpiry(t *testing.T) {
	w := newWorld(t)
	w.serve()
	if got := w.post(rpcList); got.status != 200 {
		t.Fatalf("%d %s", got.status, got.body)
	}
	first := bearers(w)[0]
	// A token of 300 seconds is renewed at 200.
	w.clk.Advance(199 * time.Second)
	if got := w.post(rpcList); got.status != 200 || w.logins() != 1 || bearers(w)[1] != first {
		t.Errorf("at 199 seconds: %d, %d logins", got.status, w.logins())
	}
	w.clk.Advance(time.Second)
	if got := w.post(rpcList); got.status != 200 || w.logins() != 2 || bearers(w)[2] == first {
		t.Errorf("at 200 seconds: %d, %d logins", got.status, w.logins())
	}
	second := bearers(w)[2]

	// A renewal that fails leaves the token in use while it has 30 seconds or more.
	down(w)
	w.clk.Advance(200 * time.Second) // the second token is of 200 to 500; it is due at 400
	for _, c := range []struct {
		name  string
		after time.Duration
		ok    bool
	}{{"100 seconds left", 0, true}, {"31 seconds left", 69 * time.Second, true}, {"30 seconds left", time.Second, true}, {"29 seconds left", time.Second, false}} {
		w.clk.Advance(c.after)
		before := len(w.whimsey.Requests())
		got := w.post(rpcList)
		if c.ok {
			if got.status != 200 || len(w.whimsey.Requests()) != before+1 || bearers(w)[before] != second {
				t.Errorf("%s: %d %.80s", c.name, got.status, got.body)
			}
		} else if got.status != 503 || got.errorCode() != model.CodeControlPlaneUnavailable || len(w.whimsey.Requests()) != before {
			t.Errorf("%s: %d %.80s, %d new requests", c.name, got.status, got.body, len(w.whimsey.Requests())-before)
		}
	}

	// Back, a login is made when the back-off is over, and the token it brings is used.
	up(w)
	w.clk.Advance(10 * time.Second)
	before := len(w.whimsey.Requests())
	if got := w.post(rpcList); got.status != 200 || bearers(w)[before] == second || w.logins() != 3 {
		t.Errorf("after the outage: %d, %d logins", got.status, w.logins())
	}
}

func TestOneLoginAtATimeAndBackOff(t *testing.T) {
	t.Run("callers that wait share one login", func(t *testing.T) {
		w := newWorld(t)
		gate := make(chan struct{})
		w.shield.Fail = func(r *http.Request) (int, string) {
			if r.URL.Path == "/v1/agent/keys" {
				<-gate
			}
			return 0, ""
		}
		w.serve()
		var wg sync.WaitGroup
		results := make(chan reply, 6)
		for range 6 {
			wg.Add(1)
			go func() { defer wg.Done(); results <- w.post(rpcList) }()
		}
		waitFor(t, "the login to start", func() bool { return w.shield.KeyReads() >= 1 })
		time.Sleep(150 * time.Millisecond)
		if n := w.shield.KeyReads(); n != 1 {
			t.Errorf("%d key reads while one login runs", n)
		}
		close(gate)
		wg.Wait()
		close(results)
		for r := range results {
			if r.status != 200 {
				t.Errorf("%d %s", r.status, r.body)
			}
		}
		if w.logins() != 1 || w.shield.KeyReads() != 1 {
			t.Errorf("%d logins, %d key reads", w.logins(), w.shield.KeyReads())
		}
		got := bearers(w)
		for _, b := range got {
			if b != got[0] {
				t.Error("callers of one login got different tokens")
			}
		}
	})

	t.Run("a failed login backs off", func(t *testing.T) {
		w := newWorld(t)
		down(w)
		w.serve()
		wait := []int{1, 2, 4, 8, 16, 32, 60, 60, 60}
		for i, seconds := range wait {
			attempts := w.shield.KeyReads()
			got := w.post(rpcList)
			if got.status != 503 || got.errorCode() != model.CodeControlPlaneUnavailable || w.shield.KeyReads() != attempts+1 {
				t.Fatalf("try %d: %d %.80s, %d attempts", i+1, got.status, got.body, w.shield.KeyReads()-attempts)
			}
			// Meanwhile the answer is at once, and AgentShield is left alone.
			for _, passed := range []int{0, seconds - 1} {
				w.clk.Advance(time.Duration(passed) * time.Second)
				got := w.post(rpcList)
				if got.status != 503 || got.errorCode() != model.CodeControlPlaneUnavailable || w.shield.KeyReads() != attempts+1 {
					t.Fatalf("try %d, %d seconds on: %d %.80s, %d attempts", i+1, passed, got.status, got.body, w.shield.KeyReads()-attempts)
				}
				if left, _ := strconv.Atoi(got.header.Get("Retry-After")); left < 1 || left > seconds {
					t.Errorf("try %d: Retry-After %q", i+1, got.header.Get("Retry-After"))
				}
			}
			w.clk.Advance(time.Second)
		}
		if n := len(w.whimsey.Requests()); n != 0 {
			t.Errorf("%d requests reached Whimsey with no token", n)
		}
		w.h.Flush()
		var failed []float64
		for _, r := range w.journal() {
			if r.Kind == "login.failed" {
				if r.Body["reason"] != "unreachable" {
					t.Errorf("reason %v", r.Body["reason"])
				}
				failed = append(failed, r.Body["consecutive"].(float64))
			}
		}
		if len(failed) != len(wait) || failed[0] != 1 || failed[len(failed)-1] != float64(len(wait)) {
			t.Errorf("consecutive %v", failed)
		}

		// A login that works clears the count: the next failure waits a second again.
		up(w)
		if got := w.post(rpcList); got.status != 200 {
			t.Fatalf("after the outage: %d %.80s", got.status, got.body)
		}
		down(w)
		w.clk.Advance(200 * time.Second)
		attempts := w.shield.KeyReads()
		w.post(rpcList)
		w.clk.Advance(time.Second)
		w.post(rpcList)
		if w.shield.KeyReads() != attempts+2 {
			t.Errorf("after a success the wait is not a second again: %d attempts", w.shield.KeyReads()-attempts)
		}
	})

	t.Run("a refusal is told to the caller that met it", func(t *testing.T) {
		w := newWorld(t)
		w.shield.RemoveKey(loginworld.Agent, w.key.Public)
		w.serve()
		got := w.post(rpcList)
		if got.status != 502 || got.errorCode() != model.CodeControlPlaneRefused {
			t.Errorf("%d %.80s", got.status, got.body)
		}
		if got := w.post(rpcList); got.status != 503 || got.errorCode() != model.CodeControlPlaneUnavailable {
			t.Errorf("while it backs off: %d %.80s", got.status, got.body)
		}
		w.nothingHappenedAfter(0)
	})

	t.Run("a clock that is wrong is not tried again at once", func(t *testing.T) {
		w := newWorld(t)
		w.shield.Clock = clockAt(epoch.Add(10 * time.Minute))
		w.serve()
		got := w.post(rpcList)
		if got.status != 502 || got.errorCode() != model.CodeControlPlaneRefused {
			t.Errorf("%d %.80s", got.status, got.body)
		}
		attempts := w.shield.KeyReads()
		w.clk.Advance(59 * time.Second)
		w.post(rpcList)
		if w.shield.KeyReads() != attempts {
			t.Error("a login was tried again within a minute")
		}
		w.clk.Advance(time.Second)
		w.post(rpcList)
		if w.shield.KeyReads() != attempts+1 {
			t.Error("no login after a minute")
		}
		w.h.Flush()
		reasons := []any{}
		for _, r := range w.journal() {
			if r.Kind == "login.failed" {
				reasons = append(reasons, r.Body["reason"])
			}
		}
		if len(reasons) != 2 || reasons[0] != "clock" {
			t.Errorf("%v", reasons)
		}
	})

	t.Run("a token that is not what was asked is not used or kept", func(t *testing.T) {
		w := newWorld(t)
		w.shield.Mutate = func(c map[string]any) { c["sub"] = "other-agent" }
		w.serve()
		got := w.post(rpcList)
		if got.status != 502 || got.errorCode() != model.CodeControlPlaneRefused {
			t.Errorf("%d %.80s", got.status, got.body)
		}
		w.nothingHappenedAfter(0)
		w.shield.Mutate = nil
		if got := w.post(rpcList); got.status != 503 {
			t.Errorf("in the back-off: %d", got.status)
		}
		w.clk.Advance(time.Second)
		if got := w.post(rpcList); got.status != 200 {
			t.Errorf("a good token after it: %d %.80s", got.status, got.body)
		}
		w.h.Flush()
		var refused []any
		for _, r := range w.journal() {
			if r.Kind == "token.refused" {
				refused = append(refused, r.Body["reason"])
			}
		}
		if len(refused) != 1 || refused[0] != "other_agent" {
			t.Errorf("%v", refused)
		}
	})
}

func TestOnlyANoTokenAnswerIsRetried(t *testing.T) {
	t.Run("a 401 is retried once, with a new token", func(t *testing.T) {
		w := newWorld(t)
		w.serve()
		w.post(rpcList)
		w.whimsey.Reject = 1
		got := w.post(rpcList)
		if got.status != 200 {
			t.Fatalf("%d %.80s", got.status, got.body)
		}
		b := bearers(w)
		if len(b) != 3 || b[1] != b[0] || b[2] == b[1] || w.logins() != 2 {
			t.Errorf("%d requests, %d logins", len(b), w.logins())
		}
		w.h.Flush()
		var retried float64
		for _, r := range w.journal() {
			if r.Kind == "request.forwarded.summary" {
				retried += r.Body["retried_after_401"].(float64)
			}
		}
		if retried != 1 {
			t.Errorf("retried_after_401 %v", retried)
		}
	})

	t.Run("a second 401 goes back to the client", func(t *testing.T) {
		w := newWorld(t)
		w.serve()
		w.whimsey.Reject = 5
		got := w.post(rpcList)
		if got.status != 401 || got.errorCode() != model.CodeUnauthenticated || len(w.whimsey.Requests()) != 2 || w.logins() != 2 {
			t.Errorf("%d %.80s, %d requests, %d logins", got.status, got.body, len(w.whimsey.Requests()), w.logins())
		}
		// A Whimsey that always says 401 cannot make the helper log in without end.
		for range 5 {
			w.post(rpcList)
		}
		if w.logins() != 2 {
			t.Errorf("%d logins after more 401s within five seconds", w.logins())
		}
		w.clk.Advance(5 * time.Second)
		w.whimsey.Reject = 1
		if got := w.post(rpcList); got.status != 200 || w.logins() != 3 {
			t.Errorf("after five seconds: %d, %d logins", got.status, w.logins())
		}
	})

	t.Run("nothing else is sent twice", func(t *testing.T) {
		for _, status := range []int{200, 202, 400, 403, 404, 409, 429, 500, 502, 503} {
			w := newWorld(t)
			w.serve()
			w.whimsey.Reply = func(rw http.ResponseWriter, _ *loginworld.Received) bool {
				rw.WriteHeader(status)
				return true
			}
			w.post(rpcList)
			if got := len(w.whimsey.Requests()); got != 1 || w.logins() != 1 {
				t.Errorf("%d: %d requests, %d logins", status, got, w.logins())
			}
		}
		for name, reply := range map[string]func(http.ResponseWriter, *loginworld.Received) bool{
			"a dropped connection": func(rw http.ResponseWriter, _ *loginworld.Received) bool {
				c, _, _ := rw.(http.Hijacker).Hijack()
				c.Close()
				return true
			},
			"a timeout": func(rw http.ResponseWriter, _ *loginworld.Received) bool {
				time.Sleep(1500 * time.Millisecond)
				return true
			},
		} {
			w := newWorld(t)
			w.cfg.Listen = "127.0.0.1:0"
			h := w.helper()
			h.forwardTimeout = 400 * time.Millisecond
			ln, _ := h.Listen()
			w.addr = ln.Addr().String()
			ctx, cancel := contextWithCancel()
			go h.Serve(ctx, ln)
			w.whimsey.Reply = reply
			got := w.post(rpcList)
			cancel()
			if got.status != 502 || got.errorCode() != model.CodeOutcomeUnknown || len(w.whimsey.Requests()) != 1 || w.logins() != 1 {
				t.Errorf("%s: %d %.100s, %d requests, %d logins", name, got.status, got.body, len(w.whimsey.Requests()), w.logins())
			}
		}
	})

	t.Run("callers with the same refused token share one new login", func(t *testing.T) {
		w := newWorld(t)
		w.serve()
		w.post(rpcList)
		revoked := bearers(w)[0]
		w.whimsey.Reply = func(rw http.ResponseWriter, r *loginworld.Received) bool {
			if r.Bearer == revoked {
				time.Sleep(100 * time.Millisecond)
				unauthorized(rw)
				return true
			}
			return false
		}
		var wg sync.WaitGroup
		results := make(chan reply, 6)
		for range 6 {
			wg.Add(1)
			go func() { defer wg.Done(); results <- w.post(rpcList) }()
		}
		wg.Wait()
		close(results)
		for r := range results {
			if r.status != 200 {
				t.Errorf("%d %.80s", r.status, r.body)
			}
		}
		if w.logins() != 2 {
			t.Errorf("%d logins for one revoked token", w.logins())
		}
	})
}

func unauthorized(rw http.ResponseWriter) {
	rw.Header().Set("Content-Type", "application/json")
	rw.WriteHeader(http.StatusUnauthorized)
	rw.Write([]byte(`{"jsonrpc":"2.0","id":null,"error":{"code":1000,"message":"no","data":{"error":{"code":"unauthenticated","message":"no","id":"err_0"}}}}`))
}
