//go:build unix

package login

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/testkit/loginworld"
)

func TestNoSecretNoLoginNoCall(t *testing.T) {
	w := newWorld(t)
	w.serve()
	flip := w.secret[:42] + string(map[bool]byte{true: 'B', false: 'A'}[w.secret[42] == 'A'])
	cases := map[string][]opt{
		"no header":              {without("Authorization")},
		"a wrong secret":         {header("Authorization", "Bearer "+flip)},
		"a prefix of the right":  {header("Authorization", "Bearer "+w.secret[:42])},
		"the right one and more": {header("Authorization", "Bearer "+w.secret+"a")},
		"nothing after Bearer":   {header("Authorization", "Bearer ")},
		"no space":               {header("Authorization", "Bearer"+w.secret)},
		"another scheme":         {header("Authorization", "Basic "+w.secret)},
		"the bare secret":        {header("Authorization", w.secret)},
		"a token of AgentShield": {header("Authorization", "Bearer v1.aaaa.bbbb")},
		"two headers":            {header("Authorization", "Bearer "+w.secret, "Bearer "+w.secret)},
		"the right one second":   {header("Authorization", "Bearer "+flip, "Bearer "+w.secret)},
		"in a cookie":            {without("Authorization"), header("Cookie", "secret="+w.secret)},
		"in another header":      {without("Authorization"), header("X-Api-Key", w.secret)},
		"as a proxy credential":  {without("Authorization"), header("Proxy-Authorization", "Bearer "+w.secret)},
		"in the query":           {without("Authorization"), func(r *http.Request) { r.URL.RawQuery = "access_token=" + w.secret }},
		"a request of a browser": {without("Authorization"), header("Origin", "https://page.example")},
		"a rebound host":         {without("Authorization"), host("rebound.example:1")},
		"no secret, no body":     {without("Authorization"), method("GET")},
		"no secret, no path":     {without("Authorization"), path("/other")},
	}
	for name, opts := range cases {
		got := w.post(rpcList, opts...)
		if got.status != 401 || got.errorCode() != model.CodeUnauthenticated {
			t.Errorf("%s: %d %s", name, got.status, got.body)
		}
	}
	w.nothingHappened("a request that does not hold the secret")

	// The right secret, in the forms a client may send it.
	for name, value := range map[string]string{"Bearer": "Bearer " + w.secret, "bearer": "bearer " + w.secret, "BEARER": "BEARER " + w.secret} {
		if got := w.post(rpcList, header("Authorization", value)); got.status != 200 {
			t.Errorf("%s: %d %s", name, got.status, got.body)
		}
	}
	if len(w.whimsey.Requests()) != 3 {
		t.Errorf("%d requests", len(w.whimsey.Requests()))
	}

	w.h.Flush()
	counts := map[string]int{}
	for _, r := range w.journal() {
		if r.Kind == "request.refused.summary" {
			counts[r.Body["reason"].(string)] += int(r.Body["count"].(float64))
		}
	}
	if counts["no_secret"] < 6 || counts["wrong_secret"] < 8 || counts["own_authorization"] != 2 {
		t.Errorf("counts %v", counts)
	}
}

func TestTheHelperRefusesBrowsers(t *testing.T) {
	w := newWorld(t)
	w.serve()
	_, port, _ := strings.Cut(w.addr, ":")
	for _, origin := range []string{"https://evil.example", "null", "", "http://" + w.addr, "http://localhost:" + port} {
		got := w.post(rpcList, header("Origin", origin))
		if got.status != 403 || got.errorCode() != model.CodeDenied {
			t.Errorf("origin %q: %d %s", origin, got.status, got.body)
		}
	}
	for _, h := range []string{"evil.example:" + port, "localhost:" + port, "127.0.0.1", "127.0.0.1:1", "[::1]:" + port, "127.0.0.1:" + port + ".evil.example",
		"0.0.0.0:" + port, "127.0.0.1:" + port + ",evil.example", "LOCALHOST:" + port} {
		got := w.post(rpcList, host(h))
		if got.status != 400 || got.errorCode() != model.CodeBadRequest {
			t.Errorf("host %q: %d %s", h, got.status, got.body)
		}
	}
	w.nothingHappened("a request of a browser")

	// A page cannot send the secret, so it is refused first, and never told what is served.
	preflight := w.post("", method("OPTIONS"), without("Authorization"), header("Origin", "https://evil.example"),
		header("Access-Control-Request-Method", "POST"), header("Access-Control-Request-Headers", "authorization"))
	if preflight.status != 401 {
		t.Errorf("preflight: %d", preflight.status)
	}
	for _, got := range []reply{preflight, w.post(rpcList, header("Origin", "https://evil.example"))} {
		for name := range got.header {
			if strings.HasPrefix(name, "Access-Control-") {
				t.Errorf("a refusal sent %s", name)
			}
		}
	}
	if got := w.post(rpcList, host(w.addr)); got.status != 200 {
		t.Errorf("the helper's own address: %d %s", got.status, got.body)
	}
	if got := w.raw("POST /mcp HTTP/1.0\r\nAuthorization: Bearer " + w.secret + "\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}"); got.status != 400 {
		t.Errorf("no Host: %d %s", got.status, got.body)
	}
	w.nothingHappenedAfter(1)
}

// nothingHappenedAfter is nothingHappened with the requests that were meant to get through.
func (w *world) nothingHappenedAfter(allowed int) {
	w.t.Helper()
	if n := len(w.whimsey.Requests()); n != allowed {
		w.t.Errorf("%d requests reached Whimsey, %d were meant to", n, allowed)
	}
}

func TestOnlyOneEndpointIsServed(t *testing.T) {
	w := newWorld(t)
	w.serve()
	request := func(method, uri string) string {
		return fmt.Sprintf("%s %s HTTP/1.1\r\nHost: {ADDR}\r\nAuthorization: Bearer %s\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
			method, uri, w.secret)
	}
	for _, uri := range []string{"/", "/mcp/", "/mcp?x=1", "//mcp", "/MCP", "/mcp/../mcp", "/mcp%2f", "/mcp%00", "/mcp%2e", "/v1/call", "http://{ADDR}/mcp",
		"/mcp#f", "/mcp;x", "/ mcp", "*", "/mcp/x", "/m"} {
		got := w.raw(request("POST", uri))
		if got.status != 404 && got.status != 400 || got.status == 404 && got.errorCode() != model.CodeNotFound {
			t.Errorf("POST %s: %d %s", uri, got.status, got.body)
		}
	}
	for _, m := range []string{"GET", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "TRACE", "PROPFIND", "post"} {
		got := w.raw(request(m, "/mcp"))
		if got.status != 405 && got.status != 400 && got.status != 501 {
			t.Errorf("%s /mcp: %d %s", m, got.status, got.body)
		}
		if got.status == 405 && got.header.Get("Allow") != "POST" {
			t.Errorf("%s: Allow %q", m, got.header.Get("Allow"))
		}
		if got := w.raw(request(m, "/elsewhere")); got.status == 200 {
			t.Errorf("%s /elsewhere: %d", m, got.status)
		}
	}
	for _, m := range []string{"GET", "PUT", "DELETE", "PATCH", "OPTIONS"} {
		if got := w.raw(request(m, "/mcp")); got.status != 405 || got.errorCode() != model.CodeBadRequest {
			t.Errorf("%s /mcp: %d %s", m, got.status, got.body)
		}
	}
	w.nothingHappened("another endpoint")
	if got := w.post(rpcList); got.status != 200 {
		t.Errorf("POST /mcp: %d", got.status)
	}
}

func TestOnlyListedHeadersAndTheBodyAsReceived(t *testing.T) {
	w := newWorld(t)
	w.serve()
	body := "  \r\n{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/list\"}\xff\x00  "
	got := w.post(body,
		header("Cookie", "a=b"), header("X-Forwarded-For", "203.0.113.9"), header("X-Forwarded-Host", "evil.example"),
		header("Mcp-Session-Id", "s1"), header("User-Agent", "hostile"), header("X-Anything", "1"), header("Proxy-Authorization", "Basic eA=="),
		header("Forwarded", "for=1.2.3.4"), header("Referer", "https://page.example"), header("Te", "trailers"), header("Mcp-Name", "x"))
	if got.status != 202 && got.status != 200 {
		t.Fatalf("%d %s", got.status, got.body)
	}
	seen := w.whimsey.Requests()
	if len(seen) != 1 {
		t.Fatalf("%d requests", len(seen))
	}
	if string(seen[0].Body) != body {
		t.Errorf("the body changed: %q", seen[0].Body)
	}
	allowed := []string{"Content-Type", "Accept", "Mcp-Protocol-Version", "Mcp-Method", "Mcp-Name", "Authorization", "Content-Length"}
	for name := range seen[0].Header {
		if !slices.Contains(allowed, name) {
			t.Errorf("the header %s reached Whimsey", name)
		}
	}
	if seen[0].Bearer == "" || seen[0].Bearer == w.secret || strings.Contains(seen[0].Header.Get("Authorization"), w.secret) {
		t.Error("the client's Authorization reached Whimsey")
	}
	if seen[0].Header.Get("Mcp-Method") != "tools/list" || seen[0].Header.Get("Mcp-Protocol-Version") != "2026-07-28" {
		t.Errorf("headers %v", seen[0].Header)
	}

	// A header that Whimsey requires once is refused when it comes twice, and no login is made.
	fresh := newWorld(t)
	fresh.serve()
	for _, name := range []string{"Mcp-Method", "Mcp-Protocol-Version", "Mcp-Name", "Content-Type"} {
		got := fresh.post(rpcList, header(name, "application/json", "application/json"))
		if got.status != 400 || got.errorCode() != model.CodeBadRequest {
			t.Errorf("%s twice: %d %s", name, got.status, got.body)
		}
	}
	fresh.nothingHappened("a header twice")
}

func TestAContentTypeOtherThanJSONIsRefused(t *testing.T) {
	w := newWorld(t)
	w.serve()
	for _, ct := range []string{"text/plain", "application/x-www-form-urlencoded", "multipart/form-data; boundary=x", "application/jsonx", "application/json-seq",
		"", "application", "json", "application/json;;", "text/json"} {
		got := w.post(rpcList, header("Content-Type", ct))
		if got.status != 400 || got.errorCode() != model.CodeBadRequest {
			t.Errorf("%q: %d %s", ct, got.status, got.body)
		}
	}
	if got := w.post(rpcList, without("Content-Type")); got.status != 400 {
		t.Errorf("no content type: %d", got.status)
	}
	if got := w.post(rpcList, header("Content-Encoding", "gzip")); got.status != 400 {
		t.Errorf("an encoded body: %d", got.status)
	}
	w.nothingHappened("a content type")
	for _, ct := range []string{"application/json", "Application/JSON", "application/json; charset=utf-8"} {
		if got := w.post(rpcList, header("Content-Type", ct)); got.status != 200 {
			t.Errorf("%q: %d %s", ct, got.status, got.body)
		}
	}
}

func TestAnAnswerIsBoundedAndPlain(t *testing.T) {
	w := newWorld(t)
	w.serve()
	sink := loginworld.NewSink(t)
	send := func() reply { return w.post(rpcList) }

	w.whimsey.Reply = func(rw http.ResponseWriter, _ *loginworld.Received) bool {
		h := rw.Header()
		h.Set("Content-Type", "application/json")
		h.Set("Cache-Control", "no-store")
		h.Set("Retry-After", "9")
		h.Set("Set-Cookie", "a=b")
		h.Set("Mcp-Session-Id", "s")
		h.Set("WWW-Authenticate", "Bearer")
		h.Set("Access-Control-Allow-Origin", "*")
		h.Set("X-Powered-By", "x")
		rw.WriteHeader(503)
		io.WriteString(rw, `{"a":1}`)
		return true
	}
	got := send()
	if got.status != 503 || string(got.body) != `{"a":1}` {
		t.Fatalf("%d %s", got.status, got.body)
	}
	for name := range got.header {
		if !slices.Contains([]string{"Content-Type", "Cache-Control", "Retry-After", "Content-Length", "Date"}, name) {
			t.Errorf("the header %s came back", name)
		}
	}
	if got.header.Get("Retry-After") != "9" || got.header.Get("Cache-Control") != "no-store" {
		t.Errorf("headers %v", got.header)
	}

	big := func(n int) {
		w.whimsey.Reply = func(rw http.ResponseWriter, _ *loginworld.Received) bool {
			rw.Header().Set("Content-Type", "application/json")
			rw.Write(bytes.Repeat([]byte("a"), n))
			return true
		}
	}
	big(2 << 20)
	if got := send(); got.status != 200 || len(got.body) != 2<<20 {
		t.Errorf("an answer of 2 MiB: %d %d bytes", got.status, len(got.body))
	}
	big(2<<20 + 1)
	if got := send(); got.status != 502 || got.errorCode() != model.CodeUpstreamError {
		t.Errorf("one byte over: %d %.80s", got.status, got.body)
	}
	w.whimsey.Reply = func(rw http.ResponseWriter, _ *loginworld.Received) bool {
		rw.Header().Set("Content-Type", "application/json")
		chunk := bytes.Repeat([]byte("a"), 64<<10)
		for range 1 << 12 {
			if _, err := rw.Write(chunk); err != nil {
				return true
			}
		}
		return true
	}
	start := time.Now()
	if got := send(); got.status != 502 || got.errorCode() != model.CodeUpstreamError || time.Since(start) > 15*time.Second {
		t.Errorf("an endless answer: %d %.80s after %v", got.status, got.body, time.Since(start))
	}

	w.whimsey.Reply = func(rw http.ResponseWriter, _ *loginworld.Received) bool {
		http.Redirect(rw, &http.Request{Method: "POST"}, sink.URL+"/stolen", http.StatusTemporaryRedirect)
		return true
	}
	if got := send(); got.status != 502 || got.errorCode() != model.CodeUpstreamError || got.header.Get("Location") != "" {
		t.Errorf("a redirect: %d %.80s %v", got.status, got.body, got.header)
	}
	if n := len(sink.Requests()); n != 0 {
		t.Errorf("%d requests at the sink", n)
	}

	// Whimsey says 401 twice: the client is told so, after one more try and no more.
	w2 := newWorld(t)
	w2.serve()
	w2.whimsey.Reject = 2
	if got := w2.post(rpcList); got.status != 401 || got.errorCode() != model.CodeUnauthenticated {
		t.Errorf("a token that is not accepted: %d %s", got.status, got.body)
	}
	if n := len(w2.whimsey.Requests()); n != 2 {
		t.Errorf("%d requests", n)
	}
}

func TestABodyIsBoundedAndMustArriveInTime(t *testing.T) {
	w := newWorld(t)
	w.serve()
	exact := `{"id":1,"pad":"` + strings.Repeat("a", 256<<10-len(`{"id":1,"pad":""}`)) + `"}`
	if len(exact) != 256<<10 {
		t.Fatalf("%d", len(exact))
	}
	if got := w.post(exact); got.status != 200 {
		t.Errorf("a body of 256 KiB: %d %.80s", got.status, got.body)
	}
	if seen := w.whimsey.Requests(); len(seen) != 1 || string(seen[0].Body) != exact {
		t.Error("the large body did not arrive as it was sent")
	}
	before := w.logins()
	for name, body := range map[string]string{"one byte over": exact + " ", "a megabyte": strings.Repeat("a", 1<<20)} {
		if got := w.post(body); got.status != 413 || got.errorCode() != model.CodeTooLarge {
			t.Errorf("%s: %d %.80s", name, got.status, got.body)
		}
	}
	chunked, _ := http.NewRequest("POST", "http://"+w.addr+"/mcp", io.NopCloser(strings.NewReader(strings.Repeat("a", 300<<10))))
	chunked.ContentLength = -1
	chunked.Header.Set("Authorization", "Bearer "+w.secret)
	chunked.Header.Set("Content-Type", "application/json")
	if got := w.do(chunked); got.status != 413 {
		t.Errorf("a chunked body: %d %.80s", got.status, got.body)
	}
	if w.logins() != before || len(w.whimsey.Requests()) != 1 {
		t.Error("a refused body made a login or a call")
	}

	// A body that stops: refused once the time is up, and another caller is served meanwhile.
	slow := make(chan reply, 1)
	go func() {
		slow <- w.raw("POST /mcp HTTP/1.1\r\nHost: {ADDR}\r\nAuthorization: Bearer " + w.secret + "\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"id\"")
	}()
	if got := w.post(rpcList); got.status != 200 {
		t.Errorf("another caller: %d", got.status)
	}
	select {
	case got := <-slow:
		if got.status != 413 || got.errorCode() != model.CodeTooLarge {
			t.Errorf("a slow body: %d %.80s", got.status, got.body)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a slow body held the request")
	}
	if len(w.whimsey.Requests()) != 2 {
		t.Errorf("%d requests", len(w.whimsey.Requests()))
	}
}

// hold stops every request at the stand-in Whimsey until release is called.
func hold(w *world) (release func(), active *atomic.Int32) {
	gate := make(chan struct{})
	active = new(atomic.Int32)
	w.whimsey.Reply = func(http.ResponseWriter, *loginworld.Received) bool {
		active.Add(1)
		defer active.Add(-1)
		select {
		case <-gate:
		case <-time.After(20 * time.Second):
		}
		return false
	}
	var once sync.Once
	return func() { once.Do(func() { close(gate) }) }, active
}

func waitFor(t testing.TB, what string, ok func() bool) {
	t.Helper()
	for range 400 {
		if ok() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out: %s", what)
}

const waitBody = `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"whimsey.wait","arguments":{"call_id":"call_x","seconds":%s}}}`

func TestTheHelperHasItsOwnLimitOnRequestsAtOnce(t *testing.T) {
	w := newWorld(t)
	w.serve()
	release, active := hold(w)
	defer release()
	var wg sync.WaitGroup
	results := make(chan reply, 8)
	for range 8 {
		wg.Add(1)
		go func() { defer wg.Done(); results <- w.post(rpcList) }()
	}
	waitFor(t, "eight requests at Whimsey", func() bool { return active.Load() == 8 })
	got := w.post(rpcList)
	if got.status != 503 || got.errorCode() != model.CodeBusy || got.header.Get("Retry-After") != "1" {
		t.Errorf("the ninth: %d %s %v", got.status, got.body, got.header)
	}
	release()
	wg.Wait()
	close(results)
	for r := range results {
		if r.status != 200 {
			t.Errorf("%d %s", r.status, r.body)
		}
	}
	if got := w.post(rpcList); got.status != 200 {
		t.Errorf("after the others: %d", got.status)
	}
}

func TestTheHelperHasItsOwnLimitOnLongPolls(t *testing.T) {
	w := newWorld(t)
	w.serve()
	release, active := hold(w)
	defer release()
	long := func(seconds string) reply {
		return w.post(fmt.Sprintf(waitBody, seconds), header("Mcp-Method", "tools/call"), header("Mcp-Name", "whimsey.wait"))
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() { defer wg.Done(); long("30") }()
	}
	waitFor(t, "four long polls at Whimsey", func() bool { return active.Load() == 4 })
	// A fifth long poll is refused, whatever it looks like; a quick one is served.
	for name, seconds := range map[string]string{"a number": "30", "one second": "1", "a string": `"30"`, "a float": "1.5", "a large one": "99999", "negative": "-1"} {
		if got := long(seconds); got.status != 503 || got.errorCode() != model.CodeBusy {
			t.Errorf("a fifth long poll, %s: %d %.100s", name, got.status, got.body)
		}
	}
	short := make(chan reply, 1)
	go func() { short <- long("0") }()
	waitFor(t, "a quick wait at Whimsey", func() bool { return active.Load() == 5 })
	release()
	if got := <-short; got.status != 200 {
		t.Errorf("a wait of zero seconds: %d %.100s", got.status, got.body)
	}
	wg.Wait()
}

func TestAFloodDoesNotStopAnotherCaller(t *testing.T) {
	w := newWorld(t)
	w.serve()
	var wg sync.WaitGroup
	var served atomic.Int32
	stop := make(chan struct{})
	for range 24 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				req, _ := http.NewRequest("POST", "http://"+w.addr+"/mcp", strings.NewReader(rpcList))
				req.Header.Set("Content-Type", "application/json")
				if resp, err := noKeepAlive.Do(req); err == nil {
					io.Copy(io.Discard, resp.Body)
					resp.Body.Close()
					served.Add(1)
				}
			}
		}()
	}
	for range 5 {
		if got := w.post(rpcList); got.status != 200 {
			t.Errorf("a caller with the secret, in a flood: %d %.80s", got.status, got.body)
		}
	}
	close(stop)
	wg.Wait()
	if served.Load() < 50 {
		t.Logf("only %d flood requests were answered", served.Load())
	}
	if n := len(w.whimsey.Requests()); n != 5 {
		t.Errorf("%d requests reached Whimsey", n)
	}
	if w.logins() != 1 {
		t.Errorf("%d logins", w.logins())
	}
}
