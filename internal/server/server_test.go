//go:build unix

package server_test

import (
	"context"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Vasant18/whimsey/internal/broker"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/server"
	"github.com/Vasant18/whimsey/internal/shield"
	"github.com/Vasant18/whimsey/internal/testkit"
	agent "github.com/Vasant18/whimsey/internal/token"
)

type api struct {
	t *testing.T
	w *testkit.World
	s *server.Server
}

func setup(t *testing.T) *api {
	t.Helper()
	w := testkit.New(t)
	s, err := server.New(server.Options{Broker: w.Broker, Verifier: w.Verifier,
		PublicURL: "https://whimsey.acme.example", Issuer: "https://shield.acme.example"})
	if err != nil {
		t.Fatal(err)
	}
	return &api{t, w, s}
}

type answer struct {
	status int
	header http.Header
	body   string
	tree   map[string]any
}

func (a answer) code() model.Code {
	e, _ := a.tree["error"].(map[string]any)
	code, _ := e["code"].(string)
	return model.Code(code)
}

func (a answer) text(key string) string { s, _ := a.tree[key].(string); return s }

// do makes one request. who is an agent name, or "" for no token.
func (a *api) do(who, method, path, body string, header ...string) answer {
	a.t.Helper()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	if who != "" {
		r.Header.Set("Authorization", "Bearer "+a.w.Issuer.Token(a.t, who))
	}
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	for i := 0; i+1 < len(header); i += 2 {
		r.Header.Add(header[i], header[i+1])
	}
	rec := httptest.NewRecorder()
	a.s.ServeHTTP(rec, r)
	out := answer{status: rec.Code, header: rec.Header(), body: rec.Body.String()}
	_ = json.Unmarshal(rec.Body.Bytes(), &out.tree)
	return out
}

func (a *api) held(who, text string) answer {
	a.t.Helper()
	got := a.do(who, "POST", "/v1/call", testkit.Comment("acme/docs", text))
	if got.status != 202 || got.text("status") != "pending_approval" || got.text("call_id") == "" || got.text("approval") == "" {
		a.t.Fatalf("%d %s", got.status, got.body)
	}
	return got
}

func TestAHeldCallOverHTTP(t *testing.T) {
	a := setup(t)
	read := a.do(testkit.Agent, "POST", "/v1/call", `{"connection":"github","tool":"get_issue","args":{"repo":"acme/support","number":1}}`)
	if read.status != 200 || read.text("status") != "done" || read.tree["untrusted"] != true || !strings.Contains(read.body, "Login fails") {
		t.Fatal(read.status, read.body)
	}
	if read.header.Get("Cache-Control") != "no-store" || read.header.Get("X-Content-Type-Options") != "nosniff" {
		t.Error(read.header)
	}
	held := a.held(testkit.Agent, "Fixed.")
	path := "/v1/calls/" + held.text("call_id")
	if got := a.do(testkit.Agent, "GET", path+"?wait=1", ""); got.status != 200 || got.text("status") != "pending" {
		t.Fatal(got.status, got.body)
	}
	a.w.Plane.Approve(held.text("approval"))
	if got := a.do(testkit.Agent, "POST", path+"/resume", ""); got.status != 200 || got.text("status") != "done" {
		t.Fatal(got.status, got.body)
	}
	if got := a.do(testkit.Agent, "POST", path+"/resume", ""); got.status != 409 || got.code() != model.CodeAlreadyRun {
		t.Fatal(got.status, got.body)
	}
	if a.w.Writes() != 1 {
		t.Fatal(a.w.Writes())
	}
	tools := a.do(testkit.Agent, "GET", "/v1/tools", "")
	if tools.status != 200 || !strings.Contains(tools.body, `"tool":"comment_issue"`) || !strings.Contains(tools.body, `"maturity":"early"`) ||
		!strings.Contains(tools.body, `"args_schema":{`) {
		t.Fatal(tools.status, tools.body)
	}
}

func TestHeldCallBelongsToAgent(t *testing.T) {
	a := setup(t)
	held := a.held(testkit.Agent, "Mine.")
	a.w.Plane.Approve(held.text("approval"))
	path := "/v1/calls/" + held.text("call_id")
	missing := "/v1/calls/" + model.NewCallID()
	for _, c := range [][2]string{{"GET", ""}, {"GET", "?wait=5"}, {"POST", "/resume"}} {
		theirs := a.do("other-agent", c[0], path+c[1], "")
		none := a.do("other-agent", c[0], missing+c[1], "")
		if theirs.status != 404 || theirs.code() != model.CodeNotFound || none.status != 404 {
			t.Fatalf("%v: %d %s", c, theirs.status, theirs.body)
		}
		// Nothing tells another agent's call from one that is not there.
		strip := func(a answer) string {
			e, _ := a.tree["error"].(map[string]any)
			delete(e, "id")
			out, _ := json.Marshal(e)
			return string(out)
		}
		if strip(theirs) != strip(none) || strings.Contains(theirs.body, held.text("call_id")) {
			t.Errorf("%s\n%s", theirs.body, none.body)
		}
	}
	if a.w.Writes() != 0 {
		t.Fatal("another agent ran it")
	}
	if got := a.do(testkit.Agent, "POST", path+"/resume", ""); got.status != 200 {
		t.Fatal(got.body)
	}
}

func TestNoTokenNoCall(t *testing.T) {
	a := setup(t)
	held := a.held(testkit.Agent, "Held.")
	asked := a.w.GitHub.Ledger()
	good := a.w.Issuer.Token(t, testkit.Agent)
	stranger := testkit.NewIssuer(t).Token(t, testkit.Agent)
	paths := [][3]string{
		{"GET", "/v1/tools", ""},
		{"POST", "/v1/call", testkit.Comment("acme/support", "x")},
		{"GET", "/v1/calls/" + held.text("call_id"), ""},
		{"POST", "/v1/calls/" + held.text("call_id") + "/resume", ""},
		{"GET", "/mcp", ""},
		{"DELETE", "/mcp", ""},
		{"POST", "/mcp", "not JSON"},
	}
	for _, rpc := range [][2]any{
		{"server/discover", nil}, {"tools/list", nil}, {"initialize", object{"protocolVersion": older}}, {"ping", nil},
		{"tools/call", object{"name": "github.comment_issue", "arguments": comment("acme/support", "x")}},
		{"tools/call", object{"name": "whimsey.wait", "arguments": object{"call_id": held.text("call_id")}}},
		{"tools/call", object{"name": "whimsey.resume", "arguments": object{"call_id": held.text("call_id")}}},
	} {
		params, _ := rpc[1].(object)
		body, _ := request(rpc[0].(string), params)
		paths = append(paths, [3]string{"POST", "/mcp", body})
	}
	for name, header := range map[string][]string{
		"none":            nil,
		"empty":           {"Authorization", "Bearer "},
		"not a token":     {"Authorization", "Bearer nonsense"},
		"basic":           {"Authorization", "Basic " + good},
		"no scheme":       {"Authorization", good},
		"two":             {"Authorization", "Bearer " + good, "Authorization", "Bearer " + good},
		"another issuer":  {"Authorization", "Bearer " + stranger},
		"trailing":        {"Authorization", "Bearer " + good + " x"},
		"a cookie":        {"Cookie", "token=" + good},
		"a header of its": {"X-Api-Key", good},
	} {
		for _, p := range paths {
			got := a.do("", p[0], p[1], p[2], header...)
			code := got.code()
			if p[1] == "/mcp" {
				code = got.refused()
			}
			if got.status != 401 || code != model.CodeUnauthenticated || !strings.HasPrefix(got.header.Get("WWW-Authenticate"), "Bearer") {
				t.Errorf("%s %s %s: %d %s", name, p[0], p[1], got.status, got.body)
			}
			if strings.Contains(got.body, held.text("call_id")) || strings.Contains(got.body, "comment_issue") {
				t.Errorf("%s: told something: %s", name, got.body)
			}
		}
	}
	// Who asks is settled before what is asked.
	if got := a.do("", "GET", paths[2][1]+"?wait=99", ""); got.status != 401 {
		t.Errorf("a bad wait without a token: %d %s", got.status, got.body)
	}
	for _, p := range paths {
		if got := a.do("", p[0], p[1]+"?access_token="+good, p[2]); got.status != 401 {
			t.Errorf("a token in the query was read: %s %d", p[1], got.status)
		}
	}
	if len(a.w.GitHub.Ledger()) != len(asked) || a.w.Writes() != 0 {
		t.Error("something went to the provider")
	}
}

func TestRequestsAreHeldToTheRules(t *testing.T) {
	a := setup(t)
	body := testkit.Comment("acme/support", "x")
	for name, c := range map[string]struct {
		got    answer
		status int
		code   model.Code
	}{
		"a browser":      {a.do(testkit.Agent, "POST", "/v1/call", body, "Origin", "https://evil.example"), 400, model.CodeBadRequest},
		"an encoding":    {a.do(testkit.Agent, "POST", "/v1/call", body, "Content-Encoding", "gzip"), 400, model.CodeBadRequest},
		"a form":         {a.do(testkit.Agent, "POST", "/v1/call", "", "Content-Type", "application/x-www-form-urlencoded"), 400, model.CodeBadRequest},
		"too large":      {a.do(testkit.Agent, "POST", "/v1/call", `{"x":"`+strings.Repeat("y", broker.MaxBody)+`"}`), 413, model.CodeTooLarge},
		"a long wait":    {a.do(testkit.Agent, "GET", "/v1/calls/x?wait=61", ""), 400, model.CodeBadRequest},
		"a bad wait":     {a.do(testkit.Agent, "GET", "/v1/calls/x?wait=1&wait=2", ""), 400, model.CodeBadRequest},
		"no such path":   {a.do(testkit.Agent, "GET", "/v1/approve", ""), 404, model.CodeNotFound},
		"no such method": {a.do(testkit.Agent, "DELETE", "/v1/call", ""), 404, model.CodeNotFound},
		"admin":          {a.do(testkit.Agent, "GET", "/admin/status", ""), 404, model.CodeNotFound},
	} {
		if c.got.status != c.status || c.got.code() != c.code {
			t.Errorf("%s: %d %s", name, c.got.status, c.got.body)
		}
	}
	if a.w.Writes() != 0 {
		t.Error("sent")
	}
}

type stub struct {
	server.Broker
	release chan struct{}
	ready   model.Code
}

func (s stub) Tools(agent.Claims) ([]broker.ToolInfo, error) { <-s.release; return nil, nil }
func (s stub) Status(context.Context, agent.Claims, string, time.Duration) (broker.CallStatus, error) {
	<-s.release
	return broker.CallStatus{}, nil
}
func (s stub) MayLease(agent.Claims) bool { return false }
func (s stub) Ready() model.Code          { return s.ready }
func (s stub) BadRequest(string)          {}
func (s stub) Unauthenticated()           {}
func (s stub) Call(context.Context, agent.Claims, []byte) (broker.Outcome, error) {
	panic("a fault with " + strings.Repeat("secret", 3))
}

func TestRequestsAtOnceAreCapped(t *testing.T) {
	a := setup(t)
	release := make(chan struct{})
	s, err := server.New(server.Options{Broker: stub{release: release}, Verifier: a.w.Verifier})
	if err != nil {
		t.Fatal(err)
	}
	a.s = s
	var wg sync.WaitGroup
	results := make(chan answer, 200)
	// Enough agents that no share is what stops them.
	for i := range 100 {
		who := "agent-" + strconv.Itoa(i%25)
		wg.Go(func() { results <- a.do(who, "GET", "/v1/tools", "") })
		wg.Go(func() { results <- a.do(who, "GET", "/v1/calls/x?wait=30", "") })
	}
	// 64 calls and 32 long polls are let in; the rest are told so at once.
	busy := map[bool]int{}
	for range 200 - 96 {
		got := <-results
		if got.status != 503 || got.code() != model.CodeBusy {
			t.Fatal(got.status, got.body)
		}
		busy[true]++
	}
	select {
	case got := <-results:
		t.Fatalf("one more was answered: %d", got.status)
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	wg.Wait()
}

func TestHealthReadinessAndMetadata(t *testing.T) {
	a := setup(t)
	if got := a.do("", "GET", "/healthz", ""); got.status != 200 {
		t.Error(got.status)
	}
	if got := a.do("", "GET", "/readyz", ""); got.status != 200 {
		t.Error(got.status, got.body)
	}
	got := a.do("", "GET", "/.well-known/oauth-protected-resource", "")
	if got.status != 200 || got.text("resource") != "https://whimsey.acme.example" || !strings.Contains(got.body, "https://shield.acme.example") {
		t.Error(got.status, got.body)
	}
	a.w.Broker.Seal()
	if got := a.do("", "GET", "/readyz", ""); got.status != 503 || got.text("reason") != "sealed" {
		t.Error(got.status, got.body)
	}
	if got := a.do(testkit.Agent, "GET", "/v1/tools", ""); got.status != 503 || got.code() != model.CodeSealed {
		t.Error(got.status, got.body)
	}
	s, err := server.New(server.Options{Broker: stub{}, Verifier: a.w.Verifier,
		ControlPlane: func() model.Code { return model.CodeControlPlaneUnavailable }})
	if err != nil {
		t.Fatal(err)
	}
	a.s = s
	if got := a.do("", "GET", "/readyz", ""); got.status != 503 || got.text("reason") != "control_plane_unavailable" {
		t.Error(got.status, got.body)
	}
	// A fault says nothing of what caused it.
	got = a.do(testkit.Agent, "POST", "/v1/call", `{}`)
	if got.status != 500 || got.code() != model.CodeInternal || strings.Contains(got.body, "secret") {
		t.Error(got.status, got.body)
	}
}

func TestOnlyLoopbackIsPlain(t *testing.T) {
	for _, address := range []string{"0.0.0.0:0", "[::]:0", "localhost:0", ":0"} {
		if l, err := server.Listen(address, "", ""); err == nil {
			l.Close()
			t.Errorf("%s: plain", address)
		}
	}
	l, err := server.Listen("127.0.0.1:0", "", "")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	a := setup(t)
	h := server.HTTP(a.s, nil)
	if h.ReadHeaderTimeout == 0 || h.ReadTimeout == 0 || h.WriteTimeout < time.Minute || h.MaxHeaderBytes == 0 {
		t.Errorf("no limits: %+v", h)
	}
	go h.Serve(l)
	defer h.Close()
	response, err := http.Get("http://" + l.Addr().String() + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if response.StatusCode != 200 || !strings.Contains(string(body), "up") {
		t.Error(response.Status, string(body))
	}
}

type recorder struct {
	mu   sync.Mutex
	seen []string
}

func (r *recorder) ServeHTTP(w http.ResponseWriter, q *http.Request) {
	r.mu.Lock()
	r.seen = append(r.seen, q.Method+" "+q.URL.Path)
	r.mu.Unlock()
	switch {
	case q.URL.Path == "/v1/plane/authorize":
		var in struct {
			Token string `json:"token"`
		}
		_ = json.NewDecoder(q.Body).Decode(&in)
		io.WriteString(w, `{"decision":"ask","step":"plane-ask","rule":"","agent":"support-agent","approval":"`+
			strings.Repeat("a", 32)+`","expires_ms":`+strconv.FormatInt(time.Now().Add(time.Minute).UnixMilli(), 10)+`}`)
	case strings.HasPrefix(q.URL.Path, "/v1/plane/approvals/"):
		io.WriteString(w, `{"status":"pending","approval":"`+strings.Repeat("a", 32)+`","expires_ms":1,"approvers":"","note":""}`)
	default:
		w.WriteHeader(404)
	}
}

// Whatever an agent asks of Whimsey, AgentShield is only ever asked to decide
// and to report: nothing Whimsey serves or says approves a call.
func TestNoApprovalPath(t *testing.T) {
	plane := &recorder{}
	cp := httptest.NewServer(plane)
	defer cp.Close()
	client, err := shield.New(shield.Config{URL: cp.URL, PlaneToken: strings.Repeat("plane-", 4)})
	if err != nil {
		t.Fatal(err)
	}
	w := testkit.New(t)
	w.Broker.Close()
	w.Options.Shield = client
	b, err := broker.New(w.Options)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if err := b.SetConnections(w.Links); err != nil {
		t.Fatal(err)
	}
	if err := b.UnsealKeyFile(w.KeyFile); err != nil {
		t.Fatal(err)
	}
	s, err := server.New(server.Options{Broker: b, Verifier: w.Verifier})
	if err != nil {
		t.Fatal(err)
	}
	a := &api{t, w, s}
	held := a.held(testkit.Agent, "Approve me.")
	id, approval := held.text("call_id"), held.text("approval")
	for _, method := range []string{"GET", "POST", "PUT", "PATCH", "DELETE"} {
		for _, path := range []string{
			"/v1/call", "/v1/calls/" + id, "/v1/calls/" + id + "/resume", "/v1/calls/" + id + "/approve",
			"/v1/approvals/" + approval, "/v1/approvals/" + approval + "/approve", "/v1/approve", "/admin/calls/" + id + "/approve",
		} {
			a.do(testkit.Agent, method, path, `{"approve":true,"decision":"allow","approval":"`+approval+`"}`)
		}
	}
	for _, name := range []string{"whimsey.approve", "whimsey.deny", "whimsey.decide", "github.approve"} {
		a.tool(testkit.Agent, name, object{"call_id": id, "approval": approval, "decision": "allow"})
	}
	for _, method := range []string{"approvals/approve", "tools/approve", "elicitation/create", "notifications/approved"} {
		a.rpc(testkit.Agent, method, object{"approval": approval, "approve": true})
	}
	for _, name := range []string{"whimsey.wait", "whimsey.resume"} {
		a.tool(testkit.Agent, name, object{"call_id": id, "approve": true})
	}
	if got := a.do(testkit.Agent, "GET", "/v1/calls/"+id, ""); got.text("status") != "pending" || w.Writes() != 0 {
		t.Fatal(got.body, w.Writes())
	}
	plane.mu.Lock()
	for _, request := range plane.seen {
		if request != "POST /v1/plane/authorize" && request != "GET /v1/plane/approvals/"+approval {
			t.Errorf("AgentShield was sent %s", request)
		}
	}
	plane.mu.Unlock()

	// Nothing in the program names a way to answer a request for approval.
	var found []string
	files := token.NewFileSet()
	err = filepath.WalkDir("../..", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			if d != nil && (d.Name() == "testdata" || d.Name() == "testkit" || d.Name() == "contracttest") {
				return fs.SkipDir
			}
			return err
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		parsed, err := parser.ParseFile(files, path, nil, 0)
		if err != nil {
			return err
		}
		ast.Inspect(parsed, func(n ast.Node) bool {
			literal, ok := n.(*ast.BasicLit)
			if !ok || literal.Kind != token.STRING {
				return true
			}
			text := literal.Value
			if strings.Contains(text, "/approve") || strings.Contains(text, "/deny") ||
				strings.Contains(text, "/v1/") && strings.Contains(text, "approv") {
				found = append(found, filepath.ToSlash(path)+" "+text)
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{`../../internal/shield/client.go "/v1/plane/approvals/"`}; !slices.Equal(found, want) {
		t.Errorf("%q", found)
	}
}

// However many an agent sends, it holds eight places for calls and four to wait.
func TestAnAgentHasItsShare(t *testing.T) {
	a := setup(t)
	for path, share := range map[string]int{"/v1/tools": 8, "/v1/calls/x?wait=30": 4} {
		release := make(chan struct{})
		s, err := server.New(server.Options{Broker: stub{release: release}, Verifier: a.w.Verifier})
		if err != nil {
			t.Fatal(err)
		}
		a.s = s
		var wg sync.WaitGroup
		results := make(chan answer, 40)
		for range 20 {
			wg.Go(func() { results <- a.do(testkit.Agent, "GET", path, "") })
		}
		for range 20 - share {
			if got := <-results; got.status != 503 || got.code() != model.CodeBusy {
				t.Fatal(path, got.status, got.body)
			}
		}
		select {
		case got := <-results:
			t.Fatalf("%s: more than %d were let in: %d", path, share, got.status)
		case <-time.After(50 * time.Millisecond):
		}
		// Another agent still has its own.
		wg.Go(func() { results <- a.do("other-agent", "GET", path, "") })
		select {
		case got := <-results:
			t.Fatalf("%s: another agent was refused: %d", path, got.status)
		case <-time.After(50 * time.Millisecond):
		}
		close(release)
		wg.Wait()
		for range share + 1 {
			if got := <-results; got.status != 200 {
				t.Error(path, got.status)
			}
		}
		if got := a.do(testkit.Agent, "GET", path, ""); got.status != 200 {
			t.Error("the share was not given back", got.status)
		}
	}
}
