//go:build unix

package broker

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Vasant18/whimsey/internal/chain"
	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/connector/github"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/schema"
	"github.com/Vasant18/whimsey/internal/shield"
	"github.com/Vasant18/whimsey/internal/strictjson"
)

// A line of the provider's answer that must never come out of the broker.
const guardMark = "GUARD-ANSWER-MARK"

// annotate is a write to something that exists. Its guard reads where the thing
// lives, and its Admit lets the call go on only if that is "listed".
type annotate struct {
	// as is the connector it stands for, "openapi" if empty.
	as     string
	mu     sync.Mutex
	guard  func(model.Effect) (model.Request, error)
	panics bool
	// scribble overwrites the answer it is shown, after judging it.
	scribble bool
	// shaped adds the approved text to the result, as a tool does that filters by the effect.
	shaped bool
	seen   []model.Response
}

func (a *annotate) Name() string {
	if a.as != "" {
		return a.as
	}
	return "openapi"
}
func (a *annotate) Version() int { return 1 }
func (a *annotate) Tools(connector.Connection) ([]connector.Tool, error) {
	return []connector.Tool{a}, nil
}

func (a *annotate) Info() connector.Info {
	args, err := schema.Compile(schema.Schema{Type: schema.Object, Required: []string{"text"}, Properties: map[string]*schema.Schema{
		"text":   {Type: schema.String, MaxLength: new(200000)},
		"inside": {Type: schema.Boolean},
	}})
	if err != nil {
		panic(err)
	}
	return connector.Info{
		Name: "annotate", Version: 1, Risk: model.RiskWrite, Description: "a write to something that exists", Args: args,
		EffectKeys: []string{"text", "thing"}, ContentKeys: []string{"text"}, ResultFields: []string{"text", "approved"},
		ContentTypes: []string{"application/json"}, TrustedResult: true,
	}
}

func (*annotate) Render(args schema.Value, _ connector.Connection) (model.Effect, error) {
	text, _ := args.Get("text").Text()
	inside, _ := args.Get("inside").Bool()
	return model.Effect{Tool: "annotate", ToolVersion: 1, Risk: model.RiskWrite, External: !inside,
		Fields: map[string]any{"text": text, "thing": "thing-1"}}, nil
}

func (*annotate) Check(model.Effect, connector.Connection) error { return nil }

func (*annotate) Build(e model.Effect) (model.Request, error) {
	data, err := json.Marshal(map[string]any{"text": e.Fields["text"]})
	return model.Request{Method: "POST", Path: []model.Segment{model.Lit("things"), model.Lit("annotate")},
		Header: map[string]string{"Content-Type": "application/json"}, Body: data}, err
}

func (*annotate) Filter(r model.Response) (connector.Result, error) {
	var in struct{ Text string }
	if err := json.Unmarshal(r.Body, &in); err != nil {
		return connector.Result{}, errors.New("not JSON")
	}
	return connector.Result{Data: map[string]any{"text": in.Text}}, nil
}

func (a *annotate) FilterFor(r model.Response, e model.Effect) (connector.Result, error) {
	out, err := a.Filter(r)
	if m, ok := out.Data.(map[string]any); ok && a.shaped {
		m["approved"] = e.Fields["text"]
	}
	return out, err
}

func (a *annotate) Guard(e model.Effect, _ connector.Connection) (model.Request, error) {
	if a.guard != nil {
		return a.guard(e)
	}
	return model.Request{Method: "GET", ReadOnly: true,
		Path: []model.Segment{model.Lit("things"), model.Lit("guard"), model.Arg(e.Fields["thing"].(string))}}, nil
}

func (a *annotate) Admit(r model.Response, _ model.Effect, _ connector.Connection) error {
	a.mu.Lock()
	a.seen = append(a.seen, r)
	a.mu.Unlock()
	if a.panics {
		panic(guardMark)
	}
	v, err := strictjson.DecodeAnswer(r.Body, len(r.Body))
	o, ok := v.(map[string]any)
	if err != nil || !ok {
		return &model.Error{Code: model.CodeUpstreamError, Message: guardMark + " unreadable"}
	}
	if a.scribble {
		defer clear(r.Body)
	}
	if o["home"] != "listed" {
		return &model.Error{Code: model.CodeBoundViolation, Message: guardMark + " lives elsewhere"}
	}
	return nil
}

func (a *annotate) answers() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.seen)
}

// guarded starts a broker whose "things" connection has the guarded tool.
func guarded(t testing.TB, a *annotate, change ...func(*Options)) *world {
	t.Helper()
	return start(t, append([]func(*Options){func(o *Options) {
		reg, err := connector.NewRegistry(github.New(), a, &fake{as: "gmail"})
		must(t, err)
		o.Registry = reg
	}}, change...)...)
}

// lives answers a guard with what the thing's home is. It also notes the
// headers each guard came with.
func lives(w *world, home string, headers *[]http.Header) {
	w.things.answer(func(rw http.ResponseWriter, r *http.Request) bool {
		if r.Method != "GET" || !strings.HasPrefix(r.URL.Path, "/things/guard/") {
			return false
		}
		if headers != nil {
			*headers = append(*headers, r.Header.Clone())
		}
		rw.Header().Set("Content-Type", "application/json")
		io.WriteString(rw, `{"home":"`+home+`","note":"`+guardMark+`"}`)
		return true
	})
}

func (w *world) guards() (out []string) {
	for _, r := range w.things.requests() {
		if strings.HasPrefix(r, "GET /things/guard/") {
			out = append(out, r)
		}
	}
	return out
}

func (w *world) writesOf(path string) (n int) {
	for _, r := range w.things.requests() {
		if strings.HasPrefix(r, "POST "+path+" ") {
			n++
		}
	}
	return n
}

// order is the call records of the chain, in order, as kinds.
func (w *world) order() (out []string) {
	for _, r := range w.records("") {
		kind, _, _ := strings.Cut(r, " ")
		if strings.HasPrefix(kind, "call.") {
			out = append(out, kind)
		}
	}
	return out
}

func decode(t testing.TB, record string) map[string]any {
	t.Helper()
	_, body, _ := strings.Cut(record, " ")
	var out map[string]any
	must(t, json.Unmarshal([]byte(body), &out))
	return out
}

func annotateArgs(inside bool) map[string]any {
	return map[string]any{"text": "a note", "inside": inside}
}

// A guarded write goes out only after its guard has admitted it: on a call that
// needs no person, and on one that waited and is resumed.
func TestAGuardedWriteNeedsItsGuardToAdmit(t *testing.T) {
	a := &annotate{}
	w := guarded(t, a)
	var headers []http.Header
	lives(w, "listed", &headers)

	out, err := w.call("things", "annotate", annotateArgs(true))
	must(t, err)
	if out.Pending {
		t.Fatal("held")
	}
	// The guard first, then the write; the guard carried the connection's credential.
	if got := w.things.requests(); len(got) != 2 || !strings.HasPrefix(got[0], "GET /things/guard/thing-1") ||
		!strings.HasPrefix(got[1], "POST /things/annotate ") {
		t.Fatalf("requests %q", got)
	}
	if len(headers) != 1 || headers[0].Get("Authorization") != "Bearer "+toolKey {
		t.Errorf("the guard was sent without the connection's credential: %v", headers)
	}

	// Refused: the thing is not where the bounds say. Nothing is written.
	lives(w, "elsewhere", nil)
	_, err = w.call("things", "annotate", annotateArgs(true))
	wantCode(t, err, model.CodeBoundViolation)
	if w.writesOf("/things/annotate") != 1 {
		t.Fatalf("a write followed a guard that refused: %q", w.things.requests())
	}

	// A call that waits for a person sends no guard until it is resumed.
	lives(w, "listed", nil)
	before := len(w.guards())
	held, err := w.call("things", "annotate", annotateArgs(false))
	must(t, err)
	if !held.Pending || len(w.guards()) != before {
		t.Fatalf("pending %v, %d guards sent while it waited", held.Pending, len(w.guards())-before)
	}
	w.plane.set(t, held.Approval, shield.Approved)
	done, err := w.resume(held.CallID)
	must(t, err)
	if done.Pending || len(w.guards()) != before+1 || w.writesOf("/things/annotate") != 2 {
		t.Fatalf("after the resume: %d guards, %d writes", len(w.guards())-before, w.writesOf("/things/annotate"))
	}

	// It moved while the approval waited: the approval is spent, no write goes.
	held, err = w.call("things", "annotate", map[string]any{"text": "another note", "inside": false})
	must(t, err)
	w.plane.set(t, held.Approval, shield.Approved)
	lives(w, "elsewhere", nil)
	_, err = w.resume(held.CallID)
	wantCode(t, err, model.CodeBoundViolation)
	if w.writesOf("/things/annotate") != 2 {
		t.Fatalf("the resume wrote after its guard refused: %q", w.things.requests())
	}
	_, err = w.resume(held.CallID)
	wantCode(t, err, model.CodeAlreadyRun)

	// A resume that finds the connection changed stops before any guard is sent.
	lives(w, "listed", nil)
	held, err = w.call("things", "annotate", map[string]any{"text": "a third note", "inside": false})
	must(t, err)
	w.plane.set(t, held.Approval, shield.Approved)
	sent := len(w.guards())
	w.links[1].Connection.Version = "0000000000000001"
	must(t, w.b.SetConnections(w.links))
	_, err = w.resume(held.CallID)
	wantCode(t, err, model.CodeCallStale)
	if len(w.guards()) != sent {
		t.Fatal("a guard was sent for a call that was stale")
	}
}

// A guard that fails, answers wrongly or cannot be read sends no write, and
// nothing the provider said in it comes out.
func TestAFailedGuardSendsNoWrite(t *testing.T) {
	big := strings.Repeat("g", 9<<20)
	for name, c := range map[string]struct {
		reply func(http.ResponseWriter, *http.Request)
		code  model.Code
		leak  bool
	}{
		"a server error": {func(rw http.ResponseWriter, _ *http.Request) { rw.WriteHeader(500); io.WriteString(rw, guardMark) }, model.CodeUpstreamError, false},
		"not found":      {func(rw http.ResponseWriter, _ *http.Request) { rw.WriteHeader(404); io.WriteString(rw, guardMark) }, model.CodeUpstreamError, false},
		"no content":     {func(rw http.ResponseWriter, _ *http.Request) { rw.WriteHeader(204) }, model.CodeUpstreamError, false},
		"accepted": {func(rw http.ResponseWriter, _ *http.Request) {
			rw.WriteHeader(202)
			io.WriteString(rw, `{"home":"listed"}`)
		}, model.CodeUpstreamError, false},
		"rate limited": {func(rw http.ResponseWriter, _ *http.Request) {
			rw.Header().Set("Retry-After", "5")
			rw.WriteHeader(429)
		}, model.CodeUpstreamError, false},
		"hung up": {func(rw http.ResponseWriter, _ *http.Request) {
			conn, _, err := rw.(http.Hijacker).Hijack()
			must(t, err)
			conn.Close()
		}, "", false},
		"not JSON": {func(rw http.ResponseWriter, _ *http.Request) { io.WriteString(rw, "<html>"+guardMark) }, model.CodeUpstreamError, false},
		"wrong home": {func(rw http.ResponseWriter, _ *http.Request) {
			io.WriteString(rw, `{"home":"elsewhere","note":"`+guardMark+`"}`)
		}, model.CodeBoundViolation, false},
		"no home":  {func(rw http.ResponseWriter, _ *http.Request) { io.WriteString(rw, `{}`) }, model.CodeBoundViolation, false},
		"too much": {func(rw http.ResponseWriter, _ *http.Request) { io.WriteString(rw, `{"home":"listed","pad":"`+big+`"}`) }, "", false},
		"the credential in it": {func(rw http.ResponseWriter, _ *http.Request) {
			io.WriteString(rw, `{"home":"listed","echo":"`+toolKey+`"}`)
		}, model.CodeUpstreamError, true},
		"a redirect": {func(rw http.ResponseWriter, r *http.Request) { http.Redirect(rw, r, "/things/annotate", 302) }, "", false},
	} {
		a := &annotate{}
		w := guarded(t, a)
		w.things.answer(func(rw http.ResponseWriter, r *http.Request) bool {
			if r.Method != "GET" || !strings.HasPrefix(r.URL.Path, "/things/guard/") {
				return false
			}
			rw.Header().Set("Content-Type", "application/json")
			c.reply(rw, r)
			return true
		})
		out, err := w.call("things", "annotate", annotateArgs(true))
		if err == nil {
			t.Errorf("%s: the call went through: %+v", name, out)
			continue
		}
		if c.code != "" {
			wantCode(t, err, c.code)
		}
		if n := w.writesOf("/things/annotate"); n != 0 {
			t.Errorf("%s: %d writes went out", name, n)
		}
		// The intent is closed by a result that says it failed, so the call is
		// not left open as one that may have been done.
		results := w.records(chain.KindCallResult)
		if len(results) != 1 || decode(t, results[0])["outcome"] != "failed" {
			t.Errorf("%s: results %v", name, results)
		}
		if open := w.b.Calls(false, true); len(open) != 0 {
			t.Errorf("%s: left open as unresolved: %v", name, open)
		}
		if len(w.records(chain.KindLeakResponse)) != 0 != c.leak {
			t.Errorf("%s: leak records %v", name, w.records(chain.KindLeakResponse))
		}
		// Nothing of the guard's answer is in the error, the chain or the log.
		everything := err.Error() + strings.Join(w.records(""), "\n") + strings.Join(w.logs, "\n")
		for _, secret := range []string{guardMark, toolKey, "elsewhere"} {
			if strings.Contains(everything, secret) {
				t.Errorf("%s: %q came out", name, secret)
			}
		}
	}

	// A panic in the connector's judgement is a failed guard and not a crash.
	a := &annotate{panics: true}
	w := guarded(t, a)
	lives(w, "listed", nil)
	_, err := w.call("things", "annotate", annotateArgs(true))
	wantCode(t, err, model.CodeUpstreamError)
	if w.writesOf("/things/annotate") != 0 || strings.Contains(err.Error(), guardMark) {
		t.Errorf("a panic let the write go or came out: %v", err)
	}

	// A guard that is not a read is refused before anything goes out.
	for name, build := range map[string]func(model.Effect) (model.Request, error){
		"a post":   func(model.Effect) (model.Request, error) { return model.Request{Method: "POST", ReadOnly: true}, nil },
		"unmarked": func(model.Effect) (model.Request, error) { return model.Request{Method: "GET"}, nil },
		"a body": func(model.Effect) (model.Request, error) {
			return model.Request{Method: "GET", ReadOnly: true, Body: []byte("{}")}, nil
		},
		"an error": func(model.Effect) (model.Request, error) { return model.Request{}, errors.New(guardMark) },
	} {
		a := &annotate{guard: build}
		w := guarded(t, a)
		lives(w, "listed", nil)
		_, err := w.call("things", "annotate", annotateArgs(true))
		if err == nil || len(w.things.requests()) != 0 || strings.Contains(err.Error(), guardMark) {
			t.Errorf("%s: %v, %d requests", name, err, len(w.things.requests()))
		}
		if len(w.records(chain.KindCallIntent)) != 0 {
			t.Errorf("%s: an intent was recorded for a call that was refused", name)
		}
	}
}

// The intent is on disk before the guard goes out, the guard's record is made
// before the write, and a stop between them leaves a write of unknown outcome.
func TestTheGuardIsRecordedAfterTheIntent(t *testing.T) {
	type died struct{}
	a := &annotate{}
	w := guarded(t, a)
	lives(w, "listed", nil)

	w.b.crash = func(at string) {
		switch at {
		case "intent recorded":
			if got := w.order(); len(got) != 1 || got[0] != "call.intent" || len(w.things.requests()) != 0 {
				t.Errorf("at the intent: records %v, requests %q", got, w.things.requests())
			}
		case "guarded":
			if got := w.order(); len(got) != 2 || got[1] != "call.guard" || w.writesOf("/things/annotate") != 0 {
				t.Errorf("at the guard: records %v", got)
			}
			panic(died{})
		}
	}
	func() {
		defer func() {
			if _, ok := recover().(died); !ok {
				t.Fatal("did not stop between the guard and the write")
			}
		}()
		w.call("things", "annotate", annotateArgs(true))
	}()
	w.kill()
	if w.writesOf("/things/annotate") != 0 {
		t.Fatal("the write went out")
	}
	// Careful reading: it is not run again, and a person is told it may have been.
	if open := w.b.Calls(false, true); len(open) != 1 || open[0].Tool != "annotate" {
		t.Fatalf("unresolved %v", open)
	}

	// A whole call: intent, guard, result, and the guard says what it did.
	w2 := guarded(t, &annotate{})
	lives(w2, "listed", nil)
	_, err := w2.call("things", "annotate", annotateArgs(true))
	must(t, err)
	if got := w2.order(); strings.Join(got, " ") != "call.intent call.guard call.result" {
		t.Fatalf("records %v", got)
	}
	g := decode(t, w2.records(chain.KindCallGuard)[0])
	body := `{"home":"listed","note":"` + guardMark + `"}`
	want := map[string]any{
		"method": "GET", "path_template": "/things/guard/{}", "status": float64(200), "outcome": "admitted",
		"response_sha256": strictjson.Hash([]byte(body)), "bytes_in": float64(len(body)),
	}
	for k, v := range want {
		if g[k] != v {
			t.Errorf("guard %s is %v, want %v", k, g[k], v)
		}
	}
	if g["call_id"] == "" || !strings.HasPrefix(g["host"].(string), "127.0.0.1:") || len(g) != 8 {
		t.Errorf("guard record %v", g)
	}
	// The record holds a hash and a count of the answer, not the answer.
	if strings.Contains(strings.Join(w2.records(""), ""), guardMark) {
		t.Error("the guard's answer is in the chain")
	}
	// A refused guard says so.
	lives(w2, "elsewhere", nil)
	_, err = w2.call("things", "annotate", annotateArgs(true))
	wantCode(t, err, model.CodeBoundViolation)
	records := w2.records(chain.KindCallGuard)
	if last := decode(t, records[len(records)-1]); last["outcome"] != "refused" || last["status"] != float64(200) {
		t.Errorf("refused guard: %v", last)
	}
}

// A guard is a read: it is not counted against the calls of a minute.
func TestAGuardIsNotACallOfTheMinute(t *testing.T) {
	a := &annotate{}
	w := guarded(t, a, func(o *Options) {
		o.Limits = Limits{CallsPerMinute: 1, ExternalWritesPerDay: 20, HeldPerAgent: 20, HeldTotal: 200}
	})
	lives(w, "listed", nil)
	_, err := w.call("things", "annotate", annotateArgs(true))
	must(t, err)
	_, err = w.call("things", "annotate", annotateArgs(true))
	wantCode(t, err, model.CodeRateLimited)
	if len(w.guards()) != 1 {
		t.Errorf("%d guards for one call", len(w.guards()))
	}
}

// A tool may change the answer it is shown; what the chain holds of the answer
// is the answer as it came.
func TestAToolCannotChangeWhatTheGuardRecords(t *testing.T) {
	w := guarded(t, &annotate{scribble: true})
	lives(w, "listed", nil)
	_, err := w.call("things", "annotate", annotateArgs(true))
	must(t, err)
	body := `{"home":"listed","note":"` + guardMark + `"}`
	if g := decode(t, w.records(chain.KindCallGuard)[0]); g["response_sha256"] != strictjson.Hash([]byte(body)) {
		t.Errorf("the record holds the hash of %v", g["response_sha256"])
	}
}

// A guard with a stored secret in it is refused with the write, before any
// intent is recorded or anything is sent.
func TestAGuardWithASecretInItIsRefused(t *testing.T) {
	a := &annotate{guard: func(model.Effect) (model.Request, error) {
		return model.Request{Method: "GET", ReadOnly: true, Path: []model.Segment{model.Lit("things"), model.Lit(toolKey)}}, nil
	}}
	w := guarded(t, a)
	lives(w, "listed", nil)
	_, err := w.call("things", "annotate", annotateArgs(true))
	wantCode(t, err, model.CodeSecretInRequest)
	if len(w.things.requests()) != 0 || len(w.records(chain.KindCallIntent)) != 0 {
		t.Errorf("%d requests, %d intents", len(w.things.requests()), len(w.records(chain.KindCallIntent)))
	}
}

// A large answer to a guard is read as any large answer is: one at a time.
func TestALargeGuardAnswerWaitsItsTurn(t *testing.T) {
	w := guarded(t, &annotate{})
	w.things.answer(func(rw http.ResponseWriter, r *http.Request) bool {
		if r.Method != "GET" || !strings.HasPrefix(r.URL.Path, "/things/guard/") {
			return false
		}
		rw.Header().Set("Content-Type", "application/json")
		io.WriteString(rw, `{"home":"listed","pad":"`+strings.Repeat("g", largeAnswer)+`"}`)
		return true
	})
	turn := w.b.reading(largeAnswer + 1)
	finished := make(chan error, 1)
	go func() {
		_, err := w.call("things", "annotate", annotateArgs(true))
		finished <- err
	}()
	select {
	case err := <-finished:
		t.Fatalf("the call did not wait for the large answer ahead of it: %v", err)
	case <-time.After(500 * time.Millisecond):
	}
	turn()
	select {
	case err := <-finished:
		must(t, err)
	case <-time.After(30 * time.Second):
		t.Fatal("the call never went on")
	}
}

// An agent that hangs up while its guard is out does not turn the write into
// one that was never sent: the call goes on.
func TestAGuardedWriteGoesOnWhenTheAgentHangsUp(t *testing.T) {
	w := guarded(t, &annotate{})
	ctx, hangUp := context.WithCancel(context.Background())
	defer hangUp()
	w.things.answer(func(rw http.ResponseWriter, r *http.Request) bool {
		if r.Method != "GET" || !strings.HasPrefix(r.URL.Path, "/things/guard/") {
			return false
		}
		hangUp()
		rw.Header().Set("Content-Type", "application/json")
		io.WriteString(rw, `{"home":"listed"}`)
		return true
	})
	_, err := w.b.Call(ctx, w.claims(agent), callBody(t, "things", "annotate", annotateArgs(true)))
	must(t, err)
	if w.writesOf("/things/annotate") != 1 || strings.Join(w.order(), " ") != "call.intent call.guard call.result" {
		t.Errorf("%d writes, records %v", w.writesOf("/things/annotate"), w.order())
	}
}

// A guard that finds the refresh token lost says so as the write would: the
// connection is marked, and nothing more is asked of anyone until it is
// connected again.
func TestAGuardThatLosesTheRefreshTokenMarksTheConnection(t *testing.T) {
	w := start(t, func(o *Options) {
		reg, err := connector.NewRegistry(github.New(), &annotate{}, &annotate{as: "gmail"})
		must(t, err)
		o.Registry = reg
	})
	mailbox(w, false)
	tokens(w, func(rw http.ResponseWriter, r *http.Request) {
		conn, _, err := rw.(http.Hijacker).Hijack()
		must(t, err)
		conn.Close()
	})
	_, err := w.call("mail", "annotate", annotateArgs(true))
	wantCode(t, err, model.CodeNeedsReconnect)
	if w.writesOf("/things/annotate") != 0 {
		t.Fatal("a write followed")
	}
	asked := w.plane.asked()
	_, err = w.call("mail", "annotate", annotateArgs(true))
	wantCode(t, err, model.CodeNeedsReconnect)
	if w.plane.asked() != asked {
		t.Error("a person or the policy was asked about a connection that is lost")
	}
}

// The guard's record says what the provider answered, whether or not it was used.
func TestTheGuardRecordsWhatTheProviderAnswered(t *testing.T) {
	for status, want := range map[int]string{200: "admitted", 404: "failed", 500: "failed", 204: "failed"} {
		w := guarded(t, &annotate{})
		w.things.answer(func(rw http.ResponseWriter, r *http.Request) bool {
			if !strings.HasPrefix(r.URL.Path, "/things/guard/") {
				return false
			}
			rw.Header().Set("Content-Type", "application/json")
			rw.WriteHeader(status)
			if status == 200 {
				io.WriteString(rw, `{"home":"listed"}`)
			}
			return true
		})
		w.call("things", "annotate", annotateArgs(true))
		g := decode(t, w.records(chain.KindCallGuard)[0])
		if g["status"] != float64(status) || g["outcome"] != want {
			t.Errorf("an answer of %d: status %v, outcome %v", status, g["status"], g["outcome"])
		}
	}
}
