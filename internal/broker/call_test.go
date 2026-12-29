//go:build unix

package broker

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/whimsey/internal/chain"
	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/shield"
	"github.com/Vasant18/whimsey/internal/strictjson"
	"github.com/Vasant18/whimsey/internal/token"
)

func TestAReadAHeldWriteAndAResume(t *testing.T) {
	w := start(t)
	out, err := w.call("github", "get_issue", map[string]any{"repo": "acme/support", "number": 1})
	must(t, err)
	data, _ := out.Result.Data.(map[string]any)
	if out.Pending || data["title"] != "Login fails" || !out.Result.Untrusted || out.CallID == "" {
		t.Fatalf("%+v", out)
	}
	w.plane.mu.Lock()
	w.plane.approvals = map[string]*approval{}
	w.plane.mu.Unlock()

	held := w.held("Fixed in the next release.")
	status, err := w.b.Status(context.Background(), w.claims(agent), held.CallID, 0)
	must(t, err)
	if status.Status != "pending" || status.Tool != "comment_issue" {
		t.Fatalf("%+v", status)
	}
	// Not yet approved: the resume waits and nothing is sent.
	again, err := w.resume(held.CallID)
	must(t, err)
	if !again.Pending || again.CallID != held.CallID || w.comments() != 0 {
		t.Fatalf("%+v, %d comments", again, w.comments())
	}
	w.plane.set(t, held.Approval, shield.Approved)
	if status, _ = w.b.Status(context.Background(), w.claims(agent), held.CallID, 0); status.Status != "approved" {
		t.Fatalf("%+v", status)
	}
	done, err := w.resume(held.CallID)
	must(t, err)
	if done.Pending || done.CallID != held.CallID || w.comments() != 1 {
		t.Fatalf("%+v, %d comments", done, w.comments())
	}
	if status, _ = w.b.Status(context.Background(), w.claims(agent), held.CallID, 0); status.Status != "done" {
		t.Fatalf("%+v", status)
	}
	report, err := chain.Verify(w.data, chain.Options{})
	must(t, err)
	if len(report.Unproven) != 0 {
		t.Errorf("unproven: %v", report.Unproven)
	}
	for _, kind := range []chain.Kind{chain.KindCallIntent, chain.KindCallResult, chain.KindCallHeld} {
		if len(w.records(kind)) == 0 {
			t.Errorf("no %s", kind)
		}
	}
	// What a tool marks as content is recorded as a hash and a length.
	for _, r := range w.records("") {
		if strings.Contains(r, "Fixed in the next release") || strings.Contains(r, "Login fails") {
			t.Errorf("content in a record: %s", r)
		}
	}
}

func TestSealedRefusesEverything(t *testing.T) {
	w := start(t)
	held := w.held("Before the seal.")
	w.plane.set(t, held.Approval, shield.Approved)
	w.b.Seal()
	asked, sent := w.plane.asked(), w.sent()

	_, err := w.call("github", "get_issue", map[string]any{"repo": "acme/support", "number": 1})
	wantCode(t, err, model.CodeSealed)
	_, err = w.call("things", "peek", map[string]any{"text": "x"})
	wantCode(t, err, model.CodeSealed)
	_, err = w.resume(held.CallID)
	wantCode(t, err, model.CodeSealed)
	_, err = w.b.Status(context.Background(), w.claims(agent), held.CallID, 0)
	wantCode(t, err, model.CodeSealed)
	_, err = w.b.Tools(w.claims(agent))
	wantCode(t, err, model.CodeSealed)
	if w.plane.asked() != asked || w.sent() != sent {
		t.Errorf("asked %d, sent %d", w.plane.asked()-asked, w.sent()-sent)
	}
	if w.b.Ready() != model.CodeSealed || !w.b.Report().Sealed {
		t.Error("reports unsealed")
	}
	// An open vault serves nothing until what an unseal needs is done.
	must(t, w.b.vault.UnsealKeyFile(w.keyFile))
	_, err = w.call("things", "peek", map[string]any{"text": "x"})
	wantCode(t, err, model.CodeSealed)
	_, err = w.resume(held.CallID)
	wantCode(t, err, model.CodeSealed)
	if w.plane.asked() != asked || w.sent() != sent {
		t.Error("served before it was ready")
	}
	// A restart is sealed too.
	w.b.Close()
	b, err := New(w.options)
	must(t, err)
	defer b.Close()
	must(t, b.SetConnections(w.links))
	_, err = b.Call(context.Background(), w.claims(agent), callBody(t, "things", "peek", map[string]any{"text": "x"}))
	wantCode(t, err, model.CodeSealed)
	if w.sent() != sent {
		t.Error("a sealed broker sent")
	}
}

func TestOnlyVerifiedClaimsAreServed(t *testing.T) {
	w := start(t)
	forged := token.Claims{Agent: agent, ID: "jti-forged0000"}
	_, err := w.b.Call(context.Background(), forged, callBody(t, "things", "peek", map[string]any{"text": "x"}))
	wantCode(t, err, model.CodeUnauthenticated)
	_, err = w.b.Tools(forged)
	wantCode(t, err, model.CodeUnauthenticated)
	held := w.held("One.")
	_, err = w.b.Resume(context.Background(), forged, held.CallID)
	wantCode(t, err, model.CodeUnauthenticated)
}

// Whatever AgentShield answers, only a run that satisfies the floor is run.
func TestNeverLooserThanPolicy(t *testing.T) {
	w := start(t, func(o *Options) {
		o.Limits = Limits{CallsPerMinute: 1000, ExternalWritesPerDay: 1000, HeldPerAgent: 1000, HeldTotal: 1000}
	})
	n := 0
	for _, action := range []shield.Action{shield.Refuse, shield.Run, shield.Hold, shield.Action(7)} {
		for _, step := range []string{"", "role", "approved", "plane-ask"} {
			for _, approvalID := range []string{"", strings.Repeat("a", 32)} {
				for _, failed := range []bool{false, true} {
					for _, inside := range []bool{false, true} {
						n++
						w.plane.answer(func(token.Claims, []byte) (shield.Decision, error) {
							d := shield.Decision{Action: action, Step: step, Approval: approvalID, ExpiresMs: w.clock.Now().Add(time.Minute).UnixMilli()}
							if failed {
								return d, &model.Error{Code: model.CodeDenied, Message: "no"}
							}
							return d, nil
						})
						before := len(w.things.requests())
						out, err := w.call("things", "poke", map[string]any{"text": strings.Repeat("x", n), "inside": inside})
						ran := len(w.things.requests()) > before
						want := !failed && action == shield.Run && (inside || step == "approved" && approvalID != "")
						if ran != want {
							t.Fatalf("action %d step %q approval %q failed %v inside %v: ran %v (%+v %v)",
								action, step, approvalID, failed, inside, ran, out, err)
						}
						if !ran && !out.Pending && err == nil {
							t.Fatalf("action %d: neither run, held nor refused", action)
						}
					}
				}
			}
		}
	}
}

func TestFloorNeedsSpentApproval(t *testing.T) {
	w := start(t)
	w.plane.answer(func(token.Claims, []byte) (shield.Decision, error) {
		return shield.Decision{Action: shield.Run, Step: "role"}, nil
	})
	for _, c := range []struct {
		conn, tool string
		args       map[string]any
	}{
		{"github", "comment_issue", comment("acme/docs", "External.")},
		{"things", "poke", map[string]any{"text": "external"}},
		// Irreversible has a floor wherever it goes.
		{"things", "purge", map[string]any{"text": "all", "inside": true}},
	} {
		before := w.sent()
		_, err := w.call(c.conn, c.tool, c.args)
		wantCode(t, err, model.CodeFloorNotMet)
		if w.sent() != before {
			t.Errorf("%s ran", c.tool)
		}
		if _, effect, _ := model.ParseCallTree(w.plane.trees[len(w.plane.trees)-1]); effect.Tool != c.tool {
			t.Fatal("another tree")
		}
		if ctx, _, _ := model.ParseCallTree(w.plane.trees[len(w.plane.trees)-1]); ctx.Floor != model.FloorAsk {
			t.Errorf("%s was not sent with a floor", c.tool)
		}
	}
	// The operator may lift the floor of a named irreversible tool.
	lifted := w.links
	lifted[1].Connection.Unattended = []string{"purge"}
	lifted[1].Connection.Version = "1111111111111111"
	must(t, w.b.SetConnections(lifted))
	_, err := w.call("things", "purge", map[string]any{"text": "all"})
	must(t, err)

	// A held call that AgentShield later allows without its approval stays.
	for i, d := range []shield.Decision{
		{Action: shield.Run, Step: "role"},
		{Action: shield.Run, Step: "approved", Approval: strings.Repeat("f", 32)},
		{Action: shield.Run, Step: "approved"},
	} {
		w.plane.answer(nil)
		held := w.held(fmt.Sprintf("Held %d.", i))
		w.plane.answer(func(token.Claims, []byte) (shield.Decision, error) { return d, nil })
		_, err := w.resume(held.CallID)
		if code(err) != model.CodeFloorNotMet {
			t.Errorf("%+v: %v", d, err)
		}
	}
	if w.comments() != 0 {
		t.Error("a held call ran without its approval")
	}
}

func TestControlPlaneFailureRefuses(t *testing.T) {
	mode := ""
	cp := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		switch mode {
		case "500":
			rw.WriteHeader(500)
		case "403":
			rw.WriteHeader(403)
		case "garbage":
			io.WriteString(rw, `{"decision":"allow"`)
		case "extra":
			io.WriteString(rw, `{"decision":"allow","step":"role","rule":"","agent":"support-agent","extra":1}`)
		case "another agent":
			io.WriteString(rw, `{"decision":"allow","step":"role","rule":"","agent":"admin-agent"}`)
		case "stall":
			// The body is read, so that the server notices the caller leave.
			io.Copy(io.Discard, r.Body)
			<-r.Context().Done()
		case "redirect":
			http.Redirect(rw, r, "/elsewhere", http.StatusTemporaryRedirect)
		}
	}))
	defer cp.Close()
	client, err := shield.New(shield.Config{URL: cp.URL, PlaneToken: strings.Repeat("plane-", 4), Timeout: 2 * time.Second})
	must(t, err)
	w := start(t, func(o *Options) { o.Shield = client })
	for m, want := range map[string]model.Code{
		"500": model.CodeControlPlaneUnavailable, "403": model.CodeControlPlaneRefused,
		"garbage": model.CodeControlPlaneRefused, "extra": model.CodeControlPlaneRefused,
		"another agent": model.CodeControlPlaneRefused, "stall": model.CodeControlPlaneUnavailable,
		"redirect": model.CodeControlPlaneRefused, "": model.CodeControlPlaneRefused,
	} {
		mode = m
		for _, c := range [][2]string{{"peek", "read"}, {"poke", "write"}} {
			_, err := w.call("things", c[0], map[string]any{"text": m + c[1]})
			if code(err) != want {
				t.Errorf("%q %s: %v", m, c[0], err)
			}
		}
	}
	cp.Close()
	_, err = w.call("things", "peek", map[string]any{"text": "gone"})
	wantCode(t, err, model.CodeControlPlaneUnavailable)
	if w.sent() != 0 || len(w.b.Calls(false, false)) != 0 {
		t.Errorf("sent %d", w.sent())
	}
	if len(w.records(chain.KindCallRefused)) == 0 {
		t.Error("no refusal was recorded")
	}
}

func TestBoundsCheckedTwice(t *testing.T) {
	w := start(t)
	checks := 0
	var failAt int
	w.fake.check = func(model.Effect) error {
		if checks++; checks == failAt {
			return &model.Error{Code: model.CodeBoundViolation, Message: "no longer", Field: "text"}
		}
		return nil
	}
	// The second check is the one before execution.
	checks, failAt = 0, 2
	_, err := w.call("things", "peek", map[string]any{"text": "a"})
	wantCode(t, err, model.CodeBoundViolation)
	if w.sent() != 0 || w.plane.asked() != 1 {
		t.Fatalf("sent %d asked %d", w.sent(), w.plane.asked())
	}
	checks, failAt = 0, 1
	_, err = w.call("things", "peek", map[string]any{"text": "b"})
	wantCode(t, err, model.CodeBoundViolation)
	if w.plane.asked() != 1 {
		t.Fatal("asked about a call outside its bounds")
	}
	// And the real connector's bounds are those of the connection.
	_, err = w.call("github", "get_issue", map[string]any{"repo": "acme/secret", "number": 1})
	wantCode(t, err, model.CodeBoundViolation)

	// A held call is checked again when it runs.
	checks, failAt = 0, 0
	out, err := w.call("things", "poke", map[string]any{"text": "c"})
	must(t, err)
	w.plane.set(t, out.Approval, shield.Approved)
	checks, failAt = 0, 1
	_, err = w.resume(out.CallID)
	wantCode(t, err, model.CodeBoundViolation)
	if w.sent() != 0 {
		t.Fatal("sent")
	}
	checks, failAt = 0, 0
	_, err = w.resume(out.CallID)
	wantCode(t, err, model.CodeCallStale)
}

func TestUserConnectionAgents(t *testing.T) {
	w := start(t)
	links := w.links
	links[1].Connection.Mode, links[1].Connection.User = connector.ModeUser, "pat@acme.example"
	links[1].Connection.Agents = []string{"pats-agent"}
	links[0].Connection.Agents = []string{agent} // a shared connection with a list
	must(t, w.b.SetConnections(links))
	asked := w.plane.asked()
	for who, want := range map[string]map[string]model.Code{
		"pats-agent":    {"things": "", "github": model.CodeNotFound},
		agent:           {"things": model.CodeNotFound, "github": ""},
		"another-agent": {"things": model.CodeNotFound, "github": model.CodeNotFound},
	} {
		for conn, expected := range want {
			tool, args := "peek", map[string]any{"text": who}
			if conn == "github" {
				tool, args = "get_issue", map[string]any{"repo": "acme/support", "number": 1}
			}
			_, err := w.b.Call(context.Background(), w.claims(who), callBody(t, conn, tool, args))
			if code(err) != expected {
				t.Errorf("%s on %s: %v", who, conn, err)
			}
		}
		tools, err := w.b.Tools(w.claims(who))
		must(t, err)
		for _, tool := range tools {
			if want[tool.Connection] != "" {
				t.Errorf("%s is shown %s:%s", who, tool.Connection, tool.Info.Name)
			}
		}
	}
	if w.plane.asked() != asked+2 {
		t.Errorf("AgentShield was asked %d times", w.plane.asked()-asked)
	}
	links[1].Connection.Agents = []string{}
	if err := w.b.SetConnections(links); err == nil {
		t.Error("an empty list of agents was taken")
	}
}

func TestToolsAreThoseTheScopesAllow(t *testing.T) {
	w := start(t)
	tools, err := w.b.Tools(w.claims(agent, "github:get_*", "things:peek"))
	must(t, err)
	var got []string
	for _, tool := range tools {
		got = append(got, tool.Connection+":"+tool.Info.Name)
	}
	want := []string{"github:get_file", "github:get_issue", "github:get_pull_request", "things:peek"}
	if !slices.Equal(got, want) {
		t.Errorf("%v", got)
	}
	// An absent claim is not narrowing; an empty one allows nothing.
	if tools, _ = w.b.Tools(w.claims(agent)); len(tools) != 10 {
		t.Errorf("%d tools with no scopes", len(tools))
	}
	if tools, _ = w.b.Tools(w.claims(agent, []string{}...)); len(tools) != 0 {
		t.Errorf("%d tools with empty scopes", len(tools))
	}
}

func TestTaintFollowsAgent(t *testing.T) {
	w := start(t)
	tainted := func(who string) bool {
		t.Helper()
		_, err := w.b.Call(context.Background(), w.claims(who), callBody(t, "things", "poke", map[string]any{"text": "probe " + model.NewHexID(), "inside": true}))
		must(t, err)
		ctx, _, err := model.ParseCallTree(w.plane.trees[len(w.plane.trees)-1])
		must(t, err)
		return ctx.Tainted
	}
	if tainted(agent) {
		t.Fatal("tainted before anything was read")
	}
	_, err := w.call("things", "peek", map[string]any{"text": "read"})
	must(t, err)
	w.plane.answer(func(token.Claims, []byte) (shield.Decision, error) {
		return shield.Decision{Action: shield.Run, Step: "role"}, nil
	})
	if !tainted(agent) || tainted("other-agent") {
		t.Fatal("the taint is the reader's")
	}
	// A new token and a new process change nothing.
	w.restart()
	if !tainted(agent) {
		t.Fatal("lost in a restart")
	}
	// An internal write of a tainted agent is what the shipped policy asks about.
	w.plane.answer(nil)
	out, err := w.call("things", "poke", map[string]any{"text": "after", "inside": true})
	must(t, err)
	if !out.Pending {
		t.Fatal("a tainted write ran")
	}
	w.plane.answer(func(token.Claims, []byte) (shield.Decision, error) {
		return shield.Decision{Action: shield.Run, Step: "role"}, nil
	})
	w.clock.Advance(59 * time.Minute)
	if !tainted(agent) {
		t.Fatal("the window is an hour")
	}
	// A clock that goes back does not shorten it.
	w.clock.Advance(-30 * time.Minute)
	if !tainted(agent) {
		t.Fatal("lost when the clock went back")
	}
	w.clock.Advance(92 * time.Minute)
	if tainted(agent) {
		t.Fatal("still tainted after the window")
	}
	_, err = w.call("things", "peek", map[string]any{"text": "again"})
	must(t, err)
	must(t, w.b.TaintClear(agent))
	if tainted(agent) || len(w.records(chain.KindTaintClear)) != 1 {
		t.Fatal("not cleared, or not recorded")
	}
	wantCode(t, w.b.TaintClear(agent), model.CodeNotFound)
}

func TestNoAnswerLeavesBeforeItsTaintIsOnDisk(t *testing.T) {
	w := start(t)
	w.things.answer(func(rw http.ResponseWriter, r *http.Request) bool {
		// The state can no longer be written by the time the answer comes.
		breakTaint(t, w)
		return false
	})
	out, err := w.call("things", "peek", map[string]any{"text": "read"})
	wantCode(t, err, model.CodeInternal)
	if out.Result.Data != nil {
		t.Fatal("the content left")
	}
}

func TestDailyLimitSurvivesRestart(t *testing.T) {
	w := start(t, func(o *Options) {
		o.Limits = Limits{CallsPerMinute: 100, ExternalWritesPerDay: 2, HeldPerAgent: 20, HeldTotal: 200}
	})
	write := func(who, text string) error {
		t.Helper()
		out, err := w.b.Call(context.Background(), w.claims(who), callBody(t, "things", "poke", map[string]any{"text": text}))
		if err != nil {
			return err
		}
		if out.Pending {
			w.plane.set(t, out.Approval, shield.Approved)
			_, err = w.b.Resume(context.Background(), w.claims(who), out.CallID)
		}
		return err
	}
	must(t, write(agent, "one"))
	// A failed send counts too.
	w.things.answer(func(rw http.ResponseWriter, r *http.Request) bool { rw.WriteHeader(422); return true })
	wantCode(t, write(agent, "two"), model.CodeUpstreamError)
	w.things.answer(nil)
	wantCode(t, write(agent, "three"), model.CodeRateLimited)
	w.restart()
	wantCode(t, write(agent, "four"), model.CodeRateLimited)
	// The clock going back opens no new day.
	w.clock.Advance(-24 * time.Hour)
	wantCode(t, write(agent, "five"), model.CodeRateLimited)
	// Internal writes and reads are not counted.
	_, err := w.call("things", "peek", map[string]any{"text": "read"})
	must(t, err)
	must(t, write("other-agent", "one"))
	w.clock.Advance(48 * time.Hour)
	must(t, write(agent, "next day"))
}

// Two held calls may not both spend the last write of the day.
func TestDailyLimitHoldsForHeldCalls(t *testing.T) {
	w := start(t, func(o *Options) {
		o.Limits = Limits{CallsPerMinute: 100, ExternalWritesPerDay: 1, HeldPerAgent: 20, HeldTotal: 200}
	})
	a, b := w.held("a"), w.held("b")
	w.plane.set(t, a.Approval, shield.Approved)
	w.plane.set(t, b.Approval, shield.Approved)
	_, err := w.resume(a.CallID)
	must(t, err)
	_, err = w.resume(b.CallID)
	wantCode(t, err, model.CodeRateLimited)
	if w.comments() != 1 {
		t.Fatal(w.comments())
	}
}

func TestCallsAMinute(t *testing.T) {
	w := start(t, func(o *Options) {
		o.Limits = Limits{CallsPerMinute: 2, ExternalWritesPerDay: 9, HeldPerAgent: 20, HeldTotal: 200}
	})
	peek := func() error {
		_, err := w.call("things", "peek", map[string]any{"text": "x"})
		return err
	}
	must(t, peek())
	must(t, peek())
	asked := w.plane.asked()
	err := peek()
	wantCode(t, err, model.CodeRateLimited)
	if e := w.b.asModel(err); e.RetryAfterS < 1 || e.RetryAfterS > 60 || w.plane.asked() != asked {
		t.Errorf("retry %d, asked %d", e.RetryAfterS, w.plane.asked()-asked)
	}
	w.clock.Advance(-time.Hour)
	wantCode(t, peek(), model.CodeRateLimited)
	w.clock.Advance(2 * time.Hour)
	must(t, peek())
}

func TestHeldCallLimits(t *testing.T) {
	w := start(t, func(o *Options) {
		o.Limits = Limits{CallsPerMinute: 100, ExternalWritesPerDay: 9, HeldPerAgent: 2, HeldTotal: 3}
	})
	hold := func(who, text string) error {
		t.Helper()
		out, err := w.b.Call(context.Background(), w.claims(who), callBody(t, "things", "poke", map[string]any{"text": text}))
		if err == nil && !out.Pending {
			t.Fatal("not held")
		}
		return err
	}
	must(t, hold(agent, "1"))
	must(t, hold(agent, "2"))
	asked := w.plane.asked()
	wantCode(t, hold(agent, "3"), model.CodeRateLimited)
	if w.plane.asked() != asked {
		t.Error("asked about a call that could not be held")
	}
	// The same call again is the one already held.
	must(t, hold(agent, "1"))
	must(t, hold("second-agent", "1"))
	wantCode(t, hold("third-agent", "1"), model.CodeRateLimited)
	// A policy that asks about a call with no floor meets the limit too.
	w.plane.answer(func(token.Claims, []byte) (shield.Decision, error) {
		return shield.Decision{Action: shield.Hold, Step: "rule", Approval: strings.Repeat("c", 32), ExpiresMs: w.clock.Now().Add(time.Minute).UnixMilli()}, nil
	})
	_, err := w.call("things", "peek", map[string]any{"text": "asked"})
	wantCode(t, err, model.CodeRateLimited)
	w.plane.answer(nil)
	w.clock.Advance(11 * time.Minute)
	must(t, hold("third-agent", "1"))
}

func TestAnIdenticalCallIsTheHeldOne(t *testing.T) {
	w := start(t)
	first := w.held("Once.")
	asked := w.plane.asked()
	w.plane.set(t, first.Approval, shield.Approved)
	second := w.held("Once.")
	if second.CallID != first.CallID || second.Approval != first.Approval || w.plane.asked() != asked || w.comments() != 0 {
		t.Fatalf("%+v %+v: it asked again or spent the approval", first, second)
	}
	// Another agent's identical call is its own.
	other, err := w.b.Call(context.Background(), w.claims("other-agent"), callBody(t, "github", "comment_issue", comment("acme/docs", "Once.")))
	must(t, err)
	if !other.Pending || other.CallID == first.CallID {
		t.Fatalf("%+v", other)
	}
}

func TestRefusalsAreCountedAndSummarised(t *testing.T) {
	w := start(t)
	for range 3 {
		w.b.Unauthenticated()
		_, err := w.call("nothing", "peek", map[string]any{"text": "x"})
		wantCode(t, err, model.CodeNotFound)
	}
	if len(w.records(chain.KindRefusedSummary)) != 0 {
		t.Fatal("recorded each")
	}
	w.clock.Advance(2 * time.Minute)
	w.b.Tick()
	got := strings.Join(w.records(chain.KindRefusedSummary), "\n")
	for _, want := range []string{`"code":"unauthenticated"`, `"code":"not_found"`, `"count":3`} {
		if !strings.Contains(got, want) {
			t.Errorf("%s not in %s", want, got)
		}
	}
}

func TestBadCallsAreRefused(t *testing.T) {
	w := start(t)
	for _, body := range []string{
		``, `[]`, `{}`, `{"connection":"things","tool":"peek"}`,
		`{"connection":"things","tool":"peek","args":{"text":"x"},"extra":1}`,
		`{"connection":"things","Tool":"peek","args":{"text":"x"}}`,
		`{"connection":"things","tool":"peek","args":{"text":"x","text":"y"}}`,
		`{"connection":"things","tool":"peek","args":{"text":1.5}}`,
		`{"connection":"things","tool":"peek","args":{"text":"x","other":true}}`,
		`{"connection":"things","tool":"peek","args":"x"}`,
	} {
		_, err := w.b.Call(context.Background(), w.claims(agent), []byte(body))
		if code(err) != model.CodeBadRequest {
			t.Errorf("%s: %v", body, err)
		}
	}
	if w.sent() != 0 || w.plane.asked() != 0 {
		t.Error("something went out")
	}
}

// A call whose request was read by the caller is the same call.
func TestACallAlreadyReadIsTheSameCall(t *testing.T) {
	w := start(t)
	ctx := context.Background()
	first := w.held("Once.")
	read, err := strictjson.Decode(callBody(t, "github", "comment_issue", comment("acme/docs", "Once.")), MaxBody)
	must(t, err)
	args, _ := read.(map[string]any)["args"].(map[string]any)
	again, err := w.b.CallTool(ctx, w.claims(agent), "github", "comment_issue", args)
	must(t, err)
	if !again.Pending || again.CallID != first.CallID {
		t.Fatalf("%+v", again)
	}
	_, err = w.b.CallTool(ctx, w.claims(agent), "things", "peek", nil)
	wantCode(t, err, model.CodeBadRequest)
	_, err = w.b.CallTool(ctx, token.Claims{Agent: agent}, "things", "peek", map[string]any{"text": "x"})
	wantCode(t, err, model.CodeUnauthenticated)
	_, err = w.b.CallTool(ctx, w.claims(agent), "things", "nothing", nil)
	wantCode(t, err, model.CodeNotFound)
	w.b.Seal()
	_, err = w.b.CallTool(ctx, w.claims(agent), "things", "peek", map[string]any{"text": "x"})
	wantCode(t, err, model.CodeSealed)
}

func TestAnUnreadableRequestIsCounted(t *testing.T) {
	w := start(t)
	w.b.BadRequest(agent)
	w.b.BadRequest(agent)
	w.clock.Advance(2 * time.Minute)
	w.b.Tick()
	got := strings.Join(w.records(chain.KindRefusedSummary), "\n")
	for _, want := range []string{`"code":"bad_request"`, `"count":2`, `"agent":"` + agent + `"`} {
		if !strings.Contains(got, want) {
			t.Errorf("%s not in %s", want, got)
		}
	}
}
