//go:build unix

package broker

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Vasant18/whimsey/internal/chain"
	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/egress"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/shield"
	"github.com/Vasant18/whimsey/internal/token"
	"github.com/Vasant18/whimsey/internal/vault"
)

func TestHeldCallRunsOnce(t *testing.T) {
	w := start(t)
	held := w.held("Only once.")
	w.plane.set(t, held.Approval, shield.Approved)
	var wg sync.WaitGroup
	codes := make([]model.Code, 8)
	for i := range codes {
		claims := w.claims(agent)
		wg.Go(func() {
			_, err := w.b.Resume(context.Background(), claims, held.CallID)
			codes[i] = code(err)
		})
	}
	wg.Wait()
	ran := 0
	for _, c := range codes {
		switch c {
		case "":
			ran++
		case model.CodeAlreadyRun, model.CodeRateLimited:
		default:
			t.Errorf("code %s", c)
		}
	}
	if ran != 1 || w.comments() != 1 {
		t.Fatalf("%d ran, %d comments", ran, w.comments())
	}
	// Putting the file back as it was changes nothing.
	path := filepath.Join(w.data, "held", held.CallID+".json")
	raw, err := os.ReadFile(path)
	must(t, err)
	old := []byte(strings.Replace(string(raw), `"state":"done"`, `"state":"pending"`, 1))
	for _, restart := range []bool{false, true} {
		must(t, os.WriteFile(path, old, 0o600))
		if restart {
			w.restart()
		}
		_, err := w.resume(held.CallID)
		wantCode(t, err, model.CodeAlreadyRun)
		if w.comments() != 1 {
			t.Fatalf("restart %v: sent again", restart)
		}
	}
	// And a plane that would approve again is not asked.
	asked := w.plane.asked()
	_, err = w.resume(held.CallID)
	wantCode(t, err, model.CodeAlreadyRun)
	if w.plane.asked() != asked {
		t.Error("asked again")
	}
}

// An identical call that arrives while a resume is under way cannot take the
// approval from it.
func TestConcurrentCallAndResumeSendOnce(t *testing.T) {
	w := start(t)
	for i := range 5 {
		body := "Race " + strings.Repeat("!", i)
		held := w.held(body)
		w.plane.set(t, held.Approval, shield.Approved)
		var wg sync.WaitGroup
		before := w.comments()
		for range 3 {
			claims := w.claims(agent)
			wg.Go(func() { w.b.Resume(context.Background(), claims, held.CallID) })
			wg.Go(func() {
				w.b.Call(context.Background(), claims, callBody(t, "github", "comment_issue", comment("acme/docs", body)))
			})
		}
		wg.Wait()
		if w.comments() != before+1 {
			t.Fatalf("%d comments for one approval", w.comments()-before)
		}
	}
}

func TestStaleHeldCallNeverRuns(t *testing.T) {
	w := start(t)
	// Expired, by one millisecond.
	held := w.held("late")
	w.plane.set(t, held.Approval, shield.Approved)
	w.clock.Advance(10 * time.Minute)
	asked := w.plane.asked()
	_, err := w.resume(held.CallID)
	wantCode(t, err, model.CodeCallExpired)
	_, err = w.resume(held.CallID)
	wantCode(t, err, model.CodeCallExpired)
	if status, _ := w.b.Status(context.Background(), w.claims(agent), held.CallID, 0); status.Status != "expired" {
		t.Errorf("status %s", status.Status)
	}

	// The connection changed.
	changes := map[string]func(c *connector.Connection){
		"version": func(c *connector.Connection) { c.Version = "1111111111111111" },
		"repo removed": func(c *connector.Connection) {
			c.Bounds.Repos, c.Version = []string{"acme/support"}, "2222222222222222"
		},
		"agent removed":  func(c *connector.Connection) { c.Agents, c.Version = []string{"someone"}, "3333333333333333" },
		"rights removed": func(c *connector.Connection) { c.Bounds.PermissionsMax = map[string]string{"issues": "read"} },
	}
	for name, change := range changes {
		links := append([]Link(nil), w.links...)
		must(t, w.b.SetConnections(links))
		w.clock.Advance(time.Minute)
		held = w.held("changed " + name)
		w.plane.set(t, held.Approval, shield.Approved)
		change(&links[0].Connection)
		must(t, w.b.SetConnections(links))
		asked = w.plane.asked()
		_, err = w.resume(held.CallID)
		if code(err) != model.CodeCallStale {
			t.Errorf("%s: %v", name, err)
		}
		if w.plane.asked() != asked {
			t.Errorf("%s: the approval was spent", name)
		}
	}
	// The connection is gone.
	must(t, w.b.SetConnections(w.links))
	held = w.held("gone")
	w.plane.set(t, held.Approval, shield.Approved)
	must(t, w.b.SetConnections(w.links[1:]))
	_, err = w.resume(held.CallID)
	wantCode(t, err, model.CodeCallStale)

	// Denied by a person.
	must(t, w.b.SetConnections(w.links))
	held = w.held("denied")
	w.plane.set(t, held.Approval, shield.Denied)
	if status, _ := w.b.Status(context.Background(), w.claims(agent), held.CallID, 0); status.Status != "denied" {
		t.Errorf("status %s", status.Status)
	}
	_, err = w.resume(held.CallID)
	wantCode(t, err, model.CodeApprovalDenied)
	w.plane.set(t, held.Approval, shield.Approved)
	_, err = w.resume(held.CallID)
	wantCode(t, err, model.CodeApprovalDenied)

	// The approval it was held on is gone: a new one is not taken for it.
	held = w.held("replaced")
	w.plane.set(t, held.Approval, shield.Used)
	_, err = w.resume(held.CallID)
	wantCode(t, err, model.CodeCallStale)
	if w.comments() != 0 {
		t.Fatalf("%d comments", w.comments())
	}
}

// The process dies at each step of a write; the write goes out at most once.
func TestCrashNeverReplays(t *testing.T) {
	type died struct{}
	for _, point := range []string{"authorized", "executing", "intent recorded", "sent", "result recorded"} {
		for _, direct := range []bool{false, true} {
			if direct && (point == "authorized" || point == "executing") {
				continue
			}
			w := start(t)
			var id string
			var run func() error
			args := comment("acme/docs", "Survives "+point)
			if direct {
				args = comment("acme/support", "Survives "+point) // internal: no person
				run = func() error { _, err := w.call("github", "comment_issue", args); return err }
			} else {
				held := w.held("Survives " + point)
				w.plane.set(t, held.Approval, shield.Approved)
				id = held.CallID
				run = func() error { _, err := w.resume(id); return err }
			}
			w.b.crash = func(at string) {
				if at == point {
					panic(died{})
				}
			}
			func() {
				defer func() {
					if _, ok := recover().(died); !ok {
						t.Fatalf("%s: did not stop there", point)
					}
				}()
				run()
			}()
			w.kill()
			sent := w.comments()
			if !direct {
				_, err := w.resume(id)
				switch point {
				case "authorized":
					wantCode(t, err, model.CodeCallStale)
				default:
					wantCode(t, err, model.CodeAlreadyRun)
				}
				if w.comments() != sent {
					t.Fatalf("%s: sent again", point)
				}
			}
			if sent > 1 || sent == 0 && (point == "sent" || point == "result recorded") {
				t.Fatalf("%s direct %v: %d sends", point, direct, sent)
			}
			// What is not known to have finished is listed for a person.
			open := w.b.Calls(false, true)
			unknown := point == "executing" || point == "intent recorded" || point == "sent"
			if unknown != (len(open) == 1) {
				t.Fatalf("%s direct %v: unresolved %v", point, direct, open)
			}
			if unknown {
				must(t, w.b.Resolve(open[0].ID, sent == 1))
				if len(w.b.Calls(false, true)) != 0 {
					t.Error("still unresolved")
				}
				w.restart()
				if len(w.b.Calls(false, true)) != 0 {
					t.Error("unresolved again after a restart")
				}
				wantCode(t, w.b.Resolve(open[0].ID, true), model.CodeNotFound)
			}
		}
	}
}

func TestAnUnansweredWriteIsUnknownNotRetried(t *testing.T) {
	w := start(t)
	hang := func(rw http.ResponseWriter, r *http.Request) bool {
		conn, _, err := rw.(http.Hijacker).Hijack()
		must(t, err)
		conn.Close()
		return true
	}
	for name, c := range map[string]struct {
		reply func(http.ResponseWriter, *http.Request) bool
		want  model.Code
	}{
		"no answer": {hang, model.CodeOutcomeUnknown},
		"502":       {func(rw http.ResponseWriter, r *http.Request) bool { rw.WriteHeader(502); return true }, model.CodeOutcomeUnknown},
		"422":       {func(rw http.ResponseWriter, r *http.Request) bool { rw.WriteHeader(422); return true }, model.CodeUpstreamError},
	} {
		w.things.answer(c.reply)
		before := len(w.things.requests())
		out, err := w.call("things", "poke", map[string]any{"text": name, "inside": true})
		wantCode(t, err, c.want)
		if len(w.things.requests()) != before+1 {
			t.Errorf("%s: %d requests", name, len(w.things.requests())-before)
		}
		unresolved := false
		for _, v := range w.b.Calls(false, true) {
			unresolved = unresolved || v.ID == out.CallID
		}
		if unresolved != (c.want == model.CodeOutcomeUnknown) {
			t.Errorf("%s: unresolved %v", name, unresolved)
		}
	}
	// A read that fails is only a failure.
	w.things.answer(hang)
	_, err := w.call("things", "peek", map[string]any{"text": "x"})
	wantCode(t, err, model.CodeUpstreamError)
	// An answer that cannot be read does not undo an accepted write.
	w.things.answer(func(rw http.ResponseWriter, r *http.Request) bool {
		rw.Header().Set("Content-Type", "text/html")
		rw.Write([]byte("<p>ok"))
		return true
	})
	out, err := w.call("things", "poke", map[string]any{"text": "unread", "inside": true})
	must(t, err)
	if out.Result.Data != nil || len(out.Result.Notes) == 0 {
		t.Errorf("%+v", out.Result)
	}
}

func TestIntentBeforeNetwork(t *testing.T) {
	w := start(t)
	var intents []int
	watch := func(http.ResponseWriter, *http.Request) bool {
		intents = append(intents, len(w.records(chain.KindCallIntent)))
		return false
	}
	// Also before the token is asked for.
	w.github.Override(watch)
	w.things.answer(watch)
	_, err := w.call("github", "get_issue", map[string]any{"repo": "acme/support", "number": 1})
	must(t, err)
	if len(intents) != 2 || intents[0] != 1 || intents[1] != 1 {
		t.Fatalf("intents on disk at each request: %v", intents)
	}
	_, err = w.call("things", "peek", map[string]any{"text": "x"})
	must(t, err)
	if len(intents) != 3 || intents[2] != 2 {
		t.Fatalf("%v", intents)
	}
	// No record, no call.
	sent := w.sent()
	must(t, w.b.chain.Close())
	_, err = w.call("things", "peek", map[string]any{"text": "y"})
	wantCode(t, err, model.CodeChainUnavailable)
	if w.sent() != sent || w.b.Ready() != model.CodeChainUnavailable {
		t.Error("sent without a record")
	}
}

// forms are a secret as it might be given away.
func forms(secret string) []string {
	return []string{secret, base64.StdEncoding.EncodeToString([]byte(secret)), url.QueryEscape(secret),
		hex.EncodeToString([]byte(secret))}
}

func TestNoSecretLeaves(t *testing.T) {
	w := start(t)
	var secrets []string
	secrets = append(secrets, forms(toolKey)...)
	for _, line := range strings.Split(string(appPEM()), "\n") {
		if len(line) == 64 {
			secrets = append(secrets, line)
		}
	}
	var seen []string
	show := func(v any, err error) {
		t.Helper()
		data, e := json.Marshal(v)
		must(t, e)
		seen = append(seen, string(data))
		if err != nil {
			e := w.b.asModel(err)
			data, _ := json.Marshal(e)
			seen = append(seen, err.Error(), string(data))
		}
	}
	// A provider that gives back what it was sent, and the token GitHub mints.
	var minted []string
	echo := func(rw http.ResponseWriter, r *http.Request) bool {
		auth := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		minted = append(minted, auth)
		rw.Header().Set("Content-Type", "application/json")
		data, _ := json.Marshal(map[string]any{"text": "you sent " + auth, "title": auth, "body": base64.StdEncoding.EncodeToString([]byte(auth))})
		rw.Write(data)
		return true
	}
	w.things.answer(echo)
	out, err := w.call("things", "peek", map[string]any{"text": "echo"})
	show(out, err)
	w.github.Override(func(rw http.ResponseWriter, r *http.Request) bool {
		if strings.HasSuffix(r.URL.Path, "/access_tokens") {
			return false
		}
		return echo(rw, r)
	})
	out, err = w.call("github", "get_issue", map[string]any{"repo": "acme/support", "number": 1})
	show(out, err)
	w.github.Override(nil)
	w.things.answer(func(rw http.ResponseWriter, r *http.Request) bool {
		rw.WriteHeader(401)
		rw.Write([]byte(r.Header.Get("Authorization")))
		return true
	})
	show(w.call("things", "peek", map[string]any{"text": "refused"}))
	w.things.answer(nil)

	// An agent that knows a secret cannot send it, in any form, whole or cut.
	before := w.sent()
	for _, text := range append(forms(toolKey), "key: "+toolKey+" end", minted[len(minted)-1]) {
		out, err := w.call("things", "poke", map[string]any{"text": text, "inside": true})
		wantCode(t, err, model.CodeSecretInRequest)
		show(out, err)
	}
	pemLine := secrets[len(forms(toolKey))]
	show(w.call("github", "comment_issue", comment("acme/support", pemLine)))
	out, err = w.call("github", "create_issue", map[string]any{"repo": "acme/support", "title": toolKey[:17], "body": toolKey[17:]})
	wantCode(t, err, model.CodeSecretInRequest)
	show(out, err)
	// Parts too short to be known alone, in two fields that are read in turn.
	short := "sh-" + strings.Repeat("Wd6t", 3) + "x"
	_, err = w.b.CredentialAdd("short", vault.KindAPIKey, []string{w.things.URL}, nil, document(t, map[string]any{"value": short}))
	must(t, err)
	for _, parts := range [][2]string{{short[:8], short[8:]}, {short[8:], short[:8]}} {
		_, err = w.call("github", "create_issue", map[string]any{"repo": "acme/support", "title": parts[0], "body": parts[1]})
		wantCode(t, err, model.CodeSecretInRequest)
	}
	secrets = append(secrets, forms(short)...)
	if w.sent() != before {
		t.Fatal("a secret went out")
	}
	// And a secret stored after a call was held stops it.
	later := "later-" + strings.Repeat("Jm4k", 8)
	held := w.held("the word is " + later)
	_, err = w.b.CredentialAdd("later", vault.KindAPIKey, []string{w.things.URL}, nil, document(t, map[string]any{"value": later}))
	must(t, err)
	w.plane.set(t, held.Approval, shield.Approved)
	out, err = w.resume(held.CallID)
	wantCode(t, err, model.CodeSecretInRequest)
	show(out, err)
	if w.comments() != 0 {
		t.Fatal("sent")
	}

	// A lease's answer holds no stored credential either, and nor does what is
	// said of it.
	w.links[0].Connection.Version = "00000000000000aa"
	w.links[0].Connection.Lease = &connector.Lease{Grants: []connector.Grant{{Name: "triage", Agents: []string{"fix-bot"}, MaxMinutes: 5,
		Repositories: []string{"acme/support"}, Permissions: map[string]string{"issues": "read"}}}}
	must(t, w.b.SetConnections(w.links))
	_, value := w.borrow("fix-bot", "triage", 5)
	show(value, nil)
	show(w.b.Leases(), nil)

	show(w.b.Report(), nil)
	show(w.b.Calls(false, false), nil)
	show(w.b.TaintList(), nil)
	revoked, err := w.b.Revoke(context.Background(), "")
	show(revoked, err)
	w.b.logf("an error that quotes %s", toolKey)
	seen = append(seen, w.logs...)
	seen = append(seen, w.records("")...)
	must(t, filepath.WalkDir(w.data, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		data, err := os.ReadFile(p)
		seen = append(seen, p+": "+string(data))
		return err
	}))
	secrets = append(secrets, minted...)
	for _, s := range seen {
		for _, secret := range secrets {
			if len(secret) > 0 && strings.Contains(s, secret) {
				t.Errorf("a secret in: %.120s", s)
			}
		}
	}
	if len(minted) < 2 || len(w.records(chain.KindLeakResponse)) == 0 || len(w.records(chain.KindLeakEffect)) == 0 {
		t.Errorf("minted %d; the leaks were not recorded", len(minted))
	}
}

func TestHeldCallSurvivesARestartAndARekey(t *testing.T) {
	w := start(t)
	held := w.held("Kept.")
	next := w.keyFile + "-next"
	must(t, w.b.Rekey(vault.KeyOptions{Source: vault.SourceKeyFile, KeyFile: next}, func([]string) error { return nil }))
	if len(w.records(chain.KindVaultRekey)) != 1 {
		t.Error("not recorded")
	}
	w.keyFile = next
	w.restart()
	w.plane.set(t, held.Approval, shield.Approved)
	_, err := w.resume(held.CallID)
	must(t, err)
	if w.comments() != 1 {
		t.Fatal(w.comments())
	}
}

func TestSweepExpiresAndForgets(t *testing.T) {
	w := start(t)
	held := w.held("Forgotten.")
	w.clock.Advance(11 * time.Minute)
	w.b.Tick()
	if len(w.records(chain.KindCallCancelled)) != 1 || len(w.b.Calls(true, false)) != 0 {
		t.Fatal("not expired")
	}
	w.clock.Advance(25 * time.Hour)
	w.b.Tick()
	_, err := w.resume(held.CallID)
	wantCode(t, err, model.CodeNotFound)
}

func TestAnotherAgentFindsNothing(t *testing.T) {
	w := start(t)
	held := w.held("Mine.")
	w.plane.set(t, held.Approval, shield.Approved)
	other := w.claims("other-agent")
	for _, id := range []string{held.CallID, model.NewCallID(), "call_../../vault", ""} {
		_, err := w.b.Resume(context.Background(), other, id)
		wantCode(t, err, model.CodeNotFound)
		if e := w.b.asModel(err); e.CallID != "" {
			t.Errorf("the ID came back: %s", e.CallID)
		}
		_, err = w.b.Status(context.Background(), other, id, 0)
		wantCode(t, err, model.CodeNotFound)
	}
	if w.comments() != 0 {
		t.Fatal("sent")
	}
	_, err := w.resume(held.CallID)
	must(t, err)
	_, err = w.b.Resume(context.Background(), other, held.CallID)
	wantCode(t, err, model.CodeNotFound)
}

// Two calls under way at once may not both take the last write of the day.
func TestTheLastWriteOfTheDayIsTakenOnce(t *testing.T) {
	w := start(t, func(o *Options) {
		o.Limits = Limits{CallsPerMinute: 100, ExternalWritesPerDay: 1, HeldPerAgent: 20, HeldTotal: 200}
	})
	var arrived sync.WaitGroup
	arrived.Add(2)
	gate := &gatedPlane{plane: w.plane, arrived: &arrived}
	w.b.shield = gate
	var wg sync.WaitGroup
	codes := make([]model.Code, 2)
	for i := range codes {
		claims := w.claims(agent)
		wg.Go(func() {
			_, err := w.b.Call(context.Background(), claims, callBody(t, "things", "poke", map[string]any{"text": strings.Repeat("y", i+1)}))
			codes[i] = code(err)
		})
	}
	wg.Wait()
	if len(w.things.requests()) != 1 || codes[0] == codes[1] {
		t.Fatalf("%d sent, %v", len(w.things.requests()), codes)
	}
}

// gatedPlane answers only when both calls have asked, so both are past the
// first check.
type gatedPlane struct {
	*plane
	arrived *sync.WaitGroup
}

func (g *gatedPlane) Authorize(context.Context, token.Claims, []byte) (shield.Decision, error) {
	g.arrived.Done()
	g.arrived.Wait()
	return shield.Decision{Action: shield.Run, Step: "approved", Approval: strings.Repeat("a", 32)}, nil
}

// A provider may answer 200 and not say whether it did the work. The connector
// says so, and the call is kept as unresolved rather than as failed.
func TestAnAnswerThatDoesNotSayWhatBecameOfAWrite(t *testing.T) {
	w := start(t)
	w.things.answer(func(rw http.ResponseWriter, r *http.Request) bool {
		rw.Header().Set("Content-Type", "application/json")
		rw.Write([]byte(`{"unsure":true}`))
		return true
	})
	out, err := w.call("things", "poke", map[string]any{"text": "x", "inside": true})
	wantCode(t, err, model.CodeOutcomeUnknown)
	if left := w.b.Calls(false, true); len(left) != 1 || left[0].ID != out.CallID {
		t.Errorf("unresolved: %v", left)
	}
	// A read has nothing to leave unresolved.
	_, err = w.call("things", "peek", map[string]any{"text": "x"})
	wantCode(t, err, model.CodeOutcomeUnknown)
	if left := w.b.Calls(false, true); len(left) != 1 {
		t.Errorf("unresolved: %v", left)
	}
}

// An answer too large to read does not say what became of a write.
func TestAnOversizedAnswerToAWrite(t *testing.T) {
	w := start(t, func(o *Options) { o.Network = egress.Options{MaxResponse: 1 << 12} })
	status := 0
	w.things.answer(func(rw http.ResponseWriter, r *http.Request) bool {
		rw.Header().Set("Content-Type", "application/json")
		rw.WriteHeader(status)
		rw.Write([]byte(`{"text":"` + strings.Repeat("z", 1<<13) + `"}`))
		return true
	})
	for s, want := range map[int]model.Code{500: model.CodeOutcomeUnknown, 200: "", 400: model.CodeUpstreamError} {
		status = s
		out, err := w.call("things", "poke", map[string]any{"text": strings.Repeat("q", s/100), "inside": true})
		if code(err) != want {
			t.Errorf("%d: %v", s, err)
		}
		if s == 200 && (out.Result.Data != nil || len(out.Result.Notes) == 0) {
			t.Errorf("%d: %+v", s, out.Result)
		}
	}
	if len(w.b.Calls(false, true)) != 1 {
		t.Errorf("%v", w.b.Calls(false, true))
	}
}
