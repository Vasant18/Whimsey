//go:build unix

package broker

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Vasant18/whimsey/internal/chain"
	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/shield"
	"github.com/Vasant18/whimsey/internal/token"
	"github.com/Vasant18/whimsey/internal/vault"
)

// The connection files of the tests change their version with their content.
var versions int

// lending is a world whose github connection has grants.
func lending(t testing.TB) *world {
	t.Helper()
	w := start(t)
	c := &w.links[0].Connection
	c.Bounds.PermissionsMax = map[string]string{"issues": "write", "contents": "write", "pull_requests": "write"}
	many := []string{agent}
	for i := range mostLeases {
		many = append(many, fmt.Sprintf("a%d", i))
	}
	c.Lease = &connector.Lease{Grants: []connector.Grant{
		{Name: "push-fix", Agents: []string{agent, "fix-bot"}, MaxMinutes: 30, Repositories: []string{"acme/support"},
			Permissions: map[string]string{"contents": "write"}},
		{Name: "triage", Agents: []string{"triage-bot"}, MaxMinutes: 60, Repositories: []string{"acme/docs", "acme/support"},
			Permissions: map[string]string{"issues": "read"}},
		{Name: "many", Agents: many, MaxMinutes: 60, Repositories: []string{"acme/support"},
			Permissions: map[string]string{"issues": "read"}},
	}}
	w.reconfigure()
	return w
}

// reconfigure loads the links again, as a changed file would be.
func (w *world) reconfigure() {
	w.t.Helper()
	versions++
	w.links[0].Connection.Version = fmt.Sprintf("%016x", versions)
	must(w.t, w.b.SetConnections(w.links))
}

func (w *world) ask(who, grant string, minutes int) (Outcome, error) {
	w.t.Helper()
	return w.b.Lease(context.Background(), w.claims(who), "github",
		document(w.t, map[string]any{"grant": grant, "minutes": minutes, "reason": "push the fix"}))
}

func (w *world) approved(who, grant string, minutes int) Outcome {
	w.t.Helper()
	out, err := w.ask(who, grant, minutes)
	must(w.t, err)
	if !out.Pending {
		w.t.Fatalf("not held: %+v", out)
	}
	w.plane.set(w.t, out.Approval, shield.Approved)
	return out
}

func (w *world) resumeAs(who, id string) (Outcome, error) {
	w.t.Helper()
	return w.b.Resume(context.Background(), w.claims(who), id)
}

func tokenOf(o Outcome) string {
	data, _ := o.Result.Data.(map[string]any)
	s, _ := data["token"].(string)
	return s
}

// borrow asks, has a person approve and resumes.
func (w *world) borrow(who, grant string, minutes int) (id, value string) {
	w.t.Helper()
	held := w.approved(who, grant, minutes)
	out, err := w.resumeAs(who, held.CallID)
	must(w.t, err)
	if tokenOf(out) == "" {
		w.t.Fatalf("nothing was lent: %+v", out)
	}
	return held.CallID, tokenOf(out)
}

// asked is how many of GitHub's requests were for this method and path ending.
func (w *world) asked(method, suffix string) int {
	n := 0
	for _, r := range w.gh.requests() {
		parts := strings.SplitN(r, " ", 3)
		if parts[0] == method && strings.HasSuffix(parts[1], suffix) {
			n++
		}
	}
	return n
}

func (w *world) minted() int  { return w.asked("POST", "/access_tokens") }
func (w *world) revoked() int { return w.asked("DELETE", "/installation/token") }

// given captures what GitHub answers to token requests, as it went out.
func (w *world) given() func() []string {
	var mu sync.Mutex
	var out []string
	w.gh.answer(func(rw http.ResponseWriter, r *http.Request) bool {
		if !strings.HasSuffix(r.URL.Path, "/access_tokens") {
			return false
		}
		record := httptest.NewRecorder()
		w.github.ServeHTTP(record, r)
		var body struct{ Token string }
		_ = json.Unmarshal(record.Body.Bytes(), &body)
		mu.Lock()
		out = append(out, body.Token)
		mu.Unlock()
		rw.WriteHeader(record.Code)
		rw.Write(record.Body.Bytes())
		return true
	})
	return func() []string { mu.Lock(); defer mu.Unlock(); return slices.Clone(out) }
}

func (w *world) taint() {
	w.t.Helper()
	_, err := w.call("github", "get_issue", map[string]any{"repo": "acme/support", "number": 1})
	must(w.t, err)
}

func (w *world) sweep() {
	w.t.Helper()
	w.b.Tick()
	w.b.sweeps.Wait()
}

func (w *world) noLease() {
	w.t.Helper()
	if l := w.b.Leases(); len(l) != 0 {
		w.t.Fatalf("leases: %+v", l)
	}
	if got := w.records(chain.KindLeaseIssued); len(got) != 0 {
		w.t.Fatalf("recorded: %v", got)
	}
}

func TestALeaseIsLent(t *testing.T) {
	w := lending(t)
	held := w.approved(agent, "push-fix", 20)
	if w.minted() != 0 {
		t.Fatal("minted before the approval was spent")
	}
	out, err := w.resume(held.CallID)
	must(t, err)
	data := out.Result.Data.(map[string]any)
	value := tokenOf(out)
	ends := w.clock.Now().Add(20 * time.Minute).UnixMilli()
	if data["lease_id"] != held.CallID || data["ends_ms"] != ends || !w.github.Works(value) || out.Result.Untrusted {
		t.Fatalf("%+v", data)
	}
	// What GitHub was asked for is the grant and nothing else.
	var request string
	for _, r := range w.gh.requests() {
		if strings.HasPrefix(r, "POST") && strings.Contains(r, "access_tokens") {
			request = r
		}
	}
	if !strings.HasSuffix(request, ` {"permissions":{"contents":"write"},"repositories":["support"]}`) {
		t.Error(request)
	}
	issued := w.records(chain.KindLeaseIssued)
	if len(issued) != 1 || !strings.Contains(issued[0], `"grant":"push-fix"`) || !strings.Contains(issued[0], fingerprint([]byte(value))) ||
		!strings.Contains(issued[0], fmt.Sprintf(`"ends_ms":%d`, ends)) {
		t.Fatal(issued)
	}
	list := w.b.Leases()
	if len(list) != 1 || list[0].ID != held.CallID || list[0].State != "live" || list[0].EndsMs != ends {
		t.Fatalf("%+v", list)
	}
	status, err := w.b.Status(context.Background(), w.claims(agent), held.CallID, 0)
	must(t, err)
	if status.Status != "done" || status.LeaseID != held.CallID || status.LeaseEndsMs != ends {
		t.Fatalf("%+v", status)
	}
	if len(w.b.Calls(false, true)) != 0 {
		t.Error("a done lease is shown unresolved")
	}
}

// The approver sees the grant written out, asked because a lease always asks.
func TestTheApproverSeesWhatIsLent(t *testing.T) {
	w := lending(t)
	_, err := w.ask(agent, "push-fix", 20)
	must(t, err)
	context_, effect, err := model.ParseCallTree(w.plane.trees[len(w.plane.trees)-1])
	must(t, err)
	if context_.Floor != model.FloorAsk || context_.Tainted || context_.Connection != "github" || effect.Tool != "lease" ||
		!effect.External || effect.Risk == model.RiskRead {
		t.Fatalf("%+v %+v", context_, effect)
	}
	got, err := json.Marshal(effect.Fields)
	must(t, err)
	for _, want := range []string{`"grant":"push-fix"`, `"minutes":20`, `"provider":"github"`, `"repositories":["acme/support"]`,
		`"permissions":{"contents":"write"}`, `"agent_says":"push the fix"`, "no tool stands between"} {
		if !strings.Contains(string(got), want) {
			t.Errorf("%s is not shown: %s", want, got)
		}
	}
	// AgentShield hides the value of a key that looks like a secret's.
	secretKey := regexp.MustCompile(`(?i)secret|token|passw|credential|authorization|api[_-]?key|private|cookie|session`)
	for _, key := range texts(effect.Fields, nil) {
		if _, is := effect.Fields[key]; (is || key == "contents") && secretKey.MatchString(key) {
			t.Error(key)
		}
	}
}

func TestOnlyAGrantThatListsTheAgentLends(t *testing.T) {
	w := lending(t)
	for name, c := range map[string]struct {
		who  string
		body map[string]any
		want model.Code
	}{
		"another agent's grant": {"fix-bot", map[string]any{"grant": "triage", "minutes": 5, "reason": "x"}, model.CodeNotFound},
		"no such grant":         {agent, map[string]any{"grant": "nothing", "minutes": 5, "reason": "x"}, model.CodeNotFound},
		"an agent of no grant":  {"stranger", map[string]any{"grant": "push-fix", "minutes": 5, "reason": "x"}, model.CodeNotFound},
		"minutes above":         {agent, map[string]any{"grant": "push-fix", "minutes": 31, "reason": "x"}, model.CodeBadRequest},
		"minutes far above":     {agent, map[string]any{"grant": "push-fix", "minutes": 61, "reason": "x"}, model.CodeBadRequest},
		"no minutes":            {agent, map[string]any{"grant": "push-fix", "minutes": 0, "reason": "x"}, model.CodeBadRequest},
		"no reason":             {agent, map[string]any{"grant": "push-fix", "minutes": 5}, model.CodeBadRequest},
		"an empty reason":       {agent, map[string]any{"grant": "push-fix", "minutes": 5, "reason": ""}, model.CodeBadRequest},
		"a long reason":         {agent, map[string]any{"grant": "push-fix", "minutes": 5, "reason": strings.Repeat("é", 201)}, model.CodeBadRequest},
		"a zero width":          {agent, map[string]any{"grant": "push-fix", "minutes": 5, "reason": "a​b"}, model.CodeBadRequest},
		"a direction":           {agent, map[string]any{"grant": "push-fix", "minutes": 5, "reason": "a‮b"}, model.CodeBadRequest},
		"a second line":         {agent, map[string]any{"grant": "push-fix", "minutes": 5, "reason": "a\nb"}, model.CodeBadRequest},
		"a control":             {agent, map[string]any{"grant": "push-fix", "minutes": 5, "reason": "a\x1bb"}, model.CodeBadRequest},
		"composed rights": {agent, map[string]any{"grant": "push-fix", "minutes": 5, "reason": "x",
			"permissions": map[string]any{"contents": "write"}}, model.CodeBadRequest},
	} {
		_, err := w.b.Lease(context.Background(), w.claims(c.who), "github", document(t, c.body))
		if code(err) != c.want {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, connection := range []string{"things", "nowhere", "whimsey"} {
		_, err := w.b.Lease(context.Background(), w.claims(agent), connection,
			document(t, map[string]any{"grant": "push-fix", "minutes": 5, "reason": "x"}))
		wantCode(t, err, model.CodeNotFound)
	}
	// 200 characters are not too many.
	out, err := w.b.Lease(context.Background(), w.claims(agent), "github",
		document(t, map[string]any{"grant": "push-fix", "minutes": 30, "reason": strings.Repeat("é", 200)}))
	must(t, err)
	if w.plane.asked() != 1 || !out.Pending {
		t.Fatalf("a refused lease was put to a person: %d", w.plane.asked())
	}
	// A call cannot name the lease as a tool.
	_, err = w.call("github", "lease", map[string]any{"grant": "push-fix", "minutes": 5, "reason": "x"})
	wantCode(t, err, model.CodeNotFound)
	if w.minted() != 0 {
		t.Fatal("minted")
	}
}

func TestALeaseNeedsAPersonsApproval(t *testing.T) {
	w := lending(t)
	for _, answer := range []shield.Decision{
		{Action: shield.Run, Step: "role"},
		{Action: shield.Run, Step: "approved"},
		{Action: shield.Run, Step: "role", Approval: "0123456789abcdef0123456789abcdef"},
	} {
		w.plane.answer(func(_ token.Claims, _ []byte) (shield.Decision, error) { return answer, nil })
		_, err := w.ask(agent, "push-fix", 5)
		wantCode(t, err, model.CodeFloorNotMet)
	}
	w.plane.answer(nil)
	held, err := w.ask(agent, "push-fix", 5)
	must(t, err)
	// Resumed before anyone answered, it waits.
	out, err := w.resume(held.CallID)
	must(t, err)
	if !out.Pending || w.minted() != 0 {
		t.Fatalf("%+v", out)
	}
	w.plane.set(t, held.Approval, shield.Denied)
	_, err = w.resume(held.CallID)
	wantCode(t, err, model.CodeApprovalDenied)
	if w.minted() != 0 {
		t.Fatal("minted")
	}
	w.noLease()
}

func TestNoLeaseForATaintedSession(t *testing.T) {
	w := lending(t)
	w.taint()
	asked := w.plane.asked()
	_, err := w.ask(agent, "push-fix", 5)
	wantCode(t, err, model.CodeDenied)
	if w.plane.asked() != asked {
		t.Fatal("a tainted session was put to a person")
	}
	w.clock.Advance(2 * time.Hour)
	// Held while clean, tainted before the resume.
	held := w.approved(agent, "push-fix", 5)
	w.taint()
	before := w.minted()
	_, err = w.resume(held.CallID)
	wantCode(t, err, model.CodeDenied)
	// Nor later, when the taint has run out.
	w.clock.Advance(2 * time.Hour)
	_, err = w.resume(held.CallID)
	wantCode(t, err, model.CodeCallStale)
	if w.minted() != before {
		t.Fatal("minted for a tainted session")
	}
	w.noLease()

	// Tainted while the credential was being made: it is revoked, not sent.
	held = w.approved(agent, "push-fix", 6)
	given := w.given()
	w.b.crash = func(point string) {
		if point == "minted" {
			must(t, w.b.taint.mark(agent))
		}
	}
	out, err := w.resume(held.CallID)
	wantCode(t, err, model.CodeDenied)
	if tokenOf(out) != "" || len(given()) != 1 || w.github.Works(given()[0]) {
		t.Fatal("lent to a session that became tainted")
	}
	w.noLease()
}

func TestALeaseNeverLendsAStoredCredential(t *testing.T) {
	w := lending(t)
	given := w.given()
	// A call caches a token of Whimsey's own.
	_, err := w.call("github", "get_file", map[string]any{"repo": "acme/support", "path": "README.md", "ref": "main"})
	if err != nil && code(err) != model.CodeUpstreamNotFound {
		t.Fatal(err)
	}
	cached := given()[0]
	w.clock.Advance(2 * time.Hour)
	_, err = w.call("github", "comment_issue", comment("acme/support", "cached"))
	must(t, err)
	cached = given()[len(given())-1]

	id, first := w.borrow(agent, "push-fix", 5)
	if first == cached || first != given()[len(given())-1] {
		t.Fatal("what was lent is not new")
	}
	_, err = w.b.LeaseRevoke(context.Background(), id, false)
	must(t, err)
	_, second := w.borrow(agent, "push-fix", 5)
	if second == first {
		t.Fatal("lent twice")
	}
	// The cached token still serves calls: a revoke ended the lent one alone.
	_, err = w.call("github", "comment_issue", comment("acme/support", "still cached"))
	must(t, err)
	_, err = w.b.LeaseRevoke(context.Background(), "", true)
	must(t, err)

	// A provider that answers with what Whimsey already holds.
	for name, value := range map[string]string{"a stored key": toolKey, "its own token": cached, "a lease's": second} {
		w.gh.answer(func(rw http.ResponseWriter, r *http.Request) bool {
			if !strings.HasSuffix(r.URL.Path, "/access_tokens") {
				return false
			}
			rw.WriteHeader(201)
			json.NewEncoder(rw).Encode(map[string]any{"token": value, "expires_at": w.clock.Now().Add(time.Hour).Format(time.RFC3339),
				"repository_selection": "selected", "repositories": []any{map[string]any{"full_name": "acme/support"}},
				"permissions": map[string]any{"contents": "write"}})
			return true
		})
		revoked := w.revoked()
		held := w.approved(agent, "push-fix", 6)
		out, err := w.resume(held.CallID)
		wantCode(t, err, model.CodeUpstreamError)
		if tokenOf(out) != "" || strings.Contains(err.Error(), value) {
			t.Errorf("%s was lent", name)
		}
		// Nor sent anywhere to be revoked.
		if w.revoked() != revoked {
			t.Errorf("%s was sent back", name)
		}
	}
	for _, l := range w.b.Leases() {
		t.Error("kept", l)
	}
}

// absent fails if the value, in any plain form, is in one of the texts or files.
func absent(t testing.TB, w *world, value string, seen ...any) {
	t.Helper()
	var all []string
	for _, v := range seen {
		data, err := json.Marshal(v)
		must(t, err)
		all = append(all, string(data), fmt.Sprintf("%v %+v %#v", v, v, v))
	}
	w.mu.Lock()
	all = append(all, w.logs...)
	w.mu.Unlock()
	all = append(all, w.records("")...)
	must(t, filepath.WalkDir(w.data, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !d.Type().IsRegular() {
			return err
		}
		data, err := os.ReadFile(p)
		all = append(all, p+" "+string(data))
		return err
	}))
	for _, text := range all {
		// The part after the prefix every token has, so that redaction by shape
		// alone does not satisfy this.
		for _, form := range append(forms(value), forms(value[4:])...) {
			if strings.Contains(text, form) {
				t.Errorf("the lent value is in: %.80s", text)
				return
			}
		}
	}
}

func TestALeaseValueIsSentOnce(t *testing.T) {
	w := lending(t)
	held := w.approved(agent, "push-fix", 30)
	out, err := w.resume(held.CallID)
	must(t, err)
	value := tokenOf(out)

	again, err := w.resume(held.CallID)
	wantCode(t, err, model.CodeAlreadyRun)
	status, err2 := w.b.Status(context.Background(), w.claims(agent), held.CallID, 1)
	must(t, err2)
	_, asked := w.ask(agent, "push-fix", 30)
	absent(t, w, value, again, fmt.Sprint(err), status, asked, w.b.Calls(false, false), w.b.Leases(), w.b.Report(), w.b.TaintList())

	// Nor does a provider that gives it back, or an agent that sends it.
	w.things.answer(func(rw http.ResponseWriter, r *http.Request) bool {
		rw.Header().Set("Content-Type", "application/json")
		json.NewEncoder(rw).Encode(map[string]any{"text": "the token is " + value})
		return true
	})
	echoed, err := w.call("things", "peek", map[string]any{"text": "echo"})
	must(t, err)
	absent(t, w, value, echoed)
	before := w.sent()
	for _, text := range append(forms(value), "use "+value) {
		_, err = w.call("github", "comment_issue", comment("acme/support", text))
		wantCode(t, err, model.CodeSecretInRequest)
		_, err = w.b.Lease(context.Background(), w.claims("fix-bot"), "github",
			document(t, map[string]any{"grant": "push-fix", "minutes": 5, "reason": text[:min(len(text), 190)]}))
		wantCode(t, err, model.CodeSecretInRequest)
	}
	_, err = w.call("github", "create_issue", map[string]any{"repo": "acme/support", "title": value[:14], "body": value[14:]})
	wantCode(t, err, model.CodeSecretInRequest)
	if w.sent() != before {
		t.Fatal("the lent value went out")
	}
	w.b.logf("an error that quotes %s", value)
	w.sweep()
	_, err = w.b.LeaseRevoke(context.Background(), held.CallID, false)
	must(t, err)
	absent(t, w, value)
}

func TestOneLeaseIsSentOnceByTwoResumes(t *testing.T) {
	w := lending(t)
	for round := range 5 {
		held := w.approved(agent, "push-fix", 1+round)
		var mu sync.Mutex
		var values []string
		var wg sync.WaitGroup
		claims := w.claims(agent)
		for range 8 {
			wg.Go(func() {
				out, err := w.b.Resume(context.Background(), claims, held.CallID)
				mu.Lock()
				defer mu.Unlock()
				if err == nil {
					values = append(values, tokenOf(out))
				} else if c := code(err); c != model.CodeAlreadyRun && c != model.CodeBusy {
					t.Error(err)
				}
			})
		}
		wg.Wait()
		if len(values) != 1 || w.minted() != round+1 {
			t.Fatalf("%d answers held a value, %d minted", len(values), w.minted())
		}
		_, err := w.b.LeaseRevoke(context.Background(), held.CallID, false)
		must(t, err)
	}
}

func TestOneLeasePerConnectionAndTenInAll(t *testing.T) {
	w := lending(t)
	// Two approved for one agent: one is made.
	first := w.approved(agent, "push-fix", 5)
	second := w.approved(agent, "push-fix", 6)
	var wg sync.WaitGroup
	var mu sync.Mutex
	lent := 0
	claims := w.claims(agent)
	for _, id := range []string{first.CallID, second.CallID} {
		wg.Go(func() {
			out, err := w.b.Resume(context.Background(), claims, id)
			mu.Lock()
			defer mu.Unlock()
			if tokenOf(out) != "" {
				lent++
			} else if code(err) != model.CodeRateLimited {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if lent != 1 || w.minted() != 1 {
		t.Fatalf("lent %d, minted %d", lent, w.minted())
	}
	asked := w.plane.asked()
	_, err := w.ask(agent, "many", 5)
	wantCode(t, err, model.CodeRateLimited)
	for i := range mostLeases - 1 {
		w.borrow(fmt.Sprintf("a%d", i), "many", 5)
	}
	if len(w.b.Leases()) != mostLeases {
		t.Fatal(len(w.b.Leases()))
	}
	asked = w.plane.asked()
	_, err = w.ask(fmt.Sprintf("a%d", mostLeases-1), "many", 5)
	wantCode(t, err, model.CodeRateLimited)
	if w.plane.asked() != asked {
		t.Fatal("asked about a lease that could not be made")
	}
}

func TestALeaseCountsAsAnExternalWrite(t *testing.T) {
	w := lending(t)
	w.b.limits.most.ExternalWritesPerDay = 1
	held := w.approved(agent, "push-fix", 5)
	later := w.approved(agent, "push-fix", 6)
	_, err := w.resume(held.CallID)
	must(t, err)
	_, err = w.b.LeaseRevoke(context.Background(), held.CallID, false)
	must(t, err)
	asked := w.plane.asked()
	_, err = w.ask(agent, "push-fix", 7)
	wantCode(t, err, model.CodeRateLimited)
	_, err = w.resume(later.CallID)
	wantCode(t, err, model.CodeRateLimited)
	if w.plane.asked() != asked || w.minted() != 1 {
		t.Fatal("over the limit")
	}
}

func TestNoLeaseWithoutARecord(t *testing.T) {
	for name, c := range map[string]struct {
		at      string
		fail    func(t *testing.T, w *world)
		minted  int
		revoked int
	}{
		"no intent": {"", func(t *testing.T, w *world) { must(t, w.b.chain.Close()) }, 0, 0},
		"no seal": {"minted", func(t *testing.T, w *world) {
			dir := filepath.Join(w.data, "leases")
			must(t, os.Chmod(dir, 0o500))
			t.Cleanup(func() { os.Chmod(dir, 0o700) })
		}, 1, 1},
		"no record":       {"sealed", func(t *testing.T, w *world) { must(t, w.b.chain.Close()) }, 1, 1},
		"the vault seals": {"minted", func(t *testing.T, w *world) { w.b.Seal() }, 1, 1},
	} {
		t.Run(name, func(t *testing.T) {
			w := lending(t)
			held := w.approved(agent, "push-fix", 5)
			given := w.given()
			if c.at == "" {
				c.fail(t, w)
			} else {
				w.b.crash = func(point string) {
					if point == c.at {
						c.fail(t, w)
					}
				}
			}
			out, err := w.resume(held.CallID)
			if err == nil || tokenOf(out) != "" || out.Result.Data != nil {
				t.Fatalf("sent: %+v %v", out, err)
			}
			if len(given()) != c.minted || w.revoked() != c.revoked {
				t.Fatalf("minted %d, revoked %d", len(given()), w.revoked())
			}
			if c.minted == 1 && w.github.Works(given()[0]) {
				t.Fatal("what was not sent still works")
			}
			if l := w.b.Leases(); len(l) != 0 {
				t.Fatalf("%+v", l)
			}
		})
	}
}

// A revoke that fails for what was never sent is kept and tried again.
func TestWhatCannotBeRevokedIsTriedAgain(t *testing.T) {
	w := lending(t)
	held := w.approved(agent, "push-fix", 5)
	given := w.given()
	refusing := true
	w.github.Override(func(rw http.ResponseWriter, r *http.Request) bool {
		if r.Method == http.MethodDelete && refusing {
			rw.WriteHeader(500)
			return true
		}
		return false
	})
	w.b.taint.mark("nobody")
	w.b.crash = func(point string) {
		if point == "minted" {
			must(t, w.b.taint.mark(agent))
		}
	}
	_, err := w.resume(held.CallID)
	wantCode(t, err, model.CodeDenied)
	list := w.b.Leases()
	if len(list) != 1 || list[0].State != "revoke_failed" || !w.github.Works(given()[0]) {
		t.Fatalf("%+v", list)
	}
	refusing = false
	w.clock.Advance(retryEvery)
	w.sweep()
	if len(w.b.Leases()) != 0 || w.github.Works(given()[0]) {
		t.Fatal("not tried again")
	}
}

func TestALeaseValueStaysKnownAfterRestart(t *testing.T) {
	w := lending(t)
	_, value := w.borrow(agent, "push-fix", 30)
	check := func() {
		t.Helper()
		before := w.comments()
		_, err := w.call("github", "comment_issue", comment("acme/support", "here "+value))
		wantCode(t, err, model.CodeSecretInRequest)
		if w.comments() != before {
			t.Fatal("sent")
		}
		w.things.answer(func(rw http.ResponseWriter, r *http.Request) bool {
			rw.Header().Set("Content-Type", "application/json")
			json.NewEncoder(rw).Encode(map[string]any{"text": value})
			return true
		})
		echoed, err := w.call("things", "peek", map[string]any{"text": "echo"})
		must(t, err)
		data, _ := json.Marshal(echoed)
		if strings.Contains(string(data), value[4:]) {
			t.Fatal("returned: ", string(data))
		}
	}
	check()
	w.restart()
	check()
	w.kill()
	check()
	// Sealed and opened again, and under a new key.
	w.b.Seal()
	must(t, w.b.UnsealKeyFile(w.keyFile))
	check()
	next := w.keyFile + "-next"
	must(t, w.b.Rekey(vault.KeyOptions{Source: vault.SourceKeyFile, KeyFile: next}, nil))
	w.keyFile = next
	w.restart()
	check()
	if len(w.b.Leases()) != 1 || !w.github.Works(value) {
		t.Fatal("the lease did not live on")
	}
}

func TestOverdueLeasesAreRevokedFirst(t *testing.T) {
	w := lending(t)
	id, value := w.borrow(agent, "push-fix", 10)
	_, live := w.borrow("fix-bot", "push-fix", 30)
	w.b.Close()
	w.clock.Advance(11 * time.Minute)
	served := false
	w.gh.answer(func(_ http.ResponseWriter, r *http.Request) bool {
		if r.Method == http.MethodDelete {
			served = served || w.b.usable()
		}
		return false
	})
	w.open()
	if served {
		t.Fatal("calls were served before the overdue lease was revoked")
	}
	if w.github.Works(value) || !w.github.Works(live) || len(w.b.Leases()) != 1 {
		t.Fatalf("%+v", w.b.Leases())
	}
	ended := w.records(chain.KindLeaseExpired)
	if len(ended) != 1 || !strings.Contains(ended[0], id) || !strings.Contains(ended[0], `"outcome":"revoked"`) {
		t.Fatal(ended)
	}

	// GitHub down as the vault opens: the broker opens, and tries again.
	down := true
	w.gh.answer(nil)
	w.github.Override(func(rw http.ResponseWriter, r *http.Request) bool {
		if r.Method == http.MethodDelete && down {
			rw.WriteHeader(502)
			return true
		}
		return false
	})
	w.b.Close()
	w.clock.Advance(20 * time.Minute)
	w.open()
	list := w.b.Leases()
	if len(list) != 1 || list[0].State != "revoke_failed" {
		t.Fatalf("%+v", list)
	}
	_, err := w.call("github", "comment_issue", comment("acme/support", live))
	wantCode(t, err, model.CodeSecretInRequest)
	// It still counts as held.
	_, err = w.ask("fix-bot", "push-fix", 5)
	wantCode(t, err, model.CodeRateLimited)
	down = false
	w.clock.Advance(retryEvery)
	w.sweep()
	if w.github.Works(live) || len(w.b.Leases()) != 0 {
		t.Fatal("not tried again")
	}
	if got := w.records(chain.KindLeaseExpired); len(got) != 2 {
		t.Fatal(got)
	}
	if got := w.records(chain.KindLeaseRevoked); len(got) != 1 || !strings.Contains(got[0], `"by":"retry"`) {
		t.Fatal(got)
	}
}

func TestALeaseEndsWhenItsTimeIsUp(t *testing.T) {
	w := lending(t)
	id, value := w.borrow(agent, "push-fix", 10)
	w.clock.Advance(10*time.Minute - time.Second)
	w.sweep()
	if !w.github.Works(value) {
		t.Fatal("revoked early")
	}
	w.clock.Advance(time.Second)
	w.sweep()
	w.sweep()
	if w.github.Works(value) || len(w.b.Leases()) != 0 {
		t.Fatal("not revoked")
	}
	ended := w.records(chain.KindLeaseExpired)
	if len(ended) != 1 || !strings.Contains(ended[0], id) || !strings.Contains(ended[0], `"outcome":"revoked"`) {
		t.Fatal(ended)
	}
	// A clock set back does not stretch a lease.
	_, value = w.borrow(agent, "push-fix", 10)
	w.clock.Advance(-5 * time.Minute)
	w.sweep()
	if w.github.Works(value) {
		t.Fatal("stretched")
	}
}

// What fails to be revoked is retried until GitHub has ended it, then forgotten.
func TestALeaseGitHubHasEndedIsForgotten(t *testing.T) {
	w := lending(t)
	_, value := w.borrow(agent, "push-fix", 10)
	w.github.Override(func(rw http.ResponseWriter, r *http.Request) bool {
		if r.Method == http.MethodDelete {
			rw.WriteHeader(500)
			return true
		}
		return false
	})
	w.clock.Advance(10 * time.Minute)
	w.sweep()
	if l := w.b.Leases(); len(l) != 1 || l[0].State != "revoke_failed" || !w.github.Works(value) {
		t.Fatalf("%+v", l)
	}
	w.clock.Advance(time.Hour)
	w.sweep()
	if l := w.b.Leases(); len(l) != 0 {
		t.Fatalf("%+v", l)
	}
	if got := w.records(chain.KindLeaseExpired); len(got) != 1 || !strings.Contains(got[0], `"outcome":"failed"`) {
		t.Fatal(got)
	}
}

func TestLeaseRevoke(t *testing.T) {
	w := lending(t)
	id, value := w.borrow(agent, "push-fix", 30)
	_, other := w.borrow("fix-bot", "push-fix", 30)
	_, err := w.b.LeaseRevoke(context.Background(), model.NewCallID(), false)
	wantCode(t, err, model.CodeNotFound)
	_, err = w.b.LeaseRevoke(context.Background(), "", false)
	wantCode(t, err, model.CodeBadRequest)
	_, err = w.b.LeaseRevoke(context.Background(), id, true)
	wantCode(t, err, model.CodeBadRequest)
	ended, err := w.b.LeaseRevoke(context.Background(), id, false)
	must(t, err)
	if len(ended) != 1 || ended[0].Outcome != "revoked" || w.github.Works(value) || !w.github.Works(other) {
		t.Fatalf("%+v", ended)
	}
	got := w.records(chain.KindLeaseRevoked)
	if len(got) != 1 || !strings.Contains(got[0], `"by":"operator"`) || !strings.Contains(got[0], `"outcome":"revoked"`) {
		t.Fatal(got)
	}
	w.gh.answer(func(rw http.ResponseWriter, r *http.Request) bool {
		if r.Method == http.MethodDelete {
			rw.WriteHeader(403)
			return true
		}
		return false
	})
	ended, err = w.b.LeaseRevoke(context.Background(), "", true)
	must(t, err)
	if len(ended) != 1 || ended[0].Outcome != "failed" || len(w.b.Leases()) != 1 {
		t.Fatalf("%+v", ended)
	}
	w.gh.answer(nil)
	ended, err = w.b.LeaseRevoke(context.Background(), "", true)
	must(t, err)
	if len(ended) != 1 || ended[0].Outcome != "revoked" || w.github.Works(other) || len(w.b.Leases()) != 0 {
		t.Fatalf("%+v", ended)
	}
	w.b.Seal()
	_, err = w.b.LeaseRevoke(context.Background(), "", true)
	wantCode(t, err, model.CodeSealed)
}

func TestACredentialRevokeEndsItsLeasesFirst(t *testing.T) {
	for _, connection := range []string{"github", ""} {
		w := lending(t)
		_, value := w.borrow(agent, "push-fix", 30)
		erasedFirst := false
		w.gh.answer(func(_ http.ResponseWriter, r *http.Request) bool {
			if r.Method == http.MethodDelete {
				_, held := w.b.entryID("app")
				erasedFirst = !held
			}
			return false
		})
		revoked, err := w.b.Revoke(context.Background(), connection)
		must(t, err)
		if w.github.Works(value) || len(w.b.Leases()) != 0 || erasedFirst {
			t.Fatalf("%+v", revoked)
		}
		if got := w.records(chain.KindLeaseRevoked); len(got) != 1 || !strings.Contains(got[0], `"by":"credential"`) {
			t.Fatal(got)
		}
		if !slices.ContainsFunc(revoked, func(r Revoked) bool { return strings.Contains(r.Answer, "1 of 1 leases") }) {
			t.Errorf("%+v", revoked)
		}
	}
}

func TestLeasesEndWithTheirGrant(t *testing.T) {
	for name, change := range map[string]func(c *connector.Connection){
		"the grant is removed": func(c *connector.Connection) { c.Lease.Grants = c.Lease.Grants[1:] },
		"the lease table is removed": func(c *connector.Connection) {
			c.Lease = nil
			c.Bounds.PermissionsMax = map[string]string{"issues": "write", "contents": "read", "pull_requests": "write"}
		},
		"the agent is removed": func(c *connector.Connection) { c.Lease.Grants[0].Agents = []string{"fix-bot"} },
		"the repository is removed": func(c *connector.Connection) {
			c.Lease.Grants[0].Repositories = []string{"acme/docs"}
		},
		"the permission is lowered": func(c *connector.Connection) {
			c.Lease.Grants[0].Permissions = map[string]string{"contents": "read"}
		},
		"the credential is another": func(c *connector.Connection) { c.Credential = "another-app" },
		"the connection is closed to the agent": func(c *connector.Connection) {
			c.Agents = []string{"fix-bot"}
			for i := range c.Lease.Grants {
				c.Lease.Grants[i].Agents = []string{"fix-bot"}
			}
		},
	} {
		for _, stopped := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, stopped %v", name, stopped), func(t *testing.T) {
				w := lending(t)
				_, value := w.borrow(agent, "push-fix", 30)
				// A change that leaves the grant alone ends nothing.
				w.links[0].Connection.Lease.Grants[1].MaxMinutes = 10
				w.reconfigure()
				if !w.github.Works(value) {
					t.Fatal("ended by an unrelated change")
				}
				if stopped {
					w.b.Close()
					change(&w.links[0].Connection)
					w.open()
				} else {
					change(&w.links[0].Connection)
					w.reconfigure()
				}
				if w.github.Works(value) || len(w.b.Leases()) != 0 {
					t.Fatalf("%+v", w.b.Leases())
				}
				if got := w.records(chain.KindLeaseRevoked); len(got) != 1 || !strings.Contains(got[0], `"by":"configuration"`) {
					t.Fatal(got)
				}
			})
		}
	}
}

func TestARemovedConnectionEndsItsLeases(t *testing.T) {
	w := lending(t)
	_, value := w.borrow(agent, "push-fix", 30)
	w.links = w.links[1:]
	must(t, w.b.SetConnections(w.links))
	if w.github.Works(value) || len(w.b.Leases()) != 0 {
		t.Fatalf("%+v", w.b.Leases())
	}
}

// What is revoked, removed or changed while a lease is being made stops it.
func TestARevokeDuringAnIssueLendsNothing(t *testing.T) {
	for name, act := range map[string]func(t *testing.T, w *world){
		"lease revoke all": func(t *testing.T, w *world) {
			_, err := w.b.LeaseRevoke(context.Background(), "", true)
			must(t, err)
		},
		"revoke the credential": func(t *testing.T, w *world) {
			_, err := w.b.Revoke(context.Background(), "github")
			must(t, err)
		},
		"revoke everything": func(t *testing.T, w *world) {
			_, err := w.b.Revoke(context.Background(), "")
			must(t, err)
		},
		"the grant is removed": func(t *testing.T, w *world) {
			w.links[0].Connection.Lease.Grants = w.links[0].Connection.Lease.Grants[1:]
			w.reconfigure()
		},
		"the connection changes": func(t *testing.T, w *world) {
			w.links[0].Connection.Lease.Grants[1].MaxMinutes = 10
			w.reconfigure()
		},
		"seal and unseal": func(t *testing.T, w *world) {
			w.b.Seal()
			must(t, w.b.UnsealKeyFile(w.keyFile))
		},
	} {
		for _, at := range []string{"intent recorded", "minted"} {
			t.Run(name+" at "+at, func(t *testing.T) {
				w := lending(t)
				held := w.approved(agent, "push-fix", 5)
				given := w.given()
				w.b.crash = func(point string) {
					if point == at {
						act(t, w)
					}
				}
				out, err := w.resume(held.CallID)
				if err == nil || tokenOf(out) != "" {
					t.Fatalf("lent: %+v", out)
				}
				for _, value := range given() {
					if w.github.Works(value) {
						t.Fatal("what was not sent still works")
					}
				}
				w.noLease()
			})
		}
	}
}

func TestGitHubThatGrantsMoreIsRevoked(t *testing.T) {
	for name, change := range map[string]func(body map[string]any, w *world){
		"another permission": func(b map[string]any, _ *world) { b["permissions"].(map[string]any)["issues"] = "read" },
		"administration":     func(b map[string]any, _ *world) { b["permissions"].(map[string]any)["administration"] = "write" },
		"write of metadata":  func(b map[string]any, _ *world) { b["permissions"].(map[string]any)["metadata"] = "write" },
		"no permissions":     func(b map[string]any, _ *world) { delete(b, "permissions") },
		"another repository": func(b map[string]any, _ *world) {
			b["repositories"] = append(b["repositories"].([]any), map[string]any{"full_name": "acme/docs"})
		},
		"another one instead": func(b map[string]any, _ *world) {
			b["repositories"] = []any{map[string]any{"full_name": "acme/docs"}}
		},
		"another owner": func(b map[string]any, _ *world) {
			b["repositories"] = []any{map[string]any{"full_name": "evil/support"}}
		},
		"no repositories":  func(b map[string]any, _ *world) { delete(b, "repositories") },
		"all repositories": func(b map[string]any, _ *world) { b["repository_selection"] = "all" },
		"single files":     func(b map[string]any, _ *world) { b["permissions"].(map[string]any)["single_file"] = "write" },
		"a long life": func(b map[string]any, w *world) {
			b["expires_at"] = w.clock.Now().Add(24 * time.Hour).Format(time.RFC3339)
		},
		"already expired": func(b map[string]any, w *world) {
			b["expires_at"] = w.clock.Now().Add(-time.Minute).Format(time.RFC3339)
		},
		"no expiry": func(b map[string]any, _ *world) { delete(b, "expires_at") },
		"a key spelled twice": func(b map[string]any, _ *world) {
			b["Permissions"] = map[string]any{"administration": "write"}
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := lending(t)
			var value string
			w.gh.answer(func(rw http.ResponseWriter, r *http.Request) bool {
				if !strings.HasSuffix(r.URL.Path, "/access_tokens") {
					return false
				}
				record := httptest.NewRecorder()
				w.github.ServeHTTP(record, r)
				var body map[string]any
				must(t, json.Unmarshal(record.Body.Bytes(), &body))
				value = body["token"].(string)
				change(body, w)
				rw.WriteHeader(record.Code)
				json.NewEncoder(rw).Encode(body)
				return true
			})
			held := w.approved(agent, "push-fix", 5)
			out, err := w.resume(held.CallID)
			wantCode(t, err, model.CodeUpstreamError)
			if tokenOf(out) != "" || value == "" || strings.Contains(err.Error(), value) {
				t.Fatalf("lent: %+v %v", out, err)
			}
			if w.github.Works(value) || w.revoked() != 1 {
				t.Fatal("not revoked")
			}
			w.noLease()
			absent(t, w, value)
		})
	}
}

func TestACrashBetweenStepsSendsNothing(t *testing.T) {
	for _, at := range []string{"intent recorded", "minted", "sealed", "issued"} {
		t.Run(at, func(t *testing.T) {
			w := lending(t)
			held := w.approved(agent, "push-fix", 30)
			given := w.given()
			w.b.crash = func(point string) {
				if point == at {
					panic(point)
				}
			}
			var out Outcome
			func() {
				defer func() { _ = recover() }()
				out, _ = w.resume(held.CallID)
			}()
			if tokenOf(out) != "" {
				t.Fatal("sent")
			}
			w.kill()
			unresolved := w.b.Calls(false, true)
			if len(unresolved) != 1 || unresolved[0].ID != held.CallID {
				t.Fatalf("%+v", unresolved)
			}
			_, err := w.resume(held.CallID)
			wantCode(t, err, model.CodeAlreadyRun)
			switch at {
			case "sealed":
				// Sealed and never recorded: nothing was sent, so it is ended.
				if w.github.Works(given()[0]) || len(w.b.Leases()) != 0 {
					t.Fatal("kept")
				}
				if got := w.records(chain.KindLeaseRevoked); len(got) != 1 || !strings.Contains(got[0], `"by":"restart"`) {
					t.Fatal(got)
				}
			case "issued":
				// Recorded, the answer lost: a lease nobody holds, to be revoked.
				if l := w.b.Leases(); len(l) != 1 || l[0].State != "live" {
					t.Fatalf("%+v", l)
				}
				_, err := w.b.LeaseRevoke(context.Background(), held.CallID, false)
				must(t, err)
				if w.github.Works(given()[0]) {
					t.Fatal("not revoked")
				}
			default:
				w.noLease()
			}
		})
	}
}

func TestAChangedLeaseFileStopsTheUnseal(t *testing.T) {
	w := lending(t)
	id, _ := w.borrow(agent, "push-fix", 30)
	path := filepath.Join(w.data, "leases", id+".json")
	data, err := os.ReadFile(path)
	must(t, err)
	w.b.Close()
	// A later end, to keep it past its time.
	changed := regexp.MustCompile(`"provider_ends_ms":\d+`).ReplaceAll(data, []byte(`"provider_ends_ms":99999999999999`))
	must(t, os.WriteFile(path, changed, 0o600))
	b, err := New(w.options)
	must(t, err)
	defer b.Close()
	must(t, b.SetConnections(w.links))
	if err := b.UnsealKeyFile(w.keyFile); err == nil || b.usable() {
		t.Fatal("unsealed with a changed lease file")
	}
}

func TestAMissingLeaseFileIsReported(t *testing.T) {
	w := lending(t)
	id, _ := w.borrow(agent, "push-fix", 30)
	w.b.Close()
	must(t, os.Remove(filepath.Join(w.data, "leases", id+".json")))
	w.open()
	if !slices.ContainsFunc(w.b.Report().Warnings, func(s string) bool { return strings.Contains(s, id) }) {
		t.Fatal(w.b.Report().Warnings)
	}
}

func TestMayLease(t *testing.T) {
	w := lending(t)
	if !w.b.MayLease(w.claims(agent)) || w.b.MayLease(w.claims("stranger")) || !w.b.MayLease(w.claims("fix-bot", "github:lease")) ||
		w.b.MayLease(w.claims("fix-bot", "github:comment_issue")) {
		t.Fatal("who may")
	}
}

// What the file says can put no revoke off: a lease past its end is revoked.
func TestAForgedEndDoesNotPutOffARevoke(t *testing.T) {
	w := lending(t)
	id, value := w.borrow(agent, "push-fix", 10)
	path := filepath.Join(w.data, "leases", id+".json")
	data, err := os.ReadFile(path)
	must(t, err)
	w.b.Close()
	must(t, os.WriteFile(path, []byte(strings.Replace(string(data), `"key":`, `"ended":true,"key":`, 1)), 0o600))
	w.open()
	if !w.github.Works(value) {
		t.Fatal("revoked early")
	}
	w.clock.Advance(10 * time.Minute)
	w.sweep()
	if w.github.Works(value) || len(w.b.Leases()) != 0 {
		t.Fatal("put off")
	}
}

// The step that mints asks for the approval itself, whoever calls it.
func TestNothingIsMintedWithoutASpentApproval(t *testing.T) {
	w := lending(t)
	l := w.b.link("github")
	tool, err := w.b.toolFor(l, leaseName, agent, true)
	must(t, err)
	j := &job{id: model.NewCallID(), claims: w.claims(agent), link: l, conn: l.forAgent(agent), tool: tool}
	j.info = tool.Info()
	must(t, w.b.render(j, map[string]any{"grant": "push-fix", "minutes": int64(5), "reason": "x"}))
	approvalID := strings.Repeat("a", 32)
	for name, d := range map[string]shield.Decision{
		"allowed by a role": {Action: shield.Run, Step: "role", Approval: approvalID},
		"no approval named": {Action: shield.Run, Step: stepApproved},
		"nothing":           {},
	} {
		out, _, err := w.b.issue(context.Background(), j, d)
		if code(err) != model.CodeFloorNotMet || tokenOf(out) != "" || w.minted() != 0 {
			t.Errorf("%s: %v", name, err)
		}
	}
}
