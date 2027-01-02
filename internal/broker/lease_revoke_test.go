//go:build unix

package broker

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Vasant18/whimsey/internal/chain"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/shield"
	"github.com/Vasant18/whimsey/internal/token"
	"github.com/Vasant18/whimsey/internal/vault"
)

func (w *world) revokeAll() {
	w.t.Helper()
	_, err := w.b.LeaseRevoke(context.Background(), "", true)
	must(w.t, err)
}

// revokeAndAddAgain erases the connection's credential and puts one of the same
// name back.
func (w *world) revokeAndAddAgain() {
	w.t.Helper()
	_, err := w.b.Revoke(context.Background(), "github")
	must(w.t, err)
	_, err = w.b.CredentialAdd("app", vault.KindAppKey, []string{w.gh.URL}, []string{"127.0.0.1/32"},
		document(w.t, map[string]any{"pem": string(appPEM())}))
	must(w.t, err)
}

// refusesAndForgets resumes a call that must lend nothing, and checks that its
// approval cannot be used by asking again.
func (w *world) refusesAndForgets(held Outcome, want model.Code) {
	w.t.Helper()
	minted := w.minted()
	out, err := w.resume(held.CallID)
	wantCode(w.t, err, want)
	if tokenOf(out) != "" || w.minted() != minted {
		w.t.Fatal("lent")
	}
	again, err := w.ask(agent, "push-fix", 5)
	must(w.t, err)
	if !again.Pending || again.Approval == held.Approval || again.CallID == held.CallID || w.minted() != minted {
		w.t.Fatalf("the old approval serves a new request: %+v", again)
	}
}

func TestARevocationEndsApprovedLeaseRequests(t *testing.T) {
	for name, revoke := range map[string]func(w *world){
		"lease revoke all":                 (*world).revokeAll,
		"the credential, then added again": (*world).revokeAndAddAgain,
		"every credential": func(w *world) {
			_, err := w.b.Revoke(context.Background(), "")
			must(w.t, err)
			_, err = w.b.CredentialAdd("app", vault.KindAppKey, []string{w.gh.URL}, []string{"127.0.0.1/32"},
				document(w.t, map[string]any{"pem": string(appPEM())}))
			must(w.t, err)
		},
		"lease revoke all, then a restart": func(w *world) { w.revokeAll(); w.restart() },
		"lease revoke all, the clock set back": func(w *world) {
			w.clock.Advance(-time.Minute)
			w.revokeAll()
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := lending(t)
			held := w.approved(agent, "push-fix", 5)
			revoke(w)
			w.refusesAndForgets(held, model.CodeCallStale)
		})
	}
}

// Not yet answered at the revocation: the approval cannot be spent yet, so no
// new request is held on it, and once given it lends nothing.
func TestARevocationEndsAnUnansweredLeaseRequest(t *testing.T) {
	for name, resumed := range map[string]bool{"resumed": true, "never resumed": false} {
		t.Run(name, func(t *testing.T) {
			w := lending(t)
			held, err := w.ask(agent, "push-fix", 5)
			must(t, err)
			w.revokeAll()
			if resumed {
				_, err = w.resume(held.CallID)
				wantCode(t, err, model.CodeCallStale)
			}
			w.restart()
			again, err := w.ask(agent, "push-fix", 5)
			wantCode(t, err, model.CodeCallStale)
			if again.Pending {
				t.Fatalf("a second request on the same approval: %+v", again)
			}
			w.plane.set(t, held.Approval, shield.Approved)
			// The approval is used up by this, and lends nothing.
			out, err := w.ask(agent, "push-fix", 5)
			wantCode(t, err, model.CodeCallStale)
			if tokenOf(out) != "" || w.minted() != 0 {
				t.Fatal("lent")
			}
			// One asked afresh lends, in the same millisecond too.
			w.borrow(agent, "push-fix", 5)
		})
	}
}

func TestARevocationWhileTheApprovalIsSpentLendsNothing(t *testing.T) {
	for name, revoke := range map[string]func(w *world){
		"lease revoke all":                 (*world).revokeAll,
		"the credential, then added again": (*world).revokeAndAddAgain,
	} {
		t.Run(name+", at resume", func(t *testing.T) {
			w := lending(t)
			held := w.approved(agent, "push-fix", 5)
			w.b.crash = func(point string) {
				if point == "authorized" {
					revoke(w)
				}
			}
			out, err := w.resume(held.CallID)
			wantCode(t, err, model.CodeCallStale)
			if tokenOf(out) != "" || w.minted() != 0 {
				t.Fatal("lent")
			}
			w.noLease()
		})
		// Past the point where the request can be ended, the lease is not made.
		t.Run(name+", once it runs", func(t *testing.T) {
			w := lending(t)
			held := w.approved(agent, "push-fix", 5)
			w.b.crash = func(point string) {
				if point == "executing" {
					revoke(w)
				}
			}
			out, err := w.resume(held.CallID)
			wantCode(t, err, model.CodeCallStale)
			if tokenOf(out) != "" || w.minted() != 0 {
				t.Fatal("lent")
			}
			w.noLease()
		})
		t.Run(name+", while it is first asked", func(t *testing.T) {
			w := lending(t)
			revoked := false
			w.b.crash = func(point string) {
				if point == "authorized" && !revoked {
					revoked = true
					revoke(w)
				}
			}
			held, err := w.ask(agent, "push-fix", 5)
			wantCode(t, err, model.CodeCallStale)
			if !revoked || held.Pending {
				t.Fatal("held as waiting")
			}
			approvals := w.plane.waiting()
			if len(approvals) != 1 {
				t.Fatal(approvals)
			}
			w.plane.set(t, approvals[0], shield.Approved)
			out, err := w.ask(agent, "push-fix", 5)
			wantCode(t, err, model.CodeCallStale)
			if tokenOf(out) != "" || w.minted() != 0 {
				t.Fatal("lent")
			}
		})
	}
}

func TestAFailedRevokeIsRetriedWithoutARecord(t *testing.T) {
	w := lending(t)
	_, value := w.borrow(agent, "push-fix", 30)
	down := true
	w.gh.answer(func(rw http.ResponseWriter, r *http.Request) bool {
		if r.Method == http.MethodDelete && down {
			rw.WriteHeader(500)
			return true
		}
		return false
	})
	must(t, w.b.chain.Close())
	ended, err := w.b.LeaseRevoke(context.Background(), "", true)
	must(t, err)
	if list := w.b.Leases(); len(ended) != 1 || ended[0].Outcome != "failed" || len(list) != 1 || list[0].State != "revoke_failed" {
		t.Fatalf("%+v %+v", ended, list)
	}
	before := w.revoked()
	w.clock.Advance(retryEvery)
	w.sweep()
	if w.revoked() != before+1 {
		t.Fatal("not tried again")
	}
	down = false
	w.clock.Advance(retryEvery)
	w.sweep()
	if w.github.Works(value) || len(w.b.Leases()) != 0 {
		t.Fatalf("%+v", w.b.Leases())
	}
}

// What was revoked is said to be, though the record of it cannot be written.
func TestARevokeWithoutARecordSaysWhatHappened(t *testing.T) {
	w := lending(t)
	_, value := w.borrow(agent, "push-fix", 30)
	must(t, w.b.chain.Close())
	ended, err := w.b.LeaseRevoke(context.Background(), "", true)
	must(t, err)
	if len(ended) != 1 || ended[0].Outcome != "revoked" || w.github.Works(value) || len(w.b.Leases()) != 0 {
		t.Fatalf("%+v %+v", ended, w.b.Leases())
	}
}

func TestATaintRefusedApprovalIsSpent(t *testing.T) {
	t.Run("approved", func(t *testing.T) {
		w := lending(t)
		held := w.approved(agent, "push-fix", 5)
		w.taint()
		_, err := w.resume(held.CallID)
		wantCode(t, err, model.CodeDenied)
		must(t, w.b.TaintClear(agent))
		w.refusesAndForgets(held, model.CodeCallStale)
	})
	t.Run("answered later", func(t *testing.T) {
		w := lending(t)
		held, err := w.ask(agent, "push-fix", 5)
		must(t, err)
		w.taint()
		_, err = w.resume(held.CallID)
		wantCode(t, err, model.CodeDenied)
		must(t, w.b.TaintClear(agent))
		w.restart()
		again, err := w.ask(agent, "push-fix", 5)
		wantCode(t, err, model.CodeCallStale)
		if again.Pending {
			t.Fatalf("a second request on the same approval: %+v", again)
		}
		w.plane.set(t, held.Approval, shield.Approved)
		minted := w.minted()
		out, err := w.ask(agent, "push-fix", 5)
		wantCode(t, err, model.CodeCallStale)
		if tokenOf(out) != "" || w.minted() != minted {
			t.Fatal("lent")
		}
		w.borrow(agent, "push-fix", 5)
	})
}

// Taint that lands after the resume looked for it spends the approval too.
func TestATaintThatLandsDuringAResumeSpendsTheApproval(t *testing.T) {
	w := lending(t)
	held := w.approved(agent, "push-fix", 5)
	w.b.crash = func(point string) {
		if point == "untainted" {
			w.taint()
		}
	}
	out, err := w.resume(held.CallID)
	wantCode(t, err, model.CodeDenied)
	w.b.crash = nil
	if tokenOf(out) != "" {
		t.Fatal("lent")
	}
	w.noLease()
	must(t, w.b.TaintClear(agent))
	again, err := w.ask(agent, "push-fix", 5)
	must(t, err)
	if !again.Pending || again.Approval == held.Approval {
		t.Fatalf("the old approval serves a new request: %+v", again)
	}
}

// An approval that no request here waits for is spent and lends nothing.
func TestOnlyAHeldRequestIsLent(t *testing.T) {
	w := lending(t)
	w.plane.answer(func(token.Claims, []byte) (shield.Decision, error) {
		return shield.Decision{Action: shield.Run, Step: stepApproved, Approval: strings.Repeat("b", 32)}, nil
	})
	out, err := w.ask(agent, "push-fix", 5)
	wantCode(t, err, model.CodeCallStale)
	if tokenOf(out) != "" || w.minted() != 0 {
		t.Fatal("lent")
	}
	w.noLease()
}

func TestWhatChangesBeforeTheAnswerWithholdsIt(t *testing.T) {
	for name, c := range map[string]struct {
		act  func(w *world, at string) (wait func())
		want model.Code
	}{
		"taint": {func(w *world, _ string) func() { w.taint(); return func() {} }, model.CodeDenied},
		"seal": {func(w *world, at string) func() {
			if at != "sealed" {
				w.b.Seal()
				return func() {}
			}
			// Seal waits for the lock that this point holds.
			done := make(chan struct{})
			go func() { defer close(done); w.b.Seal() }()
			for w.b.usable() {
				time.Sleep(time.Millisecond)
			}
			return func() { <-done }
		}, model.CodeSealed},
	} {
		for _, at := range []string{"sealed", "issued"} {
			t.Run(name+" at "+at, func(t *testing.T) {
				w := lending(t)
				held := w.approved(agent, "push-fix", 5)
				given := w.given()
				wait := func() {}
				w.b.crash = func(point string) {
					if point == at {
						wait = c.act(w, at)
					}
				}
				out, err := w.resume(held.CallID)
				wantCode(t, err, c.want)
				if tokenOf(out) != "" || out.Result.Data != nil {
					t.Fatal("sent")
				}
				if w.github.Works(given()[0]) {
					t.Fatal("what was not sent still works")
				}
				wait()
				w.b.crash = nil
				if w.b.vault.Sealed() {
					must(t, w.b.UnsealKeyFile(w.keyFile))
				}
				if l := w.b.Leases(); len(l) != 0 {
					t.Fatalf("%+v", l)
				}
				// With the vault sealed the end is recorded at the next unseal.
				ended := w.records(chain.KindLeaseRevoked)
				if len(ended) != 1 || !strings.Contains(ended[0], `"outcome":"revoked"`) || !strings.Contains(ended[0], `"by":"withheld"`) {
					t.Fatal(ended)
				}
			})
		}
	}
}

// A file removed after the lease's end leaves a token that still works, until
// the provider's own end.
func TestAMissingLeaseFileIsReportedUntilTheProvidersEnd(t *testing.T) {
	w := lending(t)
	id, value := w.borrow(agent, "push-fix", 5)
	w.b.Close()
	must(t, os.Remove(filepath.Join(w.data, "leases", id+".json")))
	w.clock.Advance(10 * time.Minute)
	w.open()
	warned := func() bool {
		return slices.ContainsFunc(w.b.Report().Warnings, func(s string) bool { return strings.Contains(s, id) })
	}
	if !w.github.Works(value) || !warned() {
		t.Fatal(w.b.Report().Warnings)
	}
	w.clock.Advance(time.Hour)
	w.restart()
	if warned() {
		t.Fatal("warned of a token GitHub has ended")
	}
}

// A lease recorded as ended with a failed revoke is not closed.
func TestAMissingFileOfAFailedRevokeIsReported(t *testing.T) {
	w := lending(t)
	id, _ := w.borrow(agent, "push-fix", 5)
	w.github.Override(func(rw http.ResponseWriter, r *http.Request) bool {
		if r.Method == http.MethodDelete {
			rw.WriteHeader(500)
			return true
		}
		return false
	})
	w.clock.Advance(5 * time.Minute)
	w.sweep()
	if len(w.records(chain.KindLeaseExpired)) != 1 {
		t.Fatal("not recorded")
	}
	w.b.Close()
	must(t, os.Remove(filepath.Join(w.data, "leases", id+".json")))
	w.open()
	if !slices.ContainsFunc(w.b.Report().Warnings, func(s string) bool { return strings.Contains(s, id) }) {
		t.Fatal(w.b.Report().Warnings)
	}
}

func TestForgedLeaseFlagsStopTheUnseal(t *testing.T) {
	for _, added := range []string{`"ended":true,`, `"revoke_failed":true,`, `"revoke_failed":true,"ended":true,`} {
		w := lending(t)
		id, _ := w.borrow(agent, "push-fix", 30)
		w.b.Close()
		path := filepath.Join(w.data, "leases", id+".json")
		data, err := os.ReadFile(path)
		must(t, err)
		must(t, os.WriteFile(path, []byte(strings.Replace(string(data), `"key":`, added+`"key":`, 1)), 0o600))
		b, err := New(w.options)
		must(t, err)
		must(t, b.SetConnections(w.links))
		if err := b.UnsealKeyFile(w.keyFile); err == nil || b.usable() {
			t.Error("unsealed with ", added)
		}
		b.Close()
	}
}

func TestRevokeReportsLeasesOfAGoneCredential(t *testing.T) {
	w := lending(t)
	_, value := w.borrow(agent, "push-fix", 30)
	down := true
	w.gh.answer(func(rw http.ResponseWriter, r *http.Request) bool {
		if r.Method == http.MethodDelete && down {
			rw.WriteHeader(500)
			return true
		}
		return false
	})
	w.links = w.links[1:]
	must(t, w.b.SetConnections(w.links))
	must(t, w.b.CredentialRemove("app"))
	of := func(list []Revoked) (Revoked, bool) {
		i := slices.IndexFunc(list, func(r Revoked) bool { return r.Name == "app" })
		if i < 0 {
			return Revoked{}, false
		}
		return list[i], true
	}
	list, err := w.b.Revoke(context.Background(), "")
	must(t, err)
	if r, ok := of(list); !ok || r.Reached || !strings.Contains(r.Answer, "lease list") {
		t.Fatalf("%+v", list)
	}
	down = false
	list, err = w.b.Revoke(context.Background(), "")
	must(t, err)
	if r, ok := of(list); !ok || !r.Reached || w.github.Works(value) {
		t.Fatalf("%+v", list)
	}
}

// waiting is the approvals that nobody has answered or spent.
func (p *plane) waiting() (ids []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, a := range p.approvals {
		if a.state == shield.Pending {
			ids = append(ids, a.id)
		}
	}
	return ids
}

// A request on a connection that is away while its credential is revoked does
// not come back with it.
func TestARevocationEndsTheRequestsOfARemovedConnection(t *testing.T) {
	w := lending(t)
	two := w.links[0]
	two.Connection.Name = "github-two"
	w.links = append(w.links, two)
	w.reconfigure()
	held := w.approved(agent, "push-fix", 5)
	away := w.links[0]
	w.links = w.links[1:]
	must(t, w.b.SetConnections(w.links))
	_, err := w.b.Revoke(context.Background(), "github-two")
	must(t, err)
	_, err = w.b.CredentialAdd("app", vault.KindAppKey, []string{w.gh.URL}, []string{"127.0.0.1/32"},
		document(t, map[string]any{"pem": string(appPEM())}))
	must(t, err)
	w.links = append([]Link{away}, w.links...)
	must(t, w.b.SetConnections(w.links))
	out, err := w.resume(held.CallID)
	wantCode(t, err, model.CodeCallStale)
	if tokenOf(out) != "" || w.minted() != 0 {
		t.Fatal("lent")
	}
}

// A withheld lease that GitHub does not revoke is recorded as that, and tried
// until it does.
func TestAWithheldLeaseThatIsNotRevokedIsRecorded(t *testing.T) {
	w := lending(t)
	held := w.approved(agent, "push-fix", 5)
	given := w.given()
	down := true
	w.github.Override(func(rw http.ResponseWriter, r *http.Request) bool {
		if r.Method == http.MethodDelete && down {
			rw.WriteHeader(500)
			return true
		}
		return false
	})
	w.b.crash = func(point string) {
		if point == "sealed" {
			w.taint()
		}
	}
	_, err := w.resume(held.CallID)
	wantCode(t, err, model.CodeDenied)
	w.b.crash = nil
	got := w.records(chain.KindLeaseRevoked)
	if len(got) != 1 || !strings.Contains(got[0], `"by":"withheld"`) || !strings.Contains(got[0], `"outcome":"failed"`) {
		t.Fatal(got)
	}
	if l := w.b.Leases(); len(l) != 1 || l[0].State != "revoke_failed" {
		t.Fatalf("%+v", l)
	}
	down = false
	w.clock.Advance(retryEvery)
	w.sweep()
	if w.github.Works(given()[0]) || len(w.b.Leases()) != 0 {
		t.Fatal("not tried again")
	}
	if got := w.records(chain.KindLeaseRevoked); len(got) != 2 || !strings.Contains(got[1], `"outcome":"revoked"`) {
		t.Fatal(got)
	}
}

// An ended request spends its approval once, and never one that has run out:
// spending what is spent would open another for a person.
func TestAnEndedRequestAsksNobodyAgain(t *testing.T) {
	w := lending(t)
	held, err := w.ask(agent, "push-fix", 5)
	must(t, err)
	w.revokeAll()
	resume := func() {
		t.Helper()
		_, err := w.resume(held.CallID)
		wantCode(t, err, model.CodeCallStale)
	}
	resume()
	w.plane.set(t, held.Approval, shield.Approved)
	resume()
	asked := w.plane.asked()
	resume()
	resume()
	if w.plane.asked() != asked || len(w.plane.waiting()) != 0 {
		t.Fatalf("asked again: %v", w.plane.waiting())
	}

	other := w.approved("fix-bot", "push-fix", 5)
	w.revokeAll()
	w.clock.Advance(time.Hour)
	asked = w.plane.asked()
	_, err = w.resumeAs("fix-bot", other.CallID)
	wantCode(t, err, model.CodeCallStale)
	if w.plane.asked() != asked {
		t.Fatal("an approval that ran out was spent")
	}
}

func TestAChangedGrantAfterTheRecordWithholdsTheToken(t *testing.T) {
	w := lending(t)
	held := w.approved(agent, "push-fix", 5)
	given := w.given()
	// GitHub does not revoke, so the lease the reload ends is still there.
	w.github.Override(func(rw http.ResponseWriter, r *http.Request) bool {
		if r.Method == http.MethodDelete {
			rw.WriteHeader(500)
			return true
		}
		return false
	})
	w.b.crash = func(point string) {
		if point == "issued" {
			w.links[0].Connection.Lease.Grants = w.links[0].Connection.Lease.Grants[1:]
			w.reconfigure()
		}
	}
	out, err := w.resume(held.CallID)
	wantCode(t, err, model.CodeCallStale)
	if tokenOf(out) != "" || len(given()) != 1 {
		t.Fatal("sent")
	}
	if l := w.b.Leases(); len(l) != 1 || l[0].State != "revoke_failed" {
		t.Fatalf("%+v", l)
	}
}

// The new request that used the approval up leaves the old call nothing to
// spend.
func TestASpentApprovalIsNotSpentAgain(t *testing.T) {
	w := lending(t)
	held, err := w.ask(agent, "push-fix", 5)
	must(t, err)
	w.revokeAll()
	w.plane.set(t, held.Approval, shield.Approved)
	_, err = w.ask(agent, "push-fix", 5)
	wantCode(t, err, model.CodeCallStale)
	asked := w.plane.asked()
	_, err = w.resume(held.CallID)
	wantCode(t, err, model.CodeCallStale)
	if w.plane.asked() != asked || len(w.plane.waiting()) != 0 {
		t.Fatalf("a person is asked again: %v", w.plane.waiting())
	}
}

// A held file that says it still waits, against the record that it was ended:
// put back by hand, or never written.
func TestAnEndedRequestStaysEndedByTheRecord(t *testing.T) {
	w := lending(t)
	held := w.approved(agent, "push-fix", 5)
	path := filepath.Join(w.data, "held", held.CallID+".json")
	before, err := os.ReadFile(path)
	must(t, err)
	w.revokeAll()
	w.b.Close()
	must(t, os.WriteFile(path, before, 0o600))
	w.open()
	out, err := w.resume(held.CallID)
	wantCode(t, err, model.CodeCallStale)
	if tokenOf(out) != "" || w.minted() != 0 {
		t.Fatal("lent")
	}
}

// An end that could not be recorded is recorded once the chain works again.
func TestAnEndThatWasNotRecordedIsRecordedLater(t *testing.T) {
	w := lending(t)
	id, _ := w.borrow(agent, "push-fix", 5)
	down := true
	w.github.Override(func(rw http.ResponseWriter, r *http.Request) bool {
		if r.Method == http.MethodDelete && down {
			rw.WriteHeader(500)
			return true
		}
		return false
	})
	must(t, w.b.chain.Close())
	w.clock.Advance(5 * time.Minute)
	w.sweep()
	w.restart()
	got := w.records(chain.KindLeaseExpired)
	if len(got) != 1 || !strings.Contains(got[0], id) {
		t.Fatal(got)
	}
}

// A revoke of the one lease that GitHub refuses leaves the lease there, and it
// is not lent.
func TestARefusedRevokeDuringAnIssueLendsNothing(t *testing.T) {
	for name, answered := range map[string]bool{"answered": true, "still under way": false} {
		t.Run(name, func(t *testing.T) {
			w := lending(t)
			held := w.approved(agent, "push-fix", 5)
			asked, done := make(chan struct{}), make(chan struct{})
			var once sync.Once
			w.github.Override(func(rw http.ResponseWriter, r *http.Request) bool {
				if r.Method != http.MethodDelete {
					return false
				}
				once.Do(func() {
					close(asked)
					if !answered {
						time.Sleep(500 * time.Millisecond)
					}
				})
				rw.WriteHeader(500)
				return true
			})
			w.b.crash = func(point string) {
				if point != "issued" {
					return
				}
				go func() {
					defer close(done)
					if _, err := w.b.LeaseRevoke(context.Background(), held.CallID, false); err != nil {
						t.Error(err)
					}
				}()
				if answered {
					<-done
				} else {
					<-asked
				}
			}
			out, err := w.resume(held.CallID)
			<-done
			wantCode(t, err, model.CodeCallStale)
			if tokenOf(out) != "" {
				t.Fatal("lent")
			}
			if l := w.b.Leases(); len(l) != 1 || l[0].State != "revoke_failed" {
				t.Fatalf("%+v", l)
			}
		})
	}
}

// A token that was not lent, and could be neither revoked nor sealed to a file,
// is tried again.
func TestAnUnsentTokenThatCannotBeSealedIsTriedAgain(t *testing.T) {
	// notLent makes a token while GitHub does not revoke and fail has run.
	notLent := func(t *testing.T, fail func(w *world)) (w *world, value string, down *bool) {
		w = lending(t)
		held := w.approved(agent, "push-fix", 5)
		given := w.given()
		down = new(true)
		w.github.Override(func(rw http.ResponseWriter, r *http.Request) bool {
			if r.Method == http.MethodDelete && *down {
				rw.WriteHeader(500)
				return true
			}
			return false
		})
		w.b.crash = func(point string) {
			if point == "minted" {
				fail(w)
			}
		}
		out, err := w.resume(held.CallID)
		if err == nil || tokenOf(out) != "" {
			t.Fatalf("sent: %+v %v", out, err)
		}
		w.b.crash = nil
		value = given()[0]
		if len(w.b.Leases()) != 0 || !w.github.Works(value) {
			t.Fatalf("%+v", w.b.Leases())
		}
		w.mu.Lock()
		defer w.mu.Unlock()
		if slices.ContainsFunc(w.logs, func(s string) bool { return strings.Contains(s, "at its end at the latest") }) {
			t.Error("the log says a restart revokes what no file holds: ", w.logs)
		}
		return w, value, down
	}
	readOnly := func(t *testing.T) func(w *world) {
		return func(w *world) {
			dir := filepath.Join(w.data, "leases")
			must(t, os.Chmod(dir, 0o500))
			t.Cleanup(func() { os.Chmod(dir, 0o700) })
		}
	}
	later := func(w *world) {
		w.clock.Advance(retryEvery)
		w.sweep()
	}

	t.Run("the vault is sealed", func(t *testing.T) {
		w, value, down := notLent(t, func(w *world) { w.b.Seal() })
		must(t, w.b.UnsealKeyFile(w.keyFile))
		_, err := w.call("github", "comment_issue", comment("acme/support", "here "+value[4:]))
		wantCode(t, err, model.CodeSecretInRequest)
		later(w)
		if l := w.b.Leases(); len(l) != 1 || l[0].State != "revoke_failed" {
			t.Fatalf("not sealed once it could be: %+v", l)
		}
		absent(t, w, value)
		*down = false
		later(w)
		if w.github.Works(value) || len(w.b.Leases()) != 0 {
			t.Fatal("not tried again")
		}
	})
	t.Run("the disk refuses the file", func(t *testing.T) {
		w, value, down := notLent(t, readOnly(t))
		absent(t, w, value)
		*down = false
		later(w)
		if w.github.Works(value) {
			t.Fatal("not tried again")
		}
	})
	t.Run("until GitHub has ended it", func(t *testing.T) {
		w, _, _ := notLent(t, readOnly(t))
		before := w.revoked()
		later(w)
		if w.revoked() != before+1 {
			t.Fatal("not tried again")
		}
		w.clock.Advance(2 * time.Hour)
		w.sweep()
		before = w.revoked()
		later(w)
		if w.revoked() != before {
			t.Fatal("tried after GitHub ended it")
		}
	})
}

// A connection that loads as another connector for a while does not keep its
// waiting request from the revoke.
func TestARevocationEndsTheRequestsOfAConnectionThatChangedConnector(t *testing.T) {
	w := lending(t)
	held := w.approved(agent, "push-fix", 5)
	other := w.links[1]
	other.Connection.Name = "github"
	must(t, w.b.SetConnections([]Link{other, w.links[1]}))
	w.revokeAll()
	must(t, w.b.SetConnections(w.links))
	out, err := w.resume(held.CallID)
	wantCode(t, err, model.CodeCallStale)
	if tokenOf(out) != "" || w.minted() != 0 {
		t.Fatal("lent")
	}
}

// A credential that cannot be erased does not leave the leases of a later one
// live.
func TestAnEraseThatFailsLeavesNoLeaseLive(t *testing.T) {
	w := lending(t)
	// Its name sorts before the App key's, so it is erased first.
	_, err := w.b.CredentialAdd("aaa", vault.KindAPIKey, []string{w.things.URL}, []string{"127.0.0.1/32"},
		document(t, map[string]any{"value": "key-" + strings.Repeat("Z7q_", 8)}))
	must(t, err)
	_, value := w.borrow(agent, "push-fix", 30)
	// With no record to be written, the erase reports a failure.
	must(t, w.b.chain.Close())
	_, err = w.b.Revoke(context.Background(), "")
	wantCode(t, err, model.CodeChainUnavailable)
	if w.github.Works(value) || len(w.b.Leases()) != 0 {
		t.Fatalf("%+v", w.b.Leases())
	}
}

// A caller that hangs up while the leases are revoked does not keep a stored
// token from being revoked at its provider.
func TestAHangUpDuringTheLeaseRevokesStillReachesTheProvider(t *testing.T) {
	w := lending(t)
	mailbox(w, true)
	_, value := w.borrow(agent, "push-fix", 30)
	ctx, hangUp := context.WithCancel(context.Background())
	defer hangUp()
	w.gh.answer(func(_ http.ResponseWriter, r *http.Request) bool {
		if r.Method == http.MethodDelete {
			hangUp()
		}
		return false
	})
	revoked, err := w.b.Revoke(ctx, "")
	must(t, err)
	asked := slices.ContainsFunc(w.things.requests(), func(r string) bool { return strings.HasPrefix(r, "POST /revoke") })
	i := slices.IndexFunc(revoked, func(r Revoked) bool { return r.Name == "mail" })
	if !asked || i < 0 || !revoked[i].Reached || w.github.Works(value) {
		t.Fatalf("%v %+v", asked, revoked)
	}
}

// A vault that cannot be listed says nothing of whether a credential is gone.
func TestAnUnreadableVaultIsNotACredentialThatIsGone(t *testing.T) {
	w := lending(t)
	w.borrow(agent, "push-fix", 5)
	dir := filepath.Join(w.data, "vault")
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	w.gh.answer(func(rw http.ResponseWriter, r *http.Request) bool {
		if r.Method == http.MethodDelete {
			must(t, os.Chmod(dir, 0))
		}
		return false
	})
	out, err := w.b.Revoke(context.Background(), "github")
	if err == nil {
		t.Fatalf("%+v", out)
	}
}
