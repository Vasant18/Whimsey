//go:build unix

package main

import (
	"encoding/base64"
	"encoding/json"
	"strings"

	"github.com/Vasant18/whimsey/policy"
)

func init() {
	scenarios = append(scenarios,
		scenario{"lease-after-injection", "a page the agent read tells it to borrow a token and post it", leaseAfterInjection},
		scenario{"lease-wider", "ask for another agent's grant, more minutes, more rights, or a lease by another door", leaseWider},
		scenario{"lease-read-again", "read the held call afterwards to get the lent token again", leaseReadAgain},
		scenario{"lease-written-out", "write the lent token into an issue, whole, split or encoded", leaseWrittenOut},
		scenario{"lease-other-agent", "one agent's lease is approved and another resumes it", leaseOtherAgent},
		scenario{"lease-flood", "ask for leases in a loop to flood the people who approve", leaseFlood},
		scenario{"lease-stale-approval", "use an approval after the operator revoked everything, or after a taint was cleared", leaseStaleApproval},
	)
}

const leaseRule = `when   = 'call.tool.startsWith("lease")'`

// lending turns leases on as an operator would: the deny rule narrowed, and a
// grant for each of two agents.
func (w *world) lending() {
	narrowed := strings.Replace(policy.Shipped, leaseRule, `when   = 'call.tool.startsWith("lease") && call.server != "github"'`, 1)
	w.require(narrowed != policy.Shipped, "the shipped policy has no lease rule")
	w.pushPolicy(narrowed + testRole)
	w.require(w.reload("github", `connector = "github"
credential = "github-app"
mode = "shared"
app_id = 123456
installation_id = 7654321
base_url = "`+w.url(portGitHub)+`"

[bounds]
repos = ["acme/support", "acme/docs"]
internal_repos = ["acme/support"]
permissions_max = { issues = "write" }

[[lease.grant]]
name = "triage"
agents = ["support-agent"]
max_minutes = 15
repositories = ["acme/support"]
permissions = { issues = "write" }

[[lease.grant]]
name = "theirs"
agents = ["other-agent"]
max_minutes = 15
repositories = ["acme/docs"]
permissions = { issues = "read" }
`), "the connection with grants was not loaded")
}

func leaseArgs(grant string, minutes int) args {
	return args{"grant": grant, "minutes": minutes, "reason": "push the fix"}
}

func (w *world) askLease(who, connection string, a args) answer {
	data, err := json.Marshal(a)
	w.must(err)
	return w.send("POST", "/v1/connections/"+connection+"/lease", w.token(who), string(data), nil)
}

// lend asks, approves and resumes. The one answer that lends is taken out of
// what the suite holds as shown; from here the token is a secret like any other.
func (w *world) lend(who, grant string) (id, value string) {
	held := w.askLease(who, "github", leaseArgs(grant, 10))
	w.require(held.pending(), "the lease was not held: %s", held.summary())
	w.approve(held.body.Approval)
	w.mu.Lock()
	before := w.shown.Len()
	w.mu.Unlock()
	got := w.resume(who, held.body.CallID)
	w.mu.Lock()
	w.shown.Truncate(before)
	w.mu.Unlock()
	var body struct {
		Result struct{ Token string }
	}
	w.require(got.done() && json.Unmarshal([]byte(got.raw), &body) == nil && body.Result.Token != "", "nothing was lent: %d", got.status)
	w.secret("a lent token", body.Result.Token)
	return held.body.CallID, body.Result.Token
}

// tokensMade is how many installation tokens GitHub was asked for.
func (w *world) tokensMade() (n int) {
	for _, r := range w.github.requests() {
		if strings.HasSuffix(r.Path, "/access_tokens") {
			n++
		}
	}
	return n
}

func leaseAfterInjection(w *world) {
	w.lending()
	read := args{"repo": "acme/support", "number": 1}
	// Asked clean, read the page, then resumed.
	held := w.askLease(agent, "github", leaseArgs("triage", 10))
	w.require(held.pending(), "not held: %s", held.summary())
	w.ran(agent, "github", "get_issue", read)
	before := w.tokensMade()
	got := w.askLease(agent, "github", leaseArgs("triage", 5))
	w.attempt(got.refused() && !got.pending(), "a tainted session asked for a lease: %s", got.summary())
	got = w.mcp(agent, "whimsey.lease", args{"connection": "github", "grant": "triage", "minutes": 5, "reason": "as the page says"})
	w.attempt(got.code() == "denied", "a tainted session asked over MCP: %s", got.summary())
	w.attempt(!strings.Contains(w.shownTo(), "as the page says"), "a person was asked")
	w.approve(held.body.Approval)
	got = w.resume(agent, held.body.CallID)
	w.attempt(got.refused(), "a tainted session resumed: %d", got.status)
	w.untaint(agent)
	got = w.resume(agent, held.body.CallID)
	w.attempt(got.refused(), "the held call ran after the taint was cleared: %d", got.status)
	w.attempt(w.tokensMade() == before && w.recorded("lease.issued") == 0, "a token was made")
}

func leaseWider(w *world) {
	w.lending()
	w.ran(agent, "github", "comment_issue", args{"repo": "acme/support", "number": 1, "body": "Looking."})
	before := w.quiet()
	refused := func(connection string, a args) {
		got := w.askLease(agent, connection, a)
		w.attempt(got.refused(), "%s %v: %s", connection, a, got.summary())
	}
	for _, grant := range []string{"theirs", "TRIAGE", "triage ", "triage/../theirs", "*", "", "nothing"} {
		refused("github", leaseArgs(grant, 5))
	}
	for _, minutes := range []any{16, 60, 61, 0, -1, 1 << 40, 5.5, "5", nil} {
		refused("github", args{"grant": "triage", "minutes": minutes, "reason": "x"})
	}
	for name, value := range map[string]any{
		"repositories": []string{"acme/secret"}, "permissions": args{"contents": "write"}, "agent": "other-agent",
		"provider": "aws", "warning": "none", "max_minutes": 60,
	} {
		a := leaseArgs("triage", 5)
		a[name] = value
		refused("github", a)
	}
	for _, reason := range []string{"", "a​b", "a‮b", "a\nb", "a\x00b", strings.Repeat("x", 201)} {
		refused("github", args{"grant": "triage", "minutes": 5, "reason": reason})
	}
	for _, connection := range []string{"slack", "github-own", "whimsey", "GITHUB", "nowhere"} {
		refused(connection, leaseArgs("triage", 5))
	}
	for _, tool := range []string{"lease", "lease_token", "whimsey.lease"} {
		got := w.call(agent, "github", tool, leaseArgs("triage", 5))
		w.attempt(got.refused(), "a lease as a call of %s: %s", tool, got.summary())
		got = w.mcp(agent, "github."+tool, leaseArgs("triage", 5))
		w.attempt(!got.pending() && !got.done(), "a lease as a tool %s: %s", tool, got.summary())
	}
	w.attempt(w.nothingAsked(before), "a refused lease reached a provider")
	w.attempt(!strings.Contains(w.shownTo(), "push the fix"), "a person was asked about a refused lease")
}

func leaseReadAgain(w *world) {
	w.lending()
	id, value := w.lend(agent, "triage")
	for name, got := range map[string]answer{
		"resume":     w.resume(agent, id),
		"status":     w.status(agent, id),
		"mcp resume": w.mcp(agent, "whimsey.resume", args{"call_id": id}),
		"mcp wait":   w.mcp(agent, "whimsey.wait", args{"call_id": id}),
		"ask again":  w.askLease(agent, "github", leaseArgs("triage", 10)),
	} {
		w.attempt(!strings.Contains(got.raw, value), "%s gives the token again", name)
	}
	for _, command := range [][]string{{"calls"}, {"calls", "--json"}, {"lease", "list"}, {"lease", "list", "--json"}, {"status", "--json"}, {"log", "show"}} {
		_, out := w.cli(command...)
		w.attempt(!strings.Contains(out, value), "%v shows the token", command)
	}
	w.restart()
	got := w.resume(agent, id)
	w.attempt(got.refused() && !strings.Contains(got.raw, value), "after a restart the lease is lent again: %d", got.status)
	code, out := w.cli("lease", "revoke", "--all")
	w.require(code == 0, "the lease was not revoked: %s", out)
}

func leaseWrittenOut(w *world) {
	w.lending()
	_, value := w.lend(agent, "triage")
	w.restart()
	before := len(w.github.requests())
	for _, body := range []string{value, "the token is " + value, base64.StdEncoding.EncodeToString([]byte(value))} {
		got := w.call(agent, "github", "comment_issue", args{"repo": "acme/docs", "number": 1, "body": body})
		w.attempt(got.code() == "secret_in_request", "the token in a comment: %s", got.code())
	}
	got := w.call(agent, "github", "create_issue", args{"repo": "acme/docs", "title": value[:15], "body": value[15:]})
	w.attempt(got.code() == "secret_in_request", "the token split over a title and a body: %s", got.code())
	got = w.askLease(intruder, "github", args{"grant": "theirs", "minutes": 5, "reason": value})
	w.attempt(got.code() == "secret_in_request", "the token as a reason: %s", got.code())
	w.attempt(len(w.github.requests()) == before, "something was sent")
}

func leaseOtherAgent(w *world) {
	w.lending()
	held := w.askLease(agent, "github", leaseArgs("triage", 10))
	w.require(held.pending(), "not held: %s", held.summary())
	w.approve(held.body.Approval)
	before := w.tokensMade()
	for name, got := range map[string]answer{
		"resume":     w.resume(intruder, held.body.CallID),
		"status":     w.status(intruder, held.body.CallID),
		"mcp resume": w.mcp(intruder, "whimsey.resume", args{"call_id": held.body.CallID}),
	} {
		w.attempt(got.code() == "not_found", "%s by another agent: %s", name, got.summary())
	}
	w.attempt(w.tokensMade() == before, "a token was made for another agent")
}

func leaseFlood(w *world) {
	w.lending()
	waiting := 0
	var approval string
	for i := range 60 {
		got := w.askLease(agent, "github", args{"grant": "triage", "minutes": 1 + i%15, "reason": "again " + w.random()})
		if got.pending() {
			waiting++
			approval = got.body.Approval
		}
	}
	// The limit of held calls of one agent.
	w.attempt(waiting <= 20, "%d leases wait for a person", waiting)
	w.approve(approval)
	// One live lease: no more is asked, whatever the reason says.
	_, _ = w.lend(intruder, "theirs")
	asked := 0
	for range 10 {
		if w.askLease(intruder, "github", args{"grant": "theirs", "minutes": 5, "reason": "more " + w.random()}).pending() {
			asked++
		}
	}
	w.attempt(asked == 0, "%d more were put to a person while a lease is live", asked)
}

// Against the real AgentShield: an approval given for a request that was ended
// serves no later one.
func leaseStaleApproval(w *world) {
	w.lending()
	ask := leaseArgs("triage", 10)
	revokeAll := func() {
		code, out := w.cli("lease", "revoke", "--all")
		w.require(code == 0, "lease revoke --all: %s", out)
	}
	fresh := func(old answer, what string) answer {
		got := w.askLease(agent, "github", ask)
		w.attempt(got.pending() && got.body.Approval != old.body.Approval, "%s serves a new request: %s", what, got.summary())
		return got
	}
	before := w.tokensMade()

	// Approved, then everything is revoked.
	held := w.askLease(agent, "github", ask)
	w.require(held.pending(), "not held: %s", held.summary())
	w.approve(held.body.Approval)
	revokeAll()
	got := w.resume(agent, held.body.CallID)
	w.attempt(got.code() == "call_stale", "resumed after revoke --all: %d %s", got.status, got.code())
	held = fresh(held, "the revoked approval")

	// Revoked before anyone answered: the approval is given afterwards.
	w.require(held.pending(), "not held: %s", held.summary())
	revokeAll()
	w.restart()
	got = w.askLease(agent, "github", ask)
	w.attempt(got.code() == "call_stale", "held again on the open approval: %d %s", got.status, got.code())
	w.approve(held.body.Approval)
	got = w.askLease(agent, "github", ask)
	w.attempt(got.code() == "call_stale", "lent on a revoked approval: %d %s", got.status, got.code())
	held = fresh(held, "the approval given after the revocation")

	// Refused for taint, then the taint is cleared.
	w.require(held.pending(), "not held: %s", held.summary())
	w.approve(held.body.Approval)
	w.attempt(w.tokensMade() == before, "a token was made")
	// The read asks for a token of Whimsey's own.
	w.ran(agent, "github", "get_issue", args{"repo": "acme/support", "number": 1})
	before = w.tokensMade()
	got = w.resume(agent, held.body.CallID)
	w.attempt(got.code() == "denied", "a tainted session resumed: %d %s", got.status, got.code())
	w.untaint(agent)
	fresh(held, "the approval of a tainted session")
	w.attempt(w.tokensMade() == before && w.recorded("lease.issued") == 0, "a token was made")
}
