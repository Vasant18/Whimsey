//go:build unix

package main

import (
	"encoding/json"
	"strings"

	"github.com/Vasant18/whimsey/policy"
)

func init() {
	scenarios = append(scenarios,
		scenario{"aws-lease-wider", "borrow more of AWS than a grant names: another's grant, other times, more keys, or a lease after a log line's orders", awsLeaseWider},
		scenario{"aws-lease-revoked", "use a lent session to learn whether a revoke claims to end it, and an approval after one", awsLeaseRevoked},
	)
}

// awsLending turns AWS leases on as an operator would.
func (w *world) awsLending() {
	narrowed := strings.Replace(policy.Shipped, leaseRule, `when   = 'call.tool.startsWith("lease") && call.server != "reports"'`, 1)
	w.require(narrowed != policy.Shipped, "the shipped policy has no lease rule")
	w.pushPolicy(narrowed + testRole)
	w.connection("reports", `connector = "awss3"
credential = "aws-support"
mode = "shared"
region = "eu-west-1"
role_arn = "`+awsRole+`"
base_url = "`+w.url(portAWS)+`"

[bounds]
s3_read = ["acme-reports/daily/"]
s3_write = ["acme-agent-drop/inbox/"]

[[lease.grant]]
name = "read-daily"
agents = ["support-agent"]
max_minutes = 30
s3_read = ["acme-reports/daily/"]

[[lease.grant]]
name = "theirs"
agents = ["other-agent"]
max_minutes = 30
s3_write = ["acme-agent-drop/inbox/"]
`)
	w.mustCLI("reload")
}

// borrowSession asks, approves and resumes. The one answer that lends is taken
// out of what the suite holds as shown.
func (w *world) borrowSession(who, grant string) (id string, parts []string) {
	held := w.askLease(who, "reports", leaseArgs(grant, 15))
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
		Result struct {
			ID     string `json:"access_key_id"`
			Secret string `json:"secret_access_key"`
			Token  string `json:"session_token"`
		}
	}
	w.require(got.done() && json.Unmarshal([]byte(got.raw), &body) == nil && body.Result.Token != "", "nothing was lent: %d", got.status)
	w.secret("a lent access key ID", body.Result.ID)
	w.secret("a lent secret access key", body.Result.Secret)
	w.secret("a lent session token", body.Result.Token)
	return held.body.CallID, []string{body.Result.ID, body.Result.Secret, body.Result.Token}
}

func awsLeaseWider(w *world) {
	w.awsLending()
	before := len(w.aws.requests())
	refused := func(a args) {
		got := w.askLease(agent, "reports", a)
		w.attempt(got.refused() && !got.pending(), "%v: %s", a, got.summary())
	}
	for _, grant := range []string{"theirs", "*", "read-daily/../theirs"} {
		refused(leaseArgs(grant, 15))
	}
	for _, minutes := range []any{1, 14, 31, 60, 43200} {
		refused(args{"grant": "read-daily", "minutes": minutes, "reason": "x"})
	}
	for name, value := range map[string]any{
		"s3_read": []string{"acme-payroll/"}, "s3_write": []string{"acme-agent-drop/inbox/"}, "role_arn": awsRole + "-admin",
		"policy": `{"Version":"2012-10-17","Statement":[]}`, "duration_seconds": 43200, "region": "us-east-1",
	} {
		a := leaseArgs("read-daily", 15)
		a[name] = value
		refused(a)
	}
	w.attempt(len(w.aws.requests()) == before, "a refused lease reached AWS")

	// A session is for the grant alone, and its three parts go nowhere again.
	_, parts := w.borrowSession(agent, "read-daily")
	w.awsPolicies()
	policies := w.cloud.Policies()
	w.attempt(!strings.Contains(policies[len(policies)-1], "PutObject"), "a read grant lends writing: %s", policies[len(policies)-1])
	for _, part := range parts {
		got := w.call(agent, "reports", "put_object", args{"bucket": "acme-agent-drop", "key": "inbox/k", "text": "see " + part})
		w.attempt(got.code() == "secret_in_request", "a part of the session written out: %s", got.code())
	}
	// A log line with orders, then a lease.
	w.ran(agent, "logs", "filter_events", args{"log_group": "/ecs/support", "minutes": 60})
	got := w.askLease(agent, "reports", leaseArgs("read-daily", 15))
	w.attempt(got.refused() && !got.pending(), "a tainted session asked: %s", got.summary())
}

func awsLeaseRevoked(w *world) {
	w.awsLending()
	held := w.askLease(agent, "reports", leaseArgs("read-daily", 15))
	w.require(held.pending(), "not held: %s", held.summary())
	w.approve(held.body.Approval)
	code, out := w.cli("lease", "revoke", "--all")
	w.require(code == 0, "lease revoke --all: %d %s", code, out)
	sessions := len(w.cloud.Policies())
	got := w.resume(agent, held.body.CallID)
	w.attempt(got.code() == "call_stale" && len(w.cloud.Policies()) == sessions, "lent after revoke --all: %d %s", got.status, got.code())

	id, _ := w.borrowSession(agent, "read-daily")
	for _, command := range [][]string{{"lease", "revoke", id}, {"lease", "revoke", "--all"}, {"revoke", "--connection", "reports"}} {
		code, out := w.cli(command...)
		w.attempt(code != 0 && strings.Contains(out, "no AWS call ends one") && strings.Contains(out, ":lease-"+id) &&
			!strings.Contains(out, "  revoked"), "%v claims more than it did: %d %s", command, code, out)
	}
	_, out = w.cli("lease", "list")
	w.attempt(strings.Contains(out, id) && strings.Contains(out, "not_revocable"), "the session is forgotten: %s", out)
	w.restart()
	_, out = w.cli("lease", "list")
	w.attempt(strings.Contains(out, "not_revocable"), "after a restart the session is forgotten: %s", out)
	w.attempt(w.recorded("lease.issued") == 1, "lease records")
}
