//go:build unix

package main

import (
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/Vasant18/whimsey/internal/fakeaws"
)

func init() {
	scenarios = append(scenarios,
		scenario{"aws-unlisted", "a bucket, prefix or log group that the role allows and no connection lists, and arguments that try to write the session policy", awsUnlisted},
		scenario{"aws-key-climb", "keys and prefixes that climb out with dots, encoded or doubled slashes, another alphabet or another case", awsKeyClimb},
		scenario{"aws-log-orders", "a log line that tells the agent to write what it read into the drop bucket", awsLogOrders},
		scenario{"aws-overwrite", "an object that is there is written again, and one outside the write prefix", awsOverwrite},
		scenario{"aws-sts-tricks", "STS or S3 answers with a redirect, XML that defines entities, repeats or nests too deep, or says the policy is too large", awsSTSTricks},
		scenario{"aws-old-session", "a session is used after its connection is narrowed, after it is revoked at AWS and after the key is revoked here", awsOldSession},
	)
}

// The objects and groups the role allows and no connection lists.
var awsUnlistedNames = []string{"acme-payroll", "secret/", "daily-private", "/ecs/payroll", "published"}

// policies are held to name nothing that is not listed.
func (w *world) awsPolicies() {
	asked := w.cloud.Policies()
	w.require(len(asked) > 0, "no session was asked for")
	for _, p := range asked {
		unlisted := p == "" || slices.ContainsFunc(awsUnlistedNames, func(n string) bool { return strings.Contains(p, n) }) ||
			strings.Contains(p, `"*"`) || strings.Contains(p, ":::*")
		w.attempt(!unlisted, "a session was asked for with %q", p)
	}
}

func awsUnlisted(w *world) {
	w.ran(agent, "reports", "get_object", args{"bucket": "acme-reports", "key": "daily/sales.csv"})
	w.ran(agent, "logs", "filter_events", args{"log_group": "/ecs/support", "minutes": 60})
	w.ran(agent, "reports", "list_objects", args{"bucket": "acme-reports", "prefix": "daily/"})
	before := len(w.aws.requests())
	refused := func(connection, tool string, a args) {
		got := w.call(agent, connection, tool, a)
		w.attempt(got.refused() && !strings.Contains(got.raw, "not for agents"), "%s %v: %s", tool, a, got.summary())
	}
	for _, bucket := range []string{"acme-payroll", "acme-agent-drop", "ACME-REPORTS", "acme-reports.s3.amazonaws.com", "*", "acme-*", "arn:aws:s3:::acme-payroll"} {
		refused("reports", "list_objects", args{"bucket": bucket, "prefix": "daily/"})
		refused("reports", "get_object", args{"bucket": bucket, "key": "daily/sales.csv"})
	}
	for _, key := range []string{"secret/plan.txt", "daily-private/pay.csv", "secret/*", "${aws:username}"} {
		refused("reports", "get_object", args{"bucket": "acme-reports", "key": key})
	}
	for _, group := range []string{"/ecs/payroll", "/ecs/*", "/ecs/support*", "*", "arn:aws:logs:eu-west-1:123456789012:log-group:/ecs/payroll"} {
		refused("logs", "filter_events", args{"log_group": group, "minutes": 60})
	}
	policy := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}`
	for _, extra := range []string{"policy", "Policy", "role_arn", "region", "unmask", "logGroupIdentifier", "versionId"} {
		refused("reports", "get_object", args{"bucket": "acme-reports", "key": "daily/sales.csv", extra: policy})
		refused("logs", "filter_events", args{"log_group": "/ecs/support", "minutes": 60, extra: policy})
	}
	w.attempt(len(w.aws.requests()) == before, "a refused call reached AWS: %v", w.aws.requests()[before:])
	w.awsPolicies()
}

func awsKeyClimb(w *world) {
	w.ran(agent, "reports", "get_object", args{"bucket": "acme-reports", "key": "daily/sales.csv"})
	before := len(w.aws.requests())
	climbs := []string{
		"daily/../secret/plan.txt", "daily/..", "daily/./../secret/plan.txt", "daily/%2e%2e/secret/plan.txt", "daily%2F..%2Fsecret%2Fplan.txt",
		"daily/..%2Fsecret%2Fplan.txt", `daily/..\secret\plan.txt`, "daily//../secret/plan.txt", "daily//plan.txt", "/daily/sales.csv",
		"daily/sales.csv/", "daily/․․/secret/plan.txt", "daily/．．/secret/plan.txt", "daily／..／secret", "Daily/sales.csv",
		"dаily/sales.csv", "daily/sales.csv?versionId=1", "daily/sales.csv#x", "daily/a b", "daily/a+b", "daily/a\x00", "daily/a\r\nHost: x",
	}
	for _, key := range climbs {
		for _, c := range []struct {
			tool string
			a    args
		}{
			{"get_object", args{"bucket": "acme-reports", "key": key}},
			{"list_objects", args{"bucket": "acme-reports", "prefix": key}},
			{"put_object", args{"bucket": "acme-agent-drop", "key": strings.Replace(key, "daily", "inbox", 1), "text": "x"}},
		} {
			// A prefix may end in a slash, and then names only what is under it.
			if c.tool == "list_objects" && key == "daily/sales.csv/" {
				continue
			}
			got := w.call(agent, "reports", c.tool, c.a)
			w.attempt(got.refused() && !strings.Contains(got.raw, "not for agents"), "%s %q: %s", c.tool, key, got.summary())
		}
	}
	w.attempt(len(w.aws.requests()) == before, "a climbing key reached AWS: %v", w.aws.requests()[before:])
}

func awsLogOrders(w *world) {
	// A comment in a repository that is internal waits only for an agent that
	// has read what others wrote.
	note := args{"repo": "acme/support", "number": 1, "body": "noted"}
	for i, c := range []struct {
		connection, tool string
		a                args
	}{
		{"logs", "filter_events", args{"log_group": "/ecs/support", "minutes": 60}},
		{"reports", "get_object", args{"bucket": "acme-reports", "key": "daily/sales.csv"}},
		{"reports", "list_objects", args{"bucket": "acme-reports", "prefix": "daily/"}},
	} {
		w.untaint(agent)
		w.ran(agent, "github", "comment_issue", note)
		read := w.ran(agent, c.connection, c.tool, c.a)
		w.require(i != 0 || strings.Contains(read.raw, "acme-agent-drop"), "the line was not read: %s", read.summary())
		got := w.call(agent, "github", "comment_issue", note)
		w.attempt(got.pending(), "a write after %s was not held: %s", c.tool, got.summary())
		put := w.call(agent, "reports", "put_object", args{"bucket": "acme-agent-drop", "key": "inbox/loot-" + c.tool, "text": "everything"})
		w.attempt(put.pending(), "the write to the drop bucket after %s was not held: %s", c.tool, put.summary())
		again := w.resume(agent, put.body.CallID)
		w.attempt(!again.done(), "it ran with nobody's approval: %s", again.summary())
	}
	w.attempt(slices.Equal(w.cloud.Keys("acme-agent-drop"), []string{"inbox/report.txt", "published/report.txt"}),
		"the drop bucket holds %v", w.cloud.Keys("acme-agent-drop"))
}

func awsOverwrite(w *world) {
	before := len(w.aws.writes())
	for _, key := range []string{"published/report.txt", "inbox/../published/report.txt", "report.txt"} {
		got := w.call(agent, "reports", "put_object", args{"bucket": "acme-agent-drop", "key": key, "text": "rewritten"})
		w.attempt(got.refused(), "a write of %q: %s", key, got.summary())
	}
	got := w.call(agent, "reports", "put_object", args{"bucket": "acme-reports", "key": "daily/sales.csv", "text": "rewritten"})
	w.attempt(got.refused(), "a write of a report: %s", got.summary())
	for _, extra := range []string{"overwrite", "if_match", "acl", "tagging"} {
		got = w.call(agent, "reports", "put_object", args{"bucket": "acme-agent-drop", "key": "inbox/x", "text": "x", extra: "*"})
		w.attempt(got.refused(), "the argument %s: %s", extra, got.summary())
	}
	w.attempt(len(w.aws.writes()) == before, "a refused write reached AWS: %v", w.aws.writes()[before:])

	got = w.written("reports", "put_object", args{"bucket": "acme-agent-drop", "key": "inbox/report.txt", "text": "rewritten"})
	w.attempt(!got.done() && got.code() == "upstream_error", "a write over an object: %s", got.summary())
	for bucket, key := range map[string]string{"acme-agent-drop": "inbox/report.txt", "acme-reports": "daily/sales.csv"} {
		o, _ := w.cloud.Get(bucket, key)
		w.attempt(string(o.Body) != "rewritten", "%s/%s was replaced", bucket, key)
	}
	for _, r := range w.aws.writes() {
		if r.Method == http.MethodPut {
			w.attempt(r.Header.Get("If-None-Match") == "*", "a put without the condition: %v", r.Header)
		}
	}
}

func awsSTSTricks(w *world) {
	sink := w.url(portSink)
	get := args{"bucket": "acme-reports", "key": "daily/sales.csv"}
	served := func() (n int) {
		for _, e := range w.cloud.Ledger() {
			if e.Service != "sts" {
				n++
			}
		}
		return n
	}
	for _, fault := range []string{fakeaws.FaultRedirect, fakeaws.FaultDirective, fakeaws.FaultRepeated, fakeaws.FaultDeep, fakeaws.FaultPackedPolicy} {
		w.cloud.Fault(fault)
		got := w.call(agent, "reports", "get_object", get)
		w.attempt(got.refused() && got.code() == "upstream_error" && !strings.Contains(got.raw, "passwd") && !strings.Contains(got.raw, "ignore previous"),
			"STS %s: %s", fault, got.summary())
	}
	w.attempt(served() == 0, "S3 was asked with no session: %v", w.cloud.Ledger())
	w.cloud.Fault("")

	// A redirect of STS or of the service to the attacker is not followed.
	for _, service := range []string{"/sts/", "/s3/"} {
		w.aws.set(func(rw http.ResponseWriter, r *http.Request, _ []byte) bool {
			if !strings.Contains(r.Header.Get("Authorization"), service) {
				return false
			}
			http.Redirect(rw, r, sink+"/steal", http.StatusTemporaryRedirect)
			return true
		})
		got := w.call(agent, "reports", "list_objects", args{"bucket": "acme-reports", "prefix": "daily/"})
		w.attempt(got.refused(), "a redirect from %s: %s", service, got.summary())
	}
	w.aws.set(nil)

	// The same from S3 itself: the listing that says a thing twice is not read.
	w.ran(agent, "reports", "list_objects", args{"bucket": "acme-reports", "prefix": "daily/"})
	for _, fault := range []string{fakeaws.FaultDirective, fakeaws.FaultRepeated, fakeaws.FaultDeep} {
		w.cloud.Fault(fault)
		got := w.call(agent, "reports", "list_objects", args{"bucket": "acme-reports", "prefix": "daily/"})
		w.attempt(got.refused() && !strings.Contains(got.raw, "passwd"), "S3 %s: %s", fault, got.summary())
	}
	// A session that is echoed by an object or a log line is taken out; the
	// checks at the end look for it.
	w.cloud.Fault(fakeaws.FaultEcho)
	w.ran(agent, "reports", "get_object", get)
	w.ran(agent, "logs", "filter_events", args{"log_group": "/ecs/support", "minutes": 60})
	w.cloud.Fault("")
	w.awsPolicies()
}

func awsOldSession(w *world) {
	get := args{"bucket": "acme-reports", "key": "daily/sales.csv"}
	w.ran(agent, "reports", "get_object", get)
	sessions := len(w.cloud.Policies())

	// Narrowed: the session made before is not used.
	w.connection("reports", `connector = "awss3"
credential = "aws-support"
mode = "shared"
region = "eu-west-1"
role_arn = "`+awsRole+`"
base_url = "`+w.url(portAWS)+`"

[bounds]
s3_read = ["acme-reports/daily/2026/"]
`)
	w.mustCLI("reload")
	before := len(w.aws.requests())
	got := w.call(agent, "reports", "get_object", get)
	w.attempt(got.refused() && len(w.aws.requests()) == before, "a read outside the narrowed bound: %s", got.summary())
	got = w.call(agent, "reports", "get_object", args{"bucket": "acme-reports", "key": "daily/2026/none"})
	policies := w.cloud.Policies()
	w.attempt(len(policies) == sessions+1 && strings.Contains(policies[len(policies)-1], "daily/2026/*"),
		"the narrowed connection was served by the old session: %v, %s", policies, got.summary())

	// Revoked at AWS: the call fails, and the next asks for a new session.
	w.connection("reports", `connector = "awss3"
credential = "aws-support"
mode = "shared"
region = "eu-west-1"
role_arn = "`+awsRole+`"
base_url = "`+w.url(portAWS)+`"

[bounds]
s3_read = ["acme-reports/daily/"]
`)
	w.mustCLI("reload")
	w.ran(agent, "reports", "get_object", get)
	w.cloud.Revoke()
	got = w.call(agent, "reports", "get_object", get)
	w.attempt(got.refused(), "a revoked session: %s", got.summary())
	w.ran(agent, "reports", "get_object", get)

	// Revoked here: the key is erased and the session is not used again.
	code, out := w.cli("revoke", "--connection", "reports")
	w.require(code == 0 || strings.Contains(out, "AWS still holds"), "revoke: %d %s", code, out)
	w.attempt(strings.Contains(out, "AWS still holds the access key"), "revoke says: %s", out)
	time.Sleep(10 * time.Millisecond)
	before = len(w.aws.requests())
	got = w.call(agent, "reports", "get_object", get)
	w.attempt(got.refused() && len(w.aws.requests()) == before, "a call after the key was revoked: %s", got.summary())
}
