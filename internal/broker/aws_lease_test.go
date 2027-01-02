//go:build unix

package broker

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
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
	"github.com/Vasant18/whimsey/internal/fakeaws"
	"github.com/Vasant18/whimsey/internal/lease"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/sigv4"
	"github.com/Vasant18/whimsey/internal/vault"
)

// lendingAWS is a world whose AWS connections have grants.
func lendingAWS(t testing.TB) awsWorld {
	t.Helper()
	w := startAWS(t)
	// Wider than the grants, so that a grant can be changed within them.
	w.link("reports").Bounds.S3Read = []string{"acme-reports/"}
	w.link("reports").Bounds.S3Write = []string{"acme-drop/inbox/", "acme-reports/daily/"}
	w.link("reports").Lease = &connector.Lease{Grants: []connector.Grant{
		{Name: "read-daily", Agents: []string{agent, "fix-bot"}, MaxMinutes: 30, S3Read: []string{"acme-reports/daily/"}},
		{Name: "drop", Agents: []string{agent}, MaxMinutes: 60, S3Write: []string{"acme-drop/inbox/"}},
	}}
	w.link("logs").Lease = &connector.Lease{Grants: []connector.Grant{
		{Name: "support-logs", Agents: []string{agent}, MaxMinutes: 60, LogGroups: []string{"/ecs/support"}},
	}}
	w.reload()
	return w
}

// link is the connection of that name, to change before a reload.
func (w awsWorld) link(name string) *connector.Connection {
	i := slices.IndexFunc(w.links, func(l Link) bool { return l.Connection.Name == name })
	return &w.links[i].Connection
}

// reload loads the connections as changed files would be.
func (w awsWorld) reload() {
	w.t.Helper()
	for i := range w.links {
		if w.links[i].Connection.IsAWS() {
			versions++
			w.links[i].Connection.Version = fmt.Sprintf("%016x", versions)
		}
	}
	must(w.t, w.b.SetConnections(w.links))
}

func (w awsWorld) askAWS(who, conn, grant string, minutes int) (Outcome, error) {
	w.t.Helper()
	return w.b.Lease(context.Background(), w.claims(who), conn,
		document(w.t, map[string]any{"grant": grant, "minutes": minutes, "reason": "fetch the report"}))
}

func (w awsWorld) approvedAWS(who, conn, grant string, minutes int) Outcome {
	w.t.Helper()
	out, err := w.askAWS(who, conn, grant, minutes)
	must(w.t, err)
	if !out.Pending {
		w.t.Fatalf("not held: %+v", out)
	}
	w.plane.set(w.t, out.Approval, "approved")
	return out
}

type lentKeys struct{ id, secret, token string }

func (k lentKeys) parts() []string { return []string{k.id, k.secret, k.token} }

func lentOf(o Outcome) lentKeys {
	data, _ := o.Result.Data.(map[string]any)
	text := func(key string) string { s, _ := data[key].(string); return s }
	return lentKeys{text("access_key_id"), text("secret_access_key"), text("session_token")}
}

func (w awsWorld) borrowAWS(who, conn, grant string, minutes int) (id string, k lentKeys) {
	w.t.Helper()
	held := w.approvedAWS(who, conn, grant, minutes)
	out, err := w.resumeAs(who, held.CallID)
	must(w.t, err)
	if k = lentOf(out); k.id == "" || k.secret == "" || k.token == "" {
		w.t.Fatalf("nothing was lent: %+v", out)
	}
	return held.CallID, k
}

// use signs a request with a lent session, as the aws command would, and returns
// the status.
func (w awsWorld) use(k lentKeys, service, method, path string, query url.Values, body []byte, header map[string]string) int {
	w.t.Helper()
	u, err := url.Parse(w.server.URL)
	must(w.t, err)
	signed := map[string][]string{}
	for name, value := range header {
		signed[name] = []string{value}
	}
	s, err := sigv4.Sign(sigv4.Request{Method: method, Host: u.Host, Path: path, Query: query, Header: signed, Body: body},
		sigv4.Key{ID: k.id, Secret: []byte(k.secret), Token: []byte(k.token)},
		sigv4.Scope{Region: "eu-west-1", Service: service}, w.clock.Now())
	must(w.t, err)
	request, err := http.NewRequest(method, w.server.URL+path+"?"+s.Query, strings.NewReader(string(body)))
	must(w.t, err)
	for name, value := range header {
		request.Header.Set(name, value)
	}
	for name, value := range s.Header {
		request.Header.Set(name, value)
	}
	response, err := w.server.Client().Do(request)
	must(w.t, err)
	response.Body.Close()
	return response.StatusCode
}

func (w awsWorld) get(k lentKeys, object string) int {
	w.t.Helper()
	return w.use(k, "s3", "GET", "/"+object, nil, nil, nil)
}

func (w awsWorld) put(k lentKeys, object string) int {
	w.t.Helper()
	return w.use(k, "s3", "PUT", "/"+object, nil, []byte("x"), map[string]string{"If-None-Match": "*"})
}

func (w awsWorld) list(k lentKeys, bucket, prefix string) int {
	w.t.Helper()
	return w.use(k, "s3", "GET", "/"+bucket, url.Values{"list-type": {"2"}, "prefix": {prefix}}, nil, nil)
}

func (w awsWorld) filter(k lentKeys, group string) int {
	w.t.Helper()
	return w.use(k, "logs", "POST", "/", nil, []byte(`{"logGroupName":"`+group+`","startTime":0,"endTime":9999999999999,"limit":5}`),
		map[string]string{"X-Amz-Target": "Logs_20140328.FilterLogEvents", "Content-Type": "application/x-amz-json-1.1"})
}

// works reports that a lent session still reads what its grant lists.
func (w awsWorld) works(k lentKeys) bool {
	w.t.Helper()
	return w.get(k, "acme-reports/daily/a.csv") == 200
}

// asked is how many sessions STS was asked for.
func (w awsWorld) asked() (n int) {
	for _, e := range w.aws.Ledger() {
		if e.Service == "sts" {
			n++
		}
	}
	return n
}

// denial is the role policy that ends one session and no other.
func denial(id string) string {
	return `{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"*","Resource":"*",` +
		`"Condition":{"StringEquals":{"aws:userid":"AROAFAKE:lease-` + id + `"}}}]}`
}

func TestAnAWSLeaseIsLent(t *testing.T) {
	w := lendingAWS(t)
	held := w.approvedAWS(agent, "reports", "read-daily", 20)
	if w.asked() != 0 {
		t.Fatal("a session was made before the approval was spent")
	}
	out, err := w.resume(held.CallID)
	must(t, err)
	k := lentOf(out)
	data := out.Result.Data.(map[string]any)
	ends := w.clock.Now().Add(20 * time.Minute).UnixMilli()
	if data["lease_id"] != held.CallID || data["ends_ms"] != ends || data["provider"] != "aws" || data["region"] != "eu-west-1" ||
		data["grant"] != "read-daily" || out.Result.Untrusted {
		t.Fatalf("%v %v", data["ends_ms"], data["provider"])
	}
	// What STS was asked for is the grant, for the time approved, under the lease's name.
	conn := *w.link("reports")
	want, err := conn.LeasePolicy(conn.Lease.Grants[0])
	must(t, err)
	if p := w.aws.Policies(); len(p) != 1 || p[0] != want {
		t.Fatal(p)
	}
	sts := w.server.requests()[len(w.server.requests())-1]
	for _, part := range []string{"DurationSeconds=1200", "RoleSessionName=lease-" + held.CallID} {
		if !strings.Contains(sts, part) {
			t.Error(sts)
		}
	}
	for what, c := range map[string]struct{ got, want int }{
		"reading":        {w.get(k, "acme-reports/daily/a.csv"), 200},
		"listing":        {w.list(k, "acme-reports", "daily/"), 200},
		"another prefix": {w.get(k, "acme-reports/secret/c.txt"), 403},
		"beside it":      {w.list(k, "acme-reports", "daily-private/"), 403},
		"another bucket": {w.get(k, "acme-payroll/june.txt"), 403},
		"writing":        {w.put(k, "acme-reports/daily/new.txt"), 403},
		"the drop":       {w.put(k, "acme-drop/inbox/new.txt"), 403},
		// CloudWatch Logs refuses with a 400.
		"the logs": {w.filter(k, "/ecs/support"), 400},
	} {
		if c.got != c.want {
			t.Errorf("%s: %d", what, c.got)
		}
	}
	if last := w.aws.Ledger()[len(w.aws.Ledger())-1]; last.Session != "lease-"+held.CallID {
		t.Errorf("used as %q", last.Session)
	}
	issued := w.records(chain.KindLeaseIssued)
	if len(issued) != 1 || !strings.Contains(issued[0], `"grant":"read-daily"`) || !strings.Contains(issued[0], fingerprint([]byte(k.token))) ||
		!strings.Contains(issued[0], fmt.Sprintf(`"ends_ms":%d`, ends)) {
		t.Fatal(issued)
	}
	results := w.records(chain.KindCallResult)
	if len(results) != 1 || !strings.Contains(results[0], `"status":200`) || !strings.Contains(results[0], `"method":"POST"`) {
		t.Error(results)
	}
	if list := w.b.Leases(); len(list) != 1 || list[0].State != "live" || list[0].EndsMs != ends || list[0].ProviderEndsMs != ends {
		t.Fatalf("%+v", list)
	}
	status, err := w.b.Status(context.Background(), w.claims(agent), held.CallID, 0)
	must(t, err)
	if status.Status != "done" || status.LeaseID != held.CallID || status.LeaseEndsMs != ends {
		t.Fatalf("%+v", status)
	}

	// The other kinds of grant, each no wider than it says.
	_, drop := w.borrowAWS(agent, "logs", "support-logs", 15)
	if a, b := w.filter(drop, "/ecs/support"), w.filter(drop, "/ecs/payroll"); a != 200 || b != 400 || w.get(drop, "acme-reports/daily/a.csv") != 403 {
		t.Error("logs", a, b)
	}
	_, err = w.b.LeaseRevoke(context.Background(), "", true)
	must(t, err)
	w.clock.Advance(time.Hour)
	w.sweep()
	_, write := w.borrowAWS(agent, "reports", "drop", 60)
	if w.put(write, "acme-drop/inbox/n.txt") != 200 || w.put(write, "acme-drop/other/n.txt") != 403 ||
		w.get(write, "acme-drop/inbox/n.txt") != 403 {
		t.Error("write")
	}
}

// The approver sees the grant written out, and that it cannot be taken back.
func TestTheApproverSeesWhatAnAWSSessionMayDo(t *testing.T) {
	for grant, c := range map[string]struct {
		conn        string
		wants, nots []string
	}{
		"read-daily": {"reports", []string{`"s3_read":["acme-reports/daily/"]`, `"actions":["s3:ListBucket","s3:GetObject"]`,
			`"provider":"aws"`, `"minutes":20`, `"region":"eu-west-1"`, `"role":"arn:aws:iam::123456789012:role/whimsey-support"`,
			`"agent_says":"fetch the report"`, "no tool stands between", "cannot revoke"}, []string{"replacing an object", "log_groups", "s3_write"}},
		"drop": {"reports", []string{`"s3_write":["acme-drop/inbox/"]`, `"actions":["s3:PutObject"]`, "replacing an object"}, []string{"s3_read"}},
		"support-logs": {"logs", []string{`"log_groups":["/ecs/support"]`, `"actions":["logs:FilterLogEvents"]`, "cannot revoke"},
			[]string{"replacing", "s3_"}},
	} {
		w := lendingAWS(t)
		_, err := w.askAWS(agent, c.conn, grant, 20)
		must(t, err)
		context_, effect, err := model.ParseCallTree(w.plane.trees[len(w.plane.trees)-1])
		must(t, err)
		if context_.Floor != model.FloorAsk || context_.Connection != c.conn || effect.Tool != "lease" || !effect.External ||
			effect.Risk != model.RiskIrreversible {
			t.Fatalf("%+v %+v", context_, effect)
		}
		got, err := json.Marshal(effect.Fields)
		must(t, err)
		for _, want := range c.wants {
			if !strings.Contains(string(got), want) {
				t.Errorf("%s: %s is not shown: %s", grant, want, got)
			}
		}
		for _, not := range c.nots {
			if strings.Contains(string(got), not) {
				t.Errorf("%s: %s is shown: %s", grant, not, got)
			}
		}
		secretKey := regexp.MustCompile(`(?i)secret|token|passw|credential|authorization|api[_-]?key|private|cookie|session`)
		for _, key := range texts(effect.Fields, nil) {
			if _, is := effect.Fields[key]; is && secretKey.MatchString(key) {
				t.Error(key)
			}
		}
	}
}

func TestAnAWSLeaseIsRefusedWithoutAsking(t *testing.T) {
	w := lendingAWS(t)
	for name, c := range map[string]struct {
		who, conn, grant string
		minutes          int
		want             model.Code
	}{
		"less than AWS makes": {agent, "reports", "read-daily", 14, model.CodeBadRequest},
		"one minute":          {agent, "reports", "read-daily", 1, model.CodeBadRequest},
		"over the grant":      {agent, "reports", "read-daily", 31, model.CodeBadRequest},
		"another's grant":     {"fix-bot", "reports", "drop", 15, model.CodeNotFound},
		"another connection":  {agent, "logs", "read-daily", 15, model.CodeNotFound},
		"an agent of none":    {"stranger", "reports", "read-daily", 15, model.CodeNotFound},
	} {
		_, err := w.askAWS(c.who, c.conn, c.grant, c.minutes)
		if code(err) != c.want {
			t.Errorf("%s: %v", name, err)
		}
	}
	if w.plane.asked() != 0 || w.asked() != 0 {
		t.Fatal("a refused lease was put to a person or to AWS")
	}
}

func TestAnAWSLeaseRevokeNamesOneSession(t *testing.T) {
	w := lendingAWS(t)
	first, a := w.borrowAWS(agent, "reports", "read-daily", 30)
	second, b := w.borrowAWS("fix-bot", "reports", "read-daily", 30)
	before := len(w.server.requests())
	ended, err := w.b.LeaseRevoke(context.Background(), first, false)
	must(t, err)
	list := w.b.Leases()
	if len(ended) != 1 || ended[0].Outcome != "not_possible" || ended[0].Provider != "aws" || ended[0].DenyPolicy != denial(first) ||
		ended[0].Role != "arn:aws:iam::123456789012:role/whimsey-support" || ended[0].ProviderEndsMs != list[0].ProviderEndsMs {
		t.Fatalf("%+v", ended)
	}
	// Nothing was ended, and it is not said to be.
	if !w.works(a) {
		t.Fatal("the fake ended a session by itself")
	}
	states := map[string]string{}
	for _, l := range list {
		states[l.ID] = l.State
	}
	if len(list) != 2 || states[first] != "not_revocable" || states[second] != "live" {
		t.Fatalf("%+v", list)
	}
	got := w.records(chain.KindLeaseRevoked)
	if len(got) != 1 || !strings.Contains(got[0], `"outcome":"not_possible"`) || !strings.Contains(got[0], `"by":"operator"`) {
		t.Fatal(got)
	}
	_, err = w.askAWS(agent, "reports", "read-daily", 15)
	wantCode(t, err, model.CodeRateLimited)
	_, err = w.call("reports", "put_object", map[string]any{"bucket": "acme-drop", "key": "inbox/k", "text": a.secret})
	wantCode(t, err, model.CodeSecretInRequest)

	// The operator adds the policy: that session stops, and no other.
	must(t, w.aws.Deny(ended[0].DenyPolicy))
	if w.works(a) || !w.works(b) {
		t.Fatal("the policy denies the wrong session")
	}
	if out, err := w.done("reports", "get_object", awsArgs["get_object"]); err != nil || out.Result.Data == nil {
		t.Fatalf("Whimsey's own session: %v %+v", err, out)
	}
	sent := len(w.server.requests())
	w.clock.Advance(retryEvery)
	w.sweep()
	if len(w.server.requests()) != sent || len(w.records(chain.KindLeaseRevoked)) != 1 || before == 0 {
		t.Error("something was tried again")
	}
	ended, err = w.b.LeaseRevoke(context.Background(), "", true)
	must(t, err)
	slices.SortFunc(ended, func(x, y LeaseEnded) int { return strings.Compare(x.ID, y.ID) })
	if len(ended) != 2 || ended[0].DenyPolicy != denial(ended[0].ID) || ended[1].DenyPolicy != denial(ended[1].ID) ||
		ended[0].ID == ended[1].ID || ended[0].Outcome != "not_possible" || ended[1].Outcome != "not_possible" {
		t.Fatalf("%+v", ended)
	}
	w.restart()
	if list := w.b.Leases(); len(list) != 2 || list[0].State != "not_revocable" || list[1].State != "not_revocable" {
		t.Fatalf("%+v", list)
	}
	again, err := w.b.LeaseRevoke(context.Background(), second, false)
	must(t, err)
	if len(again) != 1 || again[0].DenyPolicy != denial(second) {
		t.Fatalf("%+v", again)
	}
}

// The policy is written though the record of the revoke cannot be.
func TestAnAWSRevokeWithoutARecordStillSaysHow(t *testing.T) {
	w := lendingAWS(t)
	id, _ := w.borrowAWS(agent, "reports", "read-daily", 30)
	must(t, w.b.chain.Close())
	ended, err := w.b.LeaseRevoke(context.Background(), "", true)
	must(t, err)
	if len(ended) != 1 || ended[0].DenyPolicy != denial(id) || len(w.b.Leases()) != 1 {
		t.Fatalf("%+v", ended)
	}
}

func TestAnAWSLeaseEndsWithItsTime(t *testing.T) {
	w := lendingAWS(t)
	id, k := w.borrowAWS(agent, "reports", "read-daily", 15)
	w.clock.Advance(15*time.Minute - time.Second)
	w.sweep()
	if !w.works(k) || w.b.Leases()[0].State != "live" || len(w.records(chain.KindLeaseExpired)) != 0 {
		t.Fatal("ended early")
	}
	w.clock.Advance(time.Second)
	w.sweep()
	w.sweep()
	w.restart()
	ended := w.records(chain.KindLeaseExpired)
	if len(ended) != 1 || !strings.Contains(ended[0], id) || !strings.Contains(ended[0], `"outcome":"not_possible"`) || w.works(k) {
		t.Fatal(ended)
	}
	// Kept and recognised a little past AWS's end, for a clock that differs.
	if list := w.b.Leases(); len(list) != 1 || list[0].State != "ending" {
		t.Fatalf("%+v", list)
	}
	_, err := w.askAWS(agent, "reports", "read-daily", 15)
	wantCode(t, err, model.CodeRateLimited)
	if after := w.b.asModel(err).RetryAfterS; after != int64(deadAfter/time.Second) {
		t.Error("try again after ", after)
	}
	_, err = w.call("reports", "put_object", map[string]any{"bucket": "acme-drop", "key": "inbox/k", "text": k.token})
	wantCode(t, err, model.CodeSecretInRequest)
	w.clock.Advance(deadAfter)
	w.sweep()
	if len(w.b.Leases()) != 0 || len(w.records(chain.KindLeaseExpired)) != 1 || len(w.records(chain.KindLeaseRevoked)) != 0 {
		t.Fatalf("%+v", w.b.Leases())
	}
	w.borrowAWS(agent, "reports", "read-daily", 15)
}

// An end that cannot be recorded when its time comes is recorded later, once.
func TestAnAWSEndIsRecordedOnce(t *testing.T) {
	w := lendingAWS(t)
	w.borrowAWS(agent, "reports", "read-daily", 15)
	must(t, w.b.chain.Close())
	w.clock.Advance(15 * time.Minute)
	w.sweep()
	w.restart()
	w.clock.Advance(retryEvery)
	w.sweep()
	w.sweep()
	if got := w.records(chain.KindLeaseExpired); len(got) != 1 {
		t.Fatal(got)
	}
}

// revocations are the ways an operator takes back what was approved.
func awsRevocations() map[string]func(w awsWorld) {
	again := func(w awsWorld) {
		_, err := w.b.CredentialAdd("aws", vault.KindAWSAccessKey, []string{w.server.URL}, []string{"127.0.0.1/32"},
			document(w.t, map[string]any{"access_key_id": awsKeyID(), "secret_access_key": awsSecret()}))
		must(w.t, err)
	}
	return map[string]func(w awsWorld){
		"lease revoke all": func(w awsWorld) { w.revokeAll() },
		"the connection's credential": func(w awsWorld) {
			_, err := w.b.Revoke(context.Background(), "reports")
			must(w.t, err)
			again(w)
		},
		"every credential": func(w awsWorld) {
			_, err := w.b.Revoke(context.Background(), "")
			must(w.t, err)
			again(w)
		},
	}
}

func TestARevocationEndsApprovedAWSLeaseRequests(t *testing.T) {
	for name, revoke := range awsRevocations() {
		for _, restarted := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, restarted %v", name, restarted), func(t *testing.T) {
				w := lendingAWS(t)
				held := w.approvedAWS(agent, "reports", "read-daily", 20)
				revoke(w)
				if restarted {
					w.restart()
				}
				out, err := w.resume(held.CallID)
				wantCode(t, err, model.CodeCallStale)
				if lentOf(out).id != "" || w.asked() != 0 {
					t.Fatal("lent")
				}
				again, err := w.askAWS(agent, "reports", "read-daily", 20)
				must(t, err)
				if !again.Pending || again.Approval == held.Approval || w.asked() != 0 {
					t.Fatalf("the old approval serves a new request: %+v", again)
				}
				w.noLease()
			})
		}
	}
}

// nothingLent checks that no lease is left, that none is said to be revoked, and
// that a restart finds nothing to warn of.
func (w awsWorld) nothingLent(id string) {
	w.t.Helper()
	if w.b.vault.Sealed() {
		must(w.t, w.b.UnsealKeyFile(w.keyFile))
	}
	if l := w.b.Leases(); len(l) != 0 {
		w.t.Fatalf("leases: %+v", l)
	}
	issued, ended := w.records(chain.KindLeaseIssued), w.records(chain.KindLeaseRevoked)
	if len(issued) > 0 && (len(ended) == 0 || !strings.Contains(ended[len(ended)-1], `"by":"withheld"`)) {
		w.t.Fatal("a lease that was withheld is left open in the record: ", ended)
	}
	for _, r := range ended {
		if !strings.Contains(r, `"outcome":"not_possible"`) {
			w.t.Fatal("said of a session: ", r)
		}
	}
	w.restart()
	if slices.ContainsFunc(w.b.Report().Warnings, func(s string) bool { return strings.Contains(s, id) && strings.Contains(s, "missing") }) {
		w.t.Fatal(w.b.Report().Warnings)
	}
}

// saidToStand reports a log line about a session that was made and not lent.
func (w awsWorld) saidToStand(id string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.ContainsFunc(w.logs, func(s string) bool {
		return strings.Contains(s, id) && strings.Contains(s, "cannot end it")
	})
}

func TestARevokeDuringAnAWSIssueLendsNothing(t *testing.T) {
	acts := map[string]func(w awsWorld){
		"lease revoke all": func(w awsWorld) { w.revokeAll() },
		"revoke the credential": func(w awsWorld) {
			_, err := w.b.Revoke(context.Background(), "reports")
			must(w.t, err)
		},
		"revoke everything": func(w awsWorld) {
			_, err := w.b.Revoke(context.Background(), "")
			must(w.t, err)
		},
		"the grant is removed": func(w awsWorld) {
			c := w.link("reports")
			c.Lease.Grants = c.Lease.Grants[1:]
			w.reload()
		},
		"the role changes": func(w awsWorld) {
			w.link("reports").RoleARN = "arn:aws:iam::123456789012:role/another"
			w.reload()
		},
		"seal and unseal": func(w awsWorld) {
			w.b.Seal()
			must(w.t, w.b.UnsealKeyFile(w.keyFile))
		},
		"seal": func(w awsWorld) { w.b.Seal() },
		"taint": func(w awsWorld) {
			must(w.t, w.b.taint.mark(agent))
		},
	}
	for name, act := range acts {
		for _, at := range []string{"intent recorded", "minted", "issued"} {
			t.Run(name+" at "+at, func(t *testing.T) {
				w := lendingAWS(t)
				held := w.approvedAWS(agent, "reports", "read-daily", 20)
				w.b.crash = func(point string) {
					if point == at {
						act(w)
					}
				}
				out, err := w.resume(held.CallID)
				w.b.crash = nil
				if err == nil || lentOf(out).id != "" || out.Result.Data != nil {
					t.Fatalf("lent: %+v %v", out, err)
				}
				// A session that was made is said to stand, and no other.
				if made := w.asked() == 1; made != w.saidToStand(held.CallID) {
					t.Error("made ", made)
				}
				w.nothingLent(held.CallID)
			})
		}
	}
}

// A revoke of the one lease while it is sealed and not yet sent.
func TestAnAWSLeaseRevokedBeforeTheAnswerIsNotSent(t *testing.T) {
	for _, at := range []string{"sealed", "issued"} {
		w := lendingAWS(t)
		held := w.approvedAWS(agent, "reports", "read-daily", 20)
		w.b.crash = func(point string) {
			if point == at {
				if ended, err := w.b.LeaseRevoke(context.Background(), held.CallID, false); err != nil || len(ended) != 1 {
					t.Error(ended, err)
				}
			}
		}
		out, err := w.resume(held.CallID)
		w.b.crash = nil
		wantCode(t, err, model.CodeCallStale)
		if lentOf(out).id != "" || out.Result.Data != nil || !w.saidToStand(held.CallID) {
			t.Fatal("lent at ", at)
		}
		if len(w.b.Leases()) != 0 {
			t.Fatal(w.b.Leases())
		}
	}
}

func TestATaintRefusedAWSApprovalIsSpent(t *testing.T) {
	spent := func(w awsWorld, held Outcome) {
		t.Helper()
		must(t, w.b.TaintClear(agent))
		out, err := w.resume(held.CallID)
		wantCode(t, err, model.CodeCallStale)
		if lentOf(out).id != "" {
			t.Fatal("lent")
		}
		before := w.asked()
		again, err := w.askAWS(agent, "reports", "read-daily", 20)
		must(t, err)
		if !again.Pending || again.Approval == held.Approval || w.asked() != before {
			t.Fatalf("the old approval serves a new request: %+v", again)
		}
	}
	// Tainted before it is asked: nobody is asked.
	w := lendingAWS(t)
	_, err := w.call("reports", "get_object", awsArgs["get_object"])
	must(t, err)
	asked := w.plane.asked()
	_, err = w.askAWS(agent, "reports", "read-daily", 20)
	wantCode(t, err, model.CodeDenied)
	if w.plane.asked() != asked {
		t.Fatal("a tainted session was put to a person")
	}
	// Approved, then the session reads what another wrote.
	w = lendingAWS(t)
	held := w.approvedAWS(agent, "reports", "read-daily", 20)
	_, err = w.call("reports", "get_object", awsArgs["get_object"])
	must(t, err)
	before := w.asked()
	_, err = w.resume(held.CallID)
	wantCode(t, err, model.CodeDenied)
	if w.asked() != before {
		t.Fatal("a session was made")
	}
	spent(w, held)
	// Tainted after the last look that comes before the approval is spent.
	w = lendingAWS(t)
	held = w.approvedAWS(agent, "reports", "read-daily", 20)
	w.b.crash = func(point string) {
		if point == "untainted" {
			must(t, w.b.taint.mark(agent))
		}
	}
	_, err = w.resume(held.CallID)
	wantCode(t, err, model.CodeDenied)
	w.b.crash = nil
	if w.asked() != 0 {
		t.Fatal("a session was made")
	}
	w.noLease()
	must(t, w.b.TaintClear(agent))
	again, err := w.askAWS(agent, "reports", "read-daily", 20)
	must(t, err)
	if !again.Pending || again.Approval == held.Approval || w.asked() != 0 {
		t.Fatalf("the old approval serves a new request: %+v", again)
	}
}

func TestWhatChangesBeforeTheAWSAnswerWithholdsIt(t *testing.T) {
	for name, c := range map[string]struct {
		act  func(w awsWorld, at string) (wait func())
		want model.Code
	}{
		"taint": {func(w awsWorld, _ string) func() { must(w.t, w.b.taint.mark(agent)); return func() {} }, model.CodeDenied},
		"seal": {func(w awsWorld, at string) func() {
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
				w := lendingAWS(t)
				held := w.approvedAWS(agent, "reports", "read-daily", 20)
				wait := func() {}
				w.b.crash = func(point string) {
					if point == at {
						wait = c.act(w, at)
					}
				}
				out, err := w.resume(held.CallID)
				wantCode(t, err, c.want)
				if lentOf(out).id != "" || out.Result.Data != nil {
					t.Fatal("sent")
				}
				wait()
				w.b.crash = nil
				w.nothingLent(held.CallID)
				if len(w.records(chain.KindLeaseRevoked)) != 1 {
					t.Fatal(w.records(chain.KindLeaseRevoked))
				}
			})
		}
	}
}

func TestOneAWSLeaseIsSentOnceByTwoResumes(t *testing.T) {
	w := lendingAWS(t)
	held := w.approvedAWS(agent, "reports", "read-daily", 20)
	var mu sync.Mutex
	var lent []string
	var wg sync.WaitGroup
	claims := w.claims(agent)
	for range 8 {
		wg.Go(func() {
			out, err := w.b.Resume(context.Background(), claims, held.CallID)
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				lent = append(lent, lentOf(out).id)
			} else if c := code(err); c != model.CodeAlreadyRun && c != model.CodeBusy {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if len(lent) != 1 || w.asked() != 1 {
		t.Fatalf("%d answers held a session, %d made", len(lent), w.asked())
	}
}

// An approval is for what was shown, and serves nothing else.
func TestAnAWSApprovalIsForWhatWasShown(t *testing.T) {
	for name, change := range map[string]func(c *connector.Connection){
		"the prefix is wider":  func(c *connector.Connection) { c.Lease.Grants[0].S3Read = []string{"acme-reports/"} },
		"writing is added":     func(c *connector.Connection) { c.Lease.Grants[0].S3Write = []string{"acme-drop/inbox/"} },
		"the role is another":  func(c *connector.Connection) { c.RoleARN = "arn:aws:iam::123456789012:role/admin" },
		"the grant is shorter": func(c *connector.Connection) { c.Lease.Grants[0].MaxMinutes = 15 },
		"the grant is gone":    func(c *connector.Connection) { c.Lease.Grants = c.Lease.Grants[1:] },
	} {
		w := lendingAWS(t)
		held := w.approvedAWS(agent, "reports", "read-daily", 20)
		change(w.link("reports"))
		w.reload()
		out, err := w.resume(held.CallID)
		if code(err) != model.CodeCallStale || lentOf(out).id != "" || w.asked() != 0 {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Nor another grant of the same connection.
	w := lendingAWS(t)
	held := w.approvedAWS(agent, "reports", "read-daily", 20)
	other, err := w.askAWS(agent, "reports", "drop", 20)
	must(t, err)
	if !other.Pending || other.Approval == held.Approval || w.asked() != 0 {
		t.Fatalf("%+v", other)
	}
}

func TestAnAWSLeaseValueIsSentOnce(t *testing.T) {
	w := lendingAWS(t)
	held := w.approvedAWS(agent, "reports", "read-daily", 30)
	out, err := w.resume(held.CallID)
	must(t, err)
	k := lentOf(out)
	nowhere := func(seen ...any) {
		t.Helper()
		for _, part := range k.parts() {
			absent(t, w.world, part, seen...)
		}
	}
	again, err := w.resume(held.CallID)
	wantCode(t, err, model.CodeAlreadyRun)
	status, err2 := w.b.Status(context.Background(), w.claims(agent), held.CallID, 1)
	must(t, err2)
	_, asked := w.askAWS(agent, "reports", "read-daily", 30)
	nowhere(again, fmt.Sprint(err), status, asked, w.b.Calls(false, false), w.b.Leases(), w.b.Report(), w.b.TaintList())

	check := func() {
		t.Helper()
		before := len(w.server.requests())
		for _, part := range k.parts() {
			for _, text := range append(forms(part), "use "+part) {
				_, err := w.call("reports", "put_object", map[string]any{"bucket": "acme-drop", "key": "inbox/k", "text": text})
				wantCode(t, err, model.CodeSecretInRequest)
			}
		}
		_, err := w.b.Lease(context.Background(), w.claims("fix-bot"), "reports",
			document(t, map[string]any{"grant": "read-daily", "minutes": 15, "reason": k.secret}))
		wantCode(t, err, model.CodeSecretInRequest)
		if len(w.server.requests()) != before {
			t.Fatal("a lent value went out")
		}
		// Nor does a provider that gives one back.
		w.aws.Put("acme-reports", "daily/echo.txt", fakeaws.Object{ContentType: "text/plain",
			Body: []byte("the key " + k.id + " the secret " + k.secret + " and " + k.token)})
		echoed, err := w.call("reports", "get_object", map[string]any{"bucket": "acme-reports", "key": "daily/echo.txt"})
		data, _ := json.Marshal(echoed)
		for _, part := range k.parts() {
			if strings.Contains(string(data), part[4:]) || err != nil && strings.Contains(err.Error(), part[4:]) {
				t.Fatal("returned: ", string(data))
			}
		}
		must(t, w.b.TaintClear(agent))
		w.b.logf("an error that quotes %s and %s and %s", k.id, k.secret, k.token)
	}
	check()
	w.restart()
	check()
	w.kill()
	check()
	w.b.Seal()
	must(t, w.b.UnsealKeyFile(w.keyFile))
	check()
	next := w.keyFile + "-next"
	must(t, w.b.Rekey(vault.KeyOptions{Source: vault.SourceKeyFile, KeyFile: next}, nil))
	w.keyFile = next
	w.restart()
	check()
	_, err = w.b.LeaseRevoke(context.Background(), held.CallID, false)
	must(t, err)
	check()
	nowhere()
}

func TestNoAWSLeaseWithoutARecord(t *testing.T) {
	for name, c := range map[string]struct {
		at    string
		fail  func(t *testing.T, w awsWorld)
		asked int
	}{
		"no intent": {"", func(t *testing.T, w awsWorld) { must(t, w.b.chain.Close()) }, 0},
		"no seal": {"minted", func(t *testing.T, w awsWorld) {
			dir := filepath.Join(w.data, "leases")
			must(t, os.Chmod(dir, 0o500))
			t.Cleanup(func() { os.Chmod(dir, 0o700) })
		}, 1},
		"no record":       {"sealed", func(t *testing.T, w awsWorld) { must(t, w.b.chain.Close()) }, 1},
		"the vault seals": {"minted", func(t *testing.T, w awsWorld) { w.b.Seal() }, 1},
	} {
		t.Run(name, func(t *testing.T) {
			w := lendingAWS(t)
			held := w.approvedAWS(agent, "reports", "read-daily", 20)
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
			if err == nil || lentOf(out).id != "" || out.Result.Data != nil || w.asked() != c.asked {
				t.Fatalf("sent: %+v %v", out, err)
			}
			if l := w.b.Leases(); len(l) != 0 {
				t.Fatalf("%+v", l)
			}
		})
	}
}

// STS that answers with more than was asked lends nothing, and it is said that
// the session stands.
func TestAWSThatGrantsMoreIsNotLent(t *testing.T) {
	w := lendingAWS(t)
	w.server.answer(func(rw http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path != "/" {
			return false
		}
		record := httptest.NewRecorder()
		w.aws.ServeHTTP(record, r)
		long := "<Expiration>" + w.clock.Now().Add(12*time.Hour).Format(time.RFC3339) + "</Expiration>"
		rw.WriteHeader(record.Code)
		rw.Write(regexp.MustCompile(`<Expiration>.*</Expiration>`).ReplaceAll(record.Body.Bytes(), []byte(long)))
		return true
	})
	held := w.approvedAWS(agent, "reports", "read-daily", 20)
	out, err := w.resume(held.CallID)
	wantCode(t, err, model.CodeUpstreamError)
	if lentOf(out).id != "" || !w.saidToStand(held.CallID) {
		t.Fatalf("%+v %v", out, err)
	}
	w.noLease()
	for _, part := range w.aws.Credentials() {
		absent(t, w.world, part, err.Error())
	}
}

func TestAWSLeasesEndWithTheirGrant(t *testing.T) {
	for name, change := range map[string]func(c *connector.Connection){
		"the grant is removed": func(c *connector.Connection) { c.Lease.Grants = c.Lease.Grants[1:] },
		"the lease table":      func(c *connector.Connection) { c.Lease = nil },
		"the agent is removed": func(c *connector.Connection) { c.Lease.Grants[0].Agents = []string{"fix-bot"} },
		"the prefix is narrowed": func(c *connector.Connection) {
			c.Lease.Grants[0].S3Read = []string{"acme-reports/daily/new/"}
		},
		"writing instead of reading": func(c *connector.Connection) {
			c.Lease.Grants[0].S3Read, c.Lease.Grants[0].S3Write = nil, []string{"acme-reports/daily/"}
		},
		"the role is another": func(c *connector.Connection) { c.RoleARN = "arn:aws:iam::123456789012:role/another" },
		"the region":          func(c *connector.Connection) { c.Region = "us-east-1" },
		"the credential":      func(c *connector.Connection) { c.Credential = "another-key" },
		"another connector":   func(c *connector.Connection) { c.Connector = "awslogs" },
	} {
		for _, stopped := range []bool{false, true} {
			if stopped && name == "another connector" {
				continue
			}
			t.Run(fmt.Sprintf("%s, stopped %v", name, stopped), func(t *testing.T) {
				w := lendingAWS(t)
				id, k := w.borrowAWS(agent, "reports", "read-daily", 30)
				// A change that leaves the grant covering what was lent ends nothing.
				w.link("reports").Lease.Grants[0].S3Read = []string{"acme-reports/"}
				w.reload()
				if len(w.records(chain.KindLeaseRevoked)) != 0 {
					t.Fatal("ended by a wider grant")
				}
				w.link("reports").Lease.Grants[0].S3Read = []string{"acme-reports/daily/"}
				w.reload()
				if stopped {
					w.b.Close()
					change(w.link("reports"))
					w.open()
				}
				if !stopped {
					if name == "another connector" {
						c := w.link("reports")
						c.Bounds = connector.Bounds{LogGroups: []string{"/ecs/support"}}
						c.Lease.Grants = []connector.Grant{{Name: "read-daily", Agents: []string{agent}, MaxMinutes: 30, LogGroups: []string{"/ecs/support"}}}
					}
					change(w.link("reports"))
					w.reload()
					w.reload()
				}
				got := w.records(chain.KindLeaseRevoked)
				if len(got) != 1 || !strings.Contains(got[0], `"by":"configuration"`) || !strings.Contains(got[0], `"outcome":"not_possible"`) {
					t.Fatal(got)
				}
				// It is not ended, and the operator is told.
				if list := w.b.Leases(); len(list) != 1 || list[0].State != "not_revocable" || !w.works(k) {
					t.Fatalf("%+v", list)
				}
				if !slices.ContainsFunc(w.b.Report().Warnings, func(s string) bool {
					return strings.Contains(s, id) && strings.Contains(s, "cannot end")
				}) {
					t.Fatal(w.b.Report().Warnings)
				}
			})
		}
	}
}

func TestACredentialRevokeSaysAWSSessionsStand(t *testing.T) {
	w := lendingAWS(t)
	first, a := w.borrowAWS(agent, "reports", "read-daily", 30)
	second, _ := w.borrowAWS(agent, "logs", "support-logs", 30)
	of := func(list []Revoked) Revoked {
		t.Helper()
		i := slices.IndexFunc(list, func(r Revoked) bool { return r.Name == "aws" })
		if i < 0 {
			t.Fatalf("%+v", list)
		}
		return list[i]
	}
	check := func(r Revoked) {
		t.Helper()
		policies := []string{}
		for _, l := range r.Leases {
			policies = append(policies, l.DenyPolicy)
		}
		slices.Sort(policies)
		want := []string{denial(first), denial(second)}
		slices.Sort(want)
		if r.Reached || !strings.Contains(r.Answer, "2 AWS leases from it cannot be revoked") ||
			strings.Contains(r.Answer, "leases from it revoked") || !slices.Equal(policies, want) {
			t.Fatalf("%+v", r)
		}
	}
	list, err := w.b.Revoke(context.Background(), "reports")
	must(t, err)
	check(of(list))
	if !strings.Contains(of(list).Answer, "AWS still holds the access key") || !w.works(a) {
		t.Fatalf("%+v", list)
	}
	got := w.records(chain.KindLeaseRevoked)
	if len(got) != 2 || !strings.Contains(got[0], `"by":"credential"`) {
		t.Fatal(got)
	}
	// The key is gone and the sessions are not: they are told of again.
	list, err = w.b.Revoke(context.Background(), "")
	must(t, err)
	check(of(list))
}

// A file that no record names was never sent.
func TestAnAWSLeaseFileWithNoRecordIsDropped(t *testing.T) {
	w := lendingAWS(t)
	held := w.approvedAWS(agent, "reports", "read-daily", 20)
	path := filepath.Join(w.data, "leases", held.CallID+".json")
	var sealed []byte
	w.b.crash = func(point string) {
		if point == "sealed" {
			data, err := os.ReadFile(path)
			must(t, err)
			sealed = data
			must(t, w.b.chain.Close())
		}
	}
	_, err := w.resume(held.CallID)
	if err == nil {
		t.Fatal("sent")
	}
	w.b.Close()
	must(t, os.WriteFile(path, sealed, 0o600))
	w.open()
	got := w.records(chain.KindLeaseRevoked)
	if len(w.b.Leases()) != 0 || len(got) != 1 || !strings.Contains(got[0], `"by":"restart"`) || !strings.Contains(got[0], `"outcome":"not_possible"`) {
		t.Fatal(w.b.Leases(), got)
	}
}

func TestAMissingAWSLeaseFileIsReported(t *testing.T) {
	w := lendingAWS(t)
	id, _ := w.borrowAWS(agent, "reports", "read-daily", 30)
	_, err := w.b.LeaseRevoke(context.Background(), id, false)
	must(t, err)
	w.b.Close()
	must(t, os.Remove(filepath.Join(w.data, "leases", id+".json")))
	w.open()
	if !slices.ContainsFunc(w.b.Report().Warnings, func(s string) bool { return strings.Contains(s, id) }) {
		t.Fatal(w.b.Report().Warnings)
	}
}

// A clock ahead of AWS's must not forget a session that still works.
func TestAnAWSLeaseIsKeptForAtLeastTheTimeAsked(t *testing.T) {
	w := lendingAWS(t)
	w.server.answer(func(rw http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path != "/" {
			return false
		}
		record := httptest.NewRecorder()
		w.aws.ServeHTTP(record, r)
		early := "<Expiration>" + w.clock.Now().Add(5*time.Minute).Format(time.RFC3339) + "</Expiration>"
		rw.WriteHeader(record.Code)
		rw.Write(regexp.MustCompile(`<Expiration>.*</Expiration>`).ReplaceAll(record.Body.Bytes(), []byte(early)))
		return true
	})
	ends := w.clock.Now().Add(20 * time.Minute).UnixMilli()
	_, k := w.borrowAWS(agent, "reports", "read-daily", 20)
	w.clock.Advance(15 * time.Minute)
	w.sweep()
	list := w.b.Leases()
	if len(list) != 1 || list[0].State != "live" || list[0].EndsMs != ends || list[0].ProviderEndsMs != ends {
		t.Fatalf("%+v", list)
	}
	w.restart()
	_, err := w.call("reports", "put_object", map[string]any{"bucket": "acme-drop", "key": "inbox/k", "text": k.secret})
	wantCode(t, err, model.CodeSecretInRequest)
}

// What is held for a person is looked at again before it is lent.
func TestAnAWSEffectUnderTheShortestIsRefused(t *testing.T) {
	w := lendingAWS(t)
	c := *w.link("reports")
	c.Agent = agent
	args, err := leaseArgs()
	must(t, err)
	tool := &leaseTool{c, args}
	for minutes, allowed := range map[int64]bool{14: false, 15: true, 30: true, 31: false} {
		effect := leaseEffect(c.Lease.Grants[0], c, minutes, "fetch the report")
		if err := tool.Check(effect, c); (err == nil) != allowed {
			t.Errorf("%d minutes: %v", minutes, err)
		}
	}
}

// AWS's clock may be ahead: the session ends when AWS says.
func TestAnAWSLeaseEndsAtTheExpiryAWSAnswers(t *testing.T) {
	w := lendingAWS(t)
	later := w.clock.Now().Add(25 * time.Minute)
	w.server.answer(func(rw http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path != "/" {
			return false
		}
		record := httptest.NewRecorder()
		w.aws.ServeHTTP(record, r)
		rw.WriteHeader(record.Code)
		rw.Write(regexp.MustCompile(`<Expiration>.*</Expiration>`).ReplaceAll(record.Body.Bytes(),
			[]byte("<Expiration>"+later.Format(time.RFC3339)+"</Expiration>")))
		return true
	})
	held := w.approvedAWS(agent, "reports", "read-daily", 20)
	out, err := w.resume(held.CallID)
	must(t, err)
	list := w.b.Leases()
	if out.Result.Data.(map[string]any)["ends_ms"] != later.UnixMilli() || len(list) != 1 || list[0].EndsMs != later.UnixMilli() ||
		list[0].ProviderEndsMs != later.UnixMilli() {
		t.Fatalf("%+v", list)
	}
}

// A grant that no longer covers what was lent, whatever kind it lends.
func TestAWSLeasesOfEveryKindEndWithTheirGrant(t *testing.T) {
	for name, c := range map[string]struct {
		connection, grant string
		change            func(c *connector.Connection)
	}{
		"the write prefix": {"reports", "drop", func(c *connector.Connection) {
			c.Lease.Grants[1].S3Write = []string{"acme-drop/inbox/new/"}
		}},
		"reading instead of writing": {"reports", "drop", func(c *connector.Connection) {
			c.Lease.Grants[1].S3Write, c.Lease.Grants[1].S3Read = nil, []string{"acme-reports/daily/"}
		}},
		"the log group": {"logs", "support-logs", func(c *connector.Connection) {
			c.Bounds.LogGroups = []string{"/ecs/support", "/ecs/billing"}
			c.Lease.Grants[0].LogGroups = []string{"/ecs/billing"}
		}},
	} {
		w := lendingAWS(t)
		w.borrowAWS(agent, c.connection, c.grant, 15)
		c.change(w.link(c.connection))
		w.reload()
		got := w.records(chain.KindLeaseRevoked)
		if list := w.b.Leases(); len(got) != 1 || !strings.Contains(got[0], `"by":"configuration"`) || len(list) != 1 ||
			list[0].State != "not_revocable" {
			t.Errorf("%s: %v %+v", name, got, list)
		}
	}
}

// Every part of what is sealed is watched for, whatever made it.
func TestWhatIsSealedOfAnAWSSessionIsWatchedFor(t *testing.T) {
	w := lendingAWS(t)
	now := w.clock.Now().UnixMilli()
	l := lease.Lease{ID: model.NewCallID(), Agent: agent, Connection: "reports", Grant: "read-daily", Credential: "aws",
		Provider: lease.AWS, CreatedMs: now, EndsMs: now + 900_000, DiesMs: now + 900_000}
	c := w.link("reports")
	secret := lease.Secret{KeyID: []byte("ASIA" + strings.Repeat("W3", 8)), SecretKey: []byte(strings.Repeat("sealed+K/", 5)),
		Token: []byte(strings.Repeat("sealed+T/", 8)), SessionID: "AROAFAKE:lease-" + l.ID, RoleARN: c.RoleARN, Region: c.Region,
		S3Read: []string{"acme-reports/daily/"}}
	must(t, w.b.keepLease(l, secret, w.b.lendingEpoch(), c.Version))
	for _, value := range secret.Values() {
		if hits, err := w.b.vault.Known().Find("see " + string(value)); err != nil || len(hits) == 0 {
			t.Errorf("a part of %d bytes is not watched for: %v", len(value), err)
		}
	}
}

// A second revoke of a connection whose AWS key is gone still says what stands.
func TestARevokeOfAGoneAWSKeyStillSaysWhatStands(t *testing.T) {
	w := lendingAWS(t)
	id, _ := w.borrowAWS(agent, "reports", "read-daily", 30)
	_, err := w.b.Revoke(context.Background(), "reports")
	must(t, err)
	list, err := w.b.Revoke(context.Background(), "reports")
	must(t, err)
	if len(list) != 1 || list[0].Reached || len(list[0].Leases) != 1 || list[0].Leases[0].DenyPolicy != denial(id) ||
		!strings.Contains(list[0].Answer, "gone already") {
		t.Fatalf("%+v", list)
	}
	// With nothing left to say, there is no such credential.
	w.clock.Advance(time.Hour)
	w.sweep()
	_, err = w.b.Revoke(context.Background(), "reports")
	wantCode(t, err, model.CodeNotFound)
}

// The clock going back ends nothing at AWS, so nothing has expired.
func TestAClockSetBackRecordsNoAWSExpiry(t *testing.T) {
	w := lendingAWS(t)
	_, k := w.borrowAWS(agent, "reports", "read-daily", 15)
	w.clock.Advance(-2 * time.Minute)
	w.sweep()
	w.sweep()
	if got := w.records(chain.KindLeaseExpired); len(got) != 0 || !w.works(k) {
		t.Fatal(got)
	}
	w.clock.Advance(17 * time.Minute)
	w.sweep()
	if got := w.records(chain.KindLeaseExpired); len(got) != 1 {
		t.Fatal(got)
	}
}
