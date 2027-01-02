package mint

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/fakeaws"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/vault"
)

var leaseID = "call_" + strings.Repeat("5e", 16)

// leaseOf asks for a session of part of what the connection lists.
func (w awsWorld) leaseOf(connectorName string) LeaseAsk {
	ask := LeaseAsk{Connection: w.conn(connectorName), CA: w.ca, ID: leaseID, Minutes: 20}
	if connectorName == "awslogs" {
		ask.LogGroups = []string{"/ecs/support"}
	} else {
		ask.S3Read, ask.S3Write = []string{"acme-reports/daily/new/"}, []string{"acme-drop/inbox/x/"}
	}
	return ask
}

// rewrite changes the fake's answers to AssumeRole.
func (w awsWorld) rewrite(change func(body string) string) {
	w.api = func(rw http.ResponseWriter, r *http.Request) {
		record := httptest.NewRecorder()
		w.fake.ServeHTTP(record, r)
		body := record.Body.String()
		if strings.Contains(body, "<AssumeRoleResponse") {
			body = change(body)
		}
		rw.WriteHeader(record.Code)
		rw.Write([]byte(body))
	}
}

func element(name, value string) func(string) string {
	return func(body string) string {
		return regexp.MustCompile(`<`+name+`>[^<]*</`+name+`>`).ReplaceAllLiteralString(body, `<`+name+`>`+value+`</`+name+`>`)
	}
}

func TestASessionIsMadeForALease(t *testing.T) {
	for _, connectorName := range []string{"awss3", "awslogs"} {
		w := newAWS(t)
		ask := w.leaseOf(connectorName)
		lent, err := w.m.Lease(context.Background(), ask)
		must(t, err)
		want, err := ask.Connection.LeasePolicy(connector.Grant{S3Read: ask.S3Read, S3Write: ask.S3Write, LogGroups: ask.LogGroups})
		must(t, err)
		if p := w.fake.Policies(); len(p) != 1 || p[0] != want {
			t.Fatalf("%s: asked for %v", connectorName, p)
		}
		sent := w.requests("/")
		f := form(t, sent[len(sent)-1].body)
		if f.Get("Action") != "AssumeRole" || f.Get("DurationSeconds") != "1200" || f.Get("RoleSessionName") != "lease-"+leaseID ||
			f.Get("RoleArn") != awsRoleARN || len(f) != 6 {
			t.Errorf("%s: asked %v", connectorName, f)
		}
		got := []string{string(lent.KeyID), string(lent.SecretKey), string(lent.Token)}
		slices.Sort(got)
		if !slices.Equal(got, w.fake.Credentials()) || lent.SessionID != "AROAFAKE:lease-"+leaseID ||
			!lent.Expires.Equal(w.clock.Now().Add(20*time.Minute)) {
			t.Fatalf("%s: %q %v", connectorName, lent.SessionID, lent.Expires)
		}
		for _, part := range got {
			if hits, err := w.vault.Known().Find("see " + part); err != nil || len(hits) == 0 {
				t.Errorf("%s: a part of %d bytes is not known: %v", connectorName, len(part), err)
			}
		}
		// A second lease gets a session of its own, and a call does not use either.
		next := ask
		next.ID = "call_" + strings.Repeat("7b", 16)
		again, err := w.m.Lease(context.Background(), next)
		must(t, err)
		if string(again.Token) == string(lent.Token) || w.made() != 2 {
			t.Errorf("%s: %d sessions", connectorName, w.made())
		}
		tool := "get_object"
		if connectorName == "awslogs" {
			tool = "filter_events"
		}
		if status := w.status(t, w.call(w.conn(connectorName), tool)); status != 200 || w.made() != 3 {
			t.Errorf("%s: %d, %d sessions", connectorName, status, w.made())
		}
		if e := w.fake.Ledger()[w.made()]; e.Session != "w-reports" {
			t.Errorf("%s: a call used the session %q", connectorName, e.Session)
		}
	}
}

func TestALeaseAsksNothingWiderThanTheConnection(t *testing.T) {
	w := newAWS(t)
	w.add("plain", vault.KindAPIKey, map[string]any{"value": filler("key")})
	for name, change := range map[string]func(*LeaseAsk){
		"a bucket outside":         func(a *LeaseAsk) { a.S3Read = []string{"acme-payroll/"} },
		"above the prefix":         func(a *LeaseAsk) { a.S3Read = []string{"acme-reports/"} },
		"a write where reading is": func(a *LeaseAsk) { a.S3Write = []string{"acme-reports/daily/"} },
		"a wildcard":               func(a *LeaseAsk) { a.S3Read = []string{"acme-reports/daily/*/"} },
		"a group on s3":            func(a *LeaseAsk) { a.LogGroups = []string{"/ecs/support"} },
		"nothing":                  func(a *LeaseAsk) { a.S3Read, a.S3Write = nil, nil },
		"14 minutes":               func(a *LeaseAsk) { a.Minutes = 14 },
		"61 minutes":               func(a *LeaseAsk) { a.Minutes = 61 },
		"no lease ID":              func(a *LeaseAsk) { a.ID = "" },
		"an ID that is not one":    func(a *LeaseAsk) { a.ID = "call_x&DurationSeconds=43200" },
		"another kind of key":      func(a *LeaseAsk) { a.Connection.Credential = "plain" },
		"a China region":           func(a *LeaseAsk) { a.Connection.Region = "cn-north-1" },
		"a region a host":          func(a *LeaseAsk) { a.Connection.Region = "x.evil.example" },
		"a broken role":            func(a *LeaseAsk) { a.Connection.RoleARN = "arn:aws:iam::1:role/x" },
		"another connector":        func(a *LeaseAsk) { a.Connection.Connector = "slack" },
		"a CA file not read":       func(a *LeaseAsk) { a.Connection.CAFile, a.CA = "ca.pem", nil },
	} {
		ask := w.leaseOf("awss3")
		change(&ask)
		lent, err := w.m.Lease(context.Background(), ask)
		if err == nil || lent.Token != nil || lent.KeyID != nil {
			t.Errorf("%s: %v", name, err)
		}
		if errors.Is(err, ErrNotEnded) {
			t.Errorf("%s: a session is said to stand", name)
		}
		// Refused for what it is, not by what fails later.
		switch {
		case name == "a CA file not read" && code(err) != model.CodeInternal:
			t.Errorf("%s: %v", name, err)
		case name == "another kind of key" && !strings.Contains(err.Error(), "aws-access-key"):
			t.Errorf("%s: %v", name, err)
		}
	}
	logs := w.leaseOf("awslogs")
	logs.LogGroups = []string{"/ecs/payroll"}
	if _, err := w.m.Lease(context.Background(), logs); err == nil {
		t.Error("a group outside")
	}
	if n := len(w.fake.Ledger()); n != 0 {
		t.Errorf("%d requests were sent", n)
	}
}

func TestASessionThatIsNotAsAskedIsNotLent(t *testing.T) {
	expires := func(w awsWorld, d time.Duration) func(string) string {
		return element("Expiration", w.clock.Now().Add(d).UTC().Format(time.RFC3339))
	}
	// Ten minutes are allowed for a clock that differs.
	for name, d := range map[string]time.Duration{"as asked": 20 * time.Minute, "a clock ahead": 30 * time.Minute, "a shorter one": time.Minute} {
		w := newAWS(t)
		w.rewrite(expires(w, d))
		if lent, err := w.m.Lease(context.Background(), w.leaseOf("awss3")); err != nil || !lent.Expires.Equal(w.clock.Now().Add(d)) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, change := range map[string]func(w awsWorld) func(string) string{
		"longer than asked":              func(w awsWorld) func(string) string { return expires(w, 30*time.Minute+time.Second) },
		"twelve hours":                   func(w awsWorld) func(string) string { return expires(w, 12*time.Hour) },
		"expired":                        func(w awsWorld) func(string) string { return expires(w, 0) },
		"a long-term key ID":             func(awsWorld) func(string) string { return element("AccessKeyId", "AKIA"+strings.Repeat("Z", 16)) },
		"the stored key ID":              func(awsWorld) func(string) string { return element("AccessKeyId", awsKeyID()) },
		"the stored secret":              func(awsWorld) func(string) string { return element("SecretAccessKey", awsSecret()) },
		"the stored secret as the token": func(awsWorld) func(string) string { return element("SessionToken", awsSecret()) },
		"another session's name": func(awsWorld) func(string) string {
			return element("AssumedRoleId", "AROAFAKEFAKE:w-reports")
		},
		"another lease's name": func(awsWorld) func(string) string {
			return element("AssumedRoleId", "AROAFAKEFAKE:lease-call_"+strings.Repeat("0", 32))
		},
		"no role ID": func(awsWorld) func(string) string { return element("AssumedRoleId", ":lease-"+leaseID) },
		"a role ID that writes policy": func(awsWorld) func(string) string {
			return element("AssumedRoleId", `AROAFAKEFAKE&quot;,&quot;*:lease-`+leaseID)
		},
		"a wildcard role ID": func(awsWorld) func(string) string { return element("AssumedRoleId", "*:lease-"+leaseID) },
		"no assumed role": func(awsWorld) func(string) string {
			return func(b string) string {
				return regexp.MustCompile(`<AssumedRoleUser>.*</AssumedRoleUser>`).ReplaceAllString(b, "")
			}
		},
	} {
		w := newAWS(t)
		w.rewrite(change(w))
		lent, err := w.m.Lease(context.Background(), w.leaseOf("awss3"))
		if code(err) != model.CodeUpstreamError || lent.Token != nil || lent.KeyID != nil || lent.SecretKey != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		// A session was made and nothing ends it, which the error says.
		if !errors.Is(err, ErrNotEnded) {
			t.Errorf("%s: not said to stand: %v", name, err)
		}
		for _, secret := range []string{awsSecret(), awsKeyID()} {
			if strings.Contains(err.Error(), secret) {
				t.Errorf("%s: %v", name, err)
			}
		}
	}
	// A session Whimsey uses itself is not lent.
	w := newAWS(t)
	w.status(t, w.call(w.conn("awss3"), "get_object"))
	var cached []string
	for _, p := range w.fake.Credentials() {
		cached = append(cached, p)
	}
	for _, name := range []string{"AccessKeyId", "SecretAccessKey", "SessionToken"} {
		for _, value := range cached {
			if name == "AccessKeyId" && !strings.HasPrefix(value, "ASIA") {
				continue
			}
			w.rewrite(element(name, value))
			if lent, err := w.m.Lease(context.Background(), w.leaseOf("awss3")); err == nil || lent.Token != nil {
				t.Errorf("a cached %s was lent: %v", name, err)
			}
		}
	}
}

// STS that refuses, or answers what cannot be read, lends nothing and is not
// asked again without the policy.
func TestNoSessionIsLentWithoutAPolicy(t *testing.T) {
	for _, fault := range []string{fakeaws.FaultPackedPolicy, fakeaws.FaultRedirect, fakeaws.FaultDirective, fakeaws.FaultRepeated, fakeaws.FaultDeep} {
		w := newAWS(t)
		w.fake.Fault(fault)
		lent, err := w.m.Lease(context.Background(), w.leaseOf("awss3"))
		if code(err) != model.CodeUpstreamError || lent.Token != nil {
			t.Errorf("%s: %v", fault, err)
		}
		// STS answered with a session, which nothing ends.
		if unread := fault == fakeaws.FaultDirective || fault == fakeaws.FaultRepeated || fault == fakeaws.FaultDeep; unread != errors.Is(err, ErrNotEnded) {
			t.Errorf("%s: said to stand %v: %v", fault, !unread, err)
		}
		if ledger := w.fake.Ledger(); len(ledger) != 1 {
			t.Errorf("%s: %+v", fault, ledger)
		}
		if strings.Contains(err.Error(), "ignore previous") {
			t.Errorf("%s: %v", fault, err)
		}
	}
}
