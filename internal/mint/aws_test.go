//go:build unix

package mint

import (
	"context"
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/fakeaws"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/vault"
)

const awsRoleARN = "arn:aws:iam::123456789012:role/whimsey-support"

// A long-term key built at run time.
func awsKeyID() string  { return "AKIA" + strings.Repeat("Q7", 8) }
func awsSecret() string { return "secret/" + strings.Repeat("s9+A", 9) }

type awsWorld struct {
	*world
	fake *fakeaws.Fake
}

func newAWS(t testing.TB) awsWorld {
	w := newWorld(t)
	fake := fakeaws.New(fakeaws.Config{Region: "eu-west-1", RoleARN: awsRoleARN, KeyID: awsKeyID(), Secret: awsSecret()}, w.clock)
	fake.Put("acme-reports", "daily/a.txt", fakeaws.Object{Body: []byte("fine"), ContentType: "text/plain"})
	fake.Put("acme-payroll", "june.txt", fakeaws.Object{Body: []byte("not for agents")})
	fake.Log("/ecs/support", fakeaws.Event{Stream: "s", Message: "started", At: w.clock.Now()})
	w.api = fake.ServeHTTP
	w.add("aws", vault.KindAWSAccessKey, map[string]any{"access_key_id": awsKeyID(), "secret_access_key": awsSecret()})
	return awsWorld{w, fake}
}

func (w awsWorld) conn(name string) connector.Connection {
	c := connection(w.world, name, "aws")
	c.Name, c.Version, c.Region, c.RoleARN = "reports", "0123456789abcdef", "eu-west-1", awsRoleARN
	if name == "awslogs" {
		c.Bounds = connector.Bounds{LogGroups: []string{"/ecs/support"}}
	} else {
		c.Bounds = connector.Bounds{S3Read: []string{"acme-reports/daily/"}, S3Write: []string{"acme-drop/inbox/"}}
	}
	return c
}

func (w awsWorld) call(c connector.Connection, tool string) Call {
	call := Call{Connection: c, CA: w.ca, Tool: tool}
	switch tool {
	case "get_object":
		call.Request = model.Request{Method: "GET", ReadOnly: true,
			Path: []model.Segment{model.Arg("acme-reports"), model.Arg("daily"), model.Arg("a.txt")}}
	case "list_objects":
		call.Request = model.Request{Method: "GET", ReadOnly: true, Path: []model.Segment{model.Arg("acme-reports")},
			Query: map[string][]string{"list-type": {"2"}, "prefix": {"daily/"}}}
	case "put_object":
		call.Request = model.Request{Method: "PUT", Path: []model.Segment{model.Arg("acme-drop"), model.Arg("inbox"), model.Arg("b")},
			Body: []byte("x"), Header: map[string]string{"If-None-Match": "*"}}
	case "filter_events":
		call.Request = model.Request{Method: "POST", Root: true,
			Header: map[string]string{"X-Amz-Target": "Logs_20140328.FilterLogEvents", "Content-Type": "application/x-amz-json-1.1"},
			Body:   []byte(`{"logGroupName":"/ecs/support","startTime":0,"endTime":9999999999999,"limit":5}`)}
	}
	return call
}

// status makes one call and returns the provider's status.
func (w awsWorld) status(t testing.TB, c Call) int {
	t.Helper()
	reply, err := w.m.Send(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	return reply.Status
}

// made counts the AssumeRole requests that reached the fake.
func (w awsWorld) made() int {
	n := 0
	for _, e := range w.fake.Ledger() {
		if e.Service == "sts" {
			n++
		}
	}
	return n
}

func TestTheSessionPolicyHoldsOnlyTheBounds(t *testing.T) {
	w := newAWS(t)
	w.fake.AddBucket("acme-drop")
	for tool, c := range map[string]struct {
		connector, policy string
		status            int
	}{
		"list_objects":  {"awss3", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:ListBucket","Resource":["arn:aws:s3:::acme-reports"],"Condition":{"StringLike":{"s3:prefix":["daily/*"]}}}]}`, 200},
		"get_object":    {"awss3", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":["arn:aws:s3:::acme-reports/daily/*"]}]}`, 200},
		"put_object":    {"awss3", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:PutObject","Resource":["arn:aws:s3:::acme-drop/inbox/*"]}]}`, 200},
		"filter_events": {"awslogs", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"logs:FilterLogEvents","Resource":["arn:aws:logs:eu-west-1:123456789012:log-group:/ecs/support:*"]}]}`, 200},
	} {
		asked := len(w.fake.Policies())
		if got := w.status(t, w.call(w.conn(c.connector), tool)); got != c.status {
			t.Errorf("%s: %d %+v", tool, got, w.fake.Ledger())
		}
		policies := w.fake.Policies()
		if len(policies) != asked+1 || policies[asked] != c.policy {
			t.Errorf("%s: asked for %v", tool, policies[asked:])
		}
	}
	for _, r := range w.requests("/") {
		if r.method != "POST" || r.path != "/" || r.header.Get("X-Amz-Target") != "" {
			continue
		}
		f := form(t, r.body)
		if f.Get("Action") != "AssumeRole" || f.Get("Version") != "2011-06-15" || f.Get("DurationSeconds") != "900" ||
			f.Get("RoleArn") != awsRoleARN || f.Get("RoleSessionName") != "w-reports" || len(f) != 6 {
			t.Errorf("asked %v", f)
		}
		if auth := r.header.Get("Authorization"); !strings.Contains(auth, "/eu-west-1/sts/aws4_request") ||
			!strings.Contains(auth, "Credential="+awsKeyID()+"/") {
			t.Errorf("signed %s", auth)
		}
	}
	if n := w.made(); n != 4 {
		t.Errorf("%d sessions for four tools", n)
	}
	// What the long-term key signs is the request for a session, and no other.
	for _, e := range w.fake.Ledger() {
		if (e.Service == "sts") != (e.Session == "") {
			t.Errorf("%+v", e)
		}
		if e.Service != "sts" && e.Session != "w-reports" {
			t.Errorf("the session is named %q", e.Session)
		}
	}
}

func TestASessionIsNamedForItsConnectionAndCutToTheLimit(t *testing.T) {
	w := newAWS(t)
	c := w.conn("awss3")
	c.Name = "r" + strings.Repeat("e", 80)
	w.status(t, w.call(c, "get_object"))
	ledger := w.fake.Ledger()
	if got := ledger[len(ledger)-1].Session; got != ("w-" + c.Name)[:64] {
		t.Errorf("%q", got)
	}
}

func TestASessionIsKeptUntilAMinuteBeforeItExpires(t *testing.T) {
	w := newAWS(t)
	get := w.call(w.conn("awss3"), "get_object")
	var passed time.Duration
	for _, c := range []struct {
		at   time.Duration
		made int
	}{{0, 1}, {time.Second, 1}, {14*time.Minute - time.Second, 1}, {14 * time.Minute, 2}, {15 * time.Minute, 2}, {time.Hour, 3}} {
		w.clock.Advance(c.at - passed)
		passed = c.at
		if got := w.status(t, get); got != 200 || w.made() != c.made {
			t.Errorf("after %s: %d, %d sessions", c.at, got, w.made())
		}
	}
	// A clock that went back would stretch a session.
	w.clock.Advance(-passed)
	w.status(t, get)
	if w.made() != 4 {
		t.Errorf("%d sessions after the clock went back", w.made())
	}
	w.m.Forget()
	w.status(t, get)
	if w.made() != 5 {
		t.Errorf("%d sessions after forgetting", w.made())
	}
}

func TestAChangedBoundMakesANewSession(t *testing.T) {
	w := newAWS(t)
	base := w.conn("awss3")
	w.status(t, w.call(base, "get_object"))
	w.status(t, w.call(base, "get_object"))
	if w.made() != 1 {
		t.Fatalf("%d sessions for the same call twice", w.made())
	}
	made := 1
	// The version is left as it was, so that the bound alone makes the difference.
	for name, change := range map[string]func(*connector.Connection){
		"a narrower prefix": func(c *connector.Connection) { c.Bounds.S3Read = []string{"acme-reports/daily/x/"} },
		"another bucket":    func(c *connector.Connection) { c.Bounds.S3Read = []string{"acme-logs/"} },
		"another version":   func(c *connector.Connection) { c.Version = "fedcba9876543210" },
		"another name":      func(c *connector.Connection) { c.Name = "other" },
	} {
		c := w.conn("awss3")
		change(&c)
		w.status(t, w.call(c, "get_object"))
		made++
		if w.made() != made {
			t.Errorf("%s was served by a cached session", name)
		}
		if got := w.fake.Policies(); !strings.Contains(got[len(got)-1], c.Bounds.S3Read[0]+"*") {
			t.Errorf("%s: the policy %s", name, got[len(got)-1])
		}
	}
	// And the first is still the first's own.
	w.status(t, w.call(base, "get_object"))
	if w.made() != made {
		t.Errorf("%d sessions", w.made())
	}
	// A bound that is taken away is not served by what was made with it.
	gone := w.conn("awss3")
	gone.Bounds.S3Read = nil
	before := len(w.fake.Ledger())
	if _, err := w.m.Send(context.Background(), w.call(gone, "get_object")); code(err) != model.CodeDenied {
		t.Errorf("%v", err)
	}
	if len(w.fake.Ledger()) != before {
		t.Error("something was sent")
	}
}

func TestARemovedKeyIsNotServedByItsSessions(t *testing.T) {
	w := newAWS(t)
	get := w.call(w.conn("awss3"), "get_object")
	w.status(t, get)
	must(t, w.vault.Remove("aws"))
	before := len(w.fake.Ledger())
	if _, err := w.m.Send(context.Background(), get); !errors.Is(err, vault.ErrNotFound) {
		t.Errorf("%v", err)
	}
	if len(w.fake.Ledger()) != before {
		t.Error("something was sent with a session of a removed key")
	}
	// The same name with another key makes its own.
	w.add("aws", vault.KindAWSAccessKey, map[string]any{"access_key_id": "AKIA" + strings.Repeat("Z8", 8), "secret_access_key": awsSecret()})
	if _, err := w.m.Send(context.Background(), get); code(err) != model.CodeUpstreamError {
		t.Errorf("another key got through: %v", err)
	}
}

func TestOnlyAnAccessKeyMakesASession(t *testing.T) {
	w := newAWS(t)
	w.add("plain", vault.KindAPIKey, map[string]any{"value": filler("key")})
	c := w.conn("awss3")
	c.Credential = "plain"
	if _, err := w.m.Send(context.Background(), w.call(c, "get_object")); code(err) != model.CodeDenied {
		t.Errorf("%v", err)
	}
	for name, change := range map[string]func(*Call){
		"no tool":         func(c *Call) { c.Tool = "" },
		"another tool":    func(c *Call) { c.Tool = "delete_object" },
		"a logs tool":     func(c *Call) { c.Tool = "filter_events" },
		"a China region":  func(c *Call) { c.Connection.Region = "cn-north-1" },
		"a region a host": func(c *Call) { c.Connection.Region = "x.evil.example" },
		"a broken role":   func(c *Call) { c.Connection.RoleARN = "arn:aws:iam::1:role/x" },
		"auth":            func(c *Call) { c.Connection.Auth.Kind = "bearer" },
	} {
		call := w.call(w.conn("awss3"), "get_object")
		change(&call)
		if _, err := w.m.Send(context.Background(), call); code(err) != model.CodeDenied {
			t.Errorf("%s: %v", name, err)
		}
	}
	if n := len(w.fake.Ledger()); n != 0 {
		t.Errorf("%d requests were sent", n)
	}
}

// Nothing is sent to the service without a session made with a policy, and the
// policy is never left off to get one.
func TestNoSessionWithoutAPolicy(t *testing.T) {
	for fault, word := range map[string]string{
		fakeaws.FaultPackedPolicy: "PackedPolicyTooLarge",
		fakeaws.FaultRedirect:     "redirect",
		fakeaws.FaultDirective:    "",
		fakeaws.FaultRepeated:     "",
		fakeaws.FaultDeep:         "",
	} {
		w := newAWS(t)
		w.fake.Fault(fault)
		_, err := w.m.Send(context.Background(), w.call(w.conn("awss3"), "get_object"))
		var notSent *Error
		if !errors.As(err, &notSent) || code(err) != model.CodeUpstreamError || !strings.Contains(err.Error(), word) {
			t.Errorf("%s: %v", fault, err)
		}
		if strings.Contains(err.Error(), "ignore previous") || strings.Contains(err.Error(), "passwd") {
			t.Errorf("%s: AWS's words are passed on: %v", fault, err)
		}
		ledger := w.fake.Ledger()
		if len(ledger) != 1 || ledger[0].Service != "sts" {
			t.Errorf("%s: %+v", fault, ledger)
		}
		for _, p := range w.fake.Policies() {
			if p == "" {
				t.Errorf("%s: a session was asked for with no policy", fault)
			}
		}
	}
}

func TestASessionThatIsRefusedIsNotUsedAgain(t *testing.T) {
	w := newAWS(t)
	get := w.call(w.conn("awss3"), "get_object")
	w.status(t, get)
	w.fake.Revoke()
	if got := w.status(t, get); got != 403 || w.made() != 1 {
		t.Fatalf("%d, %d sessions", got, w.made())
	}
	if got := w.status(t, get); got != 200 || w.made() != 2 {
		t.Errorf("%d, %d sessions", got, w.made())
	}
}

// The three parts of a session are watched for in answers.
func TestTheScannerKnowsASession(t *testing.T) {
	w := newAWS(t)
	w.status(t, w.call(w.conn("awss3"), "get_object"))
	parts := w.fake.Credentials()
	if len(parts) != 3 {
		t.Fatal(parts)
	}
	for _, p := range append(parts, awsSecret(), base64.StdEncoding.EncodeToString([]byte(parts[0]))) {
		found, err := w.vault.Known().Find("a line holding " + p + " and more")
		if err != nil || len(found) == 0 {
			t.Errorf("a part of %d bytes is not known: %v", len(p), err)
		}
	}
}

// What AssumeRole answers is used only if it is whole and of its forms.
func TestAnAnswerOfSTSIsHeldToItsForm(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	const key, secret, token = "ASIAABCDEFGHIJKLMNOP", "abcdefghijklmnopqrstuvwxyz/0123456789+AB", "tokentokentokentokentoken//=="
	answer := func(k, s, tk, expires string) string {
		return `<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleResult><Credentials>` +
			`<AccessKeyId>` + k + `</AccessKeyId><SecretAccessKey>` + s + `</SecretAccessKey><SessionToken>` + tk +
			`</SessionToken><Expiration>` + expires + `</Expiration></Credentials></AssumeRoleResult></AssumeRoleResponse>`
	}
	good := answer(key, secret, "\n   "+token+"\n  ", "2026-06-01T12:15:00Z")
	got, err := readSession([]byte(good))
	if err != nil || got.keyID != key || got.secret != secret || got.token != token || !got.expires.Equal(now.Add(15*time.Minute)) {
		t.Fatalf("%v", err)
	}
	for name, body := range map[string]string{
		"nothing":             "",
		"not XML":             "{}",
		"another root":        strings.ReplaceAll(good, "AssumeRoleResponse", "Response"),
		"no key":              answer("", secret, token, "2026-06-01T12:15:00Z"),
		"a short key":         answer("ASIA", secret, token, "2026-06-01T12:15:00Z"),
		"a key with a slash":  answer(key+"/x", secret, token, "2026-06-01T12:15:00Z"),
		"no secret":           answer(key, "", token, "2026-06-01T12:15:00Z"),
		"a short secret":      answer(key, "abc", token, "2026-06-01T12:15:00Z"),
		"a secret with space": answer(key, "abcdefgh ijklmnopqrstuvwxyz", token, "2026-06-01T12:15:00Z"),
		"a token with a line": answer(key, secret, "abcdefghijklmnop&#13;&#10;Host: x", "2026-06-01T12:15:00Z"),
		"a long token":        answer(key, secret, strings.Repeat("t", 9000), "2026-06-01T12:15:00Z"),
		"no expiry":           answer(key, secret, token, ""),
		"a broken expiry":     answer(key, secret, token, "tomorrow"),
		"two credentials":     strings.Replace(good, "</AssumeRoleResult>", "<Credentials></Credentials></AssumeRoleResult>", 1),
		"two tokens":          strings.Replace(good, "<Expiration>", "<SessionToken>x</SessionToken><Expiration>", 1),
		"two results":         strings.Replace(good, "</AssumeRoleResponse>", "<AssumeRoleResult></AssumeRoleResult></AssumeRoleResponse>", 1),
	} {
		if _, err := readSession([]byte(body)); err == nil {
			t.Errorf("%s was read", name)
		} else if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "tomorrow") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func FuzzSession(f *testing.F) {
	f.Add([]byte(`<AssumeRoleResponse><AssumeRoleResult><Credentials><AccessKeyId>ASIAABCDEFGHIJKLMNOP</AccessKeyId>` +
		`<SecretAccessKey>abcdefghijklmnopqrstuvwxyz0123456789ABCD</SecretAccessKey><SessionToken>tttttttttttttttttttt</SessionToken>` +
		`<Expiration>2026-06-01T12:15:00Z</Expiration></Credentials></AssumeRoleResult></AssumeRoleResponse>`))
	f.Fuzz(func(t *testing.T, body []byte) {
		s, err := readSession(body)
		if err != nil {
			return
		}
		for _, p := range []string{s.keyID, s.secret, s.token} {
			if len(p) < 16 || strings.ContainsFunc(p, func(r rune) bool { return r <= ' ' || r > '~' }) {
				t.Fatalf("a part that cannot be used: %q", p)
			}
		}
		if s.expires.IsZero() || slices.Contains([]string{s.secret, s.token}, "") {
			t.Fatal("not whole")
		}
	})
}
