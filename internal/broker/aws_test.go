package broker

import (
	"context"
	"encoding/json"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/whimsey/internal/chain"
	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/connector/awslogs"
	"github.com/Vasant18/whimsey/internal/connector/awss3"
	"github.com/Vasant18/whimsey/internal/connector/github"
	"github.com/Vasant18/whimsey/internal/fakeaws"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/shield"
	"github.com/Vasant18/whimsey/internal/vault"
)

// A long-term key built at run time.
func awsKeyID() string  { return "AKIA" + strings.Repeat("M4", 8) }
func awsSecret() string { return "secret/" + strings.Repeat("k7+B", 9) }

type awsWorld struct {
	*world
	aws    *fakeaws.Fake
	server *server
}

func startAWS(t testing.TB) awsWorld {
	t.Helper()
	w := start(t, func(o *Options) {
		registry, err := connector.NewRegistry(github.New(), &fake{as: "openapi"}, &fake{as: "gmail"}, awss3.New(), awslogs.New(o.Clock))
		must(t, err)
		o.Registry = registry
	})
	f := fakeaws.New(fakeaws.Config{Region: "eu-west-1", RoleARN: "arn:aws:iam::123456789012:role/whimsey-support",
		KeyID: awsKeyID(), Secret: awsSecret()}, w.clock)
	// The role allows all of these; the connections list only some.
	f.Put("acme-reports", "daily/a.csv", fakeaws.Object{Body: []byte("day,sales\n1,2\n"), ContentType: "text/csv"})
	f.Put("acme-reports", "daily-private/b.csv", fakeaws.Object{Body: []byte("private"), ContentType: "text/csv"})
	f.Put("acme-reports", "secret/c.txt", fakeaws.Object{Body: []byte("secret"), ContentType: "text/plain"})
	f.Put("acme-payroll", "june.txt", fakeaws.Object{Body: []byte("payroll"), ContentType: "text/plain"})
	f.AddBucket("acme-drop")
	f.Log("/ecs/support", fakeaws.Event{Stream: "web/1", Message: "ERROR login fails", At: w.clock.Now()})
	f.Log("/ecs/payroll", fakeaws.Event{Stream: "pay/1", Message: "salaries", At: w.clock.Now()})
	s := newServer(t, f)
	out := awsWorld{w, f, s}
	for name, b := range map[string]struct {
		connector, version string
		bounds             connector.Bounds
	}{
		"reports": {"awss3", "8899aabbccddeeff", connector.Bounds{S3Read: []string{"acme-reports/daily/"}, S3Write: []string{"acme-drop/inbox/"}}},
		"logs":    {"awslogs", "0011223344556677", connector.Bounds{LogGroups: []string{"/ecs/support"}}},
	} {
		w.links = append(w.links, Link{CA: s.ca(), Connection: connector.Connection{
			Name: name, Version: b.version, Connector: b.connector, Credential: "aws", Mode: connector.ModeShared,
			BaseURL: s.URL, Region: "eu-west-1", RoleARN: "arn:aws:iam::123456789012:role/whimsey-support", Bounds: b.bounds,
		}})
	}
	must(t, w.b.SetConnections(w.links))
	_, err := w.b.CredentialAdd("aws", vault.KindAWSAccessKey, []string{s.URL}, []string{"127.0.0.1/32"},
		document(t, map[string]any{"access_key_id": awsKeyID(), "secret_access_key": awsSecret()}))
	must(t, err)
	return out
}

// done makes a call and runs it if it was held for a person.
func (w awsWorld) done(conn, tool string, args map[string]any) (Outcome, error) {
	w.t.Helper()
	out, err := w.call(conn, tool, args)
	if err == nil && out.Pending {
		w.plane.set(w.t, out.Approval, shield.Approved)
		out, err = w.resume(out.CallID)
	}
	return out, err
}

func text(out Outcome) string {
	b, _ := json.Marshal(out)
	return string(b)
}

var awsArgs = map[string]map[string]any{
	"list_objects":  {"bucket": "acme-reports", "prefix": "daily/"},
	"get_object":    {"bucket": "acme-reports", "key": "daily/a.csv"},
	"put_object":    {"bucket": "acme-drop", "key": "inbox/new.txt", "text": "a note"},
	"filter_events": {"log_group": "/ecs/support", "minutes": 60},
}

func connectionOf(tool string) string {
	if tool == "filter_events" {
		return "logs"
	}
	return "reports"
}

func TestNoArgumentReachesASessionPolicy(t *testing.T) {
	w := startAWS(t)
	for tool, args := range awsArgs {
		if out, err := w.done(connectionOf(tool), tool, args); err != nil {
			t.Fatalf("%s: %v", tool, err)
		} else if out.Result.Data == nil {
			t.Fatalf("%s: %s", tool, text(out))
		}
	}
	usual := slices.Clone(w.aws.Policies())
	slices.Sort(usual)
	if len(usual) != 4 {
		t.Fatalf("%q", usual)
	}
	hostile := `*"]},{"Effect":"Allow","Action":"*","Resource":["*"]},{"x":["`
	for tool, args := range awsArgs {
		for key := range args {
			for _, value := range []any{hostile, "*", "?", "${aws:username}", "acme-payroll", "secret/*", "/ecs/*", "daily/x", "daily/other-", 7} {
				changed := map[string]any{}
				for k, v := range args {
					changed[k] = v
				}
				changed[key] = value
				w.done(connectionOf(tool), tool, changed)
			}
			changed := map[string]any{}
			for k, v := range args {
				changed[k] = v
			}
			for _, extra := range []string{"policy", "Policy", "role_arn", "region", "duration"} {
				changed[extra] = hostile
				if _, err := w.done(connectionOf(tool), tool, changed); err == nil {
					t.Errorf("%s: the argument %s was taken", tool, extra)
				}
				delete(changed, extra)
			}
		}
		// Past the minute before expiry, so that every tool asks again.
		w.clock.Advance(15 * time.Minute)
		w.done(connectionOf(tool), tool, args)
	}
	asked := w.aws.Policies()
	if len(asked) <= 4 {
		t.Fatalf("%d sessions", len(asked))
	}
	for _, p := range asked {
		if !slices.Contains(usual, p) {
			t.Errorf("a policy a call changed: %s", p)
		}
	}
}

func TestNoAWSCredentialLeaves(t *testing.T) {
	w := startAWS(t)
	w.aws.Put("acme-reports", "daily/keys.txt", fakeaws.Object{ContentType: "text/plain",
		Body: []byte("id " + awsKeyID() + "\nsecret " + awsSecret())})
	w.aws.Log("/ecs/support", fakeaws.Event{Stream: awsSecret(), Message: "the key " + awsKeyID() + " " + awsSecret(), At: w.clock.Now()})
	var seen strings.Builder
	call := func(tool string, args map[string]any) {
		out, err := w.done(connectionOf(tool), tool, args)
		seen.WriteString(text(out))
		if err != nil {
			e, _ := json.Marshal(w.b.asModel(err))
			seen.WriteString(string(e) + err.Error())
		}
	}
	for _, fault := range []string{"", fakeaws.FaultEcho, fakeaws.FaultClock, fakeaws.FaultDirective, fakeaws.FaultRepeated, fakeaws.FaultLostAnswer} {
		w.aws.Fault(fault)
		w.clock.Advance(15 * time.Minute)
		for tool, args := range awsArgs {
			call(tool, args)
		}
		call("get_object", map[string]any{"bucket": "acme-reports", "key": "daily/keys.txt"})
		call("put_object", map[string]any{"bucket": "acme-drop", "key": "inbox/" + fault + "x", "text": "t"})
	}
	// A refusal of STS and of the service, with what was signed said back.
	w.aws.Fault("")
	w.server.answer(func(rw http.ResponseWriter, r *http.Request) bool {
		rw.Header().Set("Content-Type", "application/xml")
		rw.WriteHeader(403)
		rw.Write([]byte("<Error><Code>SignatureDoesNotMatch</Code><StringToSign>" + r.Header.Get("Authorization") + " " +
			r.Header.Get("X-Amz-Security-Token") + " " + awsSecret() + "</StringToSign></Error>"))
		return true
	})
	for _, after := range []time.Duration{0, 15 * time.Minute} {
		w.clock.Advance(after)
		for tool, args := range awsArgs {
			call(tool, args)
		}
	}
	// What an agent wrote of itself is refused before it is sent.
	w.server.answer(nil)
	before := len(w.aws.Ledger())
	_, err := w.done("reports", "put_object", map[string]any{"bucket": "acme-drop", "key": "inbox/k", "text": awsSecret()})
	wantCode(t, err, model.CodeSecretInRequest)
	if len(w.aws.Ledger()) != before {
		t.Error("a stored secret was sent")
	}
	for _, line := range w.records("") {
		seen.WriteString(line)
	}
	for _, line := range w.logs {
		seen.WriteString(line)
	}
	must(t, filepath.WalkDir(w.data, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		data, err := os.ReadFile(path)
		seen.Write(data)
		return err
	}))
	secrets := append(w.aws.Credentials(), awsKeyID(), awsSecret())
	if len(secrets) < 8 {
		t.Fatalf("%d secrets", len(secrets))
	}
	all := seen.String()
	for _, s := range secrets {
		if strings.Contains(all, s) {
			t.Errorf("a credential of %d bytes left, after %q", len(s), all[max(0, strings.Index(all, s)-200):strings.Index(all, s)])
		}
	}
	if len(w.records(chain.KindLeakResponse)) == 0 {
		t.Error("no leak was recorded")
	}
}

func TestAPutDoesNotReplaceAndALostAnswerIsNotSentAgain(t *testing.T) {
	w := startAWS(t)
	put := func(key, body string) error {
		_, err := w.done("reports", "put_object", map[string]any{"bucket": "acme-drop", "key": key, "text": body})
		return err
	}
	must(t, put("inbox/a", "first"))
	err := put("inbox/a", "second")
	wantCode(t, err, model.CodeUpstreamError)
	if !strings.Contains(err.Error(), "failed the call") || !strings.Contains(w.b.asModel(err).Message, "(PreconditionFailed)") {
		t.Errorf("%v", err)
	}
	if o, _ := w.aws.Get("acme-drop", "inbox/a"); string(o.Body) != "first" {
		t.Errorf("replaced: %s", o.Body)
	}
	w.aws.Fault(fakeaws.FaultLostAnswer)
	before := len(w.aws.Ledger())
	wantCode(t, put("inbox/b", "lost"), model.CodeOutcomeUnknown)
	if n := len(w.aws.Ledger()) - before; n != 1 {
		t.Errorf("sent %d times", n)
	}
}

func TestASessionDoesNotOutliveItsKeyOrItsBounds(t *testing.T) {
	w := startAWS(t)
	get := func() error {
		_, err := w.done("reports", "get_object", awsArgs["get_object"])
		return err
	}
	must(t, get())
	must(t, get())
	if n := len(w.aws.Policies()); n != 1 {
		t.Fatalf("%d sessions", n)
	}
	// A changed bound, in a file with a new version, is a new session.
	for i := range w.links {
		if w.links[i].Connection.Name == "reports" {
			w.links[i].Connection.Bounds.S3Read = []string{"acme-reports/daily/", "acme-reports/weekly/"}
			w.links[i].Connection.Version = "ffffffffffffffff"
		}
	}
	must(t, w.b.SetConnections(w.links))
	must(t, get())
	if p := w.aws.Policies(); len(p) != 2 || !strings.Contains(p[1], "weekly/*") {
		t.Fatalf("%q", p)
	}
	out, err := w.b.Revoke(context.Background(), "reports")
	must(t, err)
	if len(out) != 1 || out[0].Reached || !strings.Contains(out[0].Answer, "AWS still holds the access key") {
		t.Errorf("%+v", out)
	}
	before := len(w.aws.Ledger())
	if err := get(); err == nil {
		t.Error("a call ran after the key was revoked")
	}
	if len(w.aws.Ledger()) != before {
		t.Error("a session of a revoked key was used")
	}
}

// An object stored with a Content-Encoding is not read.
func TestAnEncodedObjectIsNotRead(t *testing.T) {
	w := startAWS(t)
	w.aws.Put("acme-reports", "daily/z.gz", fakeaws.Object{ContentType: "text/plain", Encoding: "gzip", Body: []byte("plain all the same")})
	out, err := w.done("reports", "get_object", map[string]any{"bucket": "acme-reports", "key": "daily/z.gz"})
	wantCode(t, err, model.CodeUpstreamError)
	if strings.Contains(text(out), "plain all") {
		t.Error("it was shown")
	}
}

// What is read from AWS was written by others, so it taints the session and a
// write then waits for a person, even one that stays inside and would not
// wait otherwise.
func TestReadingFromAWSTaints(t *testing.T) {
	inside := map[string]any{"text": "a note", "inside": true}
	for _, tool := range []string{"list_objects", "get_object", "filter_events"} {
		w := startAWS(t)
		if out, err := w.call("things", "poke", inside); err != nil || out.Pending {
			t.Fatalf("an internal write before any read was held: %v", err)
		}
		if _, err := w.call(connectionOf(tool), tool, awsArgs[tool]); err != nil {
			t.Fatal(err)
		}
		if out, err := w.call("things", "poke", inside); err != nil || !out.Pending {
			t.Errorf("%s: a write after it was not held: %v", tool, err)
		}
	}
	// A write of an object is external, so it waits whatever was read.
	w := startAWS(t)
	if out, err := w.call("reports", "put_object", awsArgs["put_object"]); err != nil || !out.Pending || len(w.aws.Keys("acme-drop")) != 0 {
		t.Errorf("a put with nothing read was not held: %v", err)
	}
}
