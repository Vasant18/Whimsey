//go:build unix

package fakegoogle_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/whimsey/internal/clock"
	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/connector/gcalendar"
	"github.com/Vasant18/whimsey/internal/connector/gmail"
	"github.com/Vasant18/whimsey/internal/egress"
	"github.com/Vasant18/whimsey/internal/fakegoogle"
	"github.com/Vasant18/whimsey/internal/mint"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/respond"
	"github.com/Vasant18/whimsey/internal/signin"
	"github.com/Vasant18/whimsey/internal/statefs"
	"github.com/Vasant18/whimsey/internal/strictjson"
	"github.com/Vasant18/whimsey/internal/vault"
)

const (
	account = "support@acme.example"
	support = "Label_100"
	handled = "Label_200"
)

// Built from parts, so that no secret is written in the source.
var app = fakegoogle.App{ClientID: "1-abc.apps.example", ClientSecret: "cs-" + strings.Repeat("Qw8k", 6), Account: account}

var every = []string{"gmail.readonly", "gmail.compose", "gmail.send", "gmail.modify", "calendar.events"}

type journal struct{}

func (journal) RefreshStart(string, int64) error       { return nil }
func (journal) RefreshDone(string, int64, int64) error { return nil }

type world struct {
	t     *testing.T
	fake  *fakegoogle.Server
	clock *clock.Manual
	url   string
	ca    []byte
	vault *vault.Vault
	mint  *mint.Minter
	conns map[string]connector.Connection
	tools map[string]map[string]connector.Tool
}

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// bare is a world with no credential yet.
func bare(t *testing.T) *world {
	t.Helper()
	clk := clock.NewManual(time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
	w := &world{t: t, fake: fakegoogle.New(app, clk), clock: clk,
		conns: map[string]connector.Connection{}, tools: map[string]map[string]connector.Tool{}}

	s := httptest.NewUnstartedServer(w.fake)
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.StartTLS()
	t.Cleanup(s.Close)
	w.url, w.ca = s.URL, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw})

	base := t.TempDir()
	data := filepath.Join(base, "data")
	d, err := statefs.Create(data)
	must(t, err)
	lock, err := d.Lock()
	must(t, err)
	d.Close()
	t.Cleanup(func() { lock.Close() })
	opts := vault.KeyOptions{Source: vault.SourceKeyFile, KeyFile: filepath.Join(base, "key")}
	_, err = vault.Init(data, lock, clk, opts, func(vault.Shares) error { return nil })
	must(t, err)
	w.vault, err = vault.Open(data, lock, clk)
	must(t, err)
	t.Cleanup(func() { w.vault.Close() })
	must(t, w.vault.UnsealKeyFile(opts.KeyFile))
	w.mint = mint.New(w.vault, egress.New(egress.Options{Timeout: 30 * time.Second, MaxResponse: 1 << 20}), clk, journal{})

	registry, err := connector.NewRegistry(gmail.New(), gcalendar.New())
	must(t, err)
	bounds := connector.Bounds{
		InternalDomains: []string{"acme.example"}, SendToDomains: []string{"acme.example", "customer.example"}, MaxRecipients: new(4),
	}
	mail, calendar := bounds, bounds
	mail.Labels, mail.SearchFromLabels = []string{support, handled, "INBOX"}, []string{support}
	calendar.Calendars = []string{"primary"}
	for name, b := range map[string]connector.Bounds{"gmail": mail, "gcalendar": calendar} {
		w.conns[name] = connector.Connection{
			Name: name, Version: "0123456789abcdef", Connector: name, Credential: "google", Mode: connector.ModeUser,
			User: account, Agents: []string{"support-agent"}, Agent: "support-agent", BaseURL: w.url, Bounds: b,
		}
		w.tools[name], err = registry.Tools(w.conns[name])
		must(t, err)
	}

	w.fake.Add(fakegoogle.Message{ID: "18c1", Labels: []string{support, "INBOX"}, From: "pat@customer.example", To: account,
		Subject: "Refund for order 7", Text: "Where is my refund?"})
	w.fake.Add(fakegoogle.Message{ID: "18c2", Labels: []string{"INBOX"}, From: "cfo@acme.example", To: account,
		Subject: "The merger", Text: "Friday, tell nobody."})
	w.fake.AddCalendar(account, fakegoogle.Event{ID: "ev1", Summary: "Stand-up", Start: "2026-06-02T09:00:00Z", End: "2026-06-02T09:15:00Z",
		Attendees: []string{"lee@acme.example"}})
	return w
}

// newWorld is a world whose credential has the scopes named.
func newWorld(t *testing.T, scopes ...string) *world {
	t.Helper()
	w := bare(t)
	document, err := json.Marshal(map[string]any{
		"client_id": app.ClientID, "client_secret": app.ClientSecret, "refresh_token": w.fake.Grant(scopes...),
		"token_url": w.url + "/token", "revoke_url": w.url + "/revoke", "scopes": scopes,
	})
	must(t, err)
	_, err = w.vault.Add("google", vault.KindOAuthRefresh, []string{w.url}, []string{"127.0.0.0/8"}, document)
	must(t, err)
	return w
}

// call runs one tool the whole way: render, check, build, send and filter.
func (w *world) call(on, name, args string) (model.Effect, respond.Result, error) {
	w.t.Helper()
	tool := w.tools[on][name]
	conn := w.conns[on]
	value, err := tool.Info().Args.Parse([]byte(args), 1<<20)
	if err != nil {
		return model.Effect{}, respond.Result{}, err
	}
	e, err := tool.Render(value, conn)
	if err != nil {
		return e, respond.Result{}, err
	}
	tree, err := model.CallTree(model.Context{Connection: conn.Name, ConnectionVersion: conn.Version, Floor: model.FloorNone}, e)
	must(w.t, err)
	// What runs is read back from the bytes that would be approved.
	_, stored, err := model.ParseCallTree(tree)
	must(w.t, err)
	if err := tool.Check(stored, conn); err != nil {
		return e, respond.Result{}, err
	}
	request, err := tool.Build(stored)
	must(w.t, err)
	// The broker searches what leaves for held secrets; it must be able to.
	_, err = w.vault.Known().Find(string(request.Body))
	must(w.t, err)
	reply, err := w.mint.Send(context.Background(), mint.Call{Connection: conn, CA: w.ca, Request: request, Rights: tool.Info().Rights})
	if err != nil {
		return e, respond.Result{}, err
	}
	r, err := respond.Process(tool, respond.Answer{Response: reply.Response, RetryAfterS: reply.RetryAfterS, Echoed: reply.Echoed},
		w.vault.Known())
	return e, r, err
}

func (w *world) ok(on, name, args string) respond.Result {
	w.t.Helper()
	_, r, err := w.call(on, name, args)
	must(w.t, err)
	return r
}

func text(t *testing.T, r respond.Result) string {
	t.Helper()
	b, err := strictjson.CanonicalAnswer(r.Data)
	must(t, err)
	return string(b)
}

func code(err error) model.Code {
	var e *model.Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

func arguments(t *testing.T, v map[string]any) string {
	t.Helper()
	b, err := json.Marshal(v)
	must(t, err)
	return string(b)
}

func (w *world) stored() string {
	var got string
	must(w.t, w.vault.Use("google", func(c vault.Credential) error {
		got = string(c.RefreshToken.Reveal())
		return nil
	}))
	return got
}

// browser opens an address as a person who consents would: it follows Google's
// redirect back to this machine.
func (w *world) browser(address string) (int, error) {
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(w.ca)
	client := &http.Client{Timeout: 10 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}, DisableKeepAlives: true}}
	response, err := client.Get(address)
	if err != nil {
		return 0, err
	}
	defer response.Body.Close()
	return response.StatusCode, nil
}

// signIn runs the command line's flow up to the exchange, against the fake.
func (w *world) signIn(names ...string) mint.SignIn {
	w.t.Helper()
	read, err := signin.ReadApp([]byte(arguments(w.t, map[string]any{"installed": map[string]any{
		"client_id": app.ClientID, "client_secret": app.ClientSecret,
		"auth_uri": w.url + "/o/oauth2/v2/auth", "token_uri": w.url + "/token",
	}})))
	must(w.t, err)
	scopes, err := signin.Scopes(names)
	must(w.t, err)
	flow, err := signin.Start(read, scopes, account, 0, true)
	must(w.t, err)
	defer flow.Close()
	opened := make(chan error, 1)
	go func() {
		status, err := w.browser(flow.URL())
		if err == nil && status != 200 {
			err = errors.New("the browser was not answered")
		}
		opened <- err
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	got, err := flow.Wait(ctx)
	must(w.t, err)
	must(w.t, <-opened)
	return mint.SignIn{
		ClientID: read.ClientID, ClientSecret: read.ClientSecret, TokenURL: read.TokenURL, RevokeURL: read.RevokeURL,
		Code: got, Verifier: flow.Verifier(), RedirectURI: flow.RedirectURI(), Scopes: scopes, Account: account, CA: w.ca,
	}
}

func (w *world) to() *mint.Destinations {
	return &mint.Destinations{Origins: []string{w.url}, AllowPrivate: []string{"127.0.0.0/8"}}
}

func TestSignInThenCall(t *testing.T) {
	w := bare(t)
	in := w.signIn("gmail.readonly", "calendar.events")
	document, err := w.mint.SignIn(context.Background(), "google", in, w.to())
	must(t, err)
	_, err = w.vault.Add("google", vault.KindOAuthRefresh, w.to().Origins, w.to().AllowPrivate, document)
	must(t, err)
	if got := text(t, w.ok("gmail", "get_message", `{"id":"18c1"}`)); !strings.Contains(got, "Where is my refund?") {
		t.Error(got)
	}
	// Only what was allowed at the sign-in.
	_, _, err = w.call("gmail", "send_message", `{"to":["lee@acme.example"],"subject":"s","body":"b"}`)
	if code(err) != model.CodeUpstreamForbidden {
		t.Error(err)
	}
	// The code was spent.
	if _, err := w.mint.SignIn(context.Background(), "google", in, nil); code(err) != model.CodeUpstreamForbidden {
		t.Error("a code was exchanged twice:", err)
	}
}

func TestACodeNeedsItsVerifier(t *testing.T) {
	w := bare(t)
	in := w.signIn("gmail.readonly")
	in.Verifier = []byte(strings.Repeat("x", 43))
	if _, err := w.mint.SignIn(context.Background(), "google", in, w.to()); code(err) != model.CodeUpstreamForbidden {
		t.Error(err)
	}
}

func TestSignInHoldsTheConsentToWhatWasAsked(t *testing.T) {
	const prefix = "https://www.googleapis.com/auth/"
	for name, granted := range map[string][]string{
		"a box left empty": {"openid", prefix + "userinfo.email", prefix + "gmail.readonly"},
		"more than asked":  {"openid", prefix + "userinfo.email", prefix + "gmail.readonly", prefix + "gmail.send", "https://mail.google.com/"},
	} {
		w := bare(t)
		w.fake.Consent(granted...)
		if _, err := w.mint.SignIn(context.Background(), "google", w.signIn("gmail.readonly", "gmail.send"), w.to()); err == nil {
			t.Errorf("%s: kept", name)
		}
	}
	w := bare(t)
	in := w.signIn("gmail.readonly")
	in.Account = "someone@acme.example"
	if _, err := w.mint.SignIn(context.Background(), "google", in, w.to()); err == nil {
		t.Error("another account was connected")
	}
}

// A provider that rotates refresh tokens ends each one as it gives the next:
// only the stored one works, so it must be on disk before it is needed.
func TestRotatedRefreshTokensAreKept(t *testing.T) {
	w := newWorld(t, every...)
	w.fake.Rotate()
	seen := []string{w.stored()}
	for range 4 {
		w.ok("gmail", "get_message", `{"id":"18c1"}`)
		w.ok("gcalendar", "get_event", `{"calendar":"primary","id":"ev1"}`)
		next := w.stored()
		if slices.Contains(seen, next) {
			t.Fatal("the stored token did not change")
		}
		seen = append(seen, next)
		w.clock.Advance(2 * time.Hour)
	}
	var exchanges int
	for _, e := range w.fake.Ledger() {
		if e.Path == "/token" {
			exchanges++
			if e.Status != 200 {
				t.Error("an exchange failed:", e.Status)
			}
		}
	}
	if exchanges != 4 {
		t.Error(exchanges, "exchanges for four hours of calls")
	}
}

func TestARevokedTokenNeedsReconnect(t *testing.T) {
	w := newWorld(t, every...)
	w.ok("gmail", "get_message", `{"id":"18c1"}`)
	if asked, err := w.mint.Revoke(context.Background(), "google", w.ca); !asked || err != nil {
		t.Fatal(asked, err)
	}
	w.clock.Advance(2 * time.Hour)
	if _, _, err := w.call("gmail", "get_message", `{"id":"18c1"}`); code(err) != model.CodeNeedsReconnect {
		t.Fatal(err)
	}
}

func TestGmailDeliversWhatWasApproved(t *testing.T) {
	w := newWorld(t, every...)
	for _, args := range []map[string]any{
		{"to": []any{"pat@customer.example"}, "cc": []any{"lee@acme.example"}, "bcc": []any{"kim@acme.example", "Jo+x@ACME.example"},
			"subject": "Your refund", "body": "On its way.\n\n.\nBcc: e@evil.example\n"},
		{"bcc": []any{"pat@customer.example"}, "subject": "Grüße – " + strings.Repeat("ü", 80), "body": "é\n\t€ <b> =?utf-8?q?x?="},
		{"to": []any{"pat@customer.example"}, "subject": strings.Repeat("long ascii ", 15) + "end", "body": strings.Repeat("€", 16000)},
	} {
		e, _, err := w.call("gmail", "send_message", arguments(t, args))
		must(t, err)
		delivered := w.fake.Delivered()
		d := delivered[len(delivered)-1]
		var approved []string
		for _, list := range []string{"to", "cc", "bcc"} {
			for _, a := range e.Fields[list].([]any) {
				approved = append(approved, a.(string))
			}
		}
		if !slices.Equal(d.Recipients, approved) {
			t.Errorf("delivered to %q, approved %q", d.Recipients, approved)
		}
		if d.From != account || d.Subject != e.Fields["subject"] ||
			d.Text != strings.ReplaceAll(e.Fields["body"].(string), "\n", "\r\n") {
			t.Errorf("delivered %q from %q, approved %q", d.Subject, d.From, e.Fields["subject"])
		}
		for _, h := range d.Headers {
			if !slices.Contains([]string{"Bcc", "Cc", "Content-Transfer-Encoding", "Content-Type", "From", "Mime-Version", "Subject", "To"}, h) {
				t.Error("a header", h)
			}
		}
	}
	r := w.ok("gmail", "create_draft", `{"to":["pat@customer.example"],"subject":"s","body":"b"}`)
	if drafts := w.fake.Drafts(); len(drafts) != 1 || !strings.Contains(text(t, r), drafts[0].ID) || len(w.fake.Delivered()) != 3 {
		t.Error("a draft:", text(t, r))
	}
}

func TestARefusedRecipientSendsNothing(t *testing.T) {
	w := newWorld(t, every...)
	before := len(w.fake.Ledger())
	for _, bad := range []string{
		"e@evil.example", "a@acme.example, e@evil.example", "a@acme.example\r\nBcc: e@evil.example", "Pat <e@evil.example>",
		`"a@acme.example"@evil.example`, "e%evil.example@acme.example", "a@аcme.example",
	} {
		for _, list := range []string{"to", "cc", "bcc"} {
			args := map[string]any{"to": []any{"lee@acme.example"}, "subject": "s", "body": "b"}
			args[list] = []any{bad}
			if _, _, err := w.call("gmail", "send_message", arguments(t, args)); code(err) != model.CodeBoundViolation {
				t.Errorf("%s %q: %v", list, bad, err)
			}
		}
		event := map[string]any{"calendar": "primary", "title": "t", "start": "2026-06-03", "end": "2026-06-04", "attendees": []any{bad}}
		if _, _, err := w.call("gcalendar", "create_event", arguments(t, event)); code(err) != model.CodeBoundViolation {
			t.Errorf("attendee %q: %v", bad, err)
		}
	}
	if n := len(w.fake.Ledger()); n != before {
		t.Error(n-before, "requests reached Google")
	}
}

func TestAnAgentReadsOnlyAllowedMessages(t *testing.T) {
	w := newWorld(t, every...)
	if got := text(t, w.ok("gmail", "search_messages", `{"label":"Label_100","words":["refund"]}`)); got != `{"messages":[{"id":"18c1"}]}` {
		t.Error(got)
	}
	_, r, err := w.call("gmail", "get_message", `{"id":"18c2"}`)
	if code(err) != model.CodeUpstreamNotFound || r.Data != nil || strings.Contains(err.Error(), "merger") {
		t.Fatal(err)
	}
	_, _, missing := w.call("gmail", "get_message", `{"id":"18ff"}`)
	if missing == nil || missing.Error() != err.Error() {
		t.Errorf("%q and %q tell a hidden message from a missing one", err, missing)
	}
	// It cannot be given the label that would let it be read.
	for _, add := range []string{`["Label_100"]`, `["Label_200","Label_100"]`} {
		if _, _, err := w.call("gmail", "modify_labels", `{"id":"18c2","add":`+add+`}`); code(err) != model.CodeBoundViolation {
			t.Error(err)
		}
	}
	got := text(t, w.ok("gmail", "modify_labels", `{"id":"18c2","add":["Label_200"],"remove":["INBOX"]}`))
	if got != `{"labels":["Label_200"]}` || !reflect.DeepEqual(w.fake.Labels("18c2"), []string{"Label_200"}) {
		t.Error(got, w.fake.Labels("18c2"))
	}
	if _, _, err := w.call("gmail", "get_message", `{"id":"18c2"}`); code(err) != model.CodeUpstreamNotFound {
		t.Error("readable after a label change:", err)
	}
}

func TestInvitationsReachOnlyWhoWasApproved(t *testing.T) {
	w := newWorld(t, every...)
	for _, notify := range []bool{true, false} {
		args := map[string]any{"calendar": "primary", "title": "Refund call", "start": "2026-06-03T10:00:00+05:30",
			"end": "2026-06-03T10:30:00+05:30", "attendees": []any{"pat@customer.example"}, "notify": notify}
		e, _, err := w.call("gcalendar", "create_event", arguments(t, args))
		must(t, err)
		made := w.fake.Invitations()
		last := made[len(made)-1]
		mailed := []string(nil)
		if notify {
			mailed = []string{"pat@customer.example"}
		}
		if !e.External || !slices.Equal(last.Event.Attendees, []string{"pat@customer.example"}) || !slices.Equal(last.Mailed, mailed) ||
			last.GuestsCanInviteOthers || last.GuestsCanModify || last.AnyoneCanAddSelf || last.SendUpdates == "" {
			t.Errorf("notify %v: %+v", notify, last)
		}
	}
	got := text(t, w.ok("gcalendar", "list_events", `{"calendar":"primary","from":"2026-06-02T00:00:00Z","to":"2026-06-03T00:00:00Z"}`))
	if !strings.Contains(got, "Stand-up") || strings.Contains(got, "Refund call") {
		t.Error(got)
	}
}

// No refresh token, client secret or access token is in the fake's ledger, so
// a test that reads it shows none.
func TestTheLedgerKeepsNoToken(t *testing.T) {
	w := newWorld(t, every...)
	w.ok("gmail", "get_message", `{"id":"18c1"}`)
	all, err := json.Marshal(w.fake.Ledger())
	must(t, err)
	for _, secret := range []string{w.stored(), url.QueryEscape(app.ClientSecret), "ya29."} {
		if strings.Contains(string(all), secret) {
			t.Error("a secret is in the ledger")
		}
	}
}
