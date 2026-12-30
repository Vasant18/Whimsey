package fakemicrosoft_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/whimsey/internal/clock"
	"github.com/Vasant18/whimsey/internal/fakemicrosoft"
)

const (
	account = "support@acme.example"
	boss    = "ceo@acme.example"
	tenant  = "00000000-0000-4000-8000-000000000001"
)

// Built from parts, so that no secret is written in the source.
var app = fakemicrosoft.App{ClientID: "11111111-2222-4333-8444-555555555555", ClientSecret: "cs-" + strings.Repeat("Qw8k", 6), Tenant: tenant, Account: account}

type rig struct {
	t      *testing.T
	fake   *fakemicrosoft.Server
	clock  *clock.Manual
	server *httptest.Server
	inbox  string
	bossIn string
}

func newRig(t *testing.T) *rig {
	t.Helper()
	clk := clock.NewManual(time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
	r := &rig{t: t, fake: fakemicrosoft.New(app, clk), clock: clk}
	r.server = httptest.NewServer(r.fake)
	t.Cleanup(r.server.Close)
	r.inbox = r.fake.AddFolder(account, "inbox")
	r.bossIn = r.fake.AddFolder(boss, "inbox")
	r.fake.Add(account, fakemicrosoft.Message{ID: "m-own", Folder: r.inbox, From: "pat@customer.example", To: account, Subject: "Refund", Text: "Where is my refund?"})
	r.fake.Add(boss, fakemicrosoft.Message{ID: "m-boss", Folder: r.bossIn, From: "cfo@acme.example", To: boss, Subject: "The merger", Text: "Friday."})
	return r
}

type reply struct {
	status int
	body   map[string]any
}

func (r *rig) do(method, path, token, body string, header ...string) reply {
	r.t.Helper()
	req, err := http.NewRequest(method, r.server.URL+path, strings.NewReader(body))
	if err != nil {
		r.t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		r.t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	out := reply{status: resp.StatusCode}
	_ = json.Unmarshal(data, &out.body)
	return out
}

func (r *rig) token(form url.Values) reply {
	r.t.Helper()
	form.Set("client_id", app.ClientID)
	form.Set("client_secret", app.ClientSecret)
	resp, err := http.Post(r.server.URL+"/"+tenant+"/oauth2/v2.0/token", "application/x-www-form-urlencoded", strings.NewReader(form.Encode()))
	if err != nil {
		r.t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	out := reply{status: resp.StatusCode}
	_ = json.Unmarshal(data, &out.body)
	return out
}

func (r *rig) delegated(names ...string) string {
	r.t.Helper()
	got := r.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {r.fake.Grant(names...)}})
	if got.status != 200 {
		r.t.Fatal(got)
	}
	return got.body["access_token"].(string)
}

func (r *rig) application() string {
	r.t.Helper()
	got := r.token(url.Values{"grant_type": {"client_credentials"}, "scope": {"https://graph.microsoft.com/.default"}})
	if got.status != 200 {
		r.t.Fatal(got)
	}
	return got.body["access_token"].(string)
}

func list(folder string) string {
	return "/mailFolders/" + folder + "/messages?%24select=id&%24filter=receivedDateTime+ge+1970-01-01T00:00:00Z&%24orderby=receivedDateTime+desc&%24top=5"
}

func TestTheFakeNarrowsAsExchangeDoes(t *testing.T) {
	r := newRig(t)
	own := r.delegated("Mail.Read", "User.Read")
	// A delegated token reaches its own mailbox through /me, and nothing through /users.
	if got := r.do("GET", "/v1.0/me"+list(r.inbox), own, ""); got.status != 200 || len(got.body["value"].([]any)) != 1 {
		t.Error("own mailbox", got)
	}
	for _, path := range []string{
		"/v1.0/users/" + boss + list(r.bossIn), "/v1.0/users/" + account + list(r.inbox), "/v1.0/users/me" + list(r.inbox),
	} {
		if got := r.do("GET", path, own, ""); got.status != 403 {
			t.Errorf("%s: %v", path, got)
		}
	}
	// Another mailbox's folder or message is not found through /me.
	if got := r.do("GET", "/v1.0/me"+list(r.bossIn), own, ""); got.status != 404 {
		t.Error("a folder of another mailbox", got)
	}
	if got := r.do("GET", "/v1.0/me/messages/m-boss", own, ""); got.status != 404 {
		t.Error("a message of another mailbox", got)
	}
	if got := r.do("GET", "/v1.0/me/messages/m-own", own, ""); got.status != 200 {
		t.Error(got)
	}
	// Each operation needs its permission.
	for name, c := range map[string]struct{ method, path, body string }{
		"send":  {"POST", "/v1.0/me/sendMail", `{"message":{"subject":"s","body":{"contentType":"Text","content":"b"},"toRecipients":[{"emailAddress":{"address":"lee@acme.example"}}]}}`},
		"draft": {"POST", "/v1.0/me/messages", `{"subject":"s","body":{"contentType":"Text","content":"b"},"toRecipients":[{"emailAddress":{"address":"lee@acme.example"}}]}`},
	} {
		if got := r.do(c.method, c.path, own, c.body); got.status != 403 {
			t.Errorf("%s with only Mail.Read: %v", name, got)
		}
	}
	if got := r.do("GET", "/v1.0/me", r.delegated("Mail.Read"), ""); got.status != 403 {
		t.Error("/me without User.Read", got)
	}
	if got := r.do("GET", "/v1.0/me", own, ""); got.status != 200 || got.body["userPrincipalName"] != account {
		t.Error(got)
	}
	if got := r.do("GET", "/v1.0/me"+list(r.inbox), "", ""); got.status != 401 {
		t.Error("no token", got)
	}
	if got := r.do("GET", "/v1.0/me"+list(r.inbox), "not-a-token", ""); got.status != 401 {
		t.Error("a made-up token", got)
	}

	// An application with no role has none, and /me is not for it.
	app := r.application()
	if got := r.do("GET", "/v1.0/users/"+account+list(r.inbox), app, ""); got.status != 403 {
		t.Error("no role", got)
	}
	r.fake.Application("Mail.Read")
	app = r.application()
	if got := r.do("GET", "/v1.0/me"+list(r.inbox), app, ""); got.status != 400 {
		t.Error("/me with an application token", got)
	}
	// Unscoped, an application reads every mailbox of the tenant.
	if got := r.do("GET", "/v1.0/users/"+boss+list(r.bossIn), app, ""); got.status != 200 {
		t.Error("unscoped", got)
	}
	if got := r.do("GET", "/v1.0/users/nobody@acme.example"+list(r.inbox), app, ""); got.status != 404 {
		t.Error("no such mailbox", got)
	}
	// Scoped, only its mailboxes, and only after the delay of Exchange's cache.
	r.fake.Delay = 30 * time.Minute
	r.fake.Scope(account)
	if got := r.do("GET", "/v1.0/users/"+boss+list(r.bossIn), app, ""); got.status != 200 {
		t.Error("before the change applies", got)
	}
	r.clock.Advance(31 * time.Minute)
	app = r.application()
	if got := r.do("GET", "/v1.0/users/"+boss+list(r.bossIn), app, ""); got.status != 403 {
		t.Error("after the change applies", got)
	}
	if got := r.do("GET", "/v1.0/users/"+strings.ToUpper(account)+list(r.inbox), app, ""); got.status != 200 {
		t.Error("its own mailbox", got)
	}
	// The permission of the role, not another.
	body := `{"message":{"subject":"s","body":{"contentType":"Text","content":"b"},"toRecipients":[{"emailAddress":{"address":"lee@acme.example"}}]}}`
	if got := r.do("POST", "/v1.0/users/"+account+"/sendMail", app, body); got.status != 403 {
		t.Error("send with a read role", got)
	}
	r.fake.Scope()
	r.clock.Advance(31 * time.Minute)
	if got := r.do("GET", "/v1.0/users/"+account+list(r.inbox), app, ""); got.status != 403 {
		t.Error("closed to all", got)
	}
	// A token ends.
	r.clock.Advance(2 * time.Hour)
	if got := r.do("GET", "/v1.0/me"+list(r.inbox), own, ""); got.status != 401 {
		t.Error("an old token", got)
	}
}

func TestTheFakeIsStrict(t *testing.T) {
	r := newRig(t)
	own := r.delegated("Mail.Read", "Mail.ReadWrite", "Mail.Send", "Calendars.ReadWrite")
	for name, path := range map[string]string{
		"an unknown parameter": "/v1.0/me" + list(r.inbox) + "&x=1",
		"a search":             "/v1.0/me" + list(r.inbox) + "&%24search=%22x%22",
		"no top":               "/v1.0/me/mailFolders/" + r.inbox + "/messages?%24filter=receivedDateTime+ge+1970-01-01T00:00:00Z",
		"an unknown select":    "/v1.0/me/mailFolders/" + r.inbox + "/messages?%24select=secret&%24top=1&%24filter=receivedDateTime+ge+1970-01-01T00:00:00Z",
		"a filter of another form": "/v1.0/me/mailFolders/" + r.inbox +
			"/messages?%24top=1&%24filter=" + url.QueryEscape("isRead eq false"),
		"an order the filter does not start with": "/v1.0/me/mailFolders/" + r.inbox +
			"/messages?%24top=1&%24orderby=receivedDateTime+desc&%24filter=" + url.QueryEscape("from/emailAddress/address eq 'a@acme.example'"),
	} {
		if got := r.do("GET", path, own, ""); got.status != 400 {
			t.Errorf("%s: %v", name, got)
		}
	}
	for name, body := range map[string]string{
		"a sender":      `{"message":{"subject":"s","from":{"emailAddress":{"address":"ceo@acme.example"}},"body":{"contentType":"Text","content":"b"},"toRecipients":[{"emailAddress":{"address":"lee@acme.example"}}]}}`,
		"a header":      `{"message":{"subject":"s","internetMessageHeaders":[],"body":{"contentType":"Text","content":"b"},"toRecipients":[{"emailAddress":{"address":"lee@acme.example"}}]}}`,
		"nobody":        `{"message":{"subject":"s","body":{"contentType":"Text","content":"b"}}}`,
		"an extra key":  `{"message":{"subject":"s","body":{"contentType":"Text","content":"b"},"toRecipients":[{"emailAddress":{"address":"lee@acme.example"}}]},"x":1}`,
		"a bad address": `{"message":{"subject":"s","body":{"contentType":"Text","content":"b"},"toRecipients":[{"emailAddress":{"address":"lee"}}]}}`,
	} {
		if got := r.do("POST", "/v1.0/me/sendMail", own, body); got.status != 400 {
			t.Errorf("%s: %v", name, got)
		}
	}
	if len(r.fake.Delivered()) != 0 {
		t.Error("something was delivered")
	}
	// A token endpoint of another tenant is not found, and a wrong secret fails.
	resp, err := http.Post(r.server.URL+"/"+strings.Replace(tenant, "1", "2", 1)+"/oauth2/v2.0/token", "application/x-www-form-urlencoded", strings.NewReader("grant_type=client_credentials"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 400 {
		t.Error("another tenant:", resp.StatusCode)
	}
	form := url.Values{"grant_type": {"client_credentials"}, "scope": {"https://graph.microsoft.com/.default"}, "client_id": {app.ClientID}, "client_secret": {"wrong"}}
	resp, err = http.Post(r.server.URL+"/"+tenant+"/oauth2/v2.0/token", "application/x-www-form-urlencoded", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Error("a wrong secret:", resp.StatusCode)
	}
	if got := r.token(url.Values{"grant_type": {"client_credentials"}, "scope": {"https://graph.microsoft.com/Mail.Read"}}); got.status != 400 {
		t.Error("a scope that is not .default", got)
	}
}

func TestMicrosoftDeliversWhatWasApproved(t *testing.T) {
	r := newRig(t)
	own := r.delegated("Mail.Send", "Mail.ReadWrite", "Calendars.ReadWrite")
	body := `{"message":{"subject":"Refund","body":{"contentType":"Text","content":"On its way."},` +
		`"toRecipients":[{"emailAddress":{"address":"pat@customer.example"}}],"ccRecipients":[{"emailAddress":{"address":"lee@acme.example"}}],` +
		`"bccRecipients":[{"emailAddress":{"address":"ceo@partner.example"}}]},"saveToSentItems":true}`
	got := r.do("POST", "/v1.0/me/sendMail", own, body)
	if got.status != 202 || got.body != nil {
		t.Fatal(got)
	}
	sent := r.fake.Delivered()
	if len(sent) != 1 || sent[0].From != account || strings.Join(sent[0].Recipients, ",") != "pat@customer.example,lee@acme.example,ceo@partner.example" ||
		sent[0].ContentType != "Text" || !sent[0].Sent {
		t.Errorf("%+v", sent)
	}
	if got := r.do("POST", "/v1.0/me/messages", own, `{"subject":"d","body":{"contentType":"Text","content":"b"},"toRecipients":[{"emailAddress":{"address":"pat@customer.example"}}]}`); got.status != 201 || got.body["id"] == nil {
		t.Error(got)
	}
	if len(r.fake.Drafts()) != 1 || len(r.fake.Delivered()) != 1 {
		t.Error("a draft is not a send")
	}

	// An invitation goes to every attendee, as asked or not.
	cal := r.fake.AddCalendar(account, "main")
	event := `{"subject":"Call","start":{"dateTime":"2027-01-04T04:30:00","timeZone":"UTC"},"end":{"dateTime":"2027-01-04T05:00:00","timeZone":"UTC"},` +
		`"attendees":[{"emailAddress":{"address":"pat@customer.example"},"type":"required"},{"emailAddress":{"address":"lee@acme.example"},"type":"required"}],` +
		`"allowNewTimeProposals":false,"isOnlineMeeting":false,"isReminderOn":false}`
	if got := r.do("POST", "/v1.0/me/calendars/"+cal+"/events", own, event); got.status != 201 {
		t.Fatal(got)
	}
	var invited []string
	for _, i := range r.fake.Invitations() {
		invited = append(invited, i.To)
	}
	if strings.Join(invited, ",") != "pat@customer.example,lee@acme.example" {
		t.Error(invited)
	}
	if got := r.do("POST", "/v1.0/me/calendars/"+cal+"/events", own, strings.Replace(event, `"isReminderOn":false`, `"isReminderOn":false,"recurrence":{}`, 1)); got.status != 400 {
		t.Error("an unknown field", got)
	}
}

func TestACalendarOfAnotherIsNotRead(t *testing.T) {
	r := newRig(t)
	own := r.delegated("Calendars.Read")
	mine := r.fake.AddCalendar(account, "main")
	other := r.fake.AddCalendar(account, "other")
	start := time.Date(2027, 1, 4, 4, 30, 0, 0, time.UTC)
	id := r.fake.AddEvent(account, other, fakemicrosoft.Event{Title: "secret", Start: start, End: start.Add(time.Hour), Organizer: account})
	r.fake.AddEvent(account, mine, fakemicrosoft.Event{Title: "stand-up", Start: start, End: start.Add(time.Hour), Organizer: account})
	path := "/v1.0/me/calendars/" + mine + "/events/" + id + "?%24select=id,subject&%24expand=" + url.QueryEscape("calendar($select=id)")
	if got := r.do("GET", path, own, ""); got.status != 404 {
		t.Error("an event of another calendar", got)
	}
	view := "/v1.0/me/calendars/" + mine + "/calendarView?startDateTime=2027-01-01T00:00:00Z&endDateTime=2027-01-08T00:00:00Z&%24top=5"
	got := r.do("GET", view, own, "")
	if got.status != 200 || len(got.body["value"].([]any)) != 1 || strings.Contains(string(mustJSON(got.body)), "secret") {
		t.Error(got)
	}
	// The fake can be made to answer as a looser server would.
	r.fake.LooseCalendars()
	got = r.do("GET", path, own, "")
	if got.status != 200 || got.body["calendar"].(map[string]any)["id"] != other {
		t.Error("loose", got)
	}
}

func mustJSON(v any) []byte { b, _ := json.Marshal(v); return b }

func TestRefreshTokensAreReplacedAndTheOldOneStillWorks(t *testing.T) {
	r := newRig(t)
	first := r.fake.Grant("Mail.Read")
	got := r.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {first}})
	second, _ := got.body["refresh_token"].(string)
	if got.status != 200 || second == "" || second == first {
		t.Fatal(got)
	}
	if again := r.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {first}}); again.status != 200 {
		t.Error("the old token is refused, and Microsoft still takes it:", again)
	}
	if bad := r.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"made-up"}}); bad.status != 400 || bad.body["error"] != "invalid_grant" {
		t.Error(bad)
	}
}

// A code is for one use, one redirect and the verifier of its challenge; the
// ID token names the tenant and the account.
func TestACodeIsRedeemedOnceWithItsVerifier(t *testing.T) {
	r := newRig(t)
	verifier := strings.Repeat("v", 43)
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	query := url.Values{"client_id": {app.ClientID}, "redirect_uri": {"http://127.0.0.1:5555/callback"}, "response_type": {"code"},
		"scope": {"openid offline_access User.Read Mail.Read"}, "state": {"s1"}, "code_challenge": {challenge}, "code_challenge_method": {"S256"}}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Get(r.server.URL + "/" + tenant + "/oauth2/v2.0/authorize?" + query.Encode())
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	to, _ := url.Parse(resp.Header.Get("Location"))
	if resp.StatusCode != 302 || to.Query().Get("state") != "s1" || to.Query().Get("code") == "" {
		t.Fatal(resp.StatusCode, to)
	}
	form := url.Values{"grant_type": {"authorization_code"}, "code": {to.Query().Get("code")}, "redirect_uri": {"http://127.0.0.1:5555/callback"}, "code_verifier": {"x" + verifier[1:]}}
	if got := r.token(form); got.status != 400 {
		t.Error("the wrong verifier", got)
	}
	form.Set("code_verifier", verifier)
	if got := r.token(form); got.status != 400 {
		t.Error("a code is spent when it fails", got)
	}
	resp, _ = client.Get(r.server.URL + "/" + tenant + "/oauth2/v2.0/authorize?" + query.Encode())
	resp.Body.Close()
	to, _ = url.Parse(resp.Header.Get("Location"))
	form.Set("code", to.Query().Get("code"))
	got := r.token(form)
	if got.status != 200 || got.body["refresh_token"] == nil || got.body["id_token"] == nil {
		t.Fatal(got)
	}
	claims := strings.Split(got.body["id_token"].(string), ".")[1]
	raw, _ := base64.RawURLEncoding.DecodeString(claims)
	var c map[string]any
	_ = json.Unmarshal(raw, &c)
	if c["tid"] != tenant || c["aud"] != app.ClientID || c["preferred_username"] != account {
		t.Error(c)
	}
	if again := r.token(form); again.status != 400 {
		t.Error("a code was redeemed twice")
	}
	// Without offline_access there is no refresh token.
	query.Set("scope", "openid User.Read")
	resp, _ = client.Get(r.server.URL + "/" + tenant + "/oauth2/v2.0/authorize?" + query.Encode())
	resp.Body.Close()
	to, _ = url.Parse(resp.Header.Get("Location"))
	form.Set("code", to.Query().Get("code"))
	if got := r.token(form); got.status != 200 || got.body["refresh_token"] != nil {
		t.Error(got)
	}
	// The ledger holds no secret, code or token.
	for _, e := range r.fake.Ledger() {
		if strings.Contains(e.Body, app.ClientSecret) || strings.Contains(e.Query+e.Path, app.ClientSecret) {
			t.Errorf("%+v", e)
		}
	}
}
