package fakeatlassian

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/whimsey/internal/clock"
)

// Built from parts, so that no secret is written in the source.
var (
	clientSecret = "cs" + strings.Repeat("Hk3", 8)
	apiKeyValue  = "ak" + strings.Repeat("Mq7", 8)
)

const (
	cloud  = "11111111-aaaa-bbbb-cccc-222222222222"
	other  = "33333333-aaaa-bbbb-cccc-444444444444"
	engID  = "1001"
	hrID   = "1002"
	person = "dana@example.test"
)

type rig struct {
	t    *testing.T
	fake *Server
	web  *httptest.Server
	clk  *clock.Manual
}

func newRig(t *testing.T) *rig {
	t.Helper()
	clk := clock.NewManual(time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
	f := New(App{ClientID: "client-1", ClientSecret: clientSecret, Callback: "http://127.0.0.1:1/callback"}, clk)
	f.AddSite(cloud)
	f.AddSite(other)
	f.AddProject(cloud, Project{Key: "ENG", Name: "Engineering"})
	f.AddProject(cloud, Project{Key: "HR", Name: "People"})
	f.AddProject(cloud, Project{Key: "SUP", Name: "Support", Service: true})
	f.AddSpace(cloud, Space{ID: engID, Key: "ENG", Name: "Engineering"})
	f.AddSpace(cloud, Space{ID: hrID, Key: "HR", Name: "People"})
	f.AddAccount(Account{ID: "acc-1", Email: person, Name: "Dana", Sites: map[string]Reach{
		cloud: {Projects: []string{"ENG", "SUP"}, Spaces: []string{"ENG"}},
	}})
	f.AddAPIKey(person, apiKeyValue, "read:jira-work", "read:page:confluence")
	web := httptest.NewServer(f)
	t.Cleanup(web.Close)
	return &rig{t: t, fake: f, web: web, clk: clk}
}

func doc(text string) map[string]any {
	return map[string]any{"type": "doc", "version": 1, "content": []any{
		map[string]any{"type": "paragraph", "content": []any{map[string]any{"type": "text", "text": text}}},
	}}
}

// get calls the gateway as the person with the scoped API token.
func (g *rig) call(method, path, body string, header ...string) (int, string) {
	g.t.Helper()
	req, err := http.NewRequest(method, g.web.URL+path, strings.NewReader(body))
	if err != nil {
		g.t.Fatal(err)
	}
	req.SetBasicAuth(person, apiKeyValue)
	for i := 0; i+1 < len(header); i += 2 {
		if header[i+1] == "" {
			req.Header.Del(header[i])
		} else {
			req.Header.Set(header[i], header[i+1])
		}
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		g.t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(data)
}

func jql(q string) string {
	return "/ex/jira/" + cloud + "/rest/api/3/search/jql?" + url.Values{"jql": {q}, "fields": {"summary"}}.Encode()
}

func TestAPersonSeesOnlyTheirProjectsAndSpaces(t *testing.T) {
	g := newRig(t)
	g.fake.AddIssue(cloud, "ENG", Issue{Type: "Task", Summary: "visible", Description: doc("d")})
	hidden := g.fake.AddIssue(cloud, "HR", Issue{Type: "Task", Summary: "hidden"})
	g.fake.AddPage(cloud, Page{SpaceID: hrID, Title: "Salaries", Body: doc("secret")})

	if status, _ := g.call("GET", "/ex/jira/"+cloud+"/rest/api/3/issue/"+hidden, ""); status != 404 {
		t.Fatalf("an issue of a project the person cannot see: status %d", status)
	}
	if status, _ := g.call("GET", jql(`project = "HR"`), ""); status != 400 {
		t.Fatalf("a search of a project the person cannot see: status %d", status)
	}
	if status, _ := g.call("GET", "/ex/confluence/"+cloud+"/wiki/api/v2/pages/900001?body-format=atlas_doc_format", ""); status != 404 {
		t.Fatalf("a page of a space the person cannot see: status %d", status)
	}
	status, body := g.call("GET", jql(`project = "ENG"`), "")
	if status != 200 || !strings.Contains(body, "ENG-1") || strings.Contains(body, "HR") {
		t.Fatalf("status %d: %s", status, body)
	}
}

func TestATokenOnlyWorksWhereItsScopesAllow(t *testing.T) {
	g := newRig(t)
	key := g.fake.AddIssue(cloud, "ENG", Issue{Type: "Task", Summary: "one"})
	if status, _ := g.call("POST", "/ex/jira/"+cloud+"/rest/api/3/issue/"+key+"/comment", `{"body":`+mustJSON(doc("x"))+`}`); status != 401 {
		t.Fatalf("a comment without its scope: status %d", status)
	}
	if status, _ := g.call("POST", "/ex/confluence/"+cloud+"/wiki/api/v2/footer-comments", `{}`); status != 401 {
		t.Fatalf("a Confluence write without its scope: status %d", status)
	}
}

func TestAnotherSiteAndTheSitesOwnAddressAreRefused(t *testing.T) {
	g := newRig(t)
	for _, path := range []string{
		"/ex/jira/" + other + "/rest/api/3/search/jql?jql=project%3D%22ENG%22",
		"/ex/jira/" + "99999999-aaaa-bbbb-cccc-000000000000" + "/rest/api/3/search/jql",
		"/rest/api/3/search/jql",
		"/wiki/api/v2/pages/1",
	} {
		if status, _ := g.call("GET", path, ""); status != 401 {
			t.Errorf("%s: status %d", path, status)
		}
	}
}

func TestOnlyAQueryOfTheKnownFormsIsRead(t *testing.T) {
	g := newRig(t)
	for _, q := range []string{
		`project = ENG`, `project = "ENG" OR project = "SUP"`, `project in ("ENG") AND labels = "x"`,
		`project = "ENG" ORDER BY created DESC`, `project = "ENG" AND text ~ "a\q"`, `text ~ "x"`, `project = "ENG"; DROP`,
		`project = "ENG" AND project = "SUP"`,
	} {
		if status, _ := g.call("GET", jql(q), ""); status != 400 {
			t.Errorf("%q: status %d", q, status)
		}
	}
	for _, q := range []string{
		`project = "ENG"`, `project in ("ENG", "SUP") AND text ~ "a b" AND issuetype = "Task" AND updated >= -7d ORDER BY updated DESC`,
	} {
		if status, body := g.call("GET", jql(q), ""); status != 200 {
			t.Errorf("%q: status %d %s", q, status, body)
		}
	}
}

func TestADocumentIsKeptWithWhatItNotifiesAndLinks(t *testing.T) {
	g := newRig(t)
	key := g.fake.AddIssue(cloud, "ENG", Issue{Type: "Task", Summary: "one"})
	body := `{"body":{"type":"doc","version":1,"content":[{"type":"paragraph","content":[` +
		`{"type":"text","text":"hello "},{"type":"mention","attrs":{"id":"acc-9","text":"@Eve"}},` +
		`{"type":"text","text":"site","marks":[{"type":"link","attrs":{"href":"https://x.example.test/"}}]}]}]}}`
	if status, out := g.call("POST", "/ex/jira/"+cloud+"/rest/api/3/issue/"+key+"/comment", body, "Authorization", ""); status != 401 {
		t.Fatalf("without credentials: %d %s", status, out)
	}
	g.fake.AddAPIKey(person, apiKeyValue, "write:jira-work")
	if status, out := g.call("POST", "/ex/jira/"+cloud+"/rest/api/3/issue/"+key+"/comment", body); status != 201 {
		t.Fatalf("status %d: %s", status, out)
	}
	stored := g.fake.Stored()
	if len(stored) != 1 || len(stored[0].Notified) != 1 || stored[0].Notified[0] != "acc-9" || len(stored[0].Linked) != 1 {
		t.Fatalf("%+v", stored)
	}
	for _, bad := range []string{
		`{"body":{"type":"doc","version":1,"content":[{"type":"paragraph","content":[{"type":"text","text":""}]}]}}`,
		`{"body":{"type":"doc","version":1,"content":[{"type":"script"}]}}`,
		`{"body":"plain"}`,
	} {
		if status, _ := g.call("POST", "/ex/jira/"+cloud+"/rest/api/3/issue/"+key+"/comment", bad); status != 400 {
			t.Errorf("%s: status %d", bad, status)
		}
	}
}

func TestAMovedIssueAnswersToItsOldKey(t *testing.T) {
	g := newRig(t)
	old := g.fake.AddIssue(cloud, "ENG", Issue{Type: "Task", Summary: "one"})
	moved := g.fake.Move(cloud, old, "HR")
	status, body := g.call("GET", "/ex/jira/"+cloud+"/rest/api/3/issue/"+old+"?fields=project", "")
	if status != 404 {
		t.Fatalf("the person cannot see HR: %d %s", status, body)
	}
	g.fake.AddAccount(Account{ID: "acc-1", Email: person, Name: "Dana", Sites: map[string]Reach{cloud: {Projects: []string{"ENG", "HR"}}}})
	status, body = g.call("GET", "/ex/jira/"+cloud+"/rest/api/3/issue/"+old+"?fields=project", "")
	if status != 200 || !strings.Contains(body, `"`+moved+`"`) || !strings.Contains(body, `"key":"HR"`) {
		t.Fatalf("%d %s", status, body)
	}
}

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func (g *rig) plain(method, path, contentType, body string) (int, string, http.Header) {
	g.t.Helper()
	req, err := http.NewRequest(method, g.web.URL+path, strings.NewReader(body))
	if err != nil {
		g.t.Fatal(err)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		g.t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(data), resp.Header
}

func TestTheAuthorizationAddressAndTheTokenRequestsAreTheDocumentedOnes(t *testing.T) {
	g := newRig(t)
	g.fake.Consent(person, cloud)
	good := url.Values{
		"audience": {"api.atlassian.com"}, "client_id": {"client-1"}, "scope": {"read:jira-work offline_access read:me"},
		"redirect_uri": {"http://127.0.0.1:1/callback"}, "state": {"s1"}, "response_type": {"code"}, "prompt": {"consent"},
	}
	with := func(change func(url.Values)) string {
		v := url.Values{}
		for k, x := range good {
			v[k] = x
		}
		change(v)
		return "/authorize?" + v.Encode()
	}
	for name, path := range map[string]string{
		"a challenge":      with(func(v url.Values) { v.Set("code_challenge", "x") }),
		"a login hint":     with(func(v url.Values) { v.Set("login_hint", person) }),
		"no prompt":        with(func(v url.Values) { v.Del("prompt") }),
		"another audience": with(func(v url.Values) { v.Set("audience", "example.test") }),
		"another callback": with(func(v url.Values) { v.Set("redirect_uri", "http://127.0.0.1:2/callback") }),
		"a repeated scope": "/authorize?" + good.Encode() + "&scope=read%3Ame",
		"another client":   with(func(v url.Values) { v.Set("client_id", "client-2") }),
	} {
		if status, _, _ := g.plain("GET", path, "", ""); status == 302 {
			t.Errorf("%s was accepted", name)
		}
	}
	status, _, header := g.plain("GET", with(func(url.Values) {}), "", "")
	if status != 302 || !strings.HasPrefix(header.Get("Location"), "http://127.0.0.1:1/callback?code=") || !strings.Contains(header.Get("Location"), "state=s1") {
		t.Fatalf("%d %s", status, header.Get("Location"))
	}
	newCode := func() string {
		_, _, h := g.plain("GET", with(func(url.Values) {}), "", "")
		return strings.TrimPrefix(strings.SplitN(h.Get("Location"), "&", 2)[0], "http://127.0.0.1:1/callback?code=")
	}
	code := newCode()
	exchange := func(fields map[string]string) int {
		b, _ := json.Marshal(fields)
		status, _, _ := g.plain("POST", "/oauth/token", "application/json", string(b))
		return status
	}
	base := map[string]string{"grant_type": "authorization_code", "client_id": "client-1", "client_secret": clientSecret, "code": code, "redirect_uri": "http://127.0.0.1:1/callback"}
	for name, fields := range map[string]map[string]string{
		"a verifier":       {"code_verifier": "v"},
		"a wrong secret":   {"client_secret": "x"},
		"another callback": {"redirect_uri": "http://127.0.0.1:2/callback", "code": newCode()},
	} {
		sent := map[string]string{}
		for k, v := range base {
			sent[k] = v
		}
		for k, v := range fields {
			sent[k] = v
		}
		if status := exchange(sent); status == 200 {
			t.Errorf("%s was accepted", name)
		}
	}
	if status, _, _ := g.plain("POST", "/oauth/token", "application/x-www-form-urlencoded", url.Values{"grant_type": {"authorization_code"}, "client_id": {"client-1"}, "client_secret": {clientSecret}, "code": {code}, "redirect_uri": {"http://127.0.0.1:1/callback"}}.Encode()); status == 200 {
		t.Error("a form body was accepted for a code")
	}
	if status := exchange(base); status != 200 {
		t.Fatalf("the code did not work: %d", status)
	}
	if status := exchange(base); status != 403 {
		t.Errorf("a code was used twice: %d", status)
	}
}

func TestAClientCredentialsRequestIsTheDocumentedOne(t *testing.T) {
	g := newRig(t)
	g.fake.AddService(Service{ClientID: "svc-1", ClientSecret: clientSecret, Email: person, Scopes: []string{"read:jira-work"}})
	form := func(change func(url.Values)) string {
		v := url.Values{"grant_type": {"client_credentials"}, "client_id": {"svc-1"}, "client_secret": {clientSecret}}
		change(v)
		return v.Encode()
	}
	const formType = "application/x-www-form-urlencoded"
	if status, _, _ := g.plain("POST", "/oauth/token", formType, form(func(url.Values) {})); status != 200 {
		t.Fatalf("the documented request: %d", status)
	}
	for name, body := range map[string]string{
		"a scope":        form(func(v url.Values) { v.Set("scope", "read:jira-work") }),
		"an audience":    form(func(v url.Values) { v.Set("audience", "api.atlassian.com") }),
		"no secret":      form(func(v url.Values) { v.Del("client_secret") }),
		"a wrong secret": form(func(v url.Values) { v.Set("client_secret", "x") }),
		"a person's app": form(func(v url.Values) { v.Set("client_id", "client-1") }),
	} {
		if status, _, _ := g.plain("POST", "/oauth/token", formType, body); status == 200 {
			t.Errorf("%s was accepted", name)
		}
	}
	b, _ := json.Marshal(map[string]string{"grant_type": "client_credentials", "client_id": "svc-1", "client_secret": clientSecret})
	if status, _, _ := g.plain("POST", "/oauth/token", "application/json", string(b)); status == 200 {
		t.Error("a JSON body was accepted")
	}
}

func TestTheClassicWriteScopeAlsoDeletesInTheFake(t *testing.T) {
	g := newRig(t)
	key := g.fake.AddIssue(cloud, "ENG", Issue{Type: "Task", Summary: "one"})
	g.fake.AddAPIKey(person, apiKeyValue, "read:jira-work", "write:jira-work")
	if status, _ := g.call("DELETE", "/ex/jira/"+cloud+"/rest/api/3/issue/"+key, ""); status != 204 {
		t.Fatalf("a token of write:jira-work cannot delete: %d", status)
	}
	g.fake.AddAPIKey(person, apiKeyValue, "read:jira-work", "write:issue:jira")
	key = g.fake.AddIssue(cloud, "ENG", Issue{Type: "Task", Summary: "two"})
	if status, _ := g.call("DELETE", "/ex/jira/"+cloud+"/rest/api/3/issue/"+key, ""); status != 401 {
		t.Fatalf("a token of write:issue:jira can delete: %d", status)
	}
}
