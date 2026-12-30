package signin

import (
	"net/url"
	"slices"
	"strings"
	"testing"
)

// Only a permission that Atlassian names, once, and never one of the two that
// are asked for in any case.
func TestOnlyAnAtlassianScopeIsAsked(t *testing.T) {
	for _, ok := range [][]string{{"read:jira-work"}, {"read:jira-work", "write:jira-work"}, {"read:page:confluence", "write:comment:confluence"}, {"read:issue-details:jira"}} {
		if got, err := AtlassianScopes(ok); err != nil || !slices.Equal(got, ok) {
			t.Errorf("%v: %v %v", ok, got, err)
		}
	}
	long := make([]string, 15)
	for i := range long {
		long[i] = "read:a" + strings.Repeat("b", i) + ":jira"
	}
	for name, bad := range map[string][]string{
		"none":                {},
		"twice":               {"read:jira-work", "read:jira-work"},
		"the identity scope":  {"read:me"},
		"the refresh scope":   {"offline_access"},
		"a space in a scope":  {"read:jira-work write:jira-work"},
		"capitals":            {"READ:jira-work"},
		"a quote":             {`read:jira"work`},
		"no colon":            {"jirawork"},
		"an empty one":        {""},
		"an address":          {"https://evil.example/read:x"},
		"fifteen":             long,
		"a very long name":    {"read:" + strings.Repeat("a", 120) + ":jira"},
		"a newline":           {"read:jira-work\nwrite:jira-work"},
		"a scope of Google's": {"gmail.readonly"},
	} {
		if got, err := AtlassianScopes(bad); err == nil {
			t.Errorf("%s: %v was taken", name, got)
		}
	}
}

// A client file is a client ID and secret, and its addresses are Atlassian's
// unless it names others, and always https.
func TestAnAtlassianClientFileIsReadStrictly(t *testing.T) {
	app, err := ReadAtlassianApp([]byte(`{"client_id":"id-1","client_secret":"s"}`))
	if err != nil {
		t.Fatal(err)
	}
	if !app.NoPKCE || !app.Atlassian || app.AuthURL != "https://auth.atlassian.com/authorize" ||
		app.TokenURL != "https://auth.atlassian.com/oauth/token" || app.APIBase != "https://api.atlassian.com" {
		t.Errorf("%+v", app)
	}
	if got := app.Origins(); !slices.Equal(got, []string{"https://api.atlassian.com", "https://auth.atlassian.com"}) {
		t.Errorf("the origins are %v", got)
	}
	for name, file := range map[string]string{
		"no secret":         `{"client_id":"a"}`,
		"no id":             `{"client_secret":"a"}`,
		"not JSON":          `client_id=a`,
		"a plain address":   `{"client_id":"a","client_secret":"b","token_uri":"http://auth.example/token"}`,
		"a query":           `{"client_id":"a","client_secret":"b","auth_uri":"https://auth.example/a?x=1"}`,
		"a user in it":      `{"client_id":"a","client_secret":"b","api_uri":"https://u@api.example"}`,
		"an API with path":  `{"client_id":"a","client_secret":"b","api_uri":"https://api.example/x"}`,
		"a space":           `{"client_id":"a","client_secret":"b","token_uri":"https://a.example/to ken"}`,
		"a long address":    `{"client_id":"a","client_secret":"b","token_uri":"https://a.example/` + strings.Repeat("a", 600) + `"}`,
		"a list as an ID":   `{"client_id":["a"],"client_secret":"b"}`,
		"a number as a key": `{"client_id":"a","client_secret":7}`,
	} {
		if got, err := ReadAtlassianApp([]byte(file)); err == nil {
			t.Errorf("%s: %+v was read", name, got)
		}
	}
	other, err := ReadAtlassianApp([]byte(`{"client_id":"a","client_secret":"b","auth_uri":"https://127.0.0.1:1/authorize","token_uri":"https://127.0.0.1:1/oauth/token","api_uri":"https://127.0.0.1:2"}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := other.Origins(); !slices.Equal(got, []string{"https://127.0.0.1:2", "https://127.0.0.1:1"}) {
		t.Errorf("%v", got)
	}
}

// The address has the audience, the consent prompt, state, and the scopes asked
// with the two that every sign-in takes; it has no challenge, no hint and no
// access type.
func TestTheAtlassianAddressIsTheDocumentedOne(t *testing.T) {
	app, err := ReadAtlassianApp([]byte(`{"client_id":"id-1","client_secret":"s"}`))
	if err != nil {
		t.Fatal(err)
	}
	f, err := Start(app, []string{"read:jira-work", "write:jira-work"}, "someone@acme.example", 0, false)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	u, err := url.Parse(f.URL())
	if err != nil {
		t.Fatal(err)
	}
	if u.Host != "auth.atlassian.com" || u.Path != "/authorize" {
		t.Errorf("the address is %s", f.URL())
	}
	q := u.Query()
	if len(q) != 7 || q.Get("audience") != "api.atlassian.com" || q.Get("client_id") != "id-1" || q.Get("response_type") != "code" ||
		q.Get("prompt") != "consent" || q.Get("state") == "" || q.Get("redirect_uri") != f.RedirectURI() ||
		q.Get("scope") != "read:jira-work write:jira-work offline_access read:me" {
		t.Errorf("the query is %v", q)
	}
	for _, name := range []string{"code_challenge", "code_challenge_method", "login_hint", "access_type"} {
		if q.Has(name) {
			t.Errorf("%s is sent", name)
		}
	}
	if f.Verifier() != nil {
		t.Error("a verifier was made")
	}
	if strings.Contains(f.URL(), "someone@acme.example") {
		t.Error("the account is in the address")
	}
}
