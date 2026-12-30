//go:build unix

package fakeatlassian_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/mint"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/signin"
	"github.com/Vasant18/whimsey/internal/vault"
)

// signIn does what `whimsey cred add --provider atlassian` does: opens the
// address the command prints, takes the redirect, and has the code exchanged.
func (w *world) signIn(scopes ...string) ([]byte, error) {
	w.t.Helper()
	file, err := json.Marshal(map[string]string{
		"client_id": "app-1", "client_secret": clientSecret, "auth_uri": w.url + "/authorize", "token_uri": w.url + "/oauth/token", "api_uri": w.url,
	})
	must(w.t, err)
	app, err := signin.ReadAtlassianApp(file)
	must(w.t, err)
	ask, err := signin.AtlassianScopes(scopes)
	must(w.t, err)
	flow, err := signin.Start(app, ask, dana, 0, false)
	must(w.t, err)
	defer flow.Close()

	client := w.httpClient()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Get(flow.URL())
	must(w.t, err)
	resp.Body.Close()
	if resp.StatusCode != 302 {
		w.t.Fatalf("the fake did not accept the address %s: %d", flow.URL(), resp.StatusCode)
	}
	code, err := flow.Pasted(resp.Header.Get("Location"))
	must(w.t, err)
	return w.mint.SignIn(context.Background(), "dana", mint.SignIn{
		ClientID: app.ClientID, ClientSecret: app.ClientSecret, TokenURL: app.TokenURL, Code: code, RedirectURI: flow.RedirectURI(),
		Scopes: ask, Account: dana, CA: w.ca, BodyFormat: "json", NoPKCE: true, NoRevoke: true,
		Atlassian: &mint.AtlassianSite{CloudID: site, APIBase: app.APIBase},
	}, &mint.Destinations{Origins: []string{w.url}, AllowPrivate: []string{"127.0.0.0/8"}})
}

// asPerson makes the Jira connection one of Dana's, with the credential made.
func (w *world) asPerson(document []byte) {
	w.t.Helper()
	_, err := w.vault.Add("dana", vault.KindOAuthRefresh, []string{w.url}, []string{"127.0.0.0/8"}, document)
	must(w.t, err)
	w.jira.Credential, w.jira.Mode, w.jira.User, w.jira.Agents = "dana", connector.ModeUser, dana, []string{"triage-bot"}
	w.rebuild()
}

func TestAnAtlassianSignInThroughTheFake(t *testing.T) {
	w := newWorld(t)
	w.fake.Consent(dana, site)
	document, err := w.signIn("read:jira-work", "write:jira-work")
	must(t, err)
	var got map[string]any
	must(t, json.Unmarshal(document, &got))
	if got["body_format"] != "json" || got["account"] != dana || got["revoke_url"] != nil {
		t.Fatalf("the credential: %d fields", len(got))
	}
	first := got["refresh_token"].(string)
	w.asPerson(document)

	var asked []string
	for _, e := range w.fake.Ledger() {
		asked = append(asked, e.Method+" "+e.Path+" "+e.Auth+" "+e.Account)
	}
	want := []string{"GET /authorize none dana@acme.example", "POST /oauth/token none ", "GET /me bearer dana@acme.example", "GET /oauth/token/accessible-resources bearer dana@acme.example"}
	if strings.Join(asked, "\n") != strings.Join(want, "\n") {
		t.Fatalf("the sign-in:\n%s", strings.Join(asked, "\n"))
	}
	if _, err := w.call("search_issues", `{"project":"SUP","words":["login"]}`); err != nil {
		t.Fatal(err)
	}

	// The access token lapses: a new one is asked for with the refresh token,
	// which is replaced, and the first never works again.
	w.clock.Advance(2 * time.Hour)
	if _, err := w.call("search_issues", `{"project":"SUP","words":["login"]}`); err != nil {
		t.Fatal(err)
	}
	var stored string
	must(t, w.vault.Use("dana", func(c vault.Credential) error { stored = string(c.RefreshToken.Reveal()); return nil }))
	if stored == first || stored == "" {
		t.Fatal("the refresh token was not replaced")
	}
	body, _ := json.Marshal(map[string]string{"grant_type": "refresh_token", "client_id": "app-1", "client_secret": clientSecret, "refresh_token": first})
	resp, err := w.httpClient().Post(w.url+"/oauth/token", "application/json", bytes.NewReader(body))
	must(t, err)
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Errorf("the refresh token used before still works: %d", resp.StatusCode)
	}
}

func TestALostAtlassianRefreshTokenNeedsAReconnect(t *testing.T) {
	w := newWorld(t)
	token := w.fake.GrantRefresh(dana, []string{site}, "read:jira-work", "offline_access", "read:me")
	document, err := json.Marshal(map[string]any{
		"client_id": "app-1", "client_secret": clientSecret, "refresh_token": token, "token_url": w.url + "/oauth/token",
		"account": dana, "scopes": []string{"read:jira-work"}, "body_format": "json",
	})
	must(t, err)
	w.asPerson(document)
	// Someone else uses the token first.
	body, _ := json.Marshal(map[string]string{"grant_type": "refresh_token", "client_id": "app-1", "client_secret": clientSecret, "refresh_token": token})
	resp, err := w.httpClient().Post(w.url+"/oauth/token", "application/json", bytes.NewReader(body))
	must(t, err)
	resp.Body.Close()
	before := len(w.fake.Ledger())
	for i := 0; i < 2; i++ {
		if _, err := w.call("search_issues", `{"project":"SUP","words":["login"]}`); code(err) != model.CodeNeedsReconnect {
			t.Fatalf("call %d: %v", i, err)
		}
	}
	if n := len(w.fake.Ledger()) - before; n != 1 {
		t.Errorf("%d requests: a token that was refused is offered once", n)
	}
}

func TestTheSignInIsHeldToWhatWasAsked(t *testing.T) {
	for name, set := range map[string]func(*world){
		"two sites":       func(w *world) { w.fake.Consent(dana, site, other) },
		"the other site":  func(w *world) { w.fake.Consent(dana, other) },
		"no site":         func(w *world) { w.fake.Consent(dana) },
		"another account": func(w *world) { w.fake.Consent(robot, site) },
		"no email":        func(w *world) { w.fake.Consent(dana, site); w.fake.HideEmail() },
		"a scope short": func(w *world) {
			w.fake.Consent(dana, site)
			w.fake.GrantOnly("read:jira-work", "offline_access", "read:me")
		},
		"a scope more": func(w *world) {
			w.fake.Consent(dana, site)
			w.fake.GrantOnly("read:jira-work", "write:jira-work", "write:comment:jira", "offline_access", "read:me")
		},
		"no way to learn who": func(w *world) {
			w.fake.Consent(dana, site)
			w.fake.GrantOnly("read:jira-work", "write:jira-work", "offline_access")
		},
	} {
		w := newWorld(t)
		set(w)
		document, err := w.signIn("read:jira-work", "write:jira-work")
		if err == nil || document != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}
