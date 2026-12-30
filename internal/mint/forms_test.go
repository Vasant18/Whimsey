package mint

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/vault"
)

// Each token request has the form its provider documents, as the credential
// says: a JSON body or a form for a code and a refresh, and the client's secret
// in the body or in HTTP Basic for client credentials.
func TestTokenRequestsUseTheFormTheProviderDocuments(t *testing.T) {
	// A secret that a form and JSON spell differently.
	secret := `cs-"q\<>&=+/` + filler("z")

	t.Run("a refresh as JSON", func(t *testing.T) {
		w := newWorld(t)
		doc := w.refreshDocument(filler("rt-old"))
		doc["client_secret"], doc["body_format"] = secret, "json"
		w.add("google", vault.KindOAuthRefresh, doc)
		w.handle(oauth(200, grantBody(filler("at"), filler("rt-new"))))
		must(t, w.send(w.gmailCall()))
		got := w.requests("/token")[0]
		if got.header.Get("Content-Type") != "application/json" || got.header.Get("Accept") != "application/json" || got.header.Get("Authorization") != "" {
			t.Errorf("headers %v", got.header)
		}
		var asked map[string]string
		must(t, json.Unmarshal([]byte(got.body), &asked))
		want := map[string]string{"grant_type": "refresh_token", "refresh_token": filler("rt-old"), "client_id": "client-1", "client_secret": secret}
		if len(asked) != len(want) {
			t.Errorf("asked %v", asked)
		}
		for k, v := range want {
			if asked[k] != v {
				t.Errorf("%s is %q, want %q", k, asked[k], v)
			}
		}
		// The replaced token is offered next, in the same form, and the
		// credential still says JSON after it was replaced.
		w.m.Forget()
		must(t, w.send(w.gmailCall()))
		var again map[string]string
		must(t, json.Unmarshal([]byte(w.requests("/token")[1].body), &again))
		if again["refresh_token"] != filler("rt-new") {
			t.Errorf("offered %q", again["refresh_token"])
		}
	})

	t.Run("a refresh as a form", func(t *testing.T) {
		for _, said := range []any{nil, "form"} {
			w := newWorld(t)
			doc := w.refreshDocument(filler("rt-old"))
			doc["client_secret"] = secret
			if said != nil {
				doc["body_format"] = said
			}
			w.add("google", vault.KindOAuthRefresh, doc)
			w.handle(oauth(200, grantBody(filler("at"), "")))
			must(t, w.send(w.gmailCall()))
			got := w.requests("/token")[0]
			asked, err := url.ParseQuery(got.body)
			must(t, err)
			if got.header.Get("Content-Type") != "application/x-www-form-urlencoded" || asked.Get("client_secret") != secret || len(asked) != 4 {
				t.Errorf("%v: %v %v", said, got.header, asked)
			}
		}
	})

	t.Run("a code as JSON, without a verifier", func(t *testing.T) {
		w := newWorld(t)
		w.handle(w.consent(nil))
		s := w.signIn()
		s.BodyFormat, s.NoPKCE, s.Verifier, s.ClientSecret = "json", true, nil, []byte(secret)
		document, err := w.exchange(s, w.to())
		must(t, err)
		got := w.requests("/token")[0]
		if got.header.Get("Content-Type") != "application/json" {
			t.Errorf("headers %v", got.header)
		}
		var asked map[string]string
		must(t, json.Unmarshal([]byte(got.body), &asked))
		want := map[string]string{"grant_type": "authorization_code", "code": "4/0AbCd-code", "client_id": "client-1",
			"client_secret": secret, "redirect_uri": "http://127.0.0.1:17948/callback"}
		if len(asked) != len(want) {
			t.Errorf("asked %v", asked)
		}
		for k, v := range want {
			if asked[k] != v {
				t.Errorf("%s is %q, want %q", k, asked[k], v)
			}
		}
		// The choice is sealed with the credential, so refreshes follow it.
		var sealed map[string]any
		must(t, json.Unmarshal(document, &sealed))
		if sealed["body_format"] != "json" {
			t.Errorf("sealed %v", sealed)
		}
		must(t, errorOnly(w.vault.Add("google", vault.KindOAuthRefresh, w.to().Origins, w.to().AllowPrivate, document)))
	})

	t.Run("a code as JSON, with a verifier", func(t *testing.T) {
		w := newWorld(t)
		w.handle(w.consent(nil))
		s := w.signIn()
		s.BodyFormat = "json"
		_, err := w.exchange(s, w.to())
		must(t, err)
		var asked map[string]string
		must(t, json.Unmarshal([]byte(w.requests("/token")[0].body), &asked))
		if asked["code_verifier"] != strings.Repeat("v", 43) || len(asked) != 6 {
			t.Errorf("asked %v", asked)
		}
	})

	t.Run("a code as a form seals no choice", func(t *testing.T) {
		w := newWorld(t)
		w.handle(w.consent(nil))
		document, err := w.exchange(w.signIn(), w.to())
		must(t, err)
		if strings.Contains(string(document), "body_format") {
			t.Errorf("the default was written: %s", document)
		}
	})

	t.Run("a choice that is none is refused before the code is spent", func(t *testing.T) {
		for _, bad := range []string{"xml", "JSON", "form "} {
			w := newWorld(t)
			w.handle(w.consent(nil))
			s := w.signIn()
			s.BodyFormat = bad
			if _, err := w.exchange(s, w.to()); code(err) == "" || len(w.requests("/token")) != 0 {
				t.Errorf("%q: %v, %d requests", bad, err, len(w.requests("/token")))
			}
		}
	})

	t.Run("without a verifier only where none is asked for", func(t *testing.T) {
		w := newWorld(t)
		w.handle(w.consent(nil))
		s := w.signIn()
		s.Verifier = nil
		if _, err := w.exchange(s, w.to()); code(err) == "" || len(w.requests("/token")) != 0 {
			t.Errorf("a sign-in with no verifier and PKCE was exchanged: %v", err)
		}
		s = w.signIn()
		s.NoPKCE = true
		if _, err := w.exchange(s, w.to()); code(err) == "" || len(w.requests("/token")) != 0 {
			t.Errorf("a verifier was given with no PKCE: %v", err)
		}
	})
}

// A provider with no endpoint to revoke at has no revoke address, and a
// credential made with none is one the vault takes.
func TestAProviderWithNoRevokeEndpointIsConnected(t *testing.T) {
	w := newWorld(t)
	w.handle(w.consent(nil))
	s := w.signIn()
	s.RevokeURL, s.NoRevoke = "", true
	document, err := w.exchange(s, w.to())
	must(t, err)
	var sealed map[string]any
	must(t, json.Unmarshal(document, &sealed))
	if _, ok := sealed["revoke_url"]; ok {
		t.Errorf("an empty revoke_url was sealed: %v", sealed)
	}
	must(t, errorOnly(w.vault.Add("google", vault.KindOAuthRefresh, w.to().Origins, w.to().AllowPrivate, document)))
	// A missing address is refused unless it is said that there is none, and a
	// given one is refused beside that.
	s = w.signIn()
	s.NoRevoke = true
	if _, err := w.exchange(s, w.to()); err == nil {
		t.Error("a revoke URL was taken from a provider that has none")
	}
	// Revoking asks nothing of the provider, and says so.
	asked, err := w.m.Revoke(t.Context(), "google", w.ca)
	if err != nil || asked || len(w.requests("/revoke")) != 0 {
		t.Errorf("asked %v, %v", asked, err)
	}
}

// Client credentials put the secret where the credential says, and ask for the
// scope it holds.
func TestClientCredentialsAskAsTheCredentialSays(t *testing.T) {
	secret := filler("cs") + " :+/%"
	scope := "https://graph.example/.default"
	for _, c := range []struct {
		auth     any
		basic    bool
		wantBody url.Values
	}{
		{nil, true, url.Values{"grant_type": {"client_credentials"}, "scope": {scope}}},
		{"basic", true, url.Values{"grant_type": {"client_credentials"}, "scope": {scope}}},
		{"body", false, url.Values{"grant_type": {"client_credentials"}, "scope": {scope}, "client_id": {"id:1"}, "client_secret": {secret}}},
	} {
		w := newWorld(t)
		doc := map[string]any{"client_id": "id:1", "client_secret": secret, "token_url": w.stub.URL + "/token", "scopes": []string{scope}}
		if c.auth != nil {
			doc["client_auth"] = c.auth
		}
		w.add("billing", vault.KindOAuthClient, doc)
		w.handle(oauth(200, grantBody(filler("cc"), "")))
		call := w.gmailCall()
		call.Connection = connection(w, "openapi", "billing")
		call.Connection.Auth.Kind = "client-credentials"
		must(t, w.send(call))
		got := w.requests("/token")[0]
		asked := form(t, got.body)
		if asked.Encode() != c.wantBody.Encode() {
			t.Errorf("%v: asked %v, want %v", c.auth, asked, c.wantBody)
		}
		if c.basic != (got.header.Get("Authorization") != "") {
			t.Errorf("%v: Authorization %q", c.auth, got.header.Get("Authorization"))
		}
		if got.header.Get("Content-Type") != "application/x-www-form-urlencoded" {
			t.Errorf("%v: %v", c.auth, got.header)
		}
		// Whatever the form, the secret is in no URL, and the access token that
		// follows is used as a bearer.
		for _, r := range w.requests("/messages") {
			if r.header.Get("Authorization") != "Bearer "+filler("cc") {
				t.Errorf("%v: %q", c.auth, r.header.Get("Authorization"))
			}
		}
	}
}
