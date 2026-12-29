package mint

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/vault"
)

const (
	readScope = "https://www.googleapis.com/auth/gmail.readonly"
	sendScope = "https://www.googleapis.com/auth/gmail.send"
	account   = "support@acme.example"
)

func idToken(claims map[string]any) string {
	payload, _ := json.Marshal(claims)
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"RS256"}`)) + "." + enc(payload) + "." + enc([]byte("signature"))
}

// consent is a token endpoint's answer to a code, after change.
func (w *world) consent(change func(map[string]any)) func(http.ResponseWriter, *http.Request, string) {
	return func(rw http.ResponseWriter, _ *http.Request, _ string) {
		answer := map[string]any{
			"access_token": filler("at"), "refresh_token": filler("rt-new"), "expires_in": 3599, "token_type": "Bearer",
			"scope":    "openid https://www.googleapis.com/auth/userinfo.email " + readScope + " " + sendScope,
			"id_token": idToken(map[string]any{"aud": "client-1", "email": "Support@acme.example", "email_verified": true}),
		}
		if change != nil {
			change(answer)
		}
		rw.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(rw).Encode(answer)
	}
}

func (w *world) signIn() SignIn {
	return SignIn{
		ClientID: "client-1", ClientSecret: []byte(filler("cs")), TokenURL: w.stub.URL + "/token",
		RevokeURL: w.stub.URL + "/revoke", Code: []byte("4/0AbCd-code"), Verifier: []byte(strings.Repeat("v", 43)),
		RedirectURI: "http://127.0.0.1:17948/callback", Scopes: []string{readScope, sendScope}, Account: account, CA: w.ca,
	}
}

func (w *world) to() *Destinations {
	return &Destinations{Origins: []string{w.stub.URL}, AllowPrivate: []string{"127.0.0.0/8"}}
}

func (w *world) exchange(s SignIn, to *Destinations) ([]byte, error) {
	return w.m.SignIn(context.Background(), "google", s, to)
}

func TestASignInIsExchangedOnce(t *testing.T) {
	w := newWorld(t)
	w.handle(w.consent(nil))
	document, err := w.exchange(w.signIn(), w.to())
	must(t, err)
	var got map[string]any
	must(t, json.Unmarshal(document, &got))
	if got["refresh_token"] != filler("rt-new") || got["client_secret"] != filler("cs") || got["client_id"] != "client-1" ||
		got["token_url"] != w.stub.URL+"/token" || got["revoke_url"] != w.stub.URL+"/revoke" || got["account"] != account || len(got) != 7 {
		t.Fatal("the document:", len(got))
	}
	must(t, errorOnly(w.vault.Add("google", vault.KindOAuthRefresh, w.to().Origins, w.to().AllowPrivate, document)))
	sent := w.requests("/token")
	if len(sent) != 1 {
		t.Fatal(len(sent), "requests")
	}
	form, err := url.ParseQuery(sent[0].body)
	must(t, err)
	want := url.Values{
		"grant_type": {"authorization_code"}, "code": {"4/0AbCd-code"}, "client_id": {"client-1"}, "client_secret": {filler("cs")},
		"code_verifier": {strings.Repeat("v", 43)}, "redirect_uri": {"http://127.0.0.1:17948/callback"},
	}
	if form.Encode() != want.Encode() {
		t.Error(form.Encode())
	}
}

// The new tokens are searched for before anything is stored, the refused ones
// too.
func TestEveryTokenOfASignInIsKnown(t *testing.T) {
	// Unlike one another and every other value here.
	access, refresh := "at-"+strings.Repeat("Zx7Lm", 6), "rt-"+strings.Repeat("Hn3Pw", 6)
	for _, account := range []string{"support@acme.example", "other@acme.example"} {
		w := newWorld(t)
		w.handle(w.consent(func(a map[string]any) { a["access_token"], a["refresh_token"] = access, refresh }))
		s := w.signIn()
		s.Account = account
		_, _ = w.exchange(s, w.to())
		for _, token := range []string{access, refresh} {
			found, err := w.vault.Known().Find("x " + token + " y")
			if err != nil || len(found) == 0 {
				t.Error(account, "a new token is not watched for", err)
			}
		}
	}
}

func errorOnly(_ vault.Info, err error) error { return err }

func TestASignInThatDoesNotSayWhoOrWhatIsRefused(t *testing.T) {
	for name, change := range map[string]func(map[string]any){
		"another of the same length": func(a map[string]any) {
			a["id_token"] = idToken(map[string]any{"aud": "client-1", "email": "suppory@acme.example", "email_verified": true})
		},
		"another account": func(a map[string]any) {
			a["id_token"] = idToken(map[string]any{"aud": "client-1", "email": "me@acme.example", "email_verified": true})
		},
		"an unproven address": func(a map[string]any) {
			a["id_token"] = idToken(map[string]any{"aud": "client-1", "email": account, "email_verified": false})
		},
		"another client's": func(a map[string]any) {
			a["id_token"] = idToken(map[string]any{"aud": "client-2", "email": account, "email_verified": true})
		},
		"no identity":      func(a map[string]any) { delete(a, "id_token") },
		"a broken one":     func(a map[string]any) { a["id_token"] = "a.b" },
		"no refresh token": func(a map[string]any) { delete(a, "refresh_token") },
		"a short one":      func(a map[string]any) { a["refresh_token"] = "x" },
		"not a bearer":     func(a map[string]any) { a["token_type"] = "mac" },
		"no access token":  func(a map[string]any) { delete(a, "access_token") },
		"less than asked": func(a map[string]any) {
			a["scope"] = "openid https://www.googleapis.com/auth/userinfo.email " + readScope
		},
		"more than asked":     func(a map[string]any) { a["scope"] = a["scope"].(string) + " https://mail.google.com/" },
		"scopes of no kind":   func(a map[string]any) { a["scope"] = []string{readScope, sendScope} },
		"no scopes":           func(a map[string]any) { delete(a, "scope") },
		"a key spelled twice": func(a map[string]any) { a["Refresh_Token"] = filler("rt-other") },
	} {
		w := newWorld(t)
		w.handle(w.consent(change))
		document, err := w.exchange(w.signIn(), w.to())
		var refused *model.Error
		if document != nil || !errors.As(err, &refused) {
			t.Errorf("%s: %v", name, err)
		}
		if err != nil && (strings.Contains(err.Error(), "me@acme") || strings.Contains(err.Error(), "mail.google")) {
			t.Errorf("%s: the provider's words: %v", name, err)
		}
	}
}

func TestARefusedCodeSaysSo(t *testing.T) {
	for status, want := range map[int]model.Code{
		400: model.CodeUpstreamForbidden, 401: model.CodeUpstreamForbidden, 429: model.CodeUpstreamRateLimited,
		500: model.CodeUpstreamError, 302: model.CodeUpstreamError,
	} {
		w := newWorld(t)
		w.handle(func(rw http.ResponseWriter, _ *http.Request, _ string) {
			rw.Header().Set("Content-Type", "application/json")
			rw.WriteHeader(status)
			io.WriteString(rw, `{"error":"invalid_grant","error_description":"the provider's words"}`)
		})
		_, err := w.exchange(w.signIn(), w.to())
		var refused *model.Error
		if !errors.As(err, &refused) || refused.Code != want || strings.Contains(err.Error(), "words") {
			t.Errorf("%d: %v", status, err)
		}
	}
}

// Nothing is sent for a sign-in that is not whole, or to an origin that is not
// the credential's.
func TestASignInThatIsNotWholeSendsNothing(t *testing.T) {
	w := newWorld(t)
	w.handle(w.consent(nil))
	for name, change := range map[string]func(*SignIn){
		"no client":          func(s *SignIn) { s.ClientID = "" },
		"no client secret":   func(s *SignIn) { s.ClientSecret = nil },
		"no code":            func(s *SignIn) { s.Code = nil },
		"a long code":        func(s *SignIn) { s.Code = []byte(strings.Repeat("a", 4000)) },
		"a short verifier":   func(s *SignIn) { s.Verifier = []byte("v") },
		"a redirect away":    func(s *SignIn) { s.RedirectURI = "https://evil.example/callback" },
		"a redirect by name": func(s *SignIn) { s.RedirectURI = "http://localhost:80/callback" },
		"no scopes":          func(s *SignIn) { s.Scopes = nil },
		"two scopes in one":  func(s *SignIn) { s.Scopes = []string{readScope + " " + sendScope} },
		"no account":         func(s *SignIn) { s.Account = "" },
		"a token URL away":   func(s *SignIn) { s.TokenURL = "https://evil.example/token" },
		"a revoke URL away":  func(s *SignIn) { s.RevokeURL = "https://evil.example/revoke" },
		"no revoke URL":      func(s *SignIn) { s.RevokeURL = "" },
		"a clear token URL":  func(s *SignIn) { s.TokenURL = strings.Replace(s.TokenURL, "https:", "http:", 1) },
	} {
		s := w.signIn()
		change(&s)
		if document, err := w.exchange(s, w.to()); err == nil || document != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := w.exchange(w.signIn(), nil); err == nil {
		t.Error("renewed a credential that is not there")
	}
	w.add("google", vault.KindAPIKey, map[string]any{"value": filler("key")})
	if _, err := w.exchange(w.signIn(), nil); err == nil {
		t.Error("renewed an api-key")
	}
	if n := len(w.requests("/token")); n != 0 {
		t.Error(n, "requests were sent")
	}
}

// A renewal goes where the credential already goes, whatever it is asked.
func TestARenewalKeepsTheDestinations(t *testing.T) {
	w := newWorld(t)
	w.addRefresh()
	w.handle(w.consent(nil))
	if _, err := w.exchange(w.signIn(), nil); err != nil {
		t.Fatal(err)
	}
	s := w.signIn()
	s.TokenURL = "https://evil.example/token"
	if _, err := w.exchange(s, nil); err == nil {
		t.Error("the code went to another origin")
	}
	if got := w.requests("/token"); !slices.ContainsFunc(got, func(r request) bool { return r.method == "POST" }) || len(got) != 1 {
		t.Error(len(got))
	}
}

// A token is used only by a connection of the account that consented to it, and
// stays that account's when the provider replaces it.
func TestATokenActsForTheAccountThatConsented(t *testing.T) {
	w := newWorld(t)
	w.handle(w.consent(nil))
	document, err := w.exchange(w.signIn(), w.to())
	must(t, err)
	must(t, errorOnly(w.vault.Add("google", vault.KindOAuthRefresh, w.to().Origins, w.to().AllowPrivate, document)))
	w.handle(func(rw http.ResponseWriter, _ *http.Request, _ string) {
		rw.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(rw).Encode(map[string]any{
			"access_token": filler("at"), "token_type": "Bearer", "expires_in": 3599, "refresh_token": filler("rt-next"),
		})
	})
	before := len(w.requests("/token"))
	call := w.gmailCall()
	for _, user := range []string{"", "someone@acme.example"} {
		call.Connection.User = user
		var refused *model.Error
		if err := w.send(call); !errors.As(err, &refused) || refused.Code != model.CodeDenied {
			t.Errorf("%q: %v", user, err)
		}
	}
	if len(w.requests("/token")) != before {
		t.Fatal("the refresh token was offered for another account")
	}
	call.Connection.User = "Support@ACME.example"
	must(t, w.send(call))
	call.Connection.User = "someone@acme.example"
	w.m.Forget()
	if err := w.send(call); err == nil {
		t.Error("after a new refresh token, anyone's connection may use it")
	}
}
