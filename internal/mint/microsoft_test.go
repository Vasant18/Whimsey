//go:build unix

package mint

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/egress"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/vault"
)

const (
	tenant    = "00000000-0000-4000-8000-0000000000ab"
	elsewhere = "00000000-0000-4000-8000-0000000000cd"
	mailRead  = "Mail.Read"
	mailSend  = "Mail.Send"
)

func (w *world) tokenPath(tenant string) string {
	return w.stub.URL + "/" + tenant + "/oauth2/v2.0/token"
}

// microsoft is a stub of the identity platform and Graph: the answer to a code
// after change, and what /me says of the account.
func (w *world) microsoft(change func(map[string]any), me func(http.ResponseWriter)) {
	w.handle(func(rw http.ResponseWriter, _ *http.Request, _ string) {})
	w.api = func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token"):
			answer := map[string]any{
				"access_token": filler("at"), "refresh_token": filler("rt-new"), "expires_in": 3599, "token_type": "Bearer",
				"scope":    "https://graph.microsoft.com/Mail.Read https://graph.microsoft.com/Mail.Send https://graph.microsoft.com/User.Read openid profile email",
				"id_token": idToken(map[string]any{"aud": "client-1", "tid": tenant, "preferred_username": account}),
			}
			if change != nil {
				change(answer)
			}
			_ = json.NewEncoder(rw).Encode(answer)
		case r.URL.Path == "/v1.0/me":
			if r.Header.Get("Authorization") != "Bearer "+filler("at") {
				rw.WriteHeader(401)
				return
			}
			if me != nil {
				me(rw)
				return
			}
			_ = json.NewEncoder(rw).Encode(map[string]any{"userPrincipalName": "Support@acme.example"})
		default:
			rw.WriteHeader(404)
		}
	}
}

func (w *world) microsoftSignIn() SignIn {
	return SignIn{
		ClientID: "client-1", ClientSecret: []byte(filler("cs")), TokenURL: w.tokenPath(tenant), Microsoft: true, NoRevoke: true,
		Tenant: tenant, GraphURL: w.stub.URL, Code: []byte("0.AbCd-code"), Verifier: []byte(strings.Repeat("v", 43)),
		RedirectURI: "http://127.0.0.1:17948/callback", Scopes: []string{mailRead, mailSend}, Account: account, CA: w.ca,
	}
}

func (w *world) signMicrosoft(s SignIn) ([]byte, error) {
	return w.m.SignIn(context.Background(), "ms", s, w.to())
}

func TestASignInOfAnotherTenantIsRefused(t *testing.T) {
	w := newWorld(t)
	w.microsoft(nil, nil)
	document, err := w.signMicrosoft(w.microsoftSignIn())
	must(t, err)
	var sealed map[string]any
	must(t, json.Unmarshal(document, &sealed))
	if sealed["token_url"] != w.tokenPath(tenant) || sealed["account"] != account || sealed["revoke_url"] != nil || sealed["refresh_token"] == nil {
		t.Errorf("%v", sealed)
	}
	// Each permission is asked for by the name, with or without the resource's address.
	for _, scope := range []string{"mail.read", "https://graph.microsoft.com/Mail.Read"} {
		w := newWorld(t)
		w.microsoft(func(a map[string]any) {
			a["scope"] = scope + " Mail.Send User.Read openid profile email offline_access"
		}, nil)
		if _, err := w.signMicrosoft(w.microsoftSignIn()); err != nil {
			t.Errorf("%s: %v", scope, err)
		}
	}

	for name, c := range map[string]struct {
		change func(map[string]any)
		me     func(http.ResponseWriter)
		sign   func(*SignIn)
	}{
		"another tenant's ID token": {change: func(a map[string]any) { a["id_token"] = idToken(map[string]any{"aud": "client-1", "tid": elsewhere}) }},
		"a tenant in capitals": {change: func(a map[string]any) {
			a["id_token"] = idToken(map[string]any{"aud": "client-1", "tid": strings.ToUpper(tenant)})
		}},
		"no tenant claim":             {change: func(a map[string]any) { a["id_token"] = idToken(map[string]any{"aud": "client-1"}) }},
		"a tenant that is not text":   {change: func(a map[string]any) { a["id_token"] = idToken(map[string]any{"aud": "client-1", "tid": 7}) }},
		"the account as the tenant":   {change: func(a map[string]any) { a["id_token"] = idToken(map[string]any{"aud": "client-1", "tid": account}) }},
		"another application's token": {change: func(a map[string]any) { a["id_token"] = idToken(map[string]any{"aud": "client-2", "tid": tenant}) }},
		"no ID token":                 {change: func(a map[string]any) { delete(a, "id_token") }},
		"a broken ID token":           {change: func(a map[string]any) { a["id_token"] = "a.b" }},
		"another account": {me: func(rw http.ResponseWriter) {
			_ = json.NewEncoder(rw).Encode(map[string]any{"userPrincipalName": "me@acme.example"})
		}},
		"another of the same length": {me: func(rw http.ResponseWriter) {
			_ = json.NewEncoder(rw).Encode(map[string]any{"userPrincipalName": "suppory@acme.example"})
		}},
		"no account": {me: func(rw http.ResponseWriter) { _ = json.NewEncoder(rw).Encode(map[string]any{"mail": account}) }},
		"an account that is no text": {me: func(rw http.ResponseWriter) {
			_ = json.NewEncoder(rw).Encode(map[string]any{"userPrincipalName": []string{account}})
		}},
		"an account written twice": {me: func(rw http.ResponseWriter) {
			io.WriteString(rw, `{"userPrincipalName":"x@acme.example","userPrincipalName":"`+account+`"}`)
		}},
		"an answer that is no object": {me: func(rw http.ResponseWriter) { io.WriteString(rw, `[]`) }},
		"Graph refusing":              {me: func(rw http.ResponseWriter) { rw.WriteHeader(403) }},
		"Graph failing":               {me: func(rw http.ResponseWriter) { rw.WriteHeader(500) }},
		"less than asked":             {change: func(a map[string]any) { a["scope"] = "Mail.Read User.Read openid profile" }},
		"more than asked": {change: func(a map[string]any) {
			a["scope"] = a["scope"].(string) + " https://graph.microsoft.com/Mail.ReadWrite"
		}},
		"a scope of another resource": {change: func(a map[string]any) {
			a["scope"] = a["scope"].(string) + " https://vault.azure.net/user_impersonation"
		}},
		"no refresh token":             {change: func(a map[string]any) { delete(a, "refresh_token") }},
		"no scopes":                    {change: func(a map[string]any) { delete(a, "scope") }},
		"a token address of another":   {sign: func(s *SignIn) { s.TokenURL = strings.Replace(s.TokenURL, tenant, elsewhere, 1) }},
		"a token address of common":    {sign: func(s *SignIn) { s.TokenURL = strings.Replace(s.TokenURL, tenant, "common", 1) }},
		"a token address with a tail":  {sign: func(s *SignIn) { s.TokenURL += "/x" }},
		"a token address with a query": {sign: func(s *SignIn) { s.TokenURL += "?tenant=" + tenant }},
		"a tenant that is not an ID":   {sign: func(s *SignIn) { s.Tenant = "common" }},
		"a revoke address":             {sign: func(s *SignIn) { s.RevokeURL = w.stub.URL + "/revoke"; s.NoRevoke = false }},
		"Graph away":                   {sign: func(s *SignIn) { s.GraphURL = "https://evil.example" }},
		"Graph in the clear":           {sign: func(s *SignIn) { s.GraphURL = "http://graph.example" }},
	} {
		w := newWorld(t)
		w.microsoft(c.change, c.me)
		s := w.microsoftSignIn()
		if c.sign != nil {
			c.sign(&s)
		}
		document, err := w.signMicrosoft(s)
		var refused *model.Error
		if document != nil || !errors.As(err, &refused) {
			t.Errorf("%s: %v", name, err)
		}
		if err != nil && (strings.Contains(err.Error(), "me@acme") || strings.Contains(err.Error(), elsewhere) || strings.Contains(err.Error(), "vault.azure")) {
			t.Errorf("%s: the provider's words: %v", name, err)
		}
		// The tokens of a sign-in that is refused are still watched for.
		if c.change != nil || c.me != nil {
			if found, ferr := w.vault.Known().Find("x " + filler("rt-new") + " y"); name != "no refresh token" && (ferr != nil || len(found) == 0) {
				t.Errorf("%s: a new token is not watched for", name)
			}
		}
	}
	// A sign-in that is for Google asks for no tenant, and one for Microsoft needs one.
	g := newWorld(t)
	g.handle(g.consent(nil))
	s := g.signIn()
	s.Tenant = tenant
	if _, err := g.exchange(s, g.to()); err == nil {
		t.Error("a tenant was taken for Google")
	}
}

// microsoftConnection is a person's connection of the Outlook connector.
func (w *world) microsoftCall() Call {
	c := connection(w, "outlook", "ms")
	c.Mode, c.User, c.Tenant = connector.ModeUser, account, tenant
	return Call{Connection: c, CA: w.ca, Request: model.Request{Method: "GET", ReadOnly: true,
		Path: []model.Segment{model.Lit("v1.0"), model.Lit("me"), model.Lit("messages")}}}
}

func (w *world) addMicrosoft(token string) {
	doc := w.refreshDocument(filler("rt-old"))
	doc["token_url"], doc["account"], doc["scopes"] = token, account, []string{mailRead}
	w.add("ms", vault.KindOAuthRefresh, doc)
}

// Microsoft replaces a refresh token on each use and keeps the old one working:
// the old one must not be offered again, or a stolen copy could not be told
// from a reuse.
func TestTheOldRefreshTokenIsNeverUsedAgain(t *testing.T) {
	w := newWorld(t)
	w.addMicrosoft(w.tokenPath(tenant))
	live := map[string]bool{filler("rt-old"): true}
	var offered []string
	next := 0
	w.api = func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Content-Type", "application/json")
		if !strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token") {
			io.WriteString(rw, `{"value":[]}`)
			return
		}
		w.mu.Lock()
		defer w.mu.Unlock()
		// The stub has read the body, and kept it.
		token := form(t, w.list[len(w.list)-1].body).Get("refresh_token")
		offered = append(offered, token)
		if !live[token] {
			rw.WriteHeader(400)
			io.WriteString(rw, `{"error":"invalid_grant"}`)
			return
		}
		next++
		fresh := filler("rt-" + strings.Repeat("n", next))
		live[fresh] = true // and the old one still works
		io.WriteString(rw, grantBody(filler("at"+strings.Repeat("n", next)), fresh))
	}
	for i := range 4 {
		if err := w.send(w.microsoftCall()); err != nil {
			t.Fatalf("call %d: %v; offered %d %q", i, err, len(offered), w.history())
		}
		w.clock.Advance(2 * time.Hour)
	}
	seen := map[string]bool{}
	for _, token := range offered {
		if seen[token] {
			t.Fatalf("a refresh token was offered twice: %d offers", len(offered))
		}
		seen[token] = true
	}
	if len(offered) != 4 || offered[0] != filler("rt-old") || offered[1] != filler("rt-n") {
		t.Errorf("%d offers", len(offered))
	}
	if w.storedRefresh2("ms") != filler("rt-nnnn") {
		t.Error("the newest token is not the stored one")
	}
	// What is stored is not what the old token was: it is gone from the vault.
	if got := w.storedRefresh2("ms"); got == filler("rt-old") {
		t.Error("the old token is still stored")
	}
}

func (w *world) storedRefresh2(name string) string {
	var got string
	must(w.t, w.vault.Use(name, func(c vault.Credential) error {
		got = string(c.RefreshToken.Reveal())
		return nil
	}))
	return got
}

func TestATokenOfAnotherTenantIsNeverAskedFor(t *testing.T) {
	for name, address := range map[string]func(w *world) string{
		"another tenant": func(w *world) string { return w.tokenPath(elsewhere) },
		"common":         func(w *world) string { return w.tokenPath("common") },
		"organizations":  func(w *world) string { return w.tokenPath("organizations") },
		"no tenant":      func(w *world) string { return w.stub.URL + "/token" },
		"a tail":         func(w *world) string { return w.tokenPath(tenant) + "/x" },
		"a query":        func(w *world) string { return w.tokenPath(tenant) + "?x=1" },
		"capitals":       func(w *world) string { return w.tokenPath(strings.ToUpper(tenant)) },
	} {
		w := newWorld(t)
		w.addMicrosoft(address(w))
		w.api = func(rw http.ResponseWriter, _ *http.Request) {
			io.WriteString(rw, grantBody(filler("at"), filler("rt-new")))
		}
		err := w.send(w.microsoftCall())
		var refused *model.Error
		if !errors.As(err, &refused) || refused.Code != model.CodeDenied {
			t.Errorf("%s: %v", name, err)
		}
		if n := len(w.requests("oauth2")) + len(w.requests("/token")); n != 0 {
			t.Errorf("%s: %d token requests", name, n)
		}
	}
	// An application's secret is held to the same rule.
	w := newWorld(t)
	w.add("ms-app", vault.KindOAuthClient, map[string]any{"client_id": "id:1", "client_secret": filler("cs"), "client_auth": "body",
		"token_url": w.tokenPath(elsewhere), "scopes": []string{"https://graph.microsoft.com/.default"}})
	call := w.microsoftCall()
	call.Connection.Credential, call.Connection.Mode, call.Connection.User, call.Connection.Mailbox = "ms-app", connector.ModeShared, "", account
	w.api = func(rw http.ResponseWriter, _ *http.Request) { io.WriteString(rw, grantBody(filler("at"), "")) }
	if err := w.send(call); code(err) != model.CodeDenied || len(w.requests("oauth2")) != 0 {
		t.Errorf("an application of another tenant: %v", err)
	}
}

// An application acts with its own secret, and the call carries the token that
// the secret bought.
func TestAnApplicationIsGivenATokenForItsMailbox(t *testing.T) {
	w := newWorld(t)
	scope := "https://graph.microsoft.com/.default"
	w.add("ms-app", vault.KindOAuthClient, map[string]any{"client_id": "id:1", "client_secret": filler("cs"), "client_auth": "body",
		"token_url": w.tokenPath(tenant), "scopes": []string{scope}})
	w.api = func(rw http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token") {
			io.WriteString(rw, grantBody(filler("app"), ""))
			return
		}
		io.WriteString(rw, `{"value":[]}`)
	}
	call := w.microsoftCall()
	call.Connection.Credential, call.Connection.Mode, call.Connection.User, call.Connection.Mailbox = "ms-app", connector.ModeShared, "", account
	call.Request.Path = []model.Segment{model.Lit("v1.0"), model.Lit("users"), model.Arg(account), model.Lit("messages")}
	must(t, w.send(call))
	asked := form(t, w.requests("oauth2")[0].body)
	if asked.Get("grant_type") != "client_credentials" || asked.Get("scope") != scope || asked.Get("client_secret") != filler("cs") || asked.Get("refresh_token") != "" {
		t.Errorf("%v", asked)
	}
	if got := w.requests("/messages")[0].header.Get("Authorization"); got != "Bearer "+filler("app") {
		t.Errorf("%q", got)
	}
	// A person's credential is not for an application's connection, nor the other way round.
	w.addMicrosoft(w.tokenPath(tenant))
	call.Connection.Credential = "ms"
	if err := w.send(call); code(err) != model.CodeDenied {
		t.Errorf("a refresh token for an application: %v", err)
	}
	person := w.microsoftCall()
	person.Connection.Credential = "ms-app"
	if err := w.send(person); code(err) != model.CodeDenied {
		t.Errorf("a client secret for a person: %v", err)
	}
}

// A Microsoft connection with no base address goes to Graph and nowhere else,
// whatever the credential's other origins are.
func TestMicrosoftsOwnOriginByDefault(t *testing.T) {
	for _, name := range []string{"outlook", "outlookcalendar"} {
		w := newWorld(t)
		w.addMicrosoft(w.tokenPath(tenant))
		w.api = func(rw http.ResponseWriter, _ *http.Request) { io.WriteString(rw, grantBody(filler("at"), "")) }
		call := w.microsoftCall()
		call.Connection.Connector, call.Connection.BaseURL = name, ""
		err := w.send(call)
		if !errors.Is(err, egress.ErrOrigin) || !strings.Contains(err.Error(), `"https://graph.microsoft.com"`) {
			t.Errorf("%s: %v", name, err)
		}
		if n := len(w.requests("/messages")); n != 0 {
			t.Errorf("%s: %d calls", name, n)
		}
	}
}
