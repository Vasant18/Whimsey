//go:build unix

package mint

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/vault"
)

const (
	siteA = "a1b2c3d4-2222-3333-4444-5555555555ee"
	siteB = "f6e5d4c3-7777-8888-9999-0000000000dd"
)

// atlassianWorld has a token endpoint that grants asked and an account endpoint
// that answers who and sites.
func (w *world) atlassianWorld(who map[string]any, sites []string, scope string) {
	w.handle(func(rw http.ResponseWriter, _ *http.Request, _ string) {
		rw.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(rw).Encode(map[string]any{
			"access_token": filler("at"), "refresh_token": filler("rt-new"), "expires_in": 3600, "token_type": "Bearer", "scope": scope,
		})
	})
	w.api = func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/me":
			_ = json.NewEncoder(rw).Encode(who)
		case "/oauth/token/accessible-resources":
			list := []map[string]any{}
			for _, id := range sites {
				list = append(list, map[string]any{"id": id, "url": "https://x.atlassian.net", "name": "x"})
			}
			_ = json.NewEncoder(rw).Encode(list)
		default:
			rw.WriteHeader(404)
		}
	}
}

func (w *world) atlassianSignIn() SignIn {
	return SignIn{
		ClientID: "client-1", ClientSecret: []byte(filler("cs")), TokenURL: w.stub.URL + "/token", Code: []byte("code-1"),
		RedirectURI: "http://127.0.0.1:17951/callback", Scopes: []string{"read:jira-work"}, Account: account, CA: w.ca,
		BodyFormat: "json", NoPKCE: true, NoRevoke: true, Atlassian: &AtlassianSite{CloudID: siteA, APIBase: w.stub.URL},
	}
}

// tokenRequests are those to the token endpoint, not to what sits below it.
func tokenRequests(w *world) []request {
	var found []request
	for _, r := range w.requests("/token") {
		if r.path == "/token" {
			found = append(found, r)
		}
	}
	return found
}

func me() map[string]any { return map[string]any{"account_id": "a1", "email": "Support@acme.example"} }

const granted = "read:jira-work offline_access read:me"

func TestAnAtlassianSignInIsExchangedOnce(t *testing.T) {
	w := newWorld(t)
	w.atlassianWorld(me(), []string{siteA}, granted)
	document, err := w.exchange(w.atlassianSignIn(), w.to())
	must(t, err)
	var got map[string]any
	must(t, json.Unmarshal(document, &got))
	if got["body_format"] != "json" || got["refresh_token"] != filler("rt-new") || got["revoke_url"] != nil || got["account"] != account {
		t.Fatalf("the document: %v", len(got))
	}
	sent := tokenRequests(w)
	if len(sent) != 1 || !strings.HasPrefix(sent[0].header.Get("Content-Type"), "application/json") {
		t.Fatal(len(sent), "token requests")
	}
	var asked map[string]string
	must(t, json.Unmarshal([]byte(sent[0].body), &asked))
	want := map[string]string{"grant_type": "authorization_code", "code": "code-1", "client_id": "client-1", "client_secret": filler("cs"), "redirect_uri": "http://127.0.0.1:17951/callback"}
	if len(asked) != len(want) {
		t.Fatal("the token request:", len(asked), "fields")
	}
	for k, v := range want {
		if asked[k] != v {
			t.Errorf("%s of the token request", k)
		}
	}
	for _, path := range []string{"/me", "/oauth/token/accessible-resources"} {
		r := w.requests(path)
		if len(r) != 1 || r[0].method != "GET" || r[0].header.Get("Authorization") != "Bearer "+filler("at") {
			t.Errorf("%s: %d requests", path, len(r))
		}
	}
}

func TestASignInThatReachesOtherSitesIsRefused(t *testing.T) {
	for name, sites := range map[string][]string{
		"two sites":        {siteA, siteB},
		"the other site":   {siteB},
		"no site":          {},
		"the same twice":   {siteA, siteA},
		"another first":    {siteB, siteA},
		"a site with case": {strings.ToUpper(siteA)},
	} {
		w := newWorld(t)
		w.atlassianWorld(me(), sites, granted)
		document, err := w.exchange(w.atlassianSignIn(), w.to())
		if err == nil || document != nil || code(err) != model.CodeUpstreamError {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestAnAtlassianSignInThatDoesNotSayWhoOrWhatIsRefused(t *testing.T) {
	for name, c := range map[string]struct {
		who    map[string]any
		scopes string
	}{
		"another account":              {map[string]any{"email": "me@acme.example"}, granted},
		"another of one length":        {map[string]any{"email": "suppory@acme.example"}, granted},
		"one that folds into it":       {map[string]any{"email": "\u017Fupport@acme.example"}, granted},
		"no email":                     {map[string]any{"account_id": "a1"}, granted},
		"an email that is not text":    {map[string]any{"email": 7}, granted},
		"a scope short":                {me(), "offline_access read:me"},
		"no refresh scope":             {me(), "read:jira-work read:me"},
		"no scope to read who":         {me(), "read:jira-work offline_access"},
		"neither of the two":           {me(), "read:jira-work"},
		"a scope more":                 {me(), granted + " write:jira-work"},
		"no refresh scope but another": {me(), "read:jira-work offline_access read:me manage:jira-project"},
	} {
		w := newWorld(t)
		w.atlassianWorld(c.who, []string{siteA}, c.scopes)
		if document, err := w.exchange(w.atlassianSignIn(), w.to()); err == nil || document != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	w := newWorld(t)
	w.atlassianWorld(me(), []string{siteA}, granted)
	for _, path := range []string{"/me", "/oauth/token/accessible-resources"} {
		inner := w.api
		w.api = func(rw http.ResponseWriter, r *http.Request) {
			if r.URL.Path == path {
				rw.WriteHeader(500)
			}
			inner(rw, r)
		}
		if document, err := w.exchange(w.atlassianSignIn(), w.to()); err == nil || document != nil {
			t.Errorf("an answer of %s that fails: %v", path, err)
		}
		w.api = inner
	}
}

func TestAnAtlassianSignInHasItsOwnForm(t *testing.T) {
	for name, change := range map[string]func(*SignIn){
		"a cloud ID that is not a UUID":    func(s *SignIn) { s.Atlassian.CloudID = "mysite" },
		"an upper case cloud ID":           func(s *SignIn) { s.Atlassian.CloudID = strings.ToUpper(siteA) },
		"a form body":                      func(s *SignIn) { s.BodyFormat = "" },
		"a verifier":                       func(s *SignIn) { s.NoPKCE = false; s.Verifier = []byte(strings.Repeat("v", 43)) },
		"a revoke call":                    func(s *SignIn) { s.NoRevoke = false; s.RevokeURL = s.TokenURL },
		"an API address with a path":       func(s *SignIn) { s.Atlassian.APIBase += "/ex" },
		"an API address of another origin": func(s *SignIn) { s.Atlassian.APIBase = "https://api.other.example" },
		"an API address that is not https": func(s *SignIn) { s.Atlassian.APIBase = "http://127.0.0.1:9" },
	} {
		w := newWorld(t)
		w.atlassianWorld(me(), []string{siteA}, granted)
		s := w.atlassianSignIn()
		change(&s)
		if _, err := w.exchange(s, w.to()); err == nil {
			t.Errorf("%s: no error", name)
		}
		if n := len(w.requests("")); n != 0 {
			t.Errorf("%s: %d requests were made, and the code is spent", name, n)
		}
	}
}

func (w *world) addWith(name string, kind vault.Kind, origins []string, document map[string]any) {
	w.t.Helper()
	b, err := json.Marshal(document)
	must(w.t, err)
	_, err = w.vault.Add(name, kind, origins, []string{"127.0.0.0/8"}, b)
	must(w.t, err)
}

func (w *world) atlassianCall(name string, mode connector.Mode) Call {
	c := connection(w, "jira", name)
	c.Mode = mode
	if mode == connector.ModeUser {
		c.User, c.Agents = account, []string{"triage-bot"}
	}
	return Call{Connection: c, CA: w.ca, Request: model.Request{Method: "GET", ReadOnly: true,
		Path: []model.Segment{model.Lit("ex"), model.Lit("jira"), model.Arg(siteA), model.Lit("rest"), model.Lit("api"), model.Lit("3"), model.Lit("search"), model.Lit("jql")}}}
}

func (w *world) service(extra map[string]any) map[string]any {
	d := map[string]any{"client_id": "svc-1", "client_secret": filler("cs"), "token_url": w.stub.URL + "/token", "client_auth": "body"}
	for k, v := range extra {
		d[k] = v
	}
	return d
}

func (w *world) person(extra map[string]any) map[string]any {
	d := w.refreshDocument(filler("rt-old"))
	d["account"], d["body_format"] = account, "json"
	for k, v := range extra {
		d[k] = v
	}
	return d
}

func TestAServiceAccountAsksForATokenWithTheSecretInTheBody(t *testing.T) {
	w := newWorld(t)
	w.handle(oauth(200, grantBody(filler("at"), "")))
	w.addWith("svc", vault.KindOAuthClient, []string{w.stub.URL}, w.service(nil))
	must(t, w.send(w.atlassianCall("svc", connector.ModeShared)))
	sent := tokenRequests(w)
	if len(sent) != 1 || sent[0].header.Get("Authorization") != "" || !strings.HasPrefix(sent[0].header.Get("Content-Type"), formType) {
		t.Fatal("the token request")
	}
	f := form(t, sent[0].body)
	if len(f) != 3 || f.Get("grant_type") != "client_credentials" || f.Get("client_id") != "svc-1" || f.Get("client_secret") != filler("cs") {
		t.Fatal("the form:", len(f), "fields")
	}
	api := w.requests("/ex/jira/")
	if len(api) != 1 || api[0].header.Get("Authorization") != "Bearer "+filler("at") {
		t.Fatal("the call")
	}
}

func TestAnAtlassianRefreshTokenIsNeverOfferedAgain(t *testing.T) {
	w := newWorld(t)
	w.handle(oauth(200, grantBody(filler("at"), filler("rt-next"))))
	w.addWith("google", vault.KindOAuthRefresh, []string{w.stub.URL}, w.person(nil))
	call := w.atlassianCall("google", connector.ModeUser)
	must(t, w.send(call))
	w.clock.Advance(2 * time.Hour)
	w.handle(oauth(200, grantBody(filler("at2"), filler("rt-last"))))
	must(t, w.send(call))
	sent := tokenRequests(w)
	if len(sent) != 2 {
		t.Fatal(len(sent), "token requests")
	}
	var first, second map[string]string
	must(t, json.Unmarshal([]byte(sent[0].body), &first))
	must(t, json.Unmarshal([]byte(sent[1].body), &second))
	if len(first) != 4 || first["grant_type"] != "refresh_token" || first["refresh_token"] != filler("rt-old") || second["refresh_token"] != filler("rt-next") {
		t.Fatal("the refresh tokens offered")
	}
	if !strings.HasPrefix(sent[0].header.Get("Content-Type"), jsonType) {
		t.Fatal("not a JSON body")
	}
	if w.storedRefresh() != filler("rt-last") {
		t.Fatal("the last token is not the one stored")
	}
}

func TestAScopedAPITokenIsSentWithBasicAuth(t *testing.T) {
	w := newWorld(t)
	w.addWith("key", vault.KindAPIKey, []string{w.stub.URL}, map[string]any{"value": filler("ak")})
	call := w.atlassianCall("key", connector.ModeShared)
	call.Connection.Auth = connector.Auth{Kind: "basic", Username: account}
	must(t, w.send(call))
	api := w.requests("/ex/jira/")
	if len(api) != 1 || api[0].header.Get("Authorization") != "Basic "+base64Of(account+":"+filler("ak")) {
		t.Fatal("the call")
	}
}

func base64Of(s string) string {
	const digits = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	b, out := []byte(s), []byte{}
	for i := 0; i < len(b); i += 3 {
		var n uint32
		chunk := b[i:min(i+3, len(b))]
		for j := 0; j < 3; j++ {
			n <<= 8
			if j < len(chunk) {
				n |= uint32(chunk[j])
			}
		}
		for j := 0; j < 4; j++ {
			if j <= len(chunk) {
				out = append(out, digits[(n>>(18-6*uint(j)))&63])
			} else {
				out = append(out, '=')
			}
		}
	}
	return string(out)
}

func TestAnAtlassianCredentialIsHeldToItsKind(t *testing.T) {
	type try struct {
		kind    vault.Kind
		origins func(*world) []string
		doc     func(*world) map[string]any
		mode    connector.Mode
		auth    connector.Auth
	}
	stub := func(w *world) []string { return []string{w.stub.URL} }
	basic := connector.Auth{Kind: "basic", Username: account}
	for name, c := range map[string]try{
		"a service account in a user connection": {vault.KindOAuthClient, stub, func(w *world) map[string]any { return w.service(nil) }, connector.ModeUser, connector.Auth{}},
		"a sign-in in a shared connection":       {vault.KindOAuthRefresh, stub, func(w *world) map[string]any { return w.person(nil) }, connector.ModeShared, connector.Auth{}},
		"a client sent in a Basic header":        {vault.KindOAuthClient, stub, func(w *world) map[string]any { return w.service(map[string]any{"client_auth": "basic"}) }, connector.ModeShared, connector.Auth{}},
		"a client with scopes":                   {vault.KindOAuthClient, stub, func(w *world) map[string]any { return w.service(map[string]any{"scopes": []string{"read:jira-work"}}) }, connector.ModeShared, connector.Auth{}},
		"a refresh with a form body":             {vault.KindOAuthRefresh, stub, func(w *world) map[string]any { return w.person(map[string]any{"body_format": "form"}) }, connector.ModeUser, connector.Auth{}},
		"an API token with no auth":              {vault.KindAPIKey, stub, func(w *world) map[string]any { return map[string]any{"value": filler("ak")} }, connector.ModeShared, connector.Auth{}},
		"an API token sent as a bearer":          {vault.KindAPIKey, stub, func(w *world) map[string]any { return map[string]any{"value": filler("ak")} }, connector.ModeShared, connector.Auth{Kind: "bearer"}},
		"a service account with auth":            {vault.KindOAuthClient, stub, func(w *world) map[string]any { return w.service(nil) }, connector.ModeShared, basic},
		"a key that may go to a third host": {vault.KindAPIKey, func(w *world) []string { return []string{w.stub.URL, "https://other.example"} },
			func(w *world) map[string]any { return map[string]any{"value": filler("ak")} }, connector.ModeShared, basic},
		"a client that may go to a third host": {vault.KindOAuthClient, func(w *world) []string { return []string{w.stub.URL, "https://other.example"} },
			func(w *world) map[string]any { return w.service(nil) }, connector.ModeShared, connector.Auth{}},
	} {
		w := newWorld(t)
		w.handle(oauth(200, grantBody(filler("at"), filler("rt-next"))))
		w.addWith("cred", c.kind, c.origins(w), c.doc(w))
		call := w.atlassianCall("cred", c.mode)
		call.Connection.Auth = c.auth
		if err := w.send(call); code(err) != model.CodeDenied {
			t.Errorf("%s: %v", name, err)
		}
		if n := len(w.requests("")); n != 0 {
			t.Errorf("%s: %d requests were made", name, n)
		}
	}
}

func TestAnAtlassianCallHasNoOtherAuthOrAddress(t *testing.T) {
	w := newWorld(t)
	w.addWith("key", vault.KindAPIKey, []string{w.stub.URL}, map[string]any{"value": filler("ak")})
	call := w.atlassianCall("key", connector.ModeShared)
	call.Connection.Auth = connector.Auth{Kind: "basic", Username: account}
	call.Connection.BaseURL = ""
	if _, err := w.m.Send(context.Background(), call); err == nil {
		t.Fatal("the stub is not Atlassian's address")
	}
	if n := len(w.requests("")); n != 0 {
		t.Fatalf("%d requests", n)
	}
}

// A code and a refresh token go in a JSON body, client credentials in a form
// with the secret in it, as each is documented, and none of them sends what its
// own form does not have.
func TestAnAtlassianTokenRequestHasOnlyItsOwnFields(t *testing.T) {
	w := newWorld(t)
	w.atlassianWorld(me(), []string{siteA}, granted)
	_, err := w.exchange(w.atlassianSignIn(), w.to())
	must(t, err)
	w.handle(oauth(200, grantBody(filler("at"), filler("rt-next"))))
	w.addWith("google", vault.KindOAuthRefresh, []string{w.stub.URL}, w.person(nil))
	must(t, w.send(w.atlassianCall("google", connector.ModeUser)))
	w.addWith("svc", vault.KindOAuthClient, []string{w.stub.URL}, w.service(nil))
	must(t, w.send(w.atlassianCall("svc", connector.ModeShared)))

	sent := tokenRequests(w)
	if len(sent) != 3 {
		t.Fatal(len(sent), "token requests")
	}
	for i, c := range []struct {
		kind   string
		format string
		fields []string
	}{
		{"authorization_code", jsonType, []string{"grant_type", "code", "client_id", "client_secret", "redirect_uri"}},
		{"refresh_token", jsonType, []string{"grant_type", "refresh_token", "client_id", "client_secret"}},
		{"client_credentials", formType, []string{"grant_type", "client_id", "client_secret"}},
	} {
		if got := sent[i].header.Get("Content-Type"); !strings.HasPrefix(got, c.format) {
			t.Errorf("%s: sent as %s", c.kind, got)
		}
		var fields []string
		if c.format == jsonType {
			var asked map[string]string
			must(t, json.Unmarshal([]byte(sent[i].body), &asked))
			for k := range asked {
				fields = append(fields, k)
			}
			if asked["grant_type"] != c.kind {
				t.Errorf("%s: asked for %s", c.kind, asked["grant_type"])
			}
		} else {
			for k := range form(t, sent[i].body) {
				fields = append(fields, k)
			}
		}
		for _, want := range c.fields {
			if !slices.Contains(fields, want) {
				t.Errorf("%s has no %s", c.kind, want)
			}
		}
		if len(fields) != len(c.fields) {
			t.Errorf("%s has %d fields, not %d", c.kind, len(fields), len(c.fields))
		}
	}
}
