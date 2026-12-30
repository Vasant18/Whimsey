package mint

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/Vasant18/whimsey/internal/egress"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/vault"
)

// SignIn is what a person's consent in a browser gave the command line, to be
// exchanged for a refresh token.
type SignIn struct {
	ClientID     string `json:"client_id"`
	ClientSecret []byte `json:"client_secret"`
	TokenURL     string `json:"token_url"`
	RevokeURL    string `json:"revoke_url"`

	Code        []byte   `json:"code"`
	Verifier    []byte   `json:"verifier"`
	RedirectURI string   `json:"redirect_uri"`
	Scopes      []string `json:"scopes"`
	// Account is the address that must have consented.
	Account string `json:"account"`
	// CA is trusted for this exchange, in place of the system's roots.
	CA []byte `json:"ca,omitempty"`

	// BodyFormat is how the code is exchanged, and how the credential's refresh
	// tokens are then asked for: "form", the default, or "json".
	BodyFormat string `json:"body_format,omitempty"`
	// NoPKCE is for a provider that documents none: no verifier is sent.
	NoPKCE bool `json:"no_pkce,omitempty"`
	// NoRevoke is for a provider with no endpoint to revoke a token at, so that
	// a missing revoke URL is said and not forgotten.
	NoRevoke bool `json:"no_revoke,omitempty"`

	// Microsoft is for the identity platform: the ID token must name Tenant,
	// and Graph, at GraphURL, must say that Account is who signed in.
	Microsoft bool   `json:"microsoft,omitempty"`
	Tenant    string `json:"tenant,omitempty"`
	GraphURL  string `json:"graph_url,omitempty"`
	// Atlassian is set for a sign-in to Jira or Confluence, which also asks
	// who consented and which sites the grant reaches.
	Atlassian *AtlassianSite `json:"atlassian,omitempty"`
}

// Destinations are where a new credential may be sent.
type Destinations struct{ Origins, AllowPrivate []string }

// identityScopes are asked besides the API's, to learn which account
// consented. Google names the second one either way.
var identityScopes = []string{"openid", "email", "https://www.googleapis.com/auth/userinfo.email"}

// microsoftScopes are asked besides the API's: the ID token, a refresh token,
// and the right to read who signed in.
var microsoftScopes = []string{"openid", "profile", "email", "offline_access", "User.Read"}

const graphScope = "https://graph.microsoft.com/"

var (
	tenantID    = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	redirectURI = regexp.MustCompile(`^http://127\.0\.0\.1:[1-9][0-9]{0,4}/callback$`)
	verifierOf  = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)
)

func visibleText(b []byte, most int) bool {
	return len(b) > 0 && len(b) <= most && !slices.ContainsFunc(b, func(c byte) bool { return c <= ' ' || c > '~' })
}

func (s SignIn) check() error {
	switch {
	case !visibleText([]byte(s.ClientID), 512) || !visibleText(s.ClientSecret, 8192):
		return errors.New("the client ID or client secret is missing")
	case !visibleText(s.Code, 2048):
		return errors.New("there is no code")
	case s.BodyFormat != "" && s.BodyFormat != "form" && s.BodyFormat != "json":
		return errors.New("the body format is form or json")
	case s.NoRevoke && s.RevokeURL != "":
		return errors.New("a revoke URL was given for a provider that has none")
	case s.NoPKCE && len(s.Verifier) > 0:
		return errors.New("a verifier was given for a provider that takes none")
	case !s.NoPKCE && !verifierOf.Match(s.Verifier):
		return errors.New("the verifier is not one of PKCE")
	case !redirectURI.MatchString(s.RedirectURI):
		return errors.New("the redirect is not to this machine")
	case len(s.Scopes) == 0 || len(s.Scopes) > 16 || slices.ContainsFunc(s.Scopes, func(v string) bool { return !visibleText([]byte(v), 256) }):
		return errors.New("the scopes are missing")
	case len(s.Account) == 0 || len(s.Account) > 254:
		return errors.New("the account is missing")
	case s.Microsoft && (!tenantID.MatchString(s.Tenant) || !tenantToken(s.TokenURL, s.Tenant)):
		return errors.New("the token address is not the tenant's own")
	case s.Microsoft && !s.NoRevoke:
		return errors.New("Microsoft has no endpoint to revoke a token at")
	case s.Microsoft && !strings.HasPrefix(s.GraphURL, "https://"):
		return errors.New("Graph is reached over https")
	case !s.Microsoft && (s.Tenant != "" || s.GraphURL != ""):
		return errors.New("a tenant and a Graph address are for Microsoft")
	}
	if s.Atlassian != nil {
		return s.atlassianCheck()
	}
	return nil
}

// SignIn exchanges a code once and returns the credential's document, which the
// caller seals and then overwrites. to is where a new credential may be sent;
// nil renews the named one, which keeps its own.
func (m *Minter) SignIn(ctx context.Context, credential string, s SignIn, to *Destinations) ([]byte, error) {
	unlock, err := m.lock(ctx, credential)
	if err != nil {
		return nil, err
	}
	defer unlock()
	if err := s.check(); err != nil {
		return nil, refuse(model.CodeBadRequest, "the sign-in is not whole: "+err.Error())
	}
	var sealed egress.Sealed
	if to == nil {
		err = m.vault.Use(credential, func(cred vault.Credential) error {
			if cred.Kind != vault.KindOAuthRefresh {
				return refuse(model.CodeBadRequest, "only an oauth-refresh credential is renewed by a sign-in")
			}
			sealed = egress.SealedBy(cred)
			return nil
		})
		if err != nil {
			return nil, err
		}
	} else {
		cred := vault.Credential{Origins: slices.Clone(to.Origins)}
		for _, p := range to.AllowPrivate {
			prefix, err := netip.ParsePrefix(p)
			if err != nil {
				return nil, refuse(model.CodeBadRequest, "a private range is not a CIDR")
			}
			cred.AllowPrivate = append(cred.AllowPrivate, prefix)
		}
		sealed = egress.SealedBy(cred)
	}
	// Both, before the code is spent: a token that cannot be revoked later is
	// not asked for.
	if !sealed.Allows(s.TokenURL) || !s.NoRevoke && !sealed.Allows(s.RevokeURL) || s.Microsoft && !sealed.Allows(s.GraphURL+"/v1.0/me") ||
		s.Atlassian != nil && !sealed.Allows(s.Atlassian.APIBase+"/me") {
		return nil, refuse(model.CodeBadRequest, "the origins of the credential must include those of the token, revoke and account URLs")
	}
	body, contentType, err := s.request()
	if err != nil {
		return nil, refuse(model.CodeBadRequest, "the sign-in is not whole: a value is not text")
	}
	defer clear(body)
	response, err := m.net.Exchange(context.WithoutCancel(ctx), egress.Exchange{
		Conn: "sign-in", URL: s.TokenURL, RootCAs: s.CA, Sealed: sealed, Body: body,
		Header: map[string]string{"Accept": "application/json", "Content-Type": contentType},
	})
	if err != nil {
		return nil, unreached("the token request", err)
	}
	defer clear(response.Body)
	switch status := response.Status; {
	case status == 200:
	case status == 429:
		return nil, refuse(model.CodeUpstreamRateLimited, "the provider is limiting token requests")
	case status >= 400 && status < 500:
		if oauthError(response.Body) == "invalid_grant" {
			return nil, refuse(model.CodeUpstreamForbidden, "the provider refused the code: start the sign-in again")
		}
		return nil, refuse(model.CodeUpstreamForbidden, "the provider refused the client")
	default:
		return nil, refuse(model.CodeUpstreamError, "the token endpoint failed")
	}
	if s.Atlassian != nil {
		return m.atlassianSignedIn(ctx, credential, s, sealed, response.Body)
	}
	return m.granted(ctx, credential, s, sealed, response.Body)
}

// request is the exchange of the code, in the form the provider documents.
func (s SignIn) request() (body []byte, contentType string, err error) {
	if s.BodyFormat == "json" {
		pairs := []pair{{"grant_type", []byte("authorization_code")}, {"code", s.Code}}
		if !s.NoPKCE {
			pairs = append(pairs, pair{"code_verifier", s.Verifier})
		}
		pairs = append(pairs, pair{"client_id", []byte(s.ClientID)}, pair{"client_secret", s.ClientSecret}, pair{"redirect_uri", []byte(s.RedirectURI)})
		body, err = jsonObject(pairs...)
		return body, jsonType, err
	}
	form := url.Values{
		"grant_type": {"authorization_code"}, "code": {string(s.Code)},
		"client_id": {s.ClientID}, "client_secret": {string(s.ClientSecret)}, "redirect_uri": {s.RedirectURI},
	}
	if !s.NoPKCE {
		form.Set("code_verifier", string(s.Verifier))
	}
	return []byte(form.Encode()), formType, nil
}

// granted reads the answer to a code and holds it to what was asked: the named
// account, and exactly the scopes asked.
func (m *Minter) granted(ctx context.Context, credential string, s SignIn, sealed egress.Sealed, data []byte) ([]byte, error) {
	fail := func(what string) ([]byte, error) { return nil, refuse(model.CodeUpstreamError, what) }
	answer, err := parseObject(data, "access_token", "token_type", "expires_in", "refresh_token", "scope", "id_token")
	if err != nil {
		return fail("the provider's answer cannot be read")
	}
	defer answer.wipe()
	g, err := answer.grant()
	if err != nil {
		return fail("the provider gave no access token that can be used")
	}
	defer clear(g.access)
	refresh, err := answer.token("refresh_token")
	if err != nil {
		return fail("the provider gave no refresh token: remove the app's access in the account's settings and sign in again")
	}
	defer clear(refresh)
	// Live at the provider from now on, whatever is decided below.
	for _, token := range [][]byte{g.access, refresh} {
		if _, err := m.know(credential, token); err != nil {
			return nil, err
		}
	}
	id, _, ok := answer.text("id_token")
	if s.Microsoft {
		if !ok || !signedInTo(id, s.ClientID, s.Tenant) {
			return fail("the sign-in is not to the tenant named, or to this application: sign in to the tenant's directory")
		}
	} else if !ok || !consented(id, s.ClientID, s.Account) {
		return fail("the account that consented is not the one named: sign in as that account")
	}
	given, _, ok := answer.text("scope")
	if !ok {
		return fail("the provider does not say what was granted")
	}
	granted, alongside := strings.Fields(string(given)), identityScopes
	if s.Microsoft {
		granted, alongside = microsoftGranted(granted), microsoftScopes
	}
	for _, scope := range s.Scopes {
		if !slices.ContainsFunc(granted, func(v string) bool { return sameScope(s.Microsoft, v, scope) }) {
			return fail("not every permission asked for was granted: allow each one when signing in")
		}
	}
	if slices.ContainsFunc(granted, func(v string) bool {
		return !slices.ContainsFunc(s.Scopes, func(a string) bool { return sameScope(s.Microsoft, v, a) }) &&
			!slices.ContainsFunc(alongside, func(a string) bool { return sameScope(s.Microsoft, v, a) })
	}) {
		return fail("the provider granted more than was asked, so the token is not kept")
	}
	if s.Microsoft {
		if err := m.whoSignedIn(ctx, s, sealed, g.access); err != nil {
			return nil, err
		}
	}

	return s.document(refresh)
}

// document is the credential the sign-in made, for the caller to seal and then
// overwrite.
func (s SignIn) document(refresh []byte) ([]byte, error) {
	fail := func(what string) ([]byte, error) { return nil, refuse(model.CodeUpstreamError, what) }
	var err error
	out := append(make([]byte, 0, 4096), '{')
	for _, field := range []struct {
		key   string
		value []byte
	}{{"client_id", []byte(s.ClientID)}, {"client_secret", s.ClientSecret}, {"refresh_token", refresh},
		{"token_url", []byte(s.TokenURL)}, {"revoke_url", []byte(s.RevokeURL)}, {"account", []byte(s.Account)}} {
		// A provider with no endpoint to revoke at has none to seal.
		if field.key == "revoke_url" && s.NoRevoke {
			continue
		}
		out = append(append(append(out, '"'), field.key...), '"', ':')
		if out, err = jsontext.AppendQuote(out, field.value); err != nil {
			return fail("a value is not text")
		}
		out = append(out, ',')
	}
	if s.BodyFormat == "json" {
		out = append(out, `"body_format":"json",`...)
	}
	out = append(out, `"scopes":[`...)
	for i, scope := range s.Scopes {
		if i > 0 {
			out = append(out, ',')
		}
		if out, err = jsontext.AppendQuote(out, scope); err != nil {
			return fail("a value is not text")
		}
	}
	return append(out, `]}`...), nil
}

// consented reads who signed in from the ID token. It came from the token
// endpoint over TLS, which is why its signature is not checked.
func consented(id []byte, client, account string) bool {
	parts := bytes.Split(id, []byte{'.'})
	if len(parts) != 3 {
		return false
	}
	payload, err := base64.RawURLEncoding.DecodeString(string(parts[1]))
	if err != nil {
		return false
	}
	claims, err := parseObject(payload, "aud", "email", "email_verified")
	if err != nil {
		return false
	}
	aud, _, ok := claims.text("aud")
	email, _, also := claims.text("email")
	var verified bool
	if json.Unmarshal(claims["email_verified"], &verified) != nil || !verified {
		return false
	}
	// The same length too: no letter outside ASCII then folds into one.
	return ok && also && string(aud) == client && len(email) == len(account) && strings.EqualFold(string(email), account)
}

// sameScope compares two names of a permission. Microsoft's are not case
// sensitive.
func sameScope(microsoft bool, a, b string) bool {
	if microsoft {
		return strings.EqualFold(a, b)
	}
	return a == b
}

// microsoftGranted writes the scopes of an answer without the resource's
// address, which an answer may or may not put before them.
func microsoftGranted(scopes []string) []string {
	out := make([]string, len(scopes))
	for i, v := range scopes {
		out[i] = strings.TrimPrefix(v, graphScope)
	}
	return out
}

// signedInTo reads from the ID token which application and which directory the
// person signed in to. It came from the token endpoint over TLS, which is why
// its signature is not checked.
func signedInTo(id []byte, client, tenant string) bool {
	parts := bytes.Split(id, []byte{'.'})
	if len(parts) != 3 {
		return false
	}
	payload, err := base64.RawURLEncoding.DecodeString(string(parts[1]))
	if err != nil {
		return false
	}
	claims, err := parseObject(payload, "aud", "tid")
	if err != nil {
		return false
	}
	aud, _, ok := claims.text("aud")
	tid, _, also := claims.text("tid")
	return ok && also && string(aud) == client && string(tid) == tenant
}

// whoSignedIn asks Graph, with the new access token, who it is for. The ID
// token's name for the account can be written by the person, so it is not
// relied on.
func (m *Minter) whoSignedIn(ctx context.Context, s SignIn, sealed egress.Sealed, access []byte) error {
	no := func(what string) error { return refuse(model.CodeUpstreamError, what) }
	token := egress.NewToken(access, sealed)
	reply, err := m.net.SendToken(ctx, "sign-in", egress.Target{BaseURL: s.GraphURL, RootCAs: s.CA}, model.Request{
		Method: "GET", ReadOnly: true, Path: []model.Segment{model.Lit("v1.0"), model.Lit("me")},
		Query:  url.Values{"$select": {"userPrincipalName"}},
		Header: map[string]string{"Accept": "application/json"},
	}, token)
	if err != nil {
		return no("Graph could not be asked who signed in")
	}
	if reply.Status != 200 {
		return no("Graph would not say who signed in: allow User.Read when signing in")
	}
	answer, err := parseObject(reply.Body, "userPrincipalName")
	if err != nil {
		return no("Graph's answer cannot be read")
	}
	defer answer.wipe()
	who, _, ok := answer.text("userPrincipalName")
	// The same length too: no letter outside ASCII then folds into one.
	if !ok || len(who) != len(s.Account) || !strings.EqualFold(string(who), s.Account) {
		return no("the account that signed in is not the one named: sign in as that account")
	}
	return nil
}
