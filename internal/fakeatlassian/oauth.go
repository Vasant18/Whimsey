package fakeatlassian

import (
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

func oauthError(status int, code, description string) (int, []byte, string, string) {
	return reply(status, map[string]any{"error": code, "error_description": description})
}

// only is true when every name of q is one of allowed, each given once.
func only(q url.Values, allowed ...string) bool {
	for name, values := range q {
		if !slices.Contains(allowed, name) || len(values) != 1 {
			return false
		}
	}
	return true
}

func (s *Server) authorize(r *http.Request) (int, []byte, string, string) {
	q := r.URL.Query()
	names := []string{"audience", "client_id", "scope", "redirect_uri", "state", "response_type", "prompt"}
	if r.Method != http.MethodGet || !only(q, names...) {
		return oauthError(400, "invalid_request", "unknown or repeated parameter")
	}
	for _, name := range names {
		if q.Get(name) == "" {
			return oauthError(400, "invalid_request", name+" is missing")
		}
	}
	switch {
	case q.Get("audience") != "api.atlassian.com":
		return oauthError(400, "invalid_request", "audience must be api.atlassian.com")
	case q.Get("client_id") != s.app.ClientID:
		return oauthError(400, "invalid_client", "unknown client")
	case q.Get("response_type") != "code" || q.Get("prompt") != "consent":
		return oauthError(400, "invalid_request", "response_type must be code and prompt consent")
	case !s.callbackOK(q.Get("redirect_uri")):
		return oauthError(400, "invalid_request", "the callback is not the one registered")
	}
	acct := s.accounts[s.consent.email]
	if acct == nil {
		return oauthError(400, "access_denied", "nobody signs in")
	}
	scopes := strings.Fields(q.Get("scope"))
	if s.grantedScopes != nil {
		scopes = s.grantedScopes
	}
	code := s.random("code")
	s.codes[code] = grant{account: acct.Email, scopes: scopes, sites: append([]string{}, s.consent.sites...), redirect: q.Get("redirect_uri")}
	back, err := url.Parse(q.Get("redirect_uri"))
	if err != nil {
		return oauthError(500, "server_error", "bad callback")
	}
	v := back.Query()
	v.Set("code", code)
	v.Set("state", q.Get("state"))
	back.RawQuery = v.Encode()
	return 302, nil, back.String(), acct.Email
}

// callbackOK reports the registered callback. An app that registered none takes
// a callback of this machine, which is for a demo and not for a test.
func (s *Server) callbackOK(uri string) bool {
	if s.app.Callback != "" {
		return uri == s.app.Callback
	}
	return regexp.MustCompile(`^http://127\.0\.0\.1:[1-9][0-9]{0,4}/callback$`).MatchString(uri)
}

func (s *Server) bearer(r *http.Request) *grant {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		return nil
	}
	g := s.access[token]
	if g == nil || !g.expiry.After(s.clock.Now()) {
		return nil
	}
	return g
}

func (s *Server) newAccess(g grant) string {
	token := s.random("at")
	g.expiry = s.clock.Now().Add(time.Hour)
	s.access[token] = &g
	return token
}

func (s *Server) token(r *http.Request, body []byte) (int, []byte, string, string) {
	if r.Method != http.MethodPost || r.URL.RawQuery != "" {
		return oauthError(400, "invalid_request", "a token request is a POST without a query")
	}
	switch r.Header.Get("Content-Type") {
	case "application/json":
		return s.jsonGrant(body)
	case "application/x-www-form-urlencoded":
		return s.clientGrant(r, body)
	}
	return oauthError(400, "invalid_request", "unsupported content type")
}

func (s *Server) jsonGrant(body []byte) (int, []byte, string, string) {
	var in map[string]string
	if err := json.Unmarshal(body, &in); err != nil {
		return oauthError(400, "invalid_request", "the body is not a JSON object of strings")
	}
	allowed := map[string][]string{
		"authorization_code": {"grant_type", "client_id", "client_secret", "code", "redirect_uri"},
		"refresh_token":      {"grant_type", "client_id", "client_secret", "refresh_token"},
	}[in["grant_type"]]
	if allowed == nil || len(in) != len(allowed) {
		return oauthError(400, "unsupported_grant_type", "the grant and its fields do not match")
	}
	for _, name := range allowed {
		if in[name] == "" {
			return oauthError(400, "invalid_request", name+" is missing")
		}
	}
	if in["client_id"] != s.app.ClientID || in["client_secret"] != s.app.ClientSecret {
		return oauthError(401, "invalid_client", "client authentication failed")
	}
	if in["grant_type"] == "authorization_code" {
		g, ok := s.codes[in["code"]]
		delete(s.codes, in["code"])
		if !ok || in["redirect_uri"] != g.redirect || !s.callbackOK(g.redirect) {
			return oauthError(403, "invalid_grant", "Unknown or invalid code.")
		}
		return s.issue(g)
	}
	old := s.refresh[in["refresh_token"]]
	if old == nil || old.rotated {
		return oauthError(403, "invalid_grant", "Unknown or invalid refresh token.")
	}
	old.rotated = true
	return s.issue(*old)
}

// issue answers a grant with an access token and a new refresh token.
func (s *Server) issue(g grant) (int, []byte, string, string) {
	g.rotated = false
	fresh := s.random("rt")
	s.refresh[fresh] = &g
	return reply(200, map[string]any{
		"access_token": s.newAccess(g), "expires_in": 3600, "token_type": "Bearer",
		"refresh_token": fresh, "scope": strings.Join(g.scopes, " "),
	})
}

func (s *Server) clientGrant(r *http.Request, body []byte) (int, []byte, string, string) {
	form, err := url.ParseQuery(string(body))
	if err != nil || !only(form, "grant_type", "client_id", "client_secret") || len(form) != 3 || form.Get("grant_type") != "client_credentials" {
		return oauthError(400, "invalid_request", "a client credentials request has a grant type, an ID and a secret")
	}
	v, ok := s.services[form.Get("client_id")]
	if !ok || v.ClientSecret != form.Get("client_secret") || r.Header.Get("Authorization") != "" {
		return oauthError(401, "invalid_client", "client authentication failed")
	}
	g := grant{account: v.Email, scopes: v.Scopes, service: true}
	return reply(200, map[string]any{
		"access_token": s.newAccess(g), "expires_in": 3600, "token_type": "Bearer", "scope": strings.Join(v.Scopes, " "),
	})
}

func (s *Server) me(r *http.Request) (int, []byte, string, string) {
	g := s.bearer(r)
	if g == nil || g.service || !slices.Contains(g.scopes, "read:me") {
		return unauthorized("Unauthorized")
	}
	a := s.accounts[g.account]
	out := map[string]any{"account_id": a.ID, "name": a.Name, "account_type": "atlassian", "account_status": "active"}
	if !s.hideEmail {
		out["email"] = a.Email
	}
	status, body, loc, _ := reply(200, out)
	return status, body, loc, a.Email
}

func (s *Server) resources(r *http.Request) (int, []byte, string, string) {
	g := s.bearer(r)
	if g == nil || g.service {
		return unauthorized("Unauthorized")
	}
	list := []map[string]any{}
	for _, cloud := range g.sites {
		if s.sites[cloud] != nil {
			list = append(list, map[string]any{"id": cloud, "url": "https://" + cloud + ".atlassian.net", "name": cloud, "scopes": g.scopes, "avatarUrl": ""})
		}
	}
	status, body, loc, _ := reply(200, list)
	return status, body, loc, g.account
}

// principal is who a gateway call is made by.
type principal struct {
	email  string
	scopes []string
	sites  []string // nil: every site of the account
}

func (s *Server) who(r *http.Request) (principal, bool) {
	if g := s.bearer(r); g != nil {
		return principal{email: g.account, scopes: g.scopes, sites: g.sites}, true
	}
	user, password, ok := r.BasicAuth()
	if ok {
		if k, found := s.apiKeys[password]; found && k.email == user && password != "" {
			return principal{email: user, scopes: k.scopes}, true
		}
	}
	return principal{}, false
}
