package signin

import (
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// Where Atlassian's sign-in, token and account endpoints are, unless the client
// file says otherwise.
const (
	atlassianAuth  = "https://auth.atlassian.com/authorize"
	atlassianToken = "https://auth.atlassian.com/oauth/token"
	atlassianAPI   = "https://api.atlassian.com"
)

var atlassianScope = regexp.MustCompile(`^[a-z][a-z-]*(:[a-z][a-z-]*(\.[a-z]+)?){1,2}$`)

// IdentityScopes are asked besides the API's: a refresh token, and who consented.
var identityScopes = []string{"offline_access", "read:me"}

// AtlassianScopes checks the scopes named for Jira or Confluence.
func AtlassianScopes(names []string) ([]string, error) {
	bad := errors.New("say which permissions to ask for with --scope, each at most once, as Atlassian names them, such as read:jira-work")
	if len(names) == 0 || len(names) > 14 {
		return nil, bad
	}
	for i, n := range names {
		if !atlassianScope.MatchString(n) || len(n) > 100 || slices.Contains(names[:i], n) || n == "read:me" {
			return nil, bad
		}
	}
	return slices.Clone(names), nil
}

// ReadAtlassianApp reads the client file of an OAuth 2.0 (3LO) app: its client
// ID and secret. The addresses are Atlassian's unless the file names others.
func ReadAtlassianApp(data []byte) (App, error) {
	var file struct {
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
		AuthURI      string `json:"auth_uri"`
		TokenURI     string `json:"token_uri"`
		APIURI       string `json:"api_uri"`
	}
	bad := errors.New(`the file is not an Atlassian client file: {"client_id": "...", "client_secret": "..."}`)
	if json.Unmarshal(data, &file) != nil || file.ClientID == "" || file.ClientSecret == "" {
		return App{}, bad
	}
	app := App{ClientID: file.ClientID, ClientSecret: []byte(file.ClientSecret), AuthURL: atlassianAuth, TokenURL: atlassianToken,
		NoPKCE: true, Atlassian: true, APIBase: atlassianAPI}
	for _, o := range []struct {
		from string
		to   *string
	}{{file.AuthURI, &app.AuthURL}, {file.TokenURI, &app.TokenURL}, {file.APIURI, &app.APIBase}} {
		if o.from != "" {
			*o.to = o.from
		}
	}
	if !endpoint(app.AuthURL) || !endpoint(app.TokenURL) || !endpoint(app.APIBase) || strings.Count(app.APIBase, "/") != 2 {
		return App{}, bad
	}
	return app, nil
}

// Origins are the hosts a credential of this app is sent to: the token
// endpoint's and the gateway's.
func (a App) Origins() []string {
	var out []string
	for _, address := range []string{a.APIBase, a.TokenURL} {
		if u, err := url.Parse(address); err == nil && !slices.Contains(out, u.Scheme+"://"+u.Host) {
			out = append(out, u.Scheme+"://"+u.Host)
		}
	}
	return out
}

// atlassianQuery is the query of Atlassian's authorization address. There is no
// PKCE, no login hint and no access_type: offline_access is a scope.
func atlassianQuery(clientID, redirect, state string, ask []string) url.Values {
	return url.Values{
		"audience": {"api.atlassian.com"}, "client_id": {clientID}, "redirect_uri": {redirect}, "response_type": {"code"},
		"scope": {strings.Join(append(slices.Clone(ask), identityScopes...), " ")}, "state": {state}, "prompt": {"consent"},
	}
}
