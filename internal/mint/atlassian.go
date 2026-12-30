package mint

import (
	"context"
	"errors"
	"net/url"
	"regexp"
	"slices"
	"strings"

	jsonv2 "encoding/json/v2"
	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/egress"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/vault"
)

// atlassianBase is the one host of every call to Jira and Confluence: the
// cloud ID is in the path, and a site's own address is never used.
const atlassianBase = "https://api.atlassian.com"

func atlassianProduct(name string) bool { return name == "jira" || name == "confluence" }

// AtlassianSite says that a sign-in is for Atlassian, and for which site.
type AtlassianSite struct {
	// CloudID is the one site the connection is for.
	CloudID string `json:"cloud_id"`
	// APIBase is where /me and the list of sites are asked: the gateway.
	APIBase string `json:"api_base"`
}

var cloudIDOf = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// originOf is the scheme and host of an address, for comparing origins.
func originOf(address string) string {
	u, err := url.Parse(address)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Scheme + "://" + u.Host)
}

// atlassian sends a call to Jira or Confluence with the credential's kind: a
// service account's client, a person's refresh token, or a scoped API token.
func (m *Minter) atlassian(ctx context.Context, c Call, target egress.Target) (egress.Reply, error) {
	no := func(message string) (egress.Reply, error) { return egress.Reply{}, refuse(model.CodeDenied, message) }
	conn := c.Connection
	var kind vault.Kind
	err := m.vault.Use(conn.Credential, func(cred vault.Credential) error {
		kind = cred.Kind
		// Nothing but the gateway and the token endpoint is ever a destination.
		allowed := []string{originOf(target.BaseURL), originOf(cred.TokenURL)}
		for _, o := range cred.Origins {
			if !slices.Contains(allowed, strings.ToLower(strings.TrimSuffix(o, "/"))) {
				return refuse(model.CodeDenied, "an Atlassian credential may be sent to the gateway and the token endpoint only")
			}
		}
		switch {
		case cred.Kind == vault.KindOAuthClient && (cred.ClientAuth != "body" || len(cred.Scopes) > 0):
			return refuse(model.CodeDenied, "a service account's client is sent with client_auth body and with no scopes: they are fixed when it is made")
		case cred.Kind == vault.KindOAuthRefresh && cred.BodyFormat != "json":
			return refuse(model.CodeDenied, "Atlassian is asked for a new token with a JSON body")
		}
		return nil
	})
	if err != nil {
		return egress.Reply{}, err
	}
	var token egress.Token
	var key string
	switch {
	case kind == vault.KindAPIKey:
		if conn.Auth.Kind != "basic" || conn.Auth.Username == "" {
			return no("a scoped API token is sent with basic auth: name the account's email as auth.username")
		}
		return m.static(ctx, c, target, conn.Auth)
	case conn.Auth != (connector.Auth{}):
		return no("only a scoped API token takes auth")
	case kind == vault.KindOAuthClient && conn.Mode == connector.ModeShared:
		token, key, err = m.client(ctx, c)
	case kind == vault.KindOAuthRefresh && conn.Mode == connector.ModeUser:
		token, key, err = m.refreshed(ctx, c)
	case kind == vault.KindOAuthClient || kind == vault.KindOAuthRefresh:
		return no("a service account acts in a shared connection, and a person's sign-in in a user connection")
	default:
		return no("this connection needs an oauth-client, oauth-refresh or api-key credential")
	}
	if err != nil {
		return egress.Reply{}, err
	}
	reply, err := m.net.SendToken(ctx, conn.Name, target, c.Request, token)
	if err == nil && reply.Status == 401 {
		m.drop(key)
	}
	return reply, err
}

func (s SignIn) atlassianCheck() error {
	a := s.Atlassian
	switch {
	case !cloudIDOf.MatchString(a.CloudID):
		return errors.New("the cloud ID is not a site's UUID")
	case originOf(a.APIBase) == "" || !strings.HasPrefix(a.APIBase, "https://") || strings.Count(a.APIBase, "/") != 2:
		return errors.New("the API address is an https origin")
	case s.BodyFormat != "json" || !s.NoPKCE || !s.NoRevoke:
		return errors.New("Atlassian takes a JSON body, no PKCE and has no revoke call")
	}
	return nil
}

// Identity scopes: asked besides the API's, for a refresh token and for who
// consented.
var atlassianIdentity = []string{"offline_access", "read:me"}

// atlassianSignedIn holds the answer to a code to what was asked: the scopes,
// the account that consented, and the one site.
func (m *Minter) atlassianSignedIn(ctx context.Context, credential string, s SignIn, sealed egress.Sealed, data []byte) ([]byte, error) {
	fail := func(what string) ([]byte, error) { return nil, refuse(model.CodeUpstreamError, what) }
	answer, err := parseObject(data, "access_token", "token_type", "expires_in", "refresh_token", "scope")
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
	for _, token := range [][]byte{g.access, refresh} {
		if _, err := m.know(credential, token); err != nil {
			return nil, err
		}
	}
	given, _, ok := answer.text("scope")
	if !ok {
		return fail("the provider does not say what was granted")
	}
	granted := strings.Fields(string(given))
	for _, scope := range append(slices.Clone(s.Scopes), atlassianIdentity...) {
		if !slices.Contains(granted, scope) {
			return fail("not every permission asked for was granted: allow each one when signing in")
		}
	}
	if slices.ContainsFunc(granted, func(v string) bool {
		return !slices.Contains(s.Scopes, v) && !slices.Contains(atlassianIdentity, v)
	}) {
		return fail("the provider granted more than was asked, so the token is not kept")
	}
	if err := m.atlassianWho(ctx, credential, s, sealed, g.access); err != nil {
		return nil, err
	}
	return s.document(refresh)
}

// atlassianWho reads who consented and which sites the grant reaches. Both are
// answers of a provider: read strictly, quoted nowhere.
func (m *Minter) atlassianWho(ctx context.Context, credential string, s SignIn, sealed egress.Sealed, access []byte) error {
	ask := func(path string) ([]byte, error) {
		response, err := m.net.Exchange(context.WithoutCancel(ctx), egress.Exchange{
			Method: "GET", Conn: "sign-in", URL: s.Atlassian.APIBase + path, RootCAs: s.CA, Sealed: sealed, Bearer: access,
			Header: map[string]string{"Accept": "application/json"},
		})
		if err != nil {
			return nil, unreached("the question of who consented", err)
		}
		if response.Status != 200 {
			return nil, refuse(model.CodeUpstreamError, "the provider does not say who consented or which sites the sign-in reaches")
		}
		return response.Body, nil
	}
	me, err := ask("/me")
	if err != nil {
		return err
	}
	defer clear(me)
	who, err := parseObject(me, "email")
	if err != nil {
		return refuse(model.CodeUpstreamError, "the provider's answer about who consented cannot be read")
	}
	defer who.wipe()
	email, _, ok := who.text("email")
	// The same length too: no letter outside ASCII then folds into one.
	if !ok || len(email) != len(s.Account) || !strings.EqualFold(string(email), s.Account) {
		return refuse(model.CodeUpstreamError, "the account that consented is not the one named, or its email is not given: sign in as that account")
	}
	list, err := ask("/oauth/token/accessible-resources")
	if err != nil {
		return err
	}
	defer clear(list)
	var sites []struct {
		ID string `json:"id"`
	}
	if jsonv2.Unmarshal(list, &sites) != nil {
		return refuse(model.CodeUpstreamError, "the provider's list of sites cannot be read")
	}
	if len(sites) != 1 || sites[0].ID != s.Atlassian.CloudID {
		return refuse(model.CodeUpstreamError, "the sign-in must reach the connection's site and no other: sign in again, choosing only that site")
	}
	return nil
}
