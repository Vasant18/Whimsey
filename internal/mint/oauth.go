package mint

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"errors"
	"net/url"
	"strings"

	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/egress"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/vault"
)

const (
	formType = "application/x-www-form-urlencoded"
	jsonType = "application/json"
)

type pair struct {
	key   string
	value []byte
}

// jsonObject writes pairs as a JSON object without making a string of a value.
// The caller overwrites it.
func jsonObject(pairs ...pair) ([]byte, error) {
	size := 2
	for _, p := range pairs {
		size += 6*len(p.value) + len(p.key) + 8
	}
	out := append(make([]byte, 0, size), '{')
	var err error
	for i, p := range pairs {
		if i > 0 {
			out = append(out, ',')
		}
		out = append(append(append(out, '"'), p.key...), '"', ':')
		if out, err = jsontext.AppendQuote(out, p.value); err != nil {
			clear(out[:cap(out)])
			return nil, err
		}
	}
	return append(out, '}'), nil
}

// refreshed gives an access token from a refresh token.
func (m *Minter) refreshed(ctx context.Context, c Call) (token egress.Token, key string, err error) {
	unlock, err := m.lock(ctx, c.Connection.Credential)
	if err != nil {
		return egress.Token{}, "", err
	}
	defer unlock()
	generation := m.generation()
	err = m.vault.Use(c.Connection.Credential, func(cred vault.Credential) error {
		if cred.Kind != vault.KindOAuthRefresh {
			return refuse(model.CodeDenied, "this connection needs an oauth-refresh credential")
		}
		if err := inTenant(cred, c.Connection); err != nil {
			return err
		}
		// The approver reads the connection's user as who acts.
		if cred.Account != "" && !strings.EqualFold(cred.Account, c.Connection.User) {
			return refuse(model.CodeDenied, "the credential was connected as another account than the connection's user")
		}
		current := identity(cred, cred.RefreshToken.Reveal())
		if m.isLost(current) {
			return reconnect()
		}
		key = digest([]byte(current), c.CA)
		var ok bool
		if token, ok = m.cached(key); ok {
			return nil
		}
		grant, next, err := m.exchangeRefresh(ctx, c, cred)
		if err != nil {
			return err
		}
		defer clear(grant.access)
		key = digest([]byte(next), c.CA)
		marks, err := m.know(cred.Name, grant.access)
		if err != nil {
			return err
		}
		token = egress.NewToken(grant.access, egress.SealedBy(cred))
		if grant.lifetime > 0 {
			m.keep(generation, key, token, marks, m.clock.Now().Add(grant.lifetime))
		}
		return nil
	})
	return token, key, err
}

// inTenant holds a connection that names a tenant to a credential whose token
// address is that tenant's: a token of another directory is never asked for.
func inTenant(cred vault.Credential, c connector.Connection) error {
	if c.Tenant == "" {
		return nil
	}
	if !tenantToken(cred.TokenURL, c.Tenant) {
		return refuse(model.CodeDenied, "the credential's token address is not the connection's tenant's")
	}
	return nil
}

// tenantToken reports whether a token address is that of the tenant's own
// token endpoint, with the tenant named and not "common" or "organizations".
func tenantToken(address, tenant string) bool {
	u, err := url.Parse(address)
	return err == nil && u.RawQuery == "" && u.Fragment == "" && u.User == nil && u.EscapedPath() == "/"+tenant+"/oauth2/v2.0/token"
}

func reconnect() *Error {
	return refuse(model.CodeNeedsReconnect, "the refresh token was lost or revoked; connect the account again")
}

func (m *Minter) isLost(id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lost[id]
}

// spent marks a refresh token that may no longer work, until it is replaced.
func (m *Minter) spent(id string) *Error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.lost[id] = true
	return reconnect()
}

// refreshRequest is the request for a new access token, in the form the
// credential says its provider documents.
func refreshRequest(cred vault.Credential) (body []byte, contentType string, err error) {
	if cred.BodyFormat == "json" {
		body, err = jsonObject(pair{"grant_type", []byte("refresh_token")}, pair{"refresh_token", cred.RefreshToken.Reveal()},
			pair{"client_id", []byte(cred.ClientID)}, pair{"client_secret", cred.ClientSecret.Reveal()})
		return body, jsonType, err
	}
	return []byte(url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {string(cred.RefreshToken.Reveal())},
		"client_id":     {cred.ClientID},
		"client_secret": {string(cred.ClientSecret.Reveal())},
	}.Encode()), formType, nil
}

// exchangeRefresh offers the refresh token once. It returns the grant and the
// identity of the credential as it is now stored.
func (m *Minter) exchangeRefresh(ctx context.Context, c Call, cred vault.Credential) (grant, string, error) {
	name, from := cred.Name, cred.Version
	current := identity(cred, cred.RefreshToken.Reveal())
	fail := func(err error) (grant, string, error) { return grant{}, "", err }
	body, contentType, err := refreshRequest(cred)
	if err != nil {
		return fail(refuse(model.CodeInternal, "the token request cannot be written"))
	}
	defer clear(body)
	if err := m.journal.RefreshStart(name, from); err != nil {
		return fail(refuse(model.CodeChainUnavailable, "the exchange cannot be recorded"))
	}
	// unchanged records that the stored token is still the one to use.
	unchanged := func(out *Error) (grant, string, error) {
		if err := m.journal.RefreshDone(name, from, from); err != nil {
			return fail(refuse(model.CodeChainUnavailable, "the exchange cannot be recorded"))
		}
		return fail(out)
	}
	// A caller that goes away must not cut off an answer that holds the only
	// copy of the next token. Egress still bounds the time.
	response, err := m.net.Exchange(context.WithoutCancel(ctx), egress.Exchange{
		Conn: c.Connection.Name, URL: cred.TokenURL, RootCAs: c.CA, Sealed: egress.SealedBy(cred), Body: body,
		Header: map[string]string{"Accept": "application/json", "Content-Type": contentType},
	})
	if err != nil {
		var e *egress.Error
		if errors.As(err, &e) && !e.Sent {
			return unchanged(unreached("the token request", err))
		}
		return fail(m.spent(current))
	}
	defer clear(response.Body)
	switch status := response.Status; {
	case status == 200:
	case status == 429:
		return unchanged(refuse(model.CodeUpstreamRateLimited, "the provider is limiting token requests"))
	case status == 503:
		return unchanged(refuse(model.CodeUpstreamError, "the token endpoint is unavailable"))
	case status >= 400 && status < 500 && oauthError(response.Body) != "invalid_grant":
		return unchanged(refuse(model.CodeUpstreamForbidden, "the provider refused the client"))
	default:
		return fail(m.spent(current))
	}

	answer, err := parseObject(response.Body, "access_token", "token_type", "expires_in", "refresh_token")
	if err != nil {
		return fail(m.spent(current))
	}
	defer answer.wipe()
	next, present, ok := answer.text("refresh_token")
	defer clear(next)
	if present && (!ok || len(next) == 0) {
		return fail(m.spent(current))
	}
	// Known even if it is never used: it is live at the provider. One too short
	// to know is refused where it is used.
	if access, _, ok := answer.text("access_token"); ok {
		_, _ = m.know(name, access)
		clear(access)
	}
	if present {
		if _, err := m.know(name, next); err != nil {
			return fail(m.spent(current))
		}
	}
	// The new token is stored before anything else in the answer is looked at.
	stored, to := current, from
	if present && !bytes.Equal(next, cred.RefreshToken.Reveal()) {
		info, err := m.vault.Replace(name, from, next)
		if errors.Is(err, vault.ErrVersionChanged) {
			return unchanged(refuse(model.CodeUpstreamError, "the credential was changed during the exchange; call again"))
		}
		if err != nil {
			return fail(m.spent(current))
		}
		stored, to = identity(cred, next), info.Version
	}
	if err := m.journal.RefreshDone(name, from, to); err != nil {
		return fail(refuse(model.CodeChainUnavailable, "the exchange cannot be recorded"))
	}
	g, err := answer.grant()
	if err != nil {
		return fail(refuse(model.CodeUpstreamError, "the access token is not used: "+err.Error()))
	}
	return g, stored, nil
}

// client gives an access token from client credentials.
func (m *Minter) client(ctx context.Context, c Call) (token egress.Token, key string, err error) {
	unlock, err := m.lock(ctx, c.Connection.Credential)
	if err != nil {
		return egress.Token{}, "", err
	}
	defer unlock()
	generation := m.generation()
	err = m.vault.Use(c.Connection.Credential, func(cred vault.Credential) error {
		if cred.Kind != vault.KindOAuthClient {
			return refuse(model.CodeDenied, "client-credentials needs an oauth-client credential")
		}
		if err := inTenant(cred, c.Connection); err != nil {
			return err
		}
		key = digest([]byte(identity(cred, nil)), c.CA)
		var ok bool
		if token, ok = m.cached(key); ok {
			return nil
		}
		form := url.Values{"grant_type": {"client_credentials"}}
		if len(cred.Scopes) > 0 {
			form.Set("scope", strings.Join(cred.Scopes, " "))
		}
		x := egress.Exchange{
			Conn: c.Connection.Name, URL: cred.TokenURL, RootCAs: c.CA, Sealed: egress.SealedBy(cred),
			Header: map[string]string{"Accept": "application/json", "Content-Type": formType},
		}
		if cred.ClientAuth == "body" {
			form.Set("client_id", cred.ClientID)
			form.Set("client_secret", string(cred.ClientSecret.Reveal()))
		} else {
			// RFC 6749 section 2.3.1 form-encodes both before Basic.
			x.BasicUser, x.BasicKey = url.QueryEscape(cred.ClientID), url.QueryEscape(string(cred.ClientSecret.Reveal()))
		}
		x.Body = []byte(form.Encode())
		response, err := m.net.Exchange(ctx, x)
		if err != nil {
			return unreached("the token request", err)
		}
		defer clear(response.Body)
		switch status := response.Status; {
		case status == 200:
		case status == 429:
			return refuse(model.CodeUpstreamRateLimited, "the provider is limiting token requests")
		case status >= 400 && status < 500:
			return refuse(model.CodeUpstreamForbidden, "the provider refused the client")
		default:
			return refuse(model.CodeUpstreamError, "the token endpoint failed")
		}
		g, err := parseGrant(response.Body)
		if err != nil {
			return refuse(model.CodeUpstreamError, "the access token is not used: "+err.Error())
		}
		defer clear(g.access)
		marks, err := m.know(cred.Name, g.access)
		if err != nil {
			return err
		}
		token = egress.NewToken(g.access, egress.SealedBy(cred))
		if g.lifetime > 0 {
			m.keep(generation, key, token, marks, m.clock.Now().Add(g.lifetime))
		}
		return nil
	})
	return token, key, err
}

// Revoke asks the provider to revoke a stored refresh token. asked is false if
// the credential has no such call.
func (m *Minter) Revoke(ctx context.Context, credential string, ca []byte) (asked bool, err error) {
	unlock, err := m.lock(ctx, credential)
	if err != nil {
		return false, err
	}
	defer unlock()
	err = m.vault.Use(credential, func(cred vault.Credential) error {
		if cred.Kind != vault.KindOAuthRefresh || cred.RevokeURL == "" {
			return nil
		}
		asked = true
		body := []byte(url.Values{"token": {string(cred.RefreshToken.Reveal())}}.Encode())
		defer clear(body)
		response, err := m.net.Exchange(ctx, egress.Exchange{
			Conn: credential, URL: cred.RevokeURL, RootCAs: ca, Sealed: egress.SealedBy(cred),
			Header: map[string]string{"Content-Type": formType, "Accept": "application/json"}, Body: body,
		})
		if err != nil {
			return refuse(model.CodeUpstreamError, "the provider could not be asked to revoke the token")
		}
		if response.Status < 200 || response.Status > 299 {
			return refuse(model.CodeUpstreamError, "the provider did not revoke the token")
		}
		return nil
	})
	return asked, err
}
