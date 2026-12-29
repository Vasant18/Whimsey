package mint

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Vasant18/whimsey/internal/egress"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/vault"
)

var (
	repository = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,38}/([A-Za-z0-9._-]{1,100})$`)
	right      = regexp.MustCompile(`^([a-z_]{1,64}):(read|write)$`)
)

// narrow turns a tool's rights into the permissions to ask for, none above the
// connection's maximum. An empty set would ask for all the app has.
func narrow(rights []string, most map[string]string) (map[string]string, error) {
	asked := map[string]string{}
	for _, r := range rights {
		m := right.FindStringSubmatch(r)
		if m == nil || asked[m[1]] != "" {
			return nil, errors.New("a right is not one name and read or write")
		}
		if most[m[1]] != "write" && (most[m[1]] != "read" || m[2] != "read") {
			return nil, errors.New("the tool needs more than permissions_max allows")
		}
		asked[m[1]] = m[2]
	}
	if len(asked) == 0 {
		return nil, errors.New("the tool names no right to ask for")
	}
	return asked, nil
}

// appJWT is the app's own token: RS256, ten minutes, started a minute early for
// a provider whose clock is behind.
func appJWT(key []byte, appID int64, now time.Time) ([]byte, error) {
	block, _ := pem.Decode(key)
	if block == nil {
		return nil, errors.New("not a PEM key")
	}
	defer clear(block.Bytes)
	var parsed any
	var err error
	if parsed, err = x509.ParsePKCS1PrivateKey(block.Bytes); err != nil {
		parsed, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	}
	private, ok := parsed.(*rsa.PrivateKey)
	if err != nil || !ok {
		return nil, errors.New("not an RSA key")
	}
	claims, err := json.Marshal(struct {
		IssuedAt int64  `json:"iat"`
		Expires  int64  `json:"exp"`
		Issuer   string `json:"iss"`
	}{now.Unix() - 60, now.Unix() + 540, strconv.FormatInt(appID, 10)})
	if err != nil {
		return nil, err
	}
	enc := base64.RawURLEncoding
	token := enc.AppendEncode(nil, []byte(`{"alg":"RS256","typ":"JWT"}`))
	token = enc.AppendEncode(append(token, '.'), claims)
	sum := sha256.Sum256(token)
	signature, err := rsa.SignPKCS1v15(rand.Reader, private, crypto.SHA256, sum[:])
	if err != nil {
		return nil, err
	}
	return enc.AppendEncode(append(token, '.'), signature), nil
}

// installation gives a token for the one repository of the call with the rights
// of its tool.
func (m *Minter) installation(ctx context.Context, c Call, t egress.Target) (token egress.Token, key string, err error) {
	conn := c.Connection
	no := func(message string) (egress.Token, string, error) {
		return egress.Token{}, "", refuse(model.CodeDenied, message)
	}
	parts := repository.FindStringSubmatch(c.Repository)
	if parts == nil || parts[1] == "." || parts[1] == ".." {
		return no("a repository is an owner and a name")
	}
	if !slices.ContainsFunc(conn.Bounds.Repos, func(r string) bool { return strings.EqualFold(r, c.Repository) }) {
		return no("the repository is not one the connection allows")
	}
	if conn.AppID <= 0 || conn.InstallationID <= 0 {
		return no("the connection needs app_id and installation_id")
	}
	permissions, err := narrow(c.Rights, conn.Bounds.PermissionsMax)
	if err != nil {
		return no(err.Error())
	}
	unlock, err := m.lock(ctx, conn.Credential)
	if err != nil {
		return egress.Token{}, "", err
	}
	defer unlock()
	generation := m.generation()
	err = m.vault.Use(conn.Credential, func(cred vault.Credential) error {
		if cred.Kind != vault.KindAppKey {
			return refuse(model.CodeDenied, "a github connection needs an app-key")
		}
		asked := fmt.Sprintf("github %q %q %d %d %q %v", t.BaseURL, c.CA, conn.AppID, conn.InstallationID, strings.ToLower(c.Repository), permissions)
		key = digest([]byte(identity(cred, cred.PrivateKeyPEM.Reveal())), []byte(asked))
		var ok bool
		if token, ok = m.cached(key); ok {
			return nil
		}
		jwt, err := appJWT(cred.PrivateKeyPEM.Reveal(), conn.AppID, m.clock.Now())
		if err != nil {
			return refuse(model.CodeInternal, "the app key cannot sign")
		}
		defer clear(jwt)
		if _, err := m.know(cred.Name, jwt); err != nil {
			return err
		}
		url, err := egress.Join(t.BaseURL, "app", "installations", strconv.FormatInt(conn.InstallationID, 10), "access_tokens")
		if err != nil {
			return unreached("the token request", err)
		}
		body, err := json.Marshal(map[string]any{"repositories": []string{parts[1]}, "permissions": permissions})
		if err != nil {
			return refuse(model.CodeInternal, "the token request cannot be written")
		}
		response, err := m.net.Exchange(ctx, egress.Exchange{
			Conn: conn.Name, URL: url, RootCAs: t.RootCAs, Sealed: egress.SealedBy(cred), Bearer: jwt, Body: body,
			Header: map[string]string{
				"Accept": "application/vnd.github+json", "Content-Type": "application/json", "X-GitHub-Api-Version": "2022-11-28",
			},
		})
		if err != nil {
			return unreached("the token request", err)
		}
		defer clear(response.Body)
		switch response.Status {
		case 201:
		case 401, 403, 422:
			return refuse(model.CodeUpstreamForbidden, "GitHub refused a token with these rights")
		case 404:
			return refuse(model.CodeUpstreamNotFound, "GitHub has no such installation")
		case 429:
			return refuse(model.CodeUpstreamRateLimited, "GitHub is limiting token requests")
		default:
			return refuse(model.CodeUpstreamError, "GitHub did not give a token")
		}
		value, expires, err := parseInstallation(response.Body, c.Repository, permissions)
		if err == nil && !expires.After(m.clock.Now()) {
			err = errors.New("it has expired")
		}
		if err != nil {
			return refuse(model.CodeUpstreamError, "GitHub's token is not used: "+err.Error())
		}
		defer clear(value)
		marks, err := m.know(cred.Name, value)
		if err != nil {
			return err
		}
		token = egress.NewToken(value, egress.SealedBy(cred))
		m.keep(generation, key, token, marks, expires)
		return nil
	})
	return token, key, err
}
