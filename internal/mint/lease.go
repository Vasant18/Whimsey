package mint

import (
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/egress"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/vault"
)

// LongestLent is GitHub's hour with room for a clock that differs. A token that
// says it lasts longer is not lent.
const LongestLent = time.Hour + 10*time.Minute

// ErrNotEnded is in the error of a lease for which AWS made a session that is not
// lent: nobody was given it, and it ends when AWS ends it.
var ErrNotEnded = errors.New("mint: a session was made and is not ended")

// LeaseAsk is one credential to be made for a lease: from a GitHub App for the
// repositories and permissions of a grant, or from an AWS role for its
// resources.
type LeaseAsk struct {
	Connection   connector.Connection
	CA           []byte
	Repositories []string // owner/name
	Permissions  map[string]string

	// For AWS: the lease, which names the session, and how long it lasts.
	ID                         string
	Minutes                    int
	S3Read, S3Write, LogGroups []string
}

// Lent is a credential made for one lease, with what revoking it needs. It is in
// no cache, and Whimsey uses it for nothing.
type Lent struct {
	Token   []byte // of AWS, the session token
	Expires time.Time
	End     LeaseEnd // of GitHub alone

	// For AWS.
	KeyID, SecretKey []byte
	SessionID        string // what a role policy can deny
}

// LeaseEnd is where and how a lent credential is revoked.
type LeaseEnd struct {
	Connection string
	BaseURL    string
	CA         []byte
	Origins    []string
	Private    []string
}

// Format keeps a lent token out of anything that is printed.
func (Lent) Format(f fmt.State, _ rune) { fmt.Fprint(f, "[lent]") }

// Lease makes a new credential for one lease. With an error, a Token that is not
// nil is one that was made and must be revoked, not lent; none is returned of
// AWS, which ends none.
func (m *Minter) Lease(ctx context.Context, ask LeaseAsk) (Lent, error) {
	conn := ask.Connection
	no := func(code model.Code, message string) (Lent, error) { return Lent{}, refuse(code, message) }
	switch {
	case m.vault == nil || m.net == nil || m.clock == nil:
		return no(model.CodeInternal, "the minter is not set up")
	case conn.IsAWS():
		return m.leaseSession(ctx, ask)
	case conn.Connector != "github":
		return no(model.CodeDenied, "only a github or AWS connection lends a credential")
	case conn.AppID <= 0 || conn.InstallationID <= 0:
		return no(model.CodeDenied, "the connection needs app_id and installation_id")
	case conn.CAFile != "" && ask.CA == nil:
		return no(model.CodeInternal, "the connection names a CA file that was not read")
	// An empty list asks GitHub for everything the installation has.
	case len(ask.Repositories) == 0 || len(ask.Permissions) == 0:
		return no(model.CodeDenied, "a lease names its repositories and permissions")
	}
	var names []string
	for _, r := range ask.Repositories {
		parts := repository.FindStringSubmatch(r)
		if parts == nil || parts[1] == "." || parts[1] == ".." ||
			!slices.ContainsFunc(conn.Bounds.Repos, func(have string) bool { return strings.EqualFold(have, r) }) {
			return no(model.CodeDenied, "a repository is not one the connection allows")
		}
		names = append(names, parts[1])
	}
	for name, level := range ask.Permissions {
		most := conn.Bounds.PermissionsMax[name]
		if (level != "read" && level != "write") || most != "write" && (most != "read" || level != "read") {
			return no(model.CodeDenied, "a permission is more than permissions_max allows")
		}
	}
	base := conn.BaseURL
	if base == "" {
		base = defaultBase[conn.Connector]
	}
	var lent Lent
	err := m.vault.Use(conn.Credential, func(cred vault.Credential) error {
		if cred.Kind != vault.KindAppKey {
			return refuse(model.CodeDenied, "a github connection needs an app-key")
		}
		jwt, err := appJWT(cred.PrivateKeyPEM.Reveal(), conn.AppID, m.clock.Now())
		if err != nil {
			return refuse(model.CodeInternal, "the app key cannot sign")
		}
		defer clear(jwt)
		if _, err := m.know(cred.Name, jwt); err != nil {
			return err
		}
		url, err := egress.Join(base, "app", "installations", strconv.FormatInt(conn.InstallationID, 10), "access_tokens")
		if err != nil {
			return unreached("the token request", err)
		}
		body, err := json.Marshal(map[string]any{"repositories": names, "permissions": ask.Permissions})
		if err != nil {
			return refuse(model.CodeInternal, "the token request cannot be written")
		}
		response, err := m.net.Exchange(ctx, egress.Exchange{
			Conn: conn.Name, URL: url, RootCAs: ask.CA, Sealed: egress.SealedBy(cred), Bearer: jwt, Body: body,
			Header: map[string]string{
				"Accept": "application/vnd.github+json", "Content-Type": "application/json", "X-GitHub-Api-Version": "2022-11-28",
			},
		})
		if err != nil {
			return unreached("the token request", err)
		}
		defer clear(response.Body)
		if err := tokenStatus(response.Status); err != nil {
			return err
		}
		value, err := leaseToken(response.Body)
		if err != nil {
			return refuse(model.CodeUpstreamError, "GitHub gave no token that can be lent")
		}
		// A value Whimsey already knows is a stored secret or a token of its own:
		// it is dropped, neither lent nor sent back.
		hits, unsearched := m.vault.Known().Find(string(value))
		if len(hits) > 0 {
			clear(value)
			return refuse(model.CodeUpstreamError, "GitHub gave a token that is not new, so it is not lent")
		}
		lent = Lent{Token: value, End: LeaseEnd{Connection: conn.Name, BaseURL: base, CA: slices.Clone(ask.CA),
			Origins: slices.Clone(cred.Origins)}}
		for _, p := range cred.AllowPrivate {
			lent.End.Private = append(lent.End.Private, p.String())
		}
		if unsearched != nil {
			return refuse(model.CodeUpstreamError, "GitHub's token cannot be told from a stored secret, so it is not lent")
		}
		if _, err := m.know(cred.Name, value); err != nil {
			return err
		}
		expires, err := checkLease(response.Body, ask.Repositories, ask.Permissions)
		switch now := m.clock.Now(); {
		case err != nil:
		case !expires.After(now):
			err = errors.New("it has expired")
		case expires.After(now.Add(LongestLent)):
			err = errors.New("it lasts longer than an hour")
		}
		if err != nil {
			return refuse(model.CodeUpstreamError, "GitHub's token is not lent: "+err.Error())
		}
		lent.Expires = expires
		return nil
	})
	return lent, err
}

// tokenStatus is what GitHub's answer to a token request comes to.
func tokenStatus(status int) error {
	switch status {
	case 201:
		return nil
	case 401, 403, 422:
		return refuse(model.CodeUpstreamForbidden, "GitHub refused a token with these rights")
	case 404:
		return refuse(model.CodeUpstreamNotFound, "GitHub has no such installation")
	case 429:
		return refuse(model.CodeUpstreamRateLimited, "GitHub is limiting token requests")
	}
	return refuse(model.CodeUpstreamError, "GitHub did not give a token")
}

// RevokeLease ends a lent installation token, with that token. An answer that the
// token is not accepted means it has ended already.
func (m *Minter) RevokeLease(ctx context.Context, end LeaseEnd, token []byte) error {
	var private []netip.Prefix
	for _, s := range end.Private {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return errors.New("mint: a kept address range cannot be read")
		}
		private = append(private, p)
	}
	request := model.Request{Method: "DELETE", Path: []model.Segment{model.Lit("installation"), model.Lit("token")},
		Header: map[string]string{"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}}
	reply, err := m.net.SendToken(ctx, end.Connection, egress.Target{BaseURL: end.BaseURL, RootCAs: end.CA}, request,
		egress.NewToken(token, egress.SealedTo(end.Origins, private)))
	switch {
	case err != nil:
		return err
	case reply.Status == 204 || reply.Status == 401:
		return nil
	}
	return fmt.Errorf("mint: GitHub did not revoke the token: status %d", reply.Status)
}

// leaseToken reads the token alone, so that one whose answer is refused can
// still be revoked.
func leaseToken(data []byte) ([]byte, error) {
	o, err := parseObject(data, "token")
	if err != nil {
		return nil, err
	}
	defer o.wipe()
	return o.token("token")
}

// checkLease holds GitHub's answer to the grant: selected repositories, none but
// those asked for and no permission beyond the ones asked.
func checkLease(data []byte, repos []string, asked map[string]string) (time.Time, error) {
	fail := func(what string) (time.Time, error) { return time.Time{}, errors.New(what) }
	o, err := parseObject(data, "token", "expires_at", "permissions", "repository_selection", "repositories")
	if err != nil {
		return fail(err.Error())
	}
	defer o.wipe()
	selection, _, ok := o.text("repository_selection")
	if !ok || string(selection) != "selected" {
		return fail("it is not for selected repositories")
	}
	var list []jsontext.Value
	if err := jsonv2.Unmarshal(o["repositories"], &list); err != nil || len(list) == 0 || len(list) != len(repos) {
		return fail("it does not name the repositories that were asked for")
	}
	seen := map[string]bool{}
	for _, item := range list {
		one, err := parseObject(item, "full_name")
		if err != nil {
			return fail(err.Error())
		}
		name, _, ok := one.text("full_name")
		i := slices.IndexFunc(repos, func(r string) bool { return strings.EqualFold(r, string(name)) })
		if !ok || i < 0 || seen[repos[i]] {
			return fail("it is for another repository")
		}
		seen[repos[i]] = true
	}
	granted, err := parseObject(o["permissions"])
	if err != nil || len(granted) == 0 {
		return fail("it does not say what it may do")
	}
	for name := range granted {
		level, _, ok := granted.text(name)
		most := asked[name]
		if name == "metadata" {
			most = "read" // GitHub adds it to every token
		}
		if !ok || most == "" || string(level) != most && (string(level) != "read" || most != "write") {
			return fail("it may do more than the grant")
		}
	}
	when, _, ok := o.text("expires_at")
	expires, err := time.Parse(time.RFC3339, string(when))
	if !ok || err != nil {
		return fail("it has no expiry")
	}
	return expires, nil
}
