package mint

import (
	"context"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/vault"
)

// How far past what was asked an expiry may be, for a clock that differs.
const sessionSkew = 10 * time.Minute

var roleID = regexp.MustCompile(`^[A-Z0-9]{8,128}$`)

// leaseSession asks STS for a session for one lease, narrowed to what the grant
// lists. It is kept in no cache and Whimsey signs nothing with it.
func (m *Minter) leaseSession(ctx context.Context, ask LeaseAsk) (Lent, error) {
	conn := ask.Connection
	no := func(code model.Code, message string) (Lent, error) { return Lent{}, refuse(code, message) }
	switch {
	case conn.CAFile != "" && ask.CA == nil:
		return no(model.CodeInternal, "the connection names a CA file that was not read")
	case !model.ValidCallID(ask.ID):
		return no(model.CodeInternal, "a session is made for one lease")
	case ask.Minutes < connector.LeastAWSMinutes || ask.Minutes > connector.MostMinutes:
		return no(model.CodeDenied, "an AWS session lasts from 15 to 60 minutes")
	}
	// The policy is also held to the connection's bounds here.
	policy, err := conn.LeasePolicy(connector.Grant{S3Read: ask.S3Read, S3Write: ask.S3Write, LogGroups: ask.LogGroups})
	if err != nil {
		return no(model.CodeDenied, "no session is made for this lease: "+err.Error())
	}
	sts := conn.BaseURL
	if sts == "" {
		sts = awsURL("sts", conn.Region)
	}
	name := "lease-" + ask.ID
	var lent Lent
	err = m.vault.Use(conn.Credential, func(cred vault.Credential) error {
		if cred.Kind != vault.KindAWSAccessKey {
			return refuse(model.CodeDenied, "an AWS connection takes an aws-access-key credential")
		}
		made, err := m.assume(ctx, conn, sts, ask.CA, cred, policy, name, strconv.Itoa(ask.Minutes*60))
		if err != nil {
			return err
		}
		if err := m.checkSession(cred, made, name, ask.Minutes); err != nil {
			return err
		}
		lent = Lent{KeyID: []byte(made.keyID), SecretKey: []byte(made.secret), Token: []byte(made.token),
			SessionID: made.sessionID, Expires: made.expires}
		return nil
	})
	if err != nil {
		return Lent{}, err
	}
	return lent, nil
}

// checkSession holds a session to what was asked, and tells the scanner of its
// parts.
func (m *Minter) checkSession(cred vault.Credential, s made, name string, minutes int) error {
	not := func(why string) error {
		e := refuse(model.CodeUpstreamError, "AWS's session is not lent: "+why)
		e.cause = ErrNotEnded
		return e
	}
	parts := []string{s.keyID, s.secret, s.token}
	// One that Whimsey already knows is a stored key or a session of its own.
	// AWS's tokens all start alike, so only the end of one tells them apart.
	fresh := []string{s.keyID, s.secret, s.token[max(0, len(s.token)-64):]}
	if slices.ContainsFunc(fresh, func(p string) bool {
		hits, err := m.vault.Known().Find(p)
		return err != nil || len(hits) > 0
	}) {
		return not("it is not new")
	}
	for _, p := range parts {
		if _, err := m.know(cred.Name, []byte(p)); err != nil {
			return not("it cannot be watched for in answers")
		}
	}
	id, ofName := strings.CutSuffix(s.sessionID, ":"+name)
	now := m.clock.Now()
	switch {
	case !strings.HasPrefix(s.keyID, "ASIA"):
		return not("its key is not a temporary one")
	case !ofName || !roleID.MatchString(id):
		return not("it is not named for this lease")
	case !s.expires.After(now):
		return not("it has expired")
	case s.expires.After(now.Add(time.Duration(minutes)*time.Minute + sessionSkew)):
		return not("it lasts longer than was asked")
	}
	return nil
}
