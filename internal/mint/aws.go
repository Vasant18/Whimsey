package mint

import (
	"context"
	"errors"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/Vasant18/whimsey/internal/awsxml"
	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/egress"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/scan"
	"github.com/Vasant18/whimsey/internal/sigv4"
	"github.com/Vasant18/whimsey/internal/vault"
)

const (
	sessionSeconds  = "900" // the least AWS gives
	sessionLife     = 15 * time.Minute
	sessionMargin   = time.Minute
	maxSessionToken = 8192
	queryForm       = "application/x-www-form-urlencoded; charset=utf-8"
)

// The host of each service, by connector, where a connection has no base_url.
var awsService = map[string]string{"awss3": "s3", "awslogs": "logs"}

var (
	sessionKeyID  = regexp.MustCompile(`^[A-Za-z0-9_]{16,128}$`)
	sessionSecret = regexp.MustCompile(`^[!-~]{16,256}$`)
	sessionToken  = regexp.MustCompile(`^[!-~]{16,}$`)
)

// session is a role session that was made, kept in memory only.
type session struct {
	token         egress.SigningToken
	marks         []scan.Marks
	minted, until time.Time
}

func awsURL(service, region string) string {
	return "https://" + service + "." + region + ".amazonaws.com"
}

// signed sends a call to S3 or CloudWatch Logs with a role session made for
// its connection and tool.
func (m *Minter) signed(ctx context.Context, c Call, target egress.Target) (egress.Reply, error) {
	conn := c.Connection
	// The policy is written first: it also holds the region and the role to
	// their forms, and without one no session is asked for.
	policy, err := conn.SessionPolicy(c.Tool)
	if err != nil {
		return egress.Reply{}, refuse(model.CodeDenied, "no session is made for this call: "+err.Error())
	}
	service := awsService[conn.Connector]
	sts := conn.BaseURL
	if conn.BaseURL == "" {
		sts, target.BaseURL = awsURL("sts", conn.Region), awsURL(service, conn.Region)
	}
	unlock, err := m.lock(ctx, conn.Name+"/"+c.Tool)
	if err != nil {
		return egress.Reply{}, err
	}
	token, key, err := m.session(ctx, c, sts, policy)
	unlock()
	if err != nil {
		return egress.Reply{}, err
	}
	reply, err := m.net.SendSigned(ctx, conn.Name, target, c.Request, token,
		egress.Signing{Region: conn.Region, Service: service, At: m.clock.Now()})
	// A session that was refused, revoked or has expired is not offered again.
	if err == nil && (reply.Status == 400 || reply.Status == 401 || reply.Status == 403) {
		m.drop(key)
	}
	return reply, err
}

// session returns the session of a connection and tool, asking STS for one if
// none that was made from the same things is still good.
func (m *Minter) session(ctx context.Context, c Call, sts, policy string) (token egress.SigningToken, key string, err error) {
	conn := c.Connection
	err = m.vault.Use(conn.Credential, func(cred vault.Credential) error {
		if cred.Kind != vault.KindAWSAccessKey {
			return refuse(model.CodeDenied, "an AWS connection takes an aws-access-key credential")
		}
		id, secret := cred.AccessKeyID.Reveal(), cred.SecretAccessKey.Reveal()
		key = digest([]byte("aws"), []byte(identity(cred, secret)), id, []byte(conn.Name), []byte(conn.Version),
			[]byte(c.Tool), []byte(conn.Region), []byte(conn.RoleARN), []byte(policy), []byte(sts), c.CA)
		var ok bool
		if token, ok = m.kept(key); ok {
			return nil
		}
		generation := m.generation()
		name := "w-" + conn.Name
		made, err := m.assume(ctx, conn, sts, c.CA, cred, policy, name[:min(len(name), 64)], sessionSeconds)
		if err != nil {
			return err
		}
		s := session{token: egress.NewSigningToken([]byte(made.keyID), []byte(made.secret), []byte(made.token), egress.SealedBy(cred))}
		for _, part := range []string{made.keyID, made.secret, made.token} {
			marks, err := m.know(cred.Name, []byte(part))
			if err != nil {
				return err
			}
			s.marks = append(s.marks, marks)
		}
		token = s.token
		m.keepSession(generation, key, s, made.expires)
		return nil
	})
	if err != nil {
		return egress.SigningToken{}, "", err
	}
	return token, key, nil
}

func (m *Minter) kept(key string) (egress.SigningToken, bool) {
	now := m.clock.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[key]
	if !ok || now.Before(s.minted) || !now.Before(s.until) {
		delete(m.sessions, key)
		return egress.SigningToken{}, false
	}
	m.vault.Known().Keep(s.marks...)
	return s.token, true
}

// keepSession caches a session, unless Forget was called since it was asked for.
func (m *Minter) keepSession(generation uint64, key string, s session, expires time.Time) {
	now := m.clock.Now()
	if latest := now.Add(sessionLife); expires.After(latest) {
		expires = latest
	}
	s.minted, s.until = now, expires.Add(-sessionMargin)
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, old := range m.sessions {
		if !now.Before(old.until) {
			delete(m.sessions, k)
		}
	}
	if generation == m.forgotten && s.until.After(now) {
		m.sessions[key] = s
	}
}

// assume sends AssumeRole, signed with the long-term key, which signs nothing
// else.
func (m *Minter) assume(ctx context.Context, conn connector.Connection, sts string, ca []byte, cred vault.Credential,
	policy, name, seconds string) (made, error) {
	const what = "asking AWS for a session"
	fail := func(more string) (made, error) { return made{}, refuse(model.CodeUpstreamError, what+" failed"+more) }
	base, err := egress.Join(sts)
	if err != nil {
		return made{}, unreached(what, err)
	}
	u, err := url.Parse(base + "/")
	if err != nil {
		return made{}, refuse(model.CodeInternal, "the address of STS cannot be read")
	}
	body := []byte(url.Values{
		"Action": {"AssumeRole"}, "Version": {"2011-06-15"}, "RoleArn": {conn.RoleARN},
		"RoleSessionName": {name}, "DurationSeconds": {seconds}, "Policy": {policy},
	}.Encode())
	signature, err := sigv4.Sign(
		sigv4.Request{Method: "POST", Host: u.Host, Path: u.EscapedPath(), Header: map[string][]string{"Content-Type": {queryForm}}, Body: body},
		sigv4.Key{ID: string(cred.AccessKeyID.Reveal()), Secret: cred.SecretAccessKey.Reveal()},
		sigv4.Scope{Region: conn.Region, Service: "sts"}, m.clock.Now())
	if err != nil {
		return made{}, refuse(model.CodeDenied, "the request for a session cannot be signed")
	}
	header := signature.Header
	header["Content-Type"] = queryForm
	answer, err := m.net.Exchange(ctx, egress.Exchange{
		Conn: conn.Name, URL: u.String(), RootCAs: ca, Sealed: egress.SealedBy(cred), Header: header, Body: body,
	})
	if err != nil {
		return made{}, unreached(what, err)
	}
	if answer.Status != 200 {
		if word, _ := connector.AWSError(answer); word != "" {
			return fail(": " + word)
		}
		return fail("")
	}
	out, err := readSession(answer.Body)
	if err != nil {
		// AWS said it made one, whatever it said of it.
		e := refuse(model.CodeUpstreamError, what+" failed: the answer cannot be used")
		e.cause = ErrNotEnded
		return made{}, e
	}
	return out, nil
}

// made is what AssumeRole answered.
type made struct {
	keyID, secret, token string
	expires              time.Time
	sessionID            string // empty where the answer names none
}

var errSession = errors.New("mint: not an answer of AssumeRole")

// readSession reads the answer of AssumeRole: one of each element, each part of
// a form that can sign. No error holds anything of the answer.
func readSession(body []byte) (made, error) {
	root, err := awsxml.Parse(body)
	if err != nil {
		return made{}, err
	}
	if root.Name() != "AssumeRoleResponse" {
		return made{}, errSession
	}
	result, err := root.Child("AssumeRoleResult")
	if err != nil {
		return made{}, err
	}
	credentials, err := result.Child("Credentials")
	if err != nil {
		return made{}, err
	}
	var out made
	// Only a lease needs it, and holds it to its form.
	if user, err := result.Child("AssumedRoleUser"); err == nil {
		if id, err := user.Text("AssumedRoleId"); err == nil {
			out.sessionID = strings.TrimSpace(string(id))
		}
	}
	var expiry string
	for name, to := range map[string]*string{
		"AccessKeyId": &out.keyID, "SecretAccessKey": &out.secret, "SessionToken": &out.token, "Expiration": &expiry,
	} {
		text, err := credentials.Text(name)
		if err != nil {
			return made{}, err
		}
		*to = strings.TrimSpace(string(text))
	}
	out.expires, err = time.Parse(time.RFC3339, expiry)
	if err != nil || out.expires.IsZero() || !sessionKeyID.MatchString(out.keyID) ||
		!sessionSecret.MatchString(out.secret) || len(out.token) > maxSessionToken || !sessionToken.MatchString(out.token) {
		return made{}, errSession
	}
	return out, nil
}
