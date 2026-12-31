// Package mint makes the short-lived credential a call needs and sends the call
// with it: an installation token from a GitHub App key, an access token from a
// refresh token or from client credentials, or a stored key as it is. A caller
// never sees a secret.
package mint

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/Vasant18/whimsey/internal/clock"
	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/egress"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/scan"
	"github.com/Vasant18/whimsey/internal/vault"
)

// Vault is what mint needs of the vault.
type Vault interface {
	Use(name string, use func(vault.Credential) error) error
	Replace(name string, from int64, refreshToken []byte) (vault.Info, error)
	// Known is where every minted token goes, so that no answer can return one.
	Known() *scan.Set
}

// Journal records each exchange of a refresh token. RefreshStart returns before
// the request is sent. RefreshDone follows once it is known what is stored; a
// start with no done means the token may be lost.
type Journal interface {
	RefreshStart(credential string, from int64) error
	RefreshDone(credential string, from, to int64) error
}

// Call is one provider request and what is needed to authorise it.
type Call struct {
	Connection connector.Connection
	CA         []byte // the content of the connection's ca_file
	Request    model.Request

	// For AWS: the tool, which is what a session is made for.
	Tool string

	// For GitHub: the one repository of the call, as owner/name, and the
	// rights of its tool, such as "issues:write".
	Repository string
	Rights     []string
}

// The provider's own address, for a connection with no base_url.
var defaultBase = map[string]string{
	"github":    "https://api.github.com",
	"slack":     "https://slack.com",
	"gmail":     "https://gmail.googleapis.com",
	"gcalendar": "https://www.googleapis.com",

	"outlook":         "https://graph.microsoft.com",
	"outlookcalendar": "https://graph.microsoft.com",

	"jira":       atlassianBase,
	"confluence": atlassianBase,

	"cloudflare": "https://api.cloudflare.com",
}

const (
	margin  = 5 * time.Minute // a token this close to expiry is not used again
	maxHold = time.Hour       // whatever lifetime a provider claims
)

// Error is a call that was not made: nothing of it reached the provider.
type Error struct {
	refusal model.Error
	cause   error
}

func (e *Error) Error() string { return e.refusal.Error() }

func (e *Error) Unwrap() []error {
	if e.cause == nil {
		return []error{&e.refusal}
	}
	return []error{&e.refusal, e.cause}
}

func refuse(code model.Code, message string) *Error {
	return &Error{refusal: model.Error{Code: code, Message: message}}
}

// unreached turns the failure of a token request into the failure of the call.
// It is not an egress.Error, which would say the call itself may have been sent.
func unreached(what string, err error) *Error {
	var e *egress.Error
	if !errors.As(err, &e) {
		return refuse(model.CodeUpstreamError, what+" failed")
	}
	out := refuse(e.Code, what+": "+e.Error())
	out.cause = errors.Unwrap(e)
	return out
}

type held struct {
	token         egress.Token
	marks         scan.Marks
	minted, until time.Time
}

// Minter holds the tokens it made, in memory only.
type Minter struct {
	vault   Vault
	net     *egress.Client
	clock   clock.Clock
	journal Journal

	mu        sync.Mutex
	cache     map[string]held
	sessions  map[string]session
	lost      map[string]bool // credentials whose refresh token may be spent
	locks     map[string]chan struct{}
	forgotten uint64
}

// New makes a minter.
func New(v Vault, net *egress.Client, clk clock.Clock, journal Journal) *Minter {
	return &Minter{vault: v, net: net, clock: clk, journal: journal,
		cache: map[string]held{}, sessions: map[string]session{}, lost: map[string]bool{}, locks: map[string]chan struct{}{}}
}

func (*Minter) Format(f fmt.State, _ rune) { io.WriteString(f, "[minter]") }

// Forget drops every minted token. Call it when the vault is sealed.
func (m *Minter) Forget() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.forgotten++
	clear(m.cache)
	clear(m.sessions)
}

// Send makes the call with the connection's credential. An *egress.Error with
// Sent set means the provider may have received the call; after any other error
// it has not.
func (m *Minter) Send(ctx context.Context, c Call) (egress.Reply, error) {
	no := func(code model.Code, message string) (egress.Reply, error) {
		return egress.Reply{}, refuse(code, message)
	}
	if m.vault == nil || m.net == nil || m.clock == nil || m.journal == nil {
		return no(model.CodeInternal, "the minter is not set up")
	}
	conn := c.Connection
	if conn.CAFile != "" && c.CA == nil {
		return no(model.CodeInternal, "the connection names a CA file that was not read")
	}
	if conn.Connector != "openapi" && !atlassianProduct(conn.Connector) && conn.Auth != (connector.Auth{}) {
		return no(model.CodeDenied, "only an openapi connection takes auth")
	}
	target := egress.Target{BaseURL: conn.BaseURL, RootCAs: c.CA}
	if target.BaseURL == "" {
		target.BaseURL = defaultBase[conn.Connector]
	}

	var token egress.Token
	var key string
	var err error
	switch conn.Connector {
	case "github":
		token, key, err = m.installation(ctx, c, target)
	case "gmail", "gcalendar":
		token, key, err = m.refreshed(ctx, c)
	case "outlook", "outlookcalendar":
		// A person's refresh token, or an application's own secret.
		if conn.Mode == connector.ModeShared {
			token, key, err = m.client(ctx, c)
		} else {
			token, key, err = m.refreshed(ctx, c)
		}
	case "slack", "cloudflare":
		return m.static(ctx, c, target, connector.Auth{Kind: "bearer"})
	case "jira", "confluence":
		return m.atlassian(ctx, c, target)
	case "awss3", "awslogs":
		return m.signed(ctx, c, target)
	case "openapi":
		if conn.Auth.Kind != "client-credentials" {
			return m.static(ctx, c, target, conn.Auth)
		}
		if conn.Auth.Name != "" || conn.Auth.Username != "" {
			return no(model.CodeDenied, "client-credentials takes no name or username")
		}
		token, key, err = m.client(ctx, c)
	default:
		return no(model.CodeDenied, "no credential is made for this connector")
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

// static sends a stored api-key while the vault holds it open.
func (m *Minter) static(ctx context.Context, c Call, t egress.Target, how connector.Auth) (reply egress.Reply, err error) {
	err = m.vault.Use(c.Connection.Credential, func(cred vault.Credential) error {
		var sendErr error
		reply, sendErr = m.net.Send(ctx, c.Connection.Name, t, c.Request, cred, how)
		return sendErr
	})
	return reply, err
}

// lock lets one exchange at a time use a credential, so a refresh token that
// works once is offered once.
func (m *Minter) lock(ctx context.Context, name string) (func(), error) {
	m.mu.Lock()
	l := m.locks[name]
	if l == nil {
		l = make(chan struct{}, 1)
		m.locks[name] = l
	}
	m.mu.Unlock()
	select {
	case l <- struct{}{}:
		return func() { <-l }, nil
	case <-ctx.Done():
		return nil, refuse(model.CodeBusy, "gave up waiting for another call to get a token")
	}
}

// digest names everything a token was made from, so that a rotated, replaced or
// removed and added again credential never gets the token of the one before.
func digest(parts ...[]byte) string {
	h := sha256.New()
	for _, p := range parts {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(p)))
		h.Write(n[:])
		h.Write(p)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// identity is the digest of a credential with the given secret.
func identity(c vault.Credential, secret []byte) string {
	text := fmt.Sprintf("%q %q %q %q %q %q %v", c.Kind, c.Name, c.ClientID, c.TokenURL, c.Scopes, c.Origins, c.AllowPrivate)
	return digest([]byte(text), c.ClientSecret.Reveal(), secret)
}

func (m *Minter) generation() uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.forgotten
}

func (m *Minter) cached(key string) (egress.Token, bool) {
	now := m.clock.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	h, ok := m.cache[key]
	// A clock that went back would stretch a lifetime.
	if !ok || now.Before(h.minted) || !now.Before(h.until) {
		delete(m.cache, key)
		return egress.Token{}, false
	}
	// The vault may have sealed and been unsealed since the token was marked.
	m.vault.Known().Keep(h.marks)
	return h.token, true
}

// know tells the scanner of a value that must not come back in any answer. A
// value it refuses is not to be used.
func (m *Minter) know(credential string, value []byte) (scan.Marks, error) {
	set := m.vault.Known()
	marks, err := set.Mark(credential, value)
	if err != nil {
		return scan.Marks{}, refuse(model.CodeUpstreamError, "a token cannot be watched for in answers, so it is not used")
	}
	set.Keep(marks)
	return marks, nil
}

// keep caches a token that expires at expires, unless Forget was called since
// it was asked for.
func (m *Minter) keep(generation uint64, key string, token egress.Token, marks scan.Marks, expires time.Time) {
	now := m.clock.Now()
	if latest := now.Add(maxHold); expires.After(latest) {
		expires = latest
	}
	until := expires.Add(-margin)
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, h := range m.cache {
		if !now.Before(h.until) {
			delete(m.cache, k)
		}
	}
	if generation == m.forgotten && until.After(now) {
		m.cache[key] = held{token, marks, now, until}
	}
}

func (m *Minter) drop(key string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.cache, key)
	delete(m.sessions, key)
}
