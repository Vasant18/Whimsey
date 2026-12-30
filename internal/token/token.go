// Package token checks an AgentShield token against issuer keys the operator
// pinned. It refuses everything it cannot prove.
package token

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/strictjson"
)

const (
	// MaxBytes bounds a token.
	MaxBytes = 4096
	// MaxTTL is the longest AgentShield lets a token live.
	MaxTTL = 15 * time.Minute
	// Skew is how far ahead of this clock a token may have been made.
	Skew = time.Minute

	domain = "veil agent token v1\x00"
	issuer = "veilcp"
)

// Why a token is refused. None quotes the token.
var (
	ErrMalformed = errors.New("token: not a token")
	ErrSignature = errors.New("token: no pinned issuer key signed it")
	ErrClaims    = errors.New("token: the claims are refused")
	ErrExpired   = errors.New("token: it has expired")
	ErrNotYet    = errors.New("token: it is not valid yet")
	ErrAudience  = errors.New("token: it is not for this plane")
	// ErrTooLong is ErrClaims for a token that lives longer than AgentShield allows.
	ErrTooLong = fmt.Errorf("%w: it lives longer than 15 minutes", ErrClaims)
)

var (
	alphabet = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	tokenID  = regexp.MustCompile(`^[A-Za-z0-9_-]{8,64}$`)
	loginKey = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
)

// Claims is what a verified token says. Only Verify makes one that carries a
// token.
type Claims struct {
	Agent string
	ID    string
	// LoginKey is the ID of the agent key that logged in for the token.
	LoginKey string
	// Scopes is nil when the token was not narrowed.
	Scopes []string
	// Audience is every plane the token names.
	Audience []string
	Issued   time.Time
	Expires  time.Time

	// A function, so that no way of printing the claims shows the token.
	bearer func() string
}

// Bearer is the token itself, to be sent to AgentShield and nowhere else.
func (c Claims) Bearer() string {
	if c.bearer == nil {
		return ""
	}
	return c.bearer()
}

// Permits reports whether the token's scopes include a tool. The agent's roles
// are AgentShield's to apply.
func (c Claims) Permits(connection, tool string) bool {
	if c.bearer == nil {
		return false
	}
	if c.Scopes == nil {
		return true
	}
	return slices.ContainsFunc(c.Scopes, func(scope string) bool {
		server, name, ok := strings.Cut(scope, ":")
		return ok && server != "" && name != "" && !strings.Contains(name, ":") &&
			glob(server, connection) && glob(name, tool)
	})
}

// glob matches as AgentShield does: * is any run, empty included.
func glob(pattern, s string) bool {
	px, sx := 0, 0
	star, mark := -1, 0
	for sx < len(s) {
		switch {
		case px < len(pattern) && pattern[px] == '*':
			star, mark = px, sx
			px++
		case px < len(pattern) && pattern[px] == s[sx]:
			px++
			sx++
		case star >= 0:
			px = star + 1
			mark++
			sx = mark
		default:
			return false
		}
	}
	for px < len(pattern) && pattern[px] == '*' {
		px++
	}
	return px == len(pattern)
}

type claims struct {
	Iss    string   `json:"iss"`
	Sub    string   `json:"sub"`
	Roles  []string `json:"roles"`
	Scopes []string `json:"scopes"`
	Aud    []string `json:"aud"`
	Iat    int64    `json:"iat"`
	Exp    int64    `json:"exp"`
	JTI    string   `json:"jti"`
	KID    string   `json:"kid"`
	LK     string   `json:"lk"`
}

// Verify checks the signature before it reads a single claim.
func (v *Verifier) Verify(tok string) (Claims, error) {
	if len(tok) > MaxBytes {
		return Claims{}, ErrMalformed
	}
	parts := strings.Split(tok, ".")
	// The decoder skips CR and LF, so the alphabet is checked first.
	if len(parts) != 3 || parts[0] != "v1" || !alphabet.MatchString(parts[1]) || !alphabet.MatchString(parts[2]) {
		return Claims{}, ErrMalformed
	}
	payload, err := base64.RawURLEncoding.Strict().DecodeString(parts[1])
	if err != nil {
		return Claims{}, ErrMalformed
	}
	sig, err := base64.RawURLEncoding.Strict().DecodeString(parts[2])
	if err != nil || len(sig) != ed25519.SignatureSize {
		return Claims{}, ErrMalformed
	}
	now := v.clock.Now().Unix()
	signed := []byte(domain + parts[1])
	kid, retired := "", time.Time{}
	for _, k := range v.usable() {
		if ed25519.Verify(k.Public, signed, sig) {
			kid, retired = KeyID(k.Public), k.Retired
			break
		}
	}
	if kid == "" {
		return Claims{}, ErrSignature
	}
	var c claims
	if err := strictjson.Unmarshal(payload, MaxBytes, &c); err != nil {
		return Claims{}, ErrClaims
	}
	if c.KID != kid {
		return Claims{}, ErrSignature
	}
	// Iat is checked first, so that the subtraction cannot overflow.
	if c.Iss != issuer || !model.ValidAgentName(c.Sub) || !tokenID.MatchString(c.JTI) || !loginKey.MatchString(c.LK) ||
		c.Iat <= 0 || c.Exp <= c.Iat {
		return Claims{}, ErrClaims
	}
	if c.Exp-c.Iat > int64(MaxTTL/time.Second) {
		return Claims{}, ErrTooLong
	}
	// A retired key's grace is for the tokens it had signed.
	if !retired.IsZero() && c.Iat > retired.Unix() {
		return Claims{}, ErrSignature
	}
	if now >= c.Exp {
		return Claims{}, ErrExpired
	}
	if c.Iat > now+int64(Skew/time.Second) {
		return Claims{}, ErrNotYet
	}
	if !slices.Contains(c.Aud, v.plane) {
		return Claims{}, ErrAudience
	}
	return Claims{
		Agent: c.Sub, ID: c.JTI, LoginKey: c.LK, Scopes: c.Scopes, Audience: slices.Clone(c.Aud),
		Issued: time.Unix(c.Iat, 0).UTC(), Expires: time.Unix(c.Exp, 0).UTC(),
		bearer: func() string { return tok },
	}, nil
}
