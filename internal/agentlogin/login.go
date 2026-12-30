//go:build unix

package agentlogin

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/strictjson"
	"github.com/Vasant18/whimsey/internal/token"
)

// Reason is a fixed word for why a login or a token is refused. It never holds
// text from AgentShield.
type Reason string

// Why a login fails.
const (
	Unreachable      Reason = "unreachable"
	Refused          Reason = "refused"
	Clock            Reason = "clock"
	Rate             Reason = "rate"
	AnswerUnreadable Reason = "unreadable_answer"
)

// Why a token that came is not used.
const (
	UnpinnedIssuer   Reason = "unpinned_issuer"
	BadSignature     Reason = "bad_signature"
	OtherAgent       Reason = "other_agent"
	OtherKey         Reason = "other_key"
	OtherPlane       Reason = "other_plane"
	TooLong          Reason = "too_long"
	Expired          Reason = "expired"
	BroaderThanAsked Reason = "broader_than_asked"
	TokenUnreadable  Reason = "unreadable"
)

var messages = map[Reason]string{
	Unreachable:      "AgentShield cannot be reached or failed",
	Refused:          "AgentShield refused the login",
	Clock:            "the clock of this host is more than 60 seconds from AgentShield's",
	Rate:             "AgentShield limits the logins of this key for now",
	AnswerUnreadable: "AgentShield's answer cannot be read",
	UnpinnedIssuer:   "the token was not signed by a pinned issuer key",
	BadSignature:     "the signature of the token does not check",
	OtherAgent:       "the token is for another agent",
	OtherKey:         "the token was made for another key",
	OtherPlane:       "the token is not for this plane alone",
	TooLong:          "the token lives longer than 15 minutes",
	Expired:          "the token is not valid now",
	BroaderThanAsked: "the token does not hold exactly the scopes asked for",
	TokenUnreadable:  "the token cannot be read",
}

// Failure is a login that did not give a token that may be used. Token is true
// when AgentShield answered and the token was refused.
type Failure struct {
	Reason Reason
	Token  bool
}

func (f *Failure) Error() string { return "agentlogin: " + messages[f.Reason] }

// Unavailable is true for a failure that is AgentShield being out of reach,
// which Whimsey's callers see as control_plane_unavailable; the others are
// control_plane_refused.
func (f *Failure) Unavailable() bool { return f.Reason == Unreachable }

// Model is the failure as an error of the API.
func (f *Failure) Model() *model.Error {
	if f.Unavailable() {
		return &model.Error{Code: model.CodeControlPlaneUnavailable, Message: messages[f.Reason]}
	}
	return &model.Error{Code: model.CodeControlPlaneRefused, Message: messages[f.Reason]}
}

func failed(r Reason) error  { return &Failure{Reason: r} }
func refused(r Reason) error { return &Failure{Reason: r, Token: true} }

const (
	loginDomain = "veil agent login v1\x00"

	maxKeys   = 1 << 20
	maxAnswer = 16 << 10
	maxFault  = 4 << 10
)

type loginRequest struct {
	Agent  string   `json:"agent"`
	KeyID  string   `json:"key_id"`
	TimeMs int64    `json:"time_ms"`
	Nonce  string   `json:"nonce"`
	Scopes []string `json:"scopes,omitempty"`
	Aud    []string `json:"aud,omitempty"`
	TTL    int      `json:"ttl_s"`
}

// exchange makes one request and returns the status and at most max bytes of the
// body. It never retries and follows no redirect.
func (c *Client) exchange(ctx context.Context, method, path string, body []byte, most int) (int, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, c.cfg.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, c.baseS+path, bytes.NewReader(body))
	if err != nil {
		return 0, nil, failed(Unreachable)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("User-Agent", "")
	resp, err := c.shield.Do(req)
	if err != nil {
		return 0, nil, failed(Unreachable)
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(io.LimitReader(resp.Body, int64(most)+1))
	if err != nil || resp.Header.Get("Content-Encoding") != "" {
		return resp.StatusCode, nil, failed(AnswerUnreadable)
	}
	if len(out) > most {
		out = nil
		if resp.StatusCode == http.StatusOK {
			return resp.StatusCode, nil, failed(AnswerUnreadable)
		}
	}
	return resp.StatusCode, out, nil
}

// classify says why AgentShield did not give a token. Its own words are read
// only to tell a clock from a limit, and never kept.
func classify(status int, body []byte) Reason {
	switch {
	case status >= 500:
		return Unreachable
	case status == http.StatusTooManyRequests:
		return Rate
	case status == http.StatusUnauthorized:
		var fault struct {
			Error string `json:"error"`
		}
		if strictjson.Unmarshal(body, maxFault, &fault) != nil {
			return Refused
		}
		switch {
		case strings.Contains(fault.Error, "clock"):
			return Clock
		case strings.Contains(fault.Error, "too often"), strings.Contains(fault.Error, "used before"):
			return Rate
		}
	}
	return Refused
}

// issuerKeys reads GET /v1/agent/keys as Whimsey does.
func (c *Client) issuerKeys(ctx context.Context) ([]token.Key, error) {
	status, out, err := c.exchange(ctx, http.MethodGet, "/v1/agent/keys", nil, maxKeys)
	switch {
	case err != nil:
		return nil, err
	case status != http.StatusOK:
		return nil, failed(classify(status, out))
	}
	return readKeys(out)
}

func readKeys(data []byte) ([]token.Key, error) {
	var served []struct {
		KID       string `json:"kid"`
		Public    string `json:"public"`
		CreatedMs int64  `json:"created_ms"`
		RetiredMs int64  `json:"retired_ms"`
	}
	if err := strictjson.Unmarshal(data, maxKeys, &served); err != nil {
		return nil, failed(AnswerUnreadable)
	}
	keys := make([]token.Key, 0, len(served))
	for _, k := range served {
		pub, err := base64.StdEncoding.Strict().DecodeString(k.Public)
		if err != nil || len(pub) != 32 || k.RetiredMs < 0 {
			return nil, failed(AnswerUnreadable)
		}
		key := token.Key{Public: pub}
		if k.RetiredMs > 0 {
			key.Retired = time.UnixMilli(k.RetiredMs).UTC()
		}
		keys = append(keys, key)
	}
	return keys, nil
}

// readAnswer reads the body of a login that was accepted.
func readAnswer(data []byte) (string, error) {
	var a struct {
		Token     string `json:"token"`
		JTI       string `json:"jti"`
		ExpiresMs int64  `json:"expires_ms"`
	}
	if err := strictjson.Unmarshal(data, maxAnswer, &a); err != nil || a.Token == "" {
		return "", failed(AnswerUnreadable)
	}
	return a.Token, nil
}

// Login asks AgentShield for a token with the key of the file, and returns it
// only if it is what was asked for. Each call reads the issuer keys, makes one
// login with a new nonce, and checks the token before anything else sees it.
func (c *Client) Login(ctx context.Context) (Token, error) {
	keys, err := c.issuerKeys(ctx)
	if err != nil {
		return Token{}, err
	}
	verifier, err := token.NewVerifier(c.cfg.Plane, c.cfg.IssuerPins, c.cfg.Clock)
	if err != nil {
		return Token{}, failed(AnswerUnreadable)
	}
	unpinned := verifier.SetKeys(keys)
	if !verifier.Usable() {
		return Token{}, refused(UnpinnedIssuer)
	}

	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return Token{}, failed(Unreachable)
	}
	raw, err := json.Marshal(loginRequest{
		Agent: c.cfg.Agent, KeyID: c.key.ID(), TimeMs: c.cfg.Clock.Now().UnixMilli(), Nonce: hex.EncodeToString(nonce),
		Scopes: c.cfg.Scopes, Aud: []string{c.cfg.Plane}, TTL: int(c.cfg.TTL / time.Second),
	})
	if err != nil {
		return Token{}, failed(Unreachable)
	}
	sig := c.key.Sign(append([]byte(loginDomain), raw...))
	if sig == nil {
		return Token{}, failed(Refused)
	}
	body, err := json.Marshal(struct {
		Request   string `json:"request"`
		Signature string `json:"signature"`
	}{base64.StdEncoding.EncodeToString(raw), base64.StdEncoding.EncodeToString(sig)})
	if err != nil {
		return Token{}, failed(Unreachable)
	}
	status, out, err := c.exchange(ctx, http.MethodPost, "/v1/agent/token", body, maxAnswer)
	switch {
	case err != nil:
		return Token{}, err
	case status != http.StatusOK:
		return Token{}, failed(classify(status, out))
	}
	bearer, err := readAnswer(out)
	if err != nil {
		return Token{}, err
	}
	claims, err := verifier.Verify(bearer)
	if err != nil {
		return Token{}, refused(why(err, len(unpinned) > 0))
	}
	switch {
	case claims.Agent != c.cfg.Agent:
		return Token{}, refused(OtherAgent)
	case claims.LoginKey != c.key.ID():
		return Token{}, refused(OtherKey)
	// The login asked for this plane alone, and a token for more is good elsewhere too.
	case !slices.Equal(claims.Audience, []string{c.cfg.Plane}):
		return Token{}, refused(OtherPlane)
	case !sameScopes(claims.Scopes, c.cfg.Scopes, c.cfg.AllScopes):
		return Token{}, refused(BroaderThanAsked)
	}
	return Token{claims}, nil
}

// why turns the verifier's refusal into a word of the journal.
func why(err error, unpinnedServed bool) Reason {
	switch {
	case errors.Is(err, token.ErrSignature):
		if unpinnedServed {
			return UnpinnedIssuer
		}
		return BadSignature
	case errors.Is(err, token.ErrAudience):
		return OtherPlane
	case errors.Is(err, token.ErrTooLong):
		return TooLong
	case errors.Is(err, token.ErrExpired), errors.Is(err, token.ErrNotYet):
		return Expired
	}
	return TokenUnreadable
}

// sameScopes holds a token to exactly what was asked: the same list, in any
// order, and none at all for a token that is not narrowed.
func sameScopes(got, asked []string, all bool) bool {
	if all {
		return got == nil
	}
	return slices.Equal(slices.Sorted(slices.Values(got)), slices.Sorted(slices.Values(asked)))
}
