package egress

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strconv"
	"time"

	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/sigv4"
)

// SigningToken is a credential of three parts that signs a request and is not
// sent whole: a key ID, a secret key and a session token, with where it may be
// sent. It cannot be printed, logged or serialised.
type SigningToken struct {
	// A function, so that a printer that walks fields by reflection finds only
	// an address.
	open   func() sigv4.Key
	sealed Sealed
}

// NewSigningToken keeps a copy of each part.
func NewSigningToken(keyID, secretKey, sessionToken []byte, s Sealed) SigningToken {
	k := sigv4.Key{ID: string(keyID), Secret: slices.Clone(secretKey), Token: slices.Clone(sessionToken)}
	return SigningToken{func() sigv4.Key { return k }, s}
}

func (SigningToken) Format(f fmt.State, _ rune) { io.WriteString(f, redacted) }
func (SigningToken) String() string             { return redacted }
func (SigningToken) LogValue() slog.Value       { return slog.StringValue(redacted) }
func (SigningToken) MarshalJSON() ([]byte, error) {
	return nil, errors.New("egress: a token is never serialised")
}

// Signing is what a request is signed for, and when.
type Signing struct {
	Region, Service string
	At              time.Time
}

// SendSigned signs a request with Signature Version 4 and sends it, to an
// origin sealed with the token and to no other.
func (c *Client) SendSigned(ctx context.Context, conn string, t Target, r model.Request, token SigningToken, how Signing) (Reply, error) {
	var k sigv4.Key
	if token.open != nil {
		k = token.open()
	}
	if len(k.ID) < minCredential || len(k.Secret) < minCredential || len(k.Token) < minCredential {
		return Reply{}, fail(ErrCredential, "there is no token")
	}
	e, err := parseBase(t.BaseURL)
	if err != nil {
		return Reply{}, fail(ErrRefused, "the base URL is not "+err.Error())
	}
	u, header, err := build(e, r, true)
	if err != nil {
		return Reply{}, err
	}
	signed := map[string][]string{}
	for name, values := range header {
		signed[name] = values
	}
	s, err := sigv4.Sign(sigv4.Request{Method: r.Method, Host: e.hostPort(), Path: u.EscapedPath(), Query: r.Query, Header: signed, Body: r.Body},
		k, sigv4.Scope{Region: how.Region, Service: how.Service}, how.At)
	if err != nil {
		// The signer's words hold nothing it was given.
		return Reply{}, fail(ErrRefused, err.Error())
	}
	// The signed spelling of a query can be longer than the one build bounded.
	if len(u.RawPath)+len(s.Query) > maxURL {
		return Reply{}, fail(ErrRefused, "the path and query are over "+strconv.Itoa(maxURL)+" bytes")
	}
	u.RawQuery = s.Query
	for name, value := range s.Header {
		header.Set(name, value)
	}
	reply, err := c.exchange(ctx, conn, e, token.sealed, t.RootCAs, r.Method, u, header, r.Body, c.maxResponse)
	if err != nil {
		return Reply{}, err
	}
	// A provider that refuses a signature may answer with what was signed, as
	// text and as bytes in hexadecimal.
	secrets := []string{k.ID, string(k.Secret), string(k.Token), s.Signature}
	for _, v := range secrets {
		secrets = append(secrets, fmt.Sprintf("% x", v))
	}
	reply.scrub(secrets)
	return reply, nil
}
