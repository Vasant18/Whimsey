package egress

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"slices"

	"github.com/Vasant18/whimsey/internal/vault"
)

// Sealed is where the secret of one vault entry may be sent.
type Sealed struct {
	origins []string
	private []netip.Prefix
}

// SealedBy takes the destinations of a credential the vault opened.
func SealedBy(c vault.Credential) Sealed {
	return Sealed{slices.Clone(c.Origins), slices.Clone(c.AllowPrivate)}
}

// SealedTo takes destinations that were kept, sealed, from a credential.
func SealedTo(origins []string, private []netip.Prefix) Sealed {
	return Sealed{slices.Clone(origins), slices.Clone(private)}
}

// Allows reports whether a URL is https and of one of the sealed origins.
func (s Sealed) Allows(url string) bool {
	e, _, err := parseToken(url)
	return err == nil && e.sealedFor(s.origins)
}

// Token is a minted credential together with where it may be sent. It cannot be
// printed, logged or serialised.
type Token struct {
	// A function, so that a printer that walks fields by reflection finds only
	// an address.
	open   func() []byte
	sealed Sealed
}

// NewToken keeps a copy of value.
func NewToken(value []byte, s Sealed) Token {
	v := slices.Clone(value)
	return Token{func() []byte { return v }, s}
}

const redacted = "[secret]"

func (Token) Format(f fmt.State, _ rune) { io.WriteString(f, redacted) }
func (Token) String() string             { return redacted }
func (Token) LogValue() slog.Value       { return slog.StringValue(redacted) }
func (Token) MarshalJSON() ([]byte, error) {
	return nil, errors.New("egress: a token is never serialised")
}
