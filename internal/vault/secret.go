package vault

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
)

const redacted = "[secret]"

var errSerialise = errors.New("vault: a secret is never serialised")

type holder struct{ b []byte }

// Secret is a decrypted value. It cannot be printed, logged or serialised.
type Secret struct {
	// A function, so that a printer that walks fields by reflection finds only
	// an address.
	open func() *holder
}

func newSecret(b []byte) Secret {
	h := &holder{b}
	return Secret{func() *holder { return h }}
}

// Reveal returns the value itself, not a copy. It reads as nil once wiped.
func (s Secret) Reveal() []byte {
	if s.open == nil {
		return nil
	}
	return s.open().b
}

// Len is the length of the value.
func (s Secret) Len() int { return len(s.Reveal()) }

func (s Secret) wipe() {
	if s.open != nil {
		h := s.open()
		clear(h.b)
		h.b = nil
	}
}

func (Secret) Format(f fmt.State, _ rune)   { io.WriteString(f, redacted) }
func (Secret) String() string               { return redacted }
func (Secret) GoString() string             { return redacted }
func (Secret) LogValue() slog.Value         { return slog.StringValue(redacted) }
func (Secret) MarshalJSON() ([]byte, error) { return nil, errSerialise }
func (Secret) MarshalText() ([]byte, error) { return nil, errSerialise }
func (Secret) GobEncode() ([]byte, error)   { return nil, errSerialise }

// Hidden is a secret given to the vault, such as a passphrase.
type Hidden struct{ open func() []byte }

// Hide wraps b without copying it.
func Hide(b []byte) Hidden { return Hidden{func() []byte { return b }} }

func (h Hidden) bytes() []byte {
	if h.open == nil {
		return nil
	}
	return h.open()
}

func (Hidden) Format(f fmt.State, _ rune)   { io.WriteString(f, redacted) }
func (Hidden) String() string               { return redacted }
func (Hidden) GoString() string             { return redacted }
func (Hidden) LogValue() slog.Value         { return slog.StringValue(redacted) }
func (Hidden) MarshalJSON() ([]byte, error) { return nil, errSerialise }
func (Hidden) MarshalText() ([]byte, error) { return nil, errSerialise }
func (Hidden) GobEncode() ([]byte, error)   { return nil, errSerialise }

// Shares are new Shamir shares, shown once to the people who keep them.
type Shares struct{ open func() []string }

func newShares(lines []string) Shares { return Shares{func() []string { return lines }} }

// Reveal returns the share lines, or nil if the key source has none.
func (s Shares) Reveal() []string {
	if s.open == nil {
		return nil
	}
	return s.open()
}

func (Shares) Format(f fmt.State, _ rune)   { io.WriteString(f, redacted) }
func (Shares) String() string               { return redacted }
func (Shares) GoString() string             { return redacted }
func (Shares) LogValue() slog.Value         { return slog.StringValue(redacted) }
func (Shares) MarshalJSON() ([]byte, error) { return nil, errSerialise }
func (Shares) MarshalText() ([]byte, error) { return nil, errSerialise }
func (Shares) GobEncode() ([]byte, error)   { return nil, errSerialise }
