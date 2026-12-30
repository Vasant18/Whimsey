//go:build unix

package login

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Vasant18/whimsey/internal/statefs"
)

const (
	secretBytes = 32
	// secretLen is 32 bytes in unpadded base64url.
	secretLen = 43
)

// Pair makes a new pairing secret, writes it to path and returns it, to be
// printed once. It never replaces a file or follows a link.
func Pair(path string) (string, error) {
	if !absolute(path) {
		return "", exit(ExitUsage, errors.New("client_secret_file is a full path"))
	}
	raw := make([]byte, secretBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	secret := base64.RawURLEncoding.EncodeToString(raw)
	clear(raw)
	if err := statefs.WritePrivateNew(filepath.Clean(path), []byte(secret+"\n")); err != nil {
		if errors.Is(err, os.ErrExist) {
			return "", exit(ExitUsage, errors.New("the pairing secret file exists, and is not replaced"))
		}
		return "", exit(ExitUsage, fmt.Errorf("the pairing secret cannot be written: %w", pathError(err)))
	}
	return secret, nil
}

// readSecret reads a pairing secret file: 43 characters of base64url and one
// newline, in a private file of this user. A value of another length is never
// accepted.
func readSecret(path string) ([]byte, error) {
	buf := make([]byte, secretLen+1)
	n, err := statefs.ReadPrivateFileInto(path, buf)
	switch {
	case errors.Is(err, statefs.ErrTooBig):
		return nil, secretRefused("it is not 43 characters and a newline")
	case errors.Is(err, statefs.ErrLink), errors.Is(err, statefs.ErrNotRegular), errors.Is(err, statefs.ErrNotPrivate):
		return nil, secretRefused("it is not a private regular file of this user")
	case err != nil:
		return nil, secretRefused("it cannot be read")
	case n != secretLen+1 || buf[secretLen] != '\n':
		return nil, secretRefused("it is not 43 characters and a newline")
	}
	for _, c := range buf[:secretLen] {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return nil, secretRefused("it is not base64url")
		}
	}
	return buf[:secretLen], nil
}

func secretRefused(why string) error {
	return exit(ExitUsage, errors.New("the pairing secret file is refused: "+why))
}

// pairing holds what is needed to tell a client that knows the secret from
// one that does not: its hash, since the secret itself is never needed again.
type pairing [sha256.Size]byte

func newPairing(secret []byte) pairing {
	sum := pairing(sha256.Sum256(secret))
	clear(secret)
	return sum
}

// accepts compares in constant time, over hashes, so that neither the content
// nor the length of a guess shows in the time taken.
func (p pairing) accepts(guess string) bool {
	sum := sha256.Sum256([]byte(guess))
	return subtle.ConstantTimeCompare(p[:], sum[:]) == 1
}
