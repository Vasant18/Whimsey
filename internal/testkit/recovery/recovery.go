// Package recovery makes KRYPT recipient keys for tests, as `krypt keygen
// recipient` does. Only tests import it.
package recovery

import (
	"encoding/pem"
	"strings"
	"sync"
	"testing"

	"github.com/Vasant18/krypt/kem"
	"github.com/Vasant18/krypt/keyfile"
	"github.com/Vasant18/krypt/suite"
)

// Key is one recipient key: the public file, the sealed private file and what
// opens it.
type Key struct {
	Public, Private, Passphrase []byte
	// Fingerprint is the key ID that keygen prints.
	Fingerprint string
}

// Passphrase opens every private key made here.
func Passphrase() []byte { return []byte("recovery-" + strings.Repeat("pass", 4)) }

func generate(scheme suite.KEM) (Key, error) {
	k, err := kem.Generate(scheme)
	if err != nil {
		return Key{}, err
	}
	private, err := keyfile.SealRecipient(k, Passphrase())
	if err != nil {
		return Key{}, err
	}
	public := pem.EncodeToMemory(&pem.Block{Type: "KRYPT RECIPIENT PUBLIC KEY", Bytes: k.Public().Bytes()})
	return Key{public, private, Passphrase(), k.Public().ID().String()}, nil
}

// Sealing a key is slow on purpose, so each is made once.
var (
	first     = sync.OnceValues(func() (Key, error) { return generate(suite.XWing) })
	second    = sync.OnceValues(func() (Key, error) { return generate(suite.XWing) })
	classical = sync.OnceValues(func() (Key, error) { return generate(suite.X25519) })
)

func use(t testing.TB, make func() (Key, error)) Key {
	t.Helper()
	k, err := make()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// New is the key a vault exports to.
func New(t testing.TB) Key { return use(t, first) }

// Other is a key of someone else.
func Other(t testing.TB) Key { return use(t, second) }

// Classical is an X25519 key, which is not accepted.
func Classical(t testing.TB) Key { return use(t, classical) }
