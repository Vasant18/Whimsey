//go:build unix

package chain

import (
	"crypto/ed25519"
	"errors"
	"testing"

	"github.com/Vasant18/whimsey/internal/vault"
)

func TestAnExportIsSignedWithTheKeyInUse(t *testing.T) {
	e := newEnv(t)
	file := []byte("an export")
	check := func(want ed25519.PublicKey) {
		t.Helper()
		signature, public, err := e.SignExport(file)
		must(t, err)
		if !public.Equal(want) || !ed25519.Verify(want, vault.ExportSignedMessage(file), signature) {
			t.Fatal("not signed with the key in use")
		}
		// Such a signature is of no use as one of a record.
		if ed25519.Verify(want, recordMessage(string(file)), signature) {
			t.Fatal("it reads as a record's")
		}
	}
	check(e.public)
	check(e.rotate())
	e.vault.Seal()
	if _, _, err := e.SignExport(file); !errors.Is(err, vault.ErrSealed) {
		t.Fatal(err)
	}
}
