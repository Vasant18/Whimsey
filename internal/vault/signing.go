//go:build unix

package vault

import (
	"crypto/ed25519"
	"crypto/rand"
)

// The checkpoint key never leaves the vault: the chain asks for signatures.

// newSigningDocument makes a signing key as it is sealed, and its public half.
func newSigningDocument() (document []byte, public ed25519.PublicKey) {
	seed := make([]byte, ed25519.SeedSize)
	defer clear(seed)
	rand.Read(seed) // never fails: crypto/rand panics instead
	key := ed25519.NewKeyFromSeed(seed)
	defer clear(key)
	document = append(make([]byte, 0, 64), `{"seed":"`...)
	document = strictURL.AppendEncode(document, seed)
	return append(document, `"}`...), append(public, key[ed25519.SeedSize:]...)
}

// signer opens one version of the signing key; 0 is the newest. The caller wipes
// what it returns.
func (v *Vault) signer(version int64) (ed25519.PrivateKey, int64, error) {
	e, d, err := v.decrypt(signingKeyName, version)
	if err != nil {
		return nil, 0, err
	}
	defer d.wipe()
	seed := make([]byte, ed25519.SeedSize)
	defer clear(seed)
	if !decodes(seed, d.seed) {
		return nil, 0, ErrDamaged
	}
	return ed25519.NewKeyFromSeed(seed), e.Version, nil
}

// SigningKey returns the version and public half of the newest signing key.
func (v *Vault) SigningKey() (int64, ed25519.PublicKey, error) {
	key, version, err := v.signer(0)
	if err != nil {
		return 0, nil, err
	}
	defer clear(key)
	return version, append(ed25519.PublicKey(nil), key[ed25519.SeedSize:]...), nil
}

// Sign signs with one version of the signing key.
func (v *Vault) Sign(version int64, message []byte) ([]byte, error) {
	if version < 1 {
		return nil, ErrNotFound
	}
	key, _, err := v.signer(version)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	return ed25519.Sign(key, message), nil
}

// RotateSigningKey adds a new signing key. The old one still signs until
// ConfirmSigningKey, so that the change can be signed by both.
func (v *Vault) RotateSigningKey() (int64, ed25519.PublicKey, error) {
	document, public := newSigningDocument()
	defer clear(document)
	info, err := v.rotate(signingKeyName, document)
	if err != nil {
		return 0, nil, err
	}
	return info.Version, public, nil
}

// ConfirmSigningKey erases the signing keys before the newest one.
func (v *Vault) ConfirmSigningKey() error { return v.confirm(signingKeyName) }
