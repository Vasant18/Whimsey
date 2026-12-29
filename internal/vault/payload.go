//go:build unix

package vault

import (
	"crypto/rand"
	"fmt"

	"github.com/Vasant18/whimsey/internal/strictjson"
)

// The label of a held call's additional data.
const payloadLabel = "whimsey-held-v1"

// Box is one AES-256-GCM seal as it is written.
type Box struct {
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
}

func payloadData(vaultID string, bound []any) ([]byte, error) {
	data, err := strictjson.Canonical(append([]any{payloadLabel, vaultID}, bound...))
	if err != nil {
		return nil, fmt.Errorf("vault: what a payload is bound to cannot be written: %w", err)
	}
	return data, nil
}

// heldKey is the key held calls are wrapped under. It is an entry of the vault,
// so a rekey moves it with every other one, in the same step. The caller
// overwrites it.
func (v *Vault) heldKey() (key []byte, vaultID string, err error) {
	_, d, err := v.decrypt(heldKeyName, 0)
	if err != nil {
		return nil, "", err
	}
	defer d.wipe()
	key = make([]byte, keySize)
	if !decodes(key, d.seed) {
		return nil, "", ErrDamaged
	}
	v.mu.RLock()
	defer v.mu.RUnlock()
	if v.head == nil {
		clear(key)
		return nil, "", ErrSealed
	}
	return key, v.head.VaultID, nil
}

// SealPayload seals plain under a new data key, bound to this vault and to the
// values given, which opening it needs again.
func (v *Vault) SealPayload(bound []any, plain []byte) (key, payload Box, err error) {
	wrapping, vaultID, err := v.heldKey()
	if err != nil {
		return Box{}, Box{}, err
	}
	defer clear(wrapping)
	aad, err := payloadData(vaultID, bound)
	if err != nil {
		return Box{}, Box{}, err
	}
	dek := make([]byte, keySize)
	defer clear(dek)
	rand.Read(dek) // never fails: crypto/rand panics instead
	return Box(gcmSeal(wrapping, dek, aad)), Box(gcmSeal(dek, plain, aad)), nil
}

// OpenPayload opens what SealPayload made, only with the same values.
func (v *Vault) OpenPayload(bound []any, key, payload Box) ([]byte, error) {
	wrapping, vaultID, err := v.heldKey()
	if err != nil {
		return nil, err
	}
	defer clear(wrapping)
	aad, err := payloadData(vaultID, bound)
	if err != nil {
		return nil, err
	}
	dek, err := gcmOpen(wrapping, sealed(key), aad)
	if err != nil {
		return nil, err
	}
	defer clear(dek)
	if len(dek) != keySize {
		return nil, ErrDamaged
	}
	return gcmOpen(dek, sealed(payload), aad)
}
