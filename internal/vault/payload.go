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

// SealPayload seals plain under a new data key, bound to this vault and to the
// values given, which opening it needs again.
func (v *Vault) SealPayload(bound []any, plain []byte) (key, payload Box, err error) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	if v.key == nil {
		return Box{}, Box{}, ErrSealed
	}
	aad, err := payloadData(v.head.VaultID, bound)
	if err != nil {
		return Box{}, Box{}, err
	}
	dek := make([]byte, keySize)
	defer clear(dek)
	rand.Read(dek) // never fails: crypto/rand panics instead
	return Box(gcmSeal(v.key.bytes(), dek, aad)), Box(gcmSeal(dek, plain, aad)), nil
}

// OpenPayload opens what SealPayload made, only with the same values.
func (v *Vault) OpenPayload(bound []any, key, payload Box) ([]byte, error) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	if v.key == nil {
		return nil, ErrSealed
	}
	aad, err := payloadData(v.head.VaultID, bound)
	if err != nil {
		return nil, err
	}
	dek, err := gcmOpen(v.key.bytes(), sealed(key), aad)
	if err != nil {
		return nil, err
	}
	defer clear(dek)
	if len(dek) != keySize {
		return nil, ErrDamaged
	}
	return gcmOpen(dek, sealed(payload), aad)
}
