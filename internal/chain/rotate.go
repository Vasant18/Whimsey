//go:build unix

package chain

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"slices"

	"github.com/Vasant18/whimsey/internal/vault"
)

// PublicKey is the checkpoint key in use, for the operator to pin.
func (c *Chain) PublicKey() ed25519.PublicKey {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.key())
}

// Rotate returns the new key with an error when the change is made but not finished.
func (c *Chain) Rotate() (ed25519.PublicKey, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.room(); err != nil {
		return nil, err
	}
	version, err := c.find()
	if err != nil {
		return nil, err
	}
	_, newest, err := c.signer.SigningKey()
	if err != nil {
		return nil, err
	}
	// A rotation drops an unconfirmed key, which the one in use may still be.
	if newest.Equal(c.key()) {
		if err := c.signer.ConfirmSigningKey(); err != nil && !errors.Is(err, vault.ErrNothingToConfirm) {
			return nil, err
		}
	}
	nextVersion, next, err := c.signer.RotateSigningKey()
	if err != nil {
		return nil, err
	}
	if holdsKey(c.keys, next) {
		return nil, fmt.Errorf("%w: the new key was used before", ErrWrongKey)
	}
	now := c.now()
	message := keyChangeMessage(c.seq+1, c.head, now, c.key(), next)
	oldSignature, err := c.signature(version, c.key(), message)
	if err != nil {
		return nil, err
	}
	newSignature, err := c.signature(nextVersion, next, message)
	if err != nil {
		return nil, err
	}
	body := encode(keyChange{
		NewKey: encodeKey(next), NewKid: keyID(next), NewSignature: encodeKey(newSignature),
		OldKey: encodeKey(c.key()), OldKid: keyID(c.key()), OldSignature: encodeKey(oldSignature),
	})
	record := c.next(KindLogKey, string(body), now)
	// From its own record on, the new key is the one in use.
	recordSignature, err := c.signature(nextVersion, next, recordMessage(record.Hash))
	if err != nil {
		return nil, err
	}
	record.Sig = encodeKey(recordSignature)
	if err := c.put(record); err != nil {
		return nil, err
	}
	c.keys, c.version = append(c.keys, next), nextVersion
	return slices.Clone(next), c.finishRotation()
}

func (c *Chain) finishRotation() error {
	const made = "chain: the key is changed, but "
	if err := c.dir.WriteFile(keysName, encodeKeys(c.keys)); err != nil {
		return fmt.Errorf(made+"keys.json is not written: %w", err)
	}
	if err := c.sign(); err != nil {
		return fmt.Errorf(made+"no checkpoint is signed: %w", err)
	}
	if err := c.signer.ConfirmSigningKey(); err != nil {
		return fmt.Errorf(made+"the old key is not erased: %w", err)
	}
	return nil
}
