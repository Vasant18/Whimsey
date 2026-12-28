//go:build unix

package vault

import (
	"errors"
	"fmt"
)

var (
	// ErrRekeyUnsure is a header write that failed where it may have happened.
	ErrRekeyUnsure = errors.New("vault: the rekey may or may not have taken effect; keep both the old key and the new")
	// ErrOldFilesRemain is a rekey that took effect.
	ErrOldFilesRemain = errors.New("vault: the new key is in use; files sealed under the old one remain until the next unseal")
)

// Rekey seals every data key under a new key. The new entries are written beside
// the old ones and the header changes last, so the old key works until then.
// deliver is given new shares before that, so it never takes effect unseen.
func (v *Vault) Rekey(opts KeyOptions, deliver func(Shares) error) (err error) {
	v.write.Lock()
	defer v.write.Unlock()
	v.mu.RLock()
	sealed, seals := v.key == nil, v.seals
	v.mu.RUnlock()
	if sealed {
		return ErrSealed
	}
	if opts.Source == SourceShamir && deliver == nil {
		return errors.New("vault: nothing would receive the shares")
	}
	params, kek, shares, err := newKey(opts, v.dataDir)
	if err != nil {
		return err
	}
	defer clear(kek)

	head, name, err := v.rewrite(params, kek, seals)
	if err != nil {
		return err
	}
	attempted := false
	defer func() {
		// Until the header is tried, the new entries are of no use to anyone.
		if err != nil && !attempted {
			err = errors.Join(err, removeGeneration(v.dir, name))
		}
	}()
	if len(shares) != 0 {
		if err := deliver(newShares(shares)); err != nil {
			return fmt.Errorf("vault: the shares were not delivered, so the key is unchanged: %w", err)
		}
	}
	key, err := newLockedKey(kek)
	if err != nil {
		return err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.seals != seals {
		key.destroy()
		return fmt.Errorf("%w during the rekey, so the key is unchanged", ErrSealed)
	}
	attempted = true
	if err := writeFile(v.dir, headerName, head.encode()); err != nil {
		key.destroy()
		v.sealLocked()
		return fmt.Errorf("%w: %w", ErrRekeyUnsure, err)
	}
	v.key.destroy()
	v.key, v.head = key, head
	if err := v.tidy(head.Generation); err != nil {
		return fmt.Errorf("%w: %w", ErrOldFilesRemain, err)
	}
	return nil
}

// rewrite writes the next generation of entries under kek, and returns the
// header that would make it current.
func (v *Vault) rewrite(params keyParams, kek []byte, seals uint64) (_ *header, _ string, err error) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	if v.seals != seals || v.key == nil {
		return nil, "", ErrSealed
	}
	if matches(&header{VaultID: v.head.VaultID, Check: v.head.Check}, kek) {
		return nil, "", errors.New("vault: that is the key already in use")
	}
	// What an earlier rekey that failed left must not be mixed with this one.
	if _, err := v.unchanged(); err != nil {
		return nil, "", err
	}
	if err := v.tidy(v.head.Generation); err != nil {
		return nil, "", err
	}
	groups, err := v.unchanged()
	if err != nil {
		return nil, "", err
	}
	head := *v.head
	if head.Generation >= maxVersion {
		return nil, "", fmt.Errorf("vault: generation %d is the last there can be", head.Generation)
	}
	head.Generation++
	head.Key, head.Check = params, checkValue(kek, head.VaultID)
	// A local, not a result: a return sets the results before the cleanup runs.
	name := generationName(head.Generation)
	dir, err := subDir(v.dir, name)
	if err != nil {
		return nil, "", err
	}
	defer dir.Close()
	defer func() {
		if err != nil {
			err = errors.Join(err, removeGeneration(v.dir, name))
		}
	}()
	for _, versions := range groups {
		for _, e := range versions {
			// Opened first, so that nothing damaged is carried over.
			d, err := openEntry(e, v.key.bytes(), head.VaultID)
			if err != nil {
				return nil, "", err
			}
			d.wipe()
			if err := e.rewrap(v.key.bytes(), kek, head.VaultID); err != nil {
				return nil, "", err
			}
			if err := writeFile(dir, entryName(e.ID, e.Version), e.encode()); err != nil {
				return nil, "", err
			}
		}
	}
	return &head, name, nil
}
