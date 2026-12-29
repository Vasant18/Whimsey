//go:build unix

package vault

import (
	"fmt"
	"syscall"
)

// Tests replace these.
var (
	mlock     = syscall.Mlock
	unmap     = syscall.Munmap
	setrlimit = syscall.Setrlimit
)

// lockedKey holds the key encryption key outside the Go heap, in a page that is
// never swapped out and is overwritten before it is given back.
type lockedKey struct{ page []byte }

func newLockedKey(key []byte) (*lockedKey, error) {
	page, err := syscall.Mmap(-1, 0, syscall.Getpagesize(), syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_ANON|syscall.MAP_PRIVATE)
	if err != nil {
		return nil, fmt.Errorf("vault: memory for the key: %w", err)
	}
	if err := mlock(page); err != nil {
		unmap(page)
		return nil, fmt.Errorf("vault: the key page cannot be locked, check the locked-memory limit: %w", err)
	}
	copy(page, key)
	return &lockedKey{page}, nil
}

func (k *lockedKey) bytes() []byte { return k.page[:keySize] }

func (k *lockedKey) destroy() {
	clear(k.page)
	// Unmapping also unlocks.
	unmap(k.page)
	k.page = nil
}

// noCoreDumps keeps the keys out of a crash dump.
func noCoreDumps() error {
	if err := setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{}); err != nil {
		return fmt.Errorf("vault: core dumps cannot be turned off: %w", err)
	}
	return nil
}
