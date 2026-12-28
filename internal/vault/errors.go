package vault

import "errors"

var (
	ErrSealed   = errors.New("vault: sealed")
	ErrUnsealed = errors.New("vault: already unsealed")
	ErrWrongKey = errors.New("vault: that does not open this vault")
	ErrNotFound = errors.New("vault: no credential with that name")
	ErrExists   = errors.New("vault: a credential with that name exists")
	// ErrDamaged is a file that is missing, changed or not expected.
	ErrDamaged = errors.New("vault: the vault is damaged or was tampered with")
)
