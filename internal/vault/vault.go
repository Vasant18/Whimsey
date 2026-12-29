//go:build unix

package vault

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"slices"
	"sync"

	"github.com/Vasant18/whimsey/internal/clock"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/scan"
	"github.com/Vasant18/whimsey/internal/statefs"
)

const (
	vaultDirName   = "vault"
	signingKeyName = "checkpoint-key"
	heldKeyName    = "held-key"
)

// Vault is one tenant's sealed credentials. It starts sealed.
type Vault struct {
	// write serialises what changes the disk. mu guards the fields below it and
	// is never held while waiting for a person or a provider, so that Seal
	// always works.
	write sync.Mutex
	mu    sync.RWMutex

	dataDir string
	dir     *statefs.Dir
	clock   clock.Clock

	key   *lockedKey // nil while sealed
	head  *header
	index map[string]ref
	// shares given so far; a pointer, so that printing the vault shows none
	pending *[]share
	seals   uint64 // counts Seal, so that what started before it cannot undo it
	known   *scan.Set
}

// ref is the live version of a credential. It is kept while unsealed, so a file
// that is put back, removed or added by someone else is noticed.
type ref struct {
	id      string
	version int64
	kind    Kind
}

func (*Vault) Format(f fmt.State, _ rune) { io.WriteString(f, "[vault]") }

func openDir(dataDir string, lock *statefs.Lock) (*statefs.Dir, error) {
	if lock == nil {
		return nil, errors.New("vault: take the data directory's lock first")
	}
	data, err := statefs.Open(dataDir)
	if err != nil {
		return nil, fmt.Errorf("vault: the data directory: %w", err)
	}
	defer data.Close()
	names, err := data.Names()
	if err != nil {
		return nil, fmt.Errorf("vault: the data directory: %w", err)
	}
	if !slices.Contains(names, vaultDirName) {
		if err := step("make the vault directory"); err != nil {
			return nil, err
		}
	}
	return data.Sub(vaultDirName)
}

// newKey makes a key encryption key and what the header says about it.
func newKey(opts KeyOptions, dataDir string) (params keyParams, kek []byte, shares []string, err error) {
	bad := func(what string) (keyParams, []byte, []string, error) {
		return keyParams{}, nil, nil, errors.New("vault: " + what)
	}
	pass := opts.Passphrase.bytes()
	// Nothing that was asked for is silently left out.
	switch {
	case opts.Source != SourcePassphrase && pass != nil:
		return bad("a passphrase is only for the passphrase source")
	case opts.Source != SourceShamir && (opts.Shares != 0 || opts.Threshold != 0):
		return bad("shares and a threshold are only for the shamir source")
	case opts.Source != SourceKeyFile && opts.KeyFile != "":
		return bad("a key file is only for the keyfile source")
	}
	params = keyParams{Source: opts.Source}
	switch opts.Source {
	case SourcePassphrase:
		if err := checkNewPassphrase(pass); err != nil {
			return keyParams{}, nil, nil, err
		}
		salt := make([]byte, saltSize)
		rand.Read(salt) // never fails: crypto/rand panics instead
		params.Salt, params.Iterations = strictURL.EncodeToString(salt), newIterations
		kek, err = passphraseKey(pass, salt, newIterations)
	case SourceShamir:
		if opts.Threshold < 2 || opts.Shares < opts.Threshold || opts.Shares > 255 {
			return bad(fmt.Sprintf("a threshold of %d from %d shares: it takes 2 to as many as there are shares, and at most 255 shares", opts.Threshold, opts.Shares))
		}
		set := make([]byte, 8)
		rand.Read(set)
		kek = make([]byte, keySize)
		rand.Read(kek)
		params.Set, params.Threshold, params.Shares = hex.EncodeToString(set), opts.Threshold, opts.Shares
		all := split(kek, opts.Threshold, opts.Shares)
		defer clear(all)
		for _, s := range all {
			s.set = params.Set
			shares = append(shares, s.format())
		}
	case SourceKeyFile:
		kek, err = makeKeyFile(opts.KeyFile, dataDir)
	default:
		return bad("the key source is passphrase, shamir or keyfile")
	}
	if err != nil {
		return keyParams{}, nil, nil, err
	}
	return params, kek, shares, nil
}

// Init makes a vault with its checkpoint signing key, and returns the public
// half. deliver is given the shares of a shamir vault before the vault exists,
// so that a vault never exists whose shares nobody received.
func Init(dataDir string, lock *statefs.Lock, clk clock.Clock, opts KeyOptions, deliver func(Shares) error) (_ ed25519.PublicKey, err error) {
	dir, err := openDir(dataDir, lock)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	if err := removeTemporary(dir); err != nil {
		return nil, err
	}
	names, err := dir.Names()
	if err != nil {
		return nil, err
	}
	if len(names) != 0 {
		return nil, fmt.Errorf("vault: the vault directory already holds %d files; a new vault needs an empty one", len(names))
	}
	if opts.Source == SourceShamir && deliver == nil {
		return nil, errors.New("vault: nothing would receive the shares")
	}
	if err := noCoreDumps(); err != nil {
		return nil, err
	}
	params, kek, shares, err := newKey(opts, dataDir)
	if err != nil {
		return nil, err
	}
	defer clear(kek)
	head := &header{Schema: headerSchema, VaultID: model.NewHexID(), CreatedMs: clk.Now().UnixMilli(), Generation: 1,
		Key: params}
	head.Check = checkValue(kek, head.VaultID)

	gen, err := subDir(dir, generationName(1))
	if err != nil {
		return nil, err
	}
	defer gen.Close()
	document, public := newSigningDocument()
	defer clear(document)
	signing, err := newEntry(entry{ID: model.NewHexID(), Name: signingKeyName, Kind: KindSigningKey, Version: 1,
		State: stateCurrent, CreatedMs: head.CreatedMs}, kek, head.VaultID, document)
	if err != nil {
		return nil, err
	}
	// Its own seed, under which held calls are sealed.
	heldDocument, _ := newSigningDocument()
	defer clear(heldDocument)
	heldKey, err := newEntry(entry{ID: model.NewHexID(), Name: heldKeyName, Kind: KindHeldKey, Version: 1,
		State: stateCurrent, CreatedMs: head.CreatedMs}, kek, head.VaultID, heldDocument)
	if err != nil {
		return nil, err
	}
	defer func() {
		// Without a header there is no vault, so take back what was written. A
		// header that may be there keeps its entries.
		if names, e := dir.Names(); err != nil && e == nil && !slices.Contains(names, headerName) {
			err = errors.Join(err, removeGeneration(dir, generationName(1)))
		}
	}()
	if err := writeFile(gen, entryName(signing.ID, 1), signing.encode()); err != nil {
		return nil, err
	}
	if err := writeFile(gen, entryName(heldKey.ID, 1), heldKey.encode()); err != nil {
		return nil, err
	}
	if len(shares) != 0 {
		if err := deliver(newShares(shares)); err != nil {
			return nil, fmt.Errorf("vault: the shares were not delivered, so no vault was made: %w", err)
		}
	}
	if err := writeFile(dir, headerName, head.encode()); err != nil {
		return nil, fmt.Errorf("vault: the vault may or may not have been made; keep what was shown: %w", err)
	}
	return public, nil
}

// Open opens the vault of a data directory, sealed. The caller holds the lock.
func Open(dataDir string, lock *statefs.Lock, clk clock.Clock) (*Vault, error) {
	// Before any key is in memory.
	if err := noCoreDumps(); err != nil {
		return nil, err
	}
	dir, err := openDir(dataDir, lock)
	if err != nil {
		return nil, err
	}
	// Room for every share there can be, so that growing leaves no copy behind.
	pending := make([]share, 0, 255)
	v := &Vault{dataDir: dataDir, dir: dir, clock: clk, pending: &pending, known: scan.New()}
	if _, err := readHeader(dir); err != nil {
		dir.Close()
		return nil, err
	}
	return v, nil
}

// Close seals the vault and lets go of its directory.
func (v *Vault) Close() error {
	v.Seal()
	v.write.Lock()
	defer v.write.Unlock()
	return v.dir.Close()
}

func readHeader(dir *statefs.Dir) (*header, error) {
	data, err := dir.ReadFile(headerName, maxHeader)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("vault: there is no vault here; run init: %w", err)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrDamaged, err)
	}
	h, err := parseHeader(data)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrDamaged, headerName, err)
	}
	return h, nil
}

// Source says how the vault is unsealed.
func (v *Vault) Source() (Source, error) {
	h, err := readHeader(v.dir)
	if err != nil {
		return "", err
	}
	return h.Key.Source, nil
}

func (v *Vault) Sealed() bool {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.key == nil
}

// Known finds every secret this vault has opened since it was unsealed, and the
// tokens minted from them that were added to it. It is closed while sealed.
func (v *Vault) Known() *scan.Set { return v.known }

// Seal drops the key. It does not wait for a passphrase to be stretched or for
// shares to be handed out.
func (v *Vault) Seal() {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.sealLocked()
}

func (v *Vault) sealLocked() {
	v.seals++
	if v.key != nil {
		v.key.destroy()
		v.key = nil
	}
	v.index, v.head = nil, nil
	v.known.Close()
	v.dropShares()
}

func (v *Vault) dropShares() {
	clear(*v.pending)
	*v.pending = (*v.pending)[:0]
}

// begin reads the header for an unseal by the given source.
func (v *Vault) begin(source Source) (*header, uint64, error) {
	v.mu.RLock()
	sealed, seals := v.key == nil, v.seals
	v.mu.RUnlock()
	if !sealed {
		return nil, 0, ErrUnsealed
	}
	h, err := readHeader(v.dir)
	if err != nil {
		return nil, 0, err
	}
	if h.Key.Source != source {
		return nil, 0, fmt.Errorf("vault: this vault is unsealed with its %s", h.Key.Source)
	}
	return h, seals, nil
}

// UnsealPassphrase unseals a passphrase vault.
func (v *Vault) UnsealPassphrase(passphrase Hidden) error {
	v.write.Lock()
	defer v.write.Unlock()
	h, seals, err := v.begin(SourcePassphrase)
	if err != nil {
		return err
	}
	salt, err := strictURL.DecodeString(h.Key.Salt)
	if err != nil {
		return ErrDamaged
	}
	kek, err := passphraseKey(passphrase.bytes(), salt, h.Key.Iterations)
	if err != nil {
		return err
	}
	return v.unseal(h, kek, seals)
}

// UnsealKeyFile unseals a key file vault.
func (v *Vault) UnsealKeyFile(path string) error {
	v.write.Lock()
	defer v.write.Unlock()
	h, seals, err := v.begin(SourceKeyFile)
	if err != nil {
		return err
	}
	kek, err := readKeyFile(path, v.dataDir)
	if err != nil {
		return err
	}
	return v.unseal(h, kek, seals)
}

// UnsealShare takes one share. The vault unseals when have reaches need.
func (v *Vault) UnsealShare(line Hidden) (have, need int, err error) {
	v.write.Lock()
	defer v.write.Unlock()
	h, seals, err := v.begin(SourceShamir)
	if err != nil {
		return 0, 0, err
	}
	s, err := parseShare(line.bytes())
	if err != nil {
		return 0, h.Key.Threshold, err
	}
	kek, have, err := v.addShare(h, s, seals)
	if err != nil || kek == nil {
		return have, h.Key.Threshold, err
	}
	return have, h.Key.Threshold, v.unseal(h, kek, seals)
}

// addShare returns the key once enough shares are in.
func (v *Vault) addShare(h *header, s share, seals uint64) (kek []byte, have int, err error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	given := *v.pending
	if v.seals != seals {
		return nil, 0, ErrSealed
	}
	switch {
	case s.set != h.Key.Set || s.k != h.Key.Threshold || s.x > h.Key.Shares:
		return nil, len(given), errors.New("vault: that share belongs to another vault or an earlier set of shares")
	case slices.ContainsFunc(given, func(g share) bool { return g.x == s.x }):
		return nil, len(given), errors.New("vault: that share was already given; each person gives their own")
	}
	given = append(given, s)
	*v.pending = given
	if len(given) < s.k {
		return nil, len(given), nil
	}
	kek = combine(given)
	// A wrong set starts again: one bad share must not stay in it.
	v.dropShares()
	return kek, s.k, nil
}

// unseal checks the key, then everything it opens, and only then tidies what an
// interrupted change left. It overwrites kek. The caller holds write.
func (v *Vault) unseal(h *header, kek []byte, seals uint64) error {
	defer clear(kek)
	if !matches(h, kek) {
		return ErrWrongKey
	}
	index, marks, err := v.load(h, kek)
	if err != nil {
		return err
	}
	if err := v.tidy(h.Generation); err != nil {
		return fmt.Errorf("vault: what an interrupted change left cannot be removed: %w", err)
	}
	key, err := newLockedKey(kek)
	if err != nil {
		return err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.seals != seals {
		key.destroy()
		return ErrSealed
	}
	v.key, v.head, v.index = key, h, index
	v.known.Open(marks...)
	return nil
}
