//go:build unix

package vault

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"

	"github.com/Vasant18/whimsey/internal/safeout"
	"github.com/Vasant18/whimsey/internal/scan"
	"github.com/Vasant18/whimsey/internal/statefs"
)

// maxEntries counts every version of every credential.
const maxEntries = 1000

func matches(h *header, kek []byte) bool {
	return hmac.Equal([]byte(checkValue(kek, h.VaultID)), []byte(h.Check))
}

// fingerprint is the last four hex digits of the SHA-256 of a secret.
func fingerprint(secret []byte) string {
	sum := sha256.Sum256(secret)
	return hex.EncodeToString(sum[len(sum)-2:])
}

func damaged(file string, why any) error {
	return fmt.Errorf("%w: %s: %v", ErrDamaged, safeout.Line(file), why)
}

// readGeneration reads every entry file of one generation, without the key,
// grouped by name with the lowest version first. Anything not expected there is
// refused, not passed over.
func readGeneration(vaultDir *statefs.Dir, generation int64) (map[string][]*entry, error) {
	dirName := generationName(generation)
	top, err := vaultDir.Names()
	if err != nil {
		return nil, err
	}
	for _, name := range top {
		if _, ok := parseGenerationName(name); !ok && name != headerName {
			return nil, damaged(name, "a file that does not belong in the vault")
		}
	}
	dir, err := openGeneration(vaultDir, generation)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	names, err := dir.Names()
	if err != nil {
		return nil, err
	}
	if len(names) > maxEntries {
		return nil, damaged(dirName, fmt.Sprintf("%d files, over the limit of %d", len(names), maxEntries))
	}
	groups := map[string][]*entry{}
	owner := map[string]string{} // id to name
	for _, name := range names {
		id, version, ok := parseEntryName(name)
		if !ok {
			return nil, damaged(name, "not an entry file")
		}
		data, err := dir.ReadFile(name, maxEntry)
		if err != nil {
			return nil, damaged(name, err)
		}
		e, err := parseEntry(data)
		if err != nil {
			return nil, damaged(name, err)
		}
		if e.ID != id || e.Version != version {
			return nil, damaged(name, "it holds another entry")
		}
		if first, ok := owner[e.ID]; ok && first != e.Name {
			return nil, damaged(name, "one id has two names")
		}
		owner[e.ID] = e.Name
		if (e.Name == signingKeyName) != (e.Kind == KindSigningKey) || (e.Name == heldKeyName) != (e.Kind == KindHeldKey) {
			return nil, damaged(name, "only the checkpoint key is a signing key")
		}
		groups[e.Name] = append(groups[e.Name], e)
	}
	for name, versions := range groups {
		slices.SortFunc(versions, func(a, b *entry) int { return int(a.Version - b.Version) })
		live := versions[len(versions)-1]
		for _, e := range versions {
			if e.ID != live.ID || e.Kind != live.Kind {
				return nil, damaged(name, "two credentials have one name")
			}
		}
		if live.State == statePrevious {
			return nil, damaged(name, "the version that replaced this one is missing")
		}
	}
	return groups, nil
}

// openEntry decrypts one entry and checks what is inside. The caller wipes it.
func openEntry(e *entry, kek []byte, vaultID string) (*document, error) {
	plaintext, err := e.open(kek, vaultID)
	file := entryName(e.ID, e.Version)
	if err != nil {
		return nil, damaged(file, "it does not open: it was changed or moved")
	}
	defer clear(plaintext)
	d, err := parseDocument(e.Kind, plaintext)
	if err != nil {
		return nil, damaged(file, err)
	}
	if fingerprint(d.primary()) != e.Fingerprint {
		d.wipe()
		return nil, damaged(file, "the fingerprint is not the secret's")
	}
	return d, nil
}

// load opens every entry, so that a damaged vault does not unseal and nothing is
// removed on the word of one. It also fingerprints what it opened.
func (v *Vault) load(h *header, kek []byte) (map[string]ref, []scan.Marks, error) {
	groups, err := readGeneration(v.dir, h.Generation)
	if err != nil {
		return nil, nil, err
	}
	index := map[string]ref{}
	var marks []scan.Marks
	for name, versions := range groups {
		for _, e := range versions {
			d, err := openEntry(e, kek, h.VaultID)
			if err != nil {
				return nil, nil, err
			}
			for _, secret := range d.secrets() {
				if len(secret) == 0 {
					continue // this kind has no such value
				}
				m, err := v.known.Mark(name, secret)
				if err != nil {
					d.wipe()
					return nil, nil, damaged(entryName(e.ID, e.Version), err)
				}
				marks = append(marks, m)
			}
			d.wipe()
		}
		live := versions[len(versions)-1]
		index[name] = ref{live.ID, live.Version, live.Kind}
	}
	if _, ok := index[signingKeyName]; !ok {
		return nil, nil, damaged(generationName(h.Generation), "the checkpoint key is missing")
	}
	if _, ok := index[heldKeyName]; !ok {
		return nil, nil, damaged(generationName(h.Generation), "the held-call key is missing")
	}
	return index, marks, nil
}

// superseded lists the versions that nothing needs any more. A version waiting
// to be confirmed keeps the last one that was.
func superseded(versions []*entry) []*entry {
	live, older := versions[len(versions)-1], versions[:len(versions)-1]
	keep := -1
	if live.State == stateUnconfirmed {
		for i, e := range older {
			if e.State != stateUnconfirmed {
				keep = i
			}
		}
	}
	var drop []*entry
	for i, e := range older {
		if i != keep {
			drop = append(drop, e)
		}
	}
	return drop
}

// tidy finishes or removes what an interrupted change left: temporary files,
// other generations and replaced versions.
func (v *Vault) tidy(generation int64) error {
	if err := removeTemporary(v.dir); err != nil {
		return err
	}
	names, err := v.dir.Names()
	if err != nil {
		return err
	}
	for _, name := range names {
		if n, ok := parseGenerationName(name); ok && n != generation {
			if err := removeGeneration(v.dir, name); err != nil {
				return err
			}
		}
	}
	groups, err := readGeneration(v.dir, generation)
	if err != nil {
		return err
	}
	dir, err := subDir(v.dir, generationName(generation))
	if err != nil {
		return err
	}
	defer dir.Close()
	if err := removeTemporary(dir); err != nil {
		return err
	}
	for _, versions := range groups {
		for _, e := range superseded(versions) {
			if err := removeName(dir, entryName(e.ID, e.Version)); err != nil {
				return err
			}
		}
	}
	return nil
}

// shownError keeps a cause and prints it safely.
type shownError struct{ err error }

func (e shownError) Error() string { return safeout.Line(e.err.Error()) }
func (e shownError) Unwrap() error { return e.err }

func removeGeneration(vaultDir *statefs.Dir, name string) error {
	dir, err := subDir(vaultDir, name)
	if err != nil {
		return err
	}
	defer dir.Close()
	// What is inside was found on disk, so its names are shown only through
	// safeout.
	if err := removeTemporary(dir); err != nil {
		return shownError{err}
	}
	files, err := dir.Names()
	if err != nil {
		return err
	}
	for _, f := range files {
		if err := removeName(dir, f); err != nil {
			return shownError{fmt.Errorf("vault: %s cannot be removed: %w", f, err)}
		}
	}
	return removeName(vaultDir, name)
}
