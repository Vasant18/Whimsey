//go:build unix

package vault

import (
	"errors"
	"fmt"
	"os"
	"slices"

	"github.com/Vasant18/whimsey/internal/statefs"
)

// Sealed is the files of a vault as they lie on disk, read with no key. Each
// one has been checked as a header or a sealed entry, so a plain secret cannot
// be among them.
type Sealed struct {
	VaultID    string
	Source     Source
	Generation int64
	// Entries counts the entry files of the generation, every version of each.
	Entries int
	// Others counts the generations beside it, the leftovers of a rekey.
	Others int

	dir, gen *statefs.Dir
	files    []string
}

// OpenSealed reads the vault of a data directory without unsealing it, and makes
// nothing. The caller holds the lock.
func OpenSealed(dataDir string, lock *statefs.Lock) (_ *Sealed, err error) {
	if lock == nil {
		return nil, fmt.Errorf("vault: take the data directory's lock first")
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
		return nil, fmt.Errorf("vault: there is no vault here")
	}
	dir, err := data.Sub(vaultDirName)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			dir.Close()
		}
	}()
	h, err := readHeader(dir)
	if err != nil {
		return nil, err
	}
	groups, err := readGeneration(dir, h.Generation)
	if err != nil {
		return nil, err
	}
	if len(groups) == 0 {
		return nil, damaged(generationName(h.Generation), "there are no entries")
	}
	gen, err := openGeneration(dir, h.Generation)
	if err != nil {
		return nil, err
	}
	s := &Sealed{VaultID: h.VaultID, Source: h.Key.Source, Generation: h.Generation, dir: dir, gen: gen}
	entries, err := gen.Names()
	if err != nil {
		gen.Close()
		return nil, err
	}
	s.files = append(s.files, headerName)
	for _, name := range entries {
		s.files = append(s.files, generationName(h.Generation)+"/"+name)
	}
	s.Entries = len(entries)
	top, err := dir.Names()
	if err != nil {
		gen.Close()
		return nil, err
	}
	for _, name := range top {
		if n, ok := parseGenerationName(name); ok && n != h.Generation {
			s.Others++
		}
	}
	return s, nil
}

// Files are the names to give to Open: the header, then each entry as
// entries.N/<id>.<version>.json.
func (s *Sealed) Files() []string { return slices.Clone(s.files) }

// Open opens one of Files for reading, never following a link.
func (s *Sealed) Open(name string) (*os.File, error) {
	if !slices.Contains(s.files, name) {
		return nil, fmt.Errorf("vault: %s is not a file of this vault", name)
	}
	if name == headerName {
		return s.dir.OpenRead(name)
	}
	return s.gen.OpenRead(name[len(generationName(s.Generation))+1:])
}

func (s *Sealed) Close() error { return errors.Join(s.gen.Close(), s.dir.Close()) }
