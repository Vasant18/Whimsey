//go:build unix

package vault

import (
	"bytes"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha512"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"unicode/utf8"

	"github.com/Vasant18/whimsey/internal/safeout"
)

const (
	minPassphrase = 14
	maxPassphrase = 1024
)

// Tests replace these.
var (
	newIterations = 600_000
	euid          = os.Geteuid
	stretch       = pbkdf2.Key[hash.Hash]
)

func passphraseKey(pass, salt []byte, iterations int) ([]byte, error) {
	if len(pass) == 0 || len(pass) > maxPassphrase {
		return nil, ErrWrongKey
	}
	return stretch(sha512.New, string(pass), salt, iterations, keySize)
}

// checkNewPassphrase applies to a passphrase being chosen. A character a person
// cannot see does not count, and is refused: it would not be typed again.
func checkNewPassphrase(pass []byte) error {
	switch {
	case len(pass) > maxPassphrase:
		return fmt.Errorf("vault: the passphrase is %d bytes, over the limit of %d", len(pass), maxPassphrase)
	case !utf8.Valid(pass) || bytes.ContainsFunc(pass, safeout.Invisible):
		return errors.New("vault: the passphrase holds a control or unseen character")
	case utf8.RuneCount(bytes.Trim(pass, " ")) < minPassphrase:
		return fmt.Errorf("vault: the passphrase needs at least %d characters", minPassphrase)
	}
	return nil
}

// insideData reports whether a directory is the data directory or below it.
func insideData(dir, dataDir string) (bool, error) {
	data, err := os.Stat(dataDir)
	if err != nil {
		return false, err
	}
	// Links are resolved first, so the walk up follows where the file really is.
	dir, err = filepath.EvalSymlinks(dir)
	if err != nil {
		return false, err
	}
	if dir, err = filepath.Abs(dir); err != nil {
		return false, err
	}
	for {
		info, err := os.Stat(dir)
		if err != nil {
			return false, err
		}
		if os.SameFile(info, data) {
			return true, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return false, nil
		}
		dir = parent
	}
}

func keyFileError(path, why string) error {
	return fmt.Errorf("vault: key file %s: %s", safeout.Line(path), why)
}

// placeKeyFile refuses a key file that would be copied along with the data.
func placeKeyFile(path, dataDir string) error {
	if path == "" {
		return errors.New("vault: no key file is named")
	}
	// Not filepath.Dir: it would drop ".." before the links are followed.
	dir, _ := filepath.Split(path)
	if dir == "" {
		dir = "."
	}
	switch inside, err := insideData(dir, dataDir); {
	case err != nil:
		return keyFileError(path, "its directory cannot be checked")
	case inside:
		return keyFileError(path, "it is inside the data directory")
	}
	return nil
}

// othersHaveAccess reports whether anyone but the owner can touch a key file.
// systemd's LoadCredential gives a root file that the service reads through an
// ACL, which shows as group read; that is let through only where systemd says
// its credentials are.
func othersHaveAccess(path string, mode fs.FileMode, st *syscall.Stat_t) bool {
	if mode.Perm()&0o077 == 0 {
		return false
	}
	given := os.Getenv("CREDENTIALS_DIRECTORY")
	credential := given != "" && filepath.Dir(path) == filepath.Clean(given) &&
		mode.Perm() == 0o440 && st.Uid == 0 && st.Gid == 0
	return !credential
}

func readKeyFile(path, dataDir string) ([]byte, error) {
	if err := placeKeyFile(path, dataDir); err != nil {
		return nil, err
	}
	// O_NOFOLLOW refuses a link, O_NONBLOCK does not wait on a pipe, and the
	// checks are made on what was opened.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, keyFileError(path, "it does not exist")
	}
	if err != nil {
		return nil, keyFileError(path, "it cannot be opened, or is a link")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, keyFileError(path, "it cannot be read")
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	switch {
	case !ok || !info.Mode().IsRegular():
		return nil, keyFileError(path, "it is not a plain file")
	case othersHaveAccess(path, info.Mode(), st):
		return nil, keyFileError(path, "others have access to it")
	case int(st.Uid) != euid() && st.Uid != 0:
		return nil, keyFileError(path, "another user owns it")
	case st.Nlink > 1:
		return nil, keyFileError(path, "it has a second name")
	}
	key, err := io.ReadAll(io.LimitReader(f, keySize+1))
	if err != nil {
		return nil, keyFileError(path, "it cannot be read")
	}
	if len(key) != keySize || bytes.Count(key, key[:1]) == keySize {
		n := len(key)
		clear(key)
		return nil, keyFileError(path, fmt.Sprintf("it must hold %d random bytes, and %d were read", keySize, n))
	}
	return key, nil
}

// makeKeyFile writes a new key, or reads the one already there. It never
// replaces a file: the old key may be the only one that opens the vault.
func makeKeyFile(path, dataDir string) (_ []byte, err error) {
	if err := placeKeyFile(path, dataDir); err != nil {
		return nil, err
	}
	if err := step("write key file"); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return readKeyFile(path, dataDir)
	}
	if err != nil {
		return nil, keyFileError(path, "it cannot be made")
	}
	key := make([]byte, keySize)
	rand.Read(key) // never fails: crypto/rand panics instead
	defer func() {
		if err != nil {
			f.Close()
			os.Remove(path)
			clear(key)
			err = keyFileError(path, "it cannot be written")
		}
	}()
	// The umask may have taken bits away.
	if err := f.Chmod(0o600); err != nil {
		return nil, err
	}
	if _, err := f.Write(key); err != nil {
		return nil, err
	}
	if err := f.Sync(); err != nil {
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	// The name must be on disk before anything is sealed under this key.
	parent, _ := filepath.Split(path)
	dir, err := os.Open(parent + ".")
	if err != nil {
		return nil, err
	}
	if err := errors.Join(dir.Sync(), dir.Close()); err != nil {
		return nil, err
	}
	return key, nil
}
