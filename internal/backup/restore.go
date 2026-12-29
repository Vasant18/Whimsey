//go:build unix

package backup

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/Vasant18/whimsey/internal/chain"
	"github.com/Vasant18/whimsey/internal/safeout"
	"github.com/Vasant18/whimsey/internal/statefs"
	"github.com/Vasant18/whimsey/internal/vault"
)

// Options are what a restore is held to.
type Options struct {
	// Home is a folder that does not exist or is empty.
	Home string
	// Pinned is a public checkpoint key kept elsewhere, and Anchor a saved
	// checkpoint line; each is checked against the chain as `log verify` does.
	// A nil Anchor is none, and an empty one is a mistake.
	Pinned ed25519.PublicKey
	Anchor []byte
	// SHA256 is the digest of the archive that the operator wrote down, in hex.
	SHA256 string
	// MaxBytes bounds the files together; zero means DefaultMaxBytes.
	MaxBytes int64
	// Check sees the restored connections folder before anything is moved into
	// place, and refuses what this release would not serve.
	Check func(m *Manifest, connectionsDir string) error
}

// beforeMove runs between the last check and the move into place. Tests replace it.
var beforeMove = func(stage, home string) {}

// checkHome wants a home that is not there, or an empty folder.
func checkHome(home string) error {
	info, err := os.Lstat(home)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%w: %s is not a folder", ErrHome, safeout.Line(home))
	}
	names, err := os.ReadDir(home)
	if err != nil {
		return err
	}
	if len(names) != 0 {
		return fmt.Errorf("%w: %s holds %d files", ErrHome, safeout.Line(home), len(names))
	}
	return nil
}

// place is where a file of an area goes under the new home.
func place(f File) string {
	if f.Area == AreaConfig {
		return "config/" + f.Path
	}
	return "data/" + string(f.Area) + "/" + f.Path
}

// mkdirs makes the folders above a path, each private.
func mkdirs(root *os.Root, path string) error {
	parts := strings.Split(path, "/")
	for i := range parts[:len(parts)-1] {
		dir := strings.Join(parts[:i+1], "/")
		switch err := root.Mkdir(dir, 0o700); {
		case err == nil:
			if err := root.Chmod(dir, 0o700); err != nil {
				return err
			}
		case !errors.Is(err, fs.ErrExist):
			return err
		}
	}
	return nil
}

// Restore puts an archive into an empty home. It builds the home beside the
// place it is to go, checks it whole, and only then moves it in, so a refusal
// leaves nothing and an existing home is never written over.
func Restore(r io.Reader, o Options) (res Result, err error) {
	home, err := filepath.Abs(o.Home)
	if err != nil {
		return res, err
	}
	if err := checkHome(home); err != nil {
		return res, err
	}
	parent := filepath.Dir(home)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return res, err
	}
	stage, err := os.MkdirTemp(parent, ".whimsey-restore-")
	if err != nil {
		return res, err
	}
	moved := false
	defer func() {
		if !moved {
			os.RemoveAll(stage)
		}
	}()
	root, err := os.OpenRoot(stage)
	if err != nil {
		return res, err
	}
	defer root.Close()
	for _, dir := range []string{"data", "config"} {
		if err := root.Mkdir(dir, 0o700); err != nil {
			return res, err
		}
		if err := root.Chmod(dir, 0o700); err != nil {
			return res, err
		}
	}

	limit := o.MaxBytes
	if limit <= 0 {
		limit = DefaultMaxBytes
	}
	in := &counter{}
	m, sum, err := Read(io.TeeReader(r, in), limit, func(f File, body io.Reader) error {
		name := place(f)
		if err := mkdirs(root, name); err != nil {
			return err
		}
		file, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		_, err = io.Copy(file, body)
		if err == nil {
			err = errors.Join(file.Chmod(0o600), file.Sync())
		}
		return errors.Join(err, file.Close())
	})
	if err != nil {
		return res, err
	}
	// The connections folder is there even when no connection is.
	if err := mkdirs(root, "config/"+m.ConnectionsDir+"/x"); err != nil {
		return res, err
	}
	if o.SHA256 != "" && o.SHA256 != sum {
		return res, refused("the archive's SHA-256 is %s, not the %s that was given", sum, safeout.Line(o.SHA256))
	}
	data := filepath.Join(stage, "data")
	report, err := verify(data, m, o)
	if err != nil {
		return res, err
	}
	connections := filepath.Join(stage, "config", m.ConnectionsDir)
	if o.Check != nil {
		if err := o.Check(m, connections); err != nil {
			return res, refused("%s", err.Error())
		}
	}
	if err := syncTree(stage); err != nil {
		return res, err
	}
	beforeMove(stage, home)
	// The system's own rename, which replaces an empty folder; the os one refuses.
	if err := syscall.Rename(stage, home); err != nil {
		if errors.Is(err, syscall.ENOTEMPTY) || errors.Is(err, syscall.EEXIST) || errors.Is(err, syscall.ENOTDIR) {
			return res, fmt.Errorf("%w: it was filled while the archive was read", ErrHome)
		}
		return res, err
	}
	moved = true
	if err := syncPath(parent); err != nil {
		return res, err
	}
	return Result{Manifest: *m, Bytes: in.n, SHA256: sum, Unproven: report.Unproven, Torn: report.Torn,
		DataDir: filepath.Join(home, "data"), ConnectionsDir: filepath.Join(home, "config", m.ConnectionsDir)}, nil
}

// verify holds the restored data directory to what the manifest says of it.
func verify(data string, m *Manifest, o Options) (chain.Report, error) {
	dir, err := statefs.Open(data)
	if err != nil {
		return chain.Report{}, err
	}
	defer dir.Close()
	lock, err := dir.Lock()
	if err != nil {
		return chain.Report{}, err
	}
	defer lock.Close()
	sealed, err := vault.OpenSealed(data, lock)
	if err != nil {
		return chain.Report{}, refused("the vault does not read: %s", safeout.Line(err.Error()))
	}
	defer sealed.Close()
	vaultFiles := 0
	for _, f := range m.Files {
		if f.Area == AreaVault {
			vaultFiles++
		}
	}
	if sealed.VaultID != m.VaultID || string(sealed.Source) != m.KeySource || sealed.Generation != m.Generation ||
		sealed.Entries != vaultFiles-1 || sealed.Others != 0 {
		return chain.Report{}, refused("the vault is not the one the manifest names")
	}
	report, err := chain.Verify(data, chain.Options{Pinned: o.Pinned, Anchor: o.Anchor})
	if err != nil {
		return report, fmt.Errorf("%w: %w", ErrChain, err)
	}
	if report.Records != m.Chain.Records || report.Checkpoints != m.Chain.Checkpoints || report.Head != m.Chain.Head ||
		string(report.LastCheckpoint) != m.Chain.LastCheckpoint {
		return report, fmt.Errorf("%w: it is not the chain the manifest names", ErrChain)
	}
	return report, nil
}

func syncPath(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	return errors.Join(f.Sync(), f.Close())
}

// syncTree makes every folder of the new home durable; the files were synced as
// they were written.
func syncTree(root string) error {
	return filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return err
		}
		return syncPath(path)
	})
}
