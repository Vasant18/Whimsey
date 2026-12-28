//go:build unix

package vault

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Vasant18/whimsey/internal/clock"
	"github.com/Vasant18/whimsey/internal/statefs"
)

// env is a data directory, its lock and an unsealed vault in it.
type env struct {
	t      testing.TB
	data   string
	key    string
	lock   *statefs.Lock
	clock  *clock.Manual
	opts   KeyOptions
	shares []string
	*Vault
}

var testPassphrase = filler("passphrase ", 4)

func fastPassphrase(t testing.TB) {
	real := newIterations
	newIterations = minIterations
	t.Cleanup(func() { newIterations = real })
}

func lockData(t testing.TB, data string) *statefs.Lock {
	t.Helper()
	d, err := statefs.Create(data)
	must(t, err)
	lock, err := d.Lock()
	must(t, err)
	must(t, d.Close())
	t.Cleanup(func() { lock.Close() })
	return lock
}

// newEnv makes a vault with the given source, open and unsealed.
func newEnv(t testing.TB, source Source) *env {
	t.Helper()
	base := t.TempDir()
	e := &env{t: t, data: filepath.Join(base, "data"), key: filepath.Join(base, "key"),
		clock: clock.NewManual(time.UnixMilli(1_700_000_000_000))}
	e.lock = lockData(t, e.data)
	switch source {
	case SourceKeyFile:
		e.opts = KeyOptions{Source: source, KeyFile: e.key}
	case SourcePassphrase:
		fastPassphrase(t)
		e.opts = KeyOptions{Source: source, Passphrase: Hide([]byte(testPassphrase))}
	case SourceShamir:
		e.opts = KeyOptions{Source: source, Threshold: 2, Shares: 3}
	}
	_, err := Init(e.data, e.lock, e.clock, e.opts, func(s Shares) error {
		e.shares = s.Reveal()
		return nil
	})
	must(t, err)
	e.open()
	must(t, e.unseal())
	return e
}

// open replaces the Vault with a fresh, sealed one, as a restart does.
func (e *env) open() {
	e.t.Helper()
	if e.Vault != nil {
		e.Vault.Close()
	}
	v, err := Open(e.data, e.lock, e.clock)
	must(e.t, err)
	e.Vault = v
}

// unseal uses the right key of whatever source the vault was made with.
func (e *env) unseal() error {
	switch e.opts.Source {
	case SourcePassphrase:
		return e.UnsealPassphrase(e.opts.Passphrase)
	case SourceKeyFile:
		return e.UnsealKeyFile(e.opts.KeyFile)
	}
	for _, s := range e.shares[:e.opts.Threshold] {
		if _, _, err := e.UnsealShare(Hide([]byte(s))); err != nil {
			return err
		}
	}
	return nil
}

func (e *env) restart() error {
	e.t.Helper()
	e.open()
	return e.unseal()
}

var testOrigins = []string{"https://api.example"}

func (e *env) add(name, value string) Info {
	e.t.Helper()
	info, err := e.Add(name, KindAPIKey, testOrigins, nil, apiDoc(value))
	must(e.t, err)
	return info
}

func (e *env) value(name string) (string, error) {
	var got string
	err := e.Use(name, func(c Credential) error {
		got = string(c.Value.Reveal())
		return nil
	})
	return got, err
}

func (e *env) generation() string {
	e.t.Helper()
	data, err := os.ReadFile(filepath.Join(e.data, "vault", headerName))
	must(e.t, err)
	h, err := parseHeader(data)
	must(e.t, err)
	return filepath.Join(e.data, "vault", generationName(h.Generation))
}

// file is the path of the newest entry file of a credential.
func (e *env) file(name string) string {
	e.t.Helper()
	paths, err := filepath.Glob(filepath.Join(e.generation(), "*.json"))
	must(e.t, err)
	var found string
	var newest int64
	for _, p := range paths {
		var en entry
		data, err := os.ReadFile(p)
		must(e.t, err)
		must(e.t, json.Unmarshal(data, &en))
		if en.Name == name && en.Version > newest {
			found, newest = p, en.Version
		}
	}
	if found == "" {
		e.t.Fatalf("no file for %s", name)
	}
	return found
}

func (e *env) files() map[string]string {
	e.t.Helper()
	got := map[string]string{}
	must(e.t, filepath.WalkDir(e.data, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(p)
		rel, _ := filepath.Rel(e.data, p)
		got[rel] = string(data)
		return err
	}))
	return got
}

func writeRaw(t testing.TB, path string, data []byte) {
	t.Helper()
	must(t, os.WriteFile(path, data, 0o600))
}

func readRaw(t testing.TB, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	must(t, err)
	return data
}

// editEntry rewrites an entry file with a change made to it.
func editEntry(t testing.TB, path string, change func(map[string]any)) []byte {
	t.Helper()
	var tree map[string]any
	must(t, json.Unmarshal(readRaw(t, path), &tree))
	change(tree)
	data, err := json.Marshal(tree)
	must(t, err)
	writeRaw(t, path, data)
	return data
}

// snapshot returns a way to put the vault back as it is now, so that a test can
// stop one change at every step without making a new vault each time.
func (e *env) snapshot() func() {
	e.t.Helper()
	files, opts, shares := e.files(), e.opts, e.shares
	root := filepath.Join(e.data, "vault")
	var dirs []string
	found, err := filepath.Glob(filepath.Join(root, "entries.*"))
	must(e.t, err)
	dirs = append(dirs, found...)
	return func() {
		e.t.Helper()
		e.Vault.Close()
		e.Vault = nil
		must(e.t, os.RemoveAll(root))
		must(e.t, os.Mkdir(root, 0o700))
		for _, dir := range dirs {
			must(e.t, os.Mkdir(dir, 0o700))
		}
		for name, content := range files {
			if name != "lock" {
				writeRaw(e.t, filepath.Join(e.data, name), []byte(content))
			}
		}
		e.opts, e.shares = opts, shares
		must(e.t, e.restart())
	}
}
