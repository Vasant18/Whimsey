//go:build unix

package chain

import (
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/vault"
)

// cred records a change of a credential, as the broker does.
func (e *env) cred(kind Kind, name string, version int64) {
	e.t.Helper()
	key := "version"
	if kind == KindCredRefreshDone {
		key = "to_version"
	}
	_, err := e.Append(kind, map[string]any{"name": name, key: version})
	must(e.t, err)
}

func (e *env) addCredential(name string) {
	e.t.Helper()
	info, err := e.vault.Add(name, vault.KindAPIKey, []string{"https://api.example"}, nil,
		[]byte(`{"value":"`+strings.Repeat("Qz7", 8)+`"}`))
	must(e.t, err)
	e.cred(KindCredAdd, name, info.Version)
}

func (e *env) differences() []Difference {
	e.t.Helper()
	held, err := e.vault.List()
	must(e.t, err)
	return Compare(e.Credentials(), held)
}

// copyTree copies a directory, keeping it private.
func copyTree(t testing.TB, from, to string) {
	t.Helper()
	must(t, filepath.WalkDir(from, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		target := filepath.Join(to, strings.TrimPrefix(path, from))
		if d.IsDir() {
			return os.MkdirAll(target, 0o700)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o600)
	}))
}

func TestCredentialsAreReadFromTheRecords(t *testing.T) {
	e := newEnv(t)
	e.cred(KindCredAdd, "github", 1)
	e.cred(KindCredAdd, "slack", 1)
	e.cred(KindCredRotate, "github", 2)
	e.cred(KindCredConfirm, "github", 2)
	_, err := e.Append(KindCredRefreshStart, map[string]any{"name": "slack", "from_version": int64(1)})
	must(t, err)
	e.cred(KindCredRefreshDone, "slack", 2)
	e.cred(KindCredAdd, "old", 1)
	e.cred(KindCredRevoke, "old", 1)
	want := map[string]int64{"github": 2, "slack": 2}
	if got := e.Credentials(); !maps.Equal(got, want) {
		t.Errorf("running: %v", got)
	}
	if got := e.report().Credentials; !maps.Equal(got, want) {
		t.Errorf("verified: %v", got)
	}
	must(t, e.Close())
	must(t, e.reopen())
	got := e.Credentials()
	if !maps.Equal(got, want) {
		t.Errorf("opened: %v", got)
	}
	got["github"] = 9
	if e.Credentials()["github"] != 2 {
		t.Error("the caller can change the chain's own")
	}
}

// A record that says less than it must would hide a credential from the
// comparison.
func TestCredentialRecordsMustNameTheCredential(t *testing.T) {
	e := newEnv(t)
	for name, c := range map[string]struct {
		kind Kind
		body map[string]any
	}{
		"nothing":       {KindCredAdd, map[string]any{}},
		"no name":       {KindCredRevoke, map[string]any{"version": int64(1)}},
		"no version":    {KindCredRotate, map[string]any{"name": "github"}},
		"version zero":  {KindCredAdd, map[string]any{"name": "github", "version": int64(0)}},
		"version text":  {KindCredAdd, map[string]any{"name": "github", "version": "1"}},
		"name number":   {KindCredConfirm, map[string]any{"name": int64(1), "version": int64(1)}},
		"name empty":    {KindCredAdd, map[string]any{"name": "", "version": int64(1)}},
		"name strange":  {KindCredAdd, map[string]any{"name": "a b", "version": int64(1)}},
		"refresh":       {KindCredRefreshDone, map[string]any{"name": "github", "version": int64(1)}},
		"refresh start": {KindCredRefreshStart, map[string]any{}},
	} {
		if _, err := e.Append(c.kind, c.body); err == nil {
			t.Errorf("%s: written", name)
		}
		f := newForge(t, 1)
		f.record(KindVaultInit, `{}`)
		f.record(c.kind, body(t, c.body))
		f.sign()
		if _, err := f.write().verify(f.pinned()); !errors.Is(err, ErrDamaged) {
			t.Errorf("%s: verified: %v", name, err)
		}
	}
}

func TestCompare(t *testing.T) {
	held := []vault.Info{{Name: "same", Version: 1}, {Name: "older", Version: 1}, {Name: "newer", Version: 3},
		{Name: "unrecorded", Version: 1}}
	got := Compare(map[string]int64{"same": 1, "older": 2, "newer": 2, "gone": 4}, held)
	want := []Difference{{"gone", 4, 0}, {"newer", 2, 3}, {"older", 2, 1}, {"unrecorded", 0, 1}}
	if !slices.Equal(got, want) {
		t.Errorf("got %v", got)
	}
	if got := Compare(nil, nil); got != nil {
		t.Errorf("nothing differs: %v", got)
	}
}

func TestAnEntryDeletedWholeIsNoticed(t *testing.T) {
	e := newEnv(t)
	e.addCredential("github")
	e.addCredential("slack")
	if d := e.differences(); d != nil {
		t.Fatalf("%v", d)
	}
	entries := filepath.Join(e.data, "vault", "entries.1")
	before := map[string]bool{}
	names, err := os.ReadDir(entries)
	must(t, err)
	for _, n := range names {
		before[n.Name()] = true
	}
	e.addCredential("gmail")
	must(t, e.Close())
	e.vault.Seal()
	names, err = os.ReadDir(entries)
	must(t, err)
	for _, n := range names {
		if !before[n.Name()] {
			must(t, os.Remove(filepath.Join(entries, n.Name())))
		}
	}
	e.unseal() // the vault alone cannot tell
	must(t, e.reopen())
	if d := e.differences(); !slices.Equal(d, []Difference{{"gmail", 1, 0}}) {
		t.Errorf("%v", d)
	}
}

// The whole directory put back is whole: only something kept outside it shows
// that it is old.
func TestADirectoryPutBackNeedsASavedCheckpoint(t *testing.T) {
	e := newEnv(t)
	e.addCredential("github")
	must(t, e.Close())
	old := t.TempDir()
	copyTree(t, e.data, old)

	must(t, e.reopen())
	e.addCredential("slack")
	must(t, e.Close())
	saved := e.report().LastCheckpoint

	copyTree(t, old, e.data+".old")
	must(t, os.Chmod(e.data+".old", 0o700))
	if _, err := Verify(e.data+".old", Options{Pinned: e.public}); err != nil {
		t.Fatalf("the old copy alone: %v", err)
	}
	if _, err := Verify(e.data+".old", Options{Pinned: e.public, Anchor: saved}); !errors.Is(err, ErrDamaged) {
		t.Errorf("against the saved checkpoint: %v", err)
	}
}
