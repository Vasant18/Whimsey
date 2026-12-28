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
func (e *env) cred(kind Kind, name, id string, version int64) {
	e.t.Helper()
	key := "version"
	if kind == KindCredRefreshDone {
		key = "to_version"
	}
	_, err := e.Append(kind, map[string]any{"name": name, "id": id, key: version})
	must(e.t, err)
}

func (e *env) addCredential(name string) string {
	e.t.Helper()
	info, err := e.vault.Add(name, vault.KindAPIKey, []string{"https://api.example"}, nil,
		[]byte(`{"value":"`+strings.Repeat("Qz7", 8)+`"}`))
	must(e.t, err)
	e.cred(KindCredAdd, name, info.ID, info.Version)
	return info.ID
}

func (e *env) differences() []Difference {
	e.t.Helper()
	held, err := e.vault.Held()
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

// entryID is a made-up entry ID.
func entryID(c string) string { return strings.Repeat(c, 32) }

func TestCredentialsAreReadFromTheRecords(t *testing.T) {
	e := newEnv(t)
	github, slack, old := entryID("a"), entryID("b"), entryID("c")
	e.cred(KindCredAdd, "github", github, 1)
	e.cred(KindCredAdd, "slack", slack, 1)
	e.cred(KindCredRotate, "github", github, 2)
	e.cred(KindCredConfirm, "github", github, 2)
	_, err := e.Append(KindCredRefreshStart, map[string]any{"name": "slack", "id": slack, "from_version": int64(1)})
	must(t, err)
	e.cred(KindCredRefreshDone, "slack", slack, 2)
	e.cred(KindCredAdd, "old", old, 1)
	e.cred(KindCredRevoke, "old", old, 1)
	// A revoke of some other entry takes nothing away.
	e.cred(KindCredRevoke, "github", old, 2)
	want := map[string]Credential{"github": {github, 2}, "slack": {slack, 2}}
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
	got["github"] = Credential{}
	if e.Credentials()["github"] != want["github"] {
		t.Error("the caller can change the chain's own")
	}
}

// A record that says less than it must would hide a credential from the
// comparison.
func TestCredentialRecordsMustNameTheCredential(t *testing.T) {
	e := newEnv(t)
	id, one := entryID("a"), int64(1)
	for name, c := range map[string]struct {
		kind Kind
		body map[string]any
	}{
		"nothing":       {KindCredAdd, map[string]any{}},
		"no name":       {KindCredRevoke, map[string]any{"id": id, "version": one}},
		"no id":         {KindCredAdd, map[string]any{"name": "github", "version": one}},
		"a short id":    {KindCredRevoke, map[string]any{"name": "github", "id": "ab", "version": one}},
		"an id number":  {KindCredRotate, map[string]any{"name": "github", "id": one, "version": one}},
		"no version":    {KindCredRotate, map[string]any{"name": "github", "id": id}},
		"version zero":  {KindCredAdd, map[string]any{"name": "github", "id": id, "version": int64(0)}},
		"version text":  {KindCredAdd, map[string]any{"name": "github", "id": id, "version": "1"}},
		"name number":   {KindCredConfirm, map[string]any{"name": one, "id": id, "version": one}},
		"name empty":    {KindCredAdd, map[string]any{"name": "", "id": id, "version": one}},
		"name strange":  {KindCredAdd, map[string]any{"name": "a b", "id": id, "version": one}},
		"refresh":       {KindCredRefreshDone, map[string]any{"name": "github", "id": id, "version": one}},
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
	a, b := entryID("a"), entryID("b")
	held := []vault.Held{{Name: "same", ID: a, Version: 1}, {Name: "older", ID: a, Version: 1}, {Name: "newer", ID: a, Version: 3}, {Name: "unrecorded", ID: a, Version: 1}, {Name: "another", ID: b, Version: 1}}
	recorded := map[string]Credential{"same": {a, 1}, "older": {a, 2}, "newer": {a, 2}, "gone": {a, 4}, "another": {a, 1}}
	want := []Difference{
		{"another", Credential{a, 1}, Credential{b, 1}},
		{Name: "gone", Recorded: Credential{a, 4}},
		{"newer", Credential{a, 2}, Credential{a, 3}},
		{"older", Credential{a, 2}, Credential{a, 1}},
		{Name: "unrecorded", Held: Credential{a, 1}},
	}
	if got := Compare(recorded, held); !slices.Equal(got, want) {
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
	gmail := e.addCredential("gmail")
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
	if d := e.differences(); !slices.Equal(d, []Difference{{Name: "gmail", Recorded: Credential{gmail, 1}}}) {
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

// entryFiles reads the vault's entry files by name.
func (e *env) entryFiles() map[string][]byte {
	e.t.Helper()
	dir := filepath.Join(e.data, "vault", "entries.1")
	names, err := os.ReadDir(dir)
	must(e.t, err)
	files := map[string][]byte{}
	for _, n := range names {
		files[filepath.Join(dir, n.Name())], err = os.ReadFile(filepath.Join(dir, n.Name()))
		must(e.t, err)
	}
	return files
}

func (e *env) newFiles(before map[string][]byte) map[string][]byte {
	e.t.Helper()
	files := e.entryFiles()
	maps.DeleteFunc(files, func(name string, _ []byte) bool { return before[name] != nil })
	return files
}

// A revoked credential whose file is put back over its replacement has the same
// name and version as the replacement, and is another credential.
func TestARevokedEntryPutBackIsNoticed(t *testing.T) {
	e := newEnv(t)
	start := e.entryFiles()
	first := e.addCredential("github")
	old := e.newFiles(start)
	must(t, e.vault.Remove("github"))
	e.cred(KindCredRevoke, "github", first, 1)
	second := e.addCredential("github")
	e.vault.Seal()
	for name := range e.newFiles(start) {
		must(t, os.Remove(name))
	}
	for name, data := range old {
		must(t, os.WriteFile(name, data, 0o600))
	}
	e.unseal()
	want := []Difference{{"github", Credential{second, 1}, Credential{first, 1}}}
	if d := e.differences(); !slices.Equal(d, want) {
		t.Errorf("the revoked credential: %v, want %v", d, want)
	}
}

// A file written back after unsealing is not one the vault holds, whatever a
// listing of the directory says.
func TestCompareReadsWhatTheVaultOpened(t *testing.T) {
	e := newEnv(t)
	start := e.entryFiles()
	id := e.addCredential("gmail")
	files := e.newFiles(start)
	e.vault.Seal()
	for name := range files {
		must(t, os.Remove(name))
	}
	e.unseal()
	for name, data := range files {
		must(t, os.WriteFile(name, data, 0o600))
	}
	want := []Difference{{Name: "gmail", Recorded: Credential{id, 1}}}
	if d := e.differences(); !slices.Equal(d, want) {
		t.Errorf("a planted file stands in for the entry: %v", d)
	}
}
