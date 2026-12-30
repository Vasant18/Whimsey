//go:build unix

package vault

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The sealed files are read without any key, and as they lie on disk.
func TestTheSealedFilesAreReadWithoutAKey(t *testing.T) {
	for _, source := range sources {
		e := newEnv(t, source)
		value := filler("sealed-"+string(source)+"-", 6)
		e.add("github", value)
		e.add("slack", value+"x")
		_, err := e.Rotate("github", apiDoc(value+"y"))
		must(t, err)
		e.open()

		s, err := OpenSealed(e.data, e.lock)
		must(t, err)
		defer s.Close()
		if s.Source != source || s.VaultID == "" || s.Generation < 1 {
			t.Errorf("%s: %+v", source, s)
		}
		files := s.Files()
		if files[0] != "vault.json" || len(files) < 5 {
			t.Fatalf("%s: %v", source, files)
		}
		// held-key, checkpoint-key and the credentials, each version one file.
		want, err := filepath.Glob(filepath.Join(e.generation(), "*.json"))
		must(t, err)
		if len(files)-1 != len(want) || s.Entries != len(want) {
			t.Errorf("%s: %d files of %d, %d entries", source, len(files)-1, len(want), s.Entries)
		}
		for _, name := range files {
			f, err := s.Open(name)
			must(t, err)
			got, err := io.ReadAll(f)
			must(t, err)
			f.Close()
			if !bytes.Equal(got, readRaw(t, filepath.Join(e.data, "vault", filepath.FromSlash(name)))) {
				t.Errorf("%s: %s is not as stored", source, name)
			}
			if bytes.Contains(got, []byte(value)) {
				t.Errorf("%s: %s holds a secret", source, name)
			}
		}
	}
}

// A vault directory that is not exactly what the vault writes is not read.
func TestTheSealedFilesAreRefusedWhenAnythingIsOff(t *testing.T) {
	e := newEnv(t, SourceKeyFile)
	e.add("github", filler("off-", 6))
	e.open()
	generation := filepath.Base(e.generation())

	for name, damage := range map[string]func(t *testing.T){
		"a file that is not an entry": func(t *testing.T) {
			writeRaw(t, filepath.Join(e.generation(), "notes.txt"), []byte("plain"))
		},
		"an entry that is changed": func(t *testing.T) {
			editEntry(t, e.file("github"), func(m map[string]any) { m["extra"] = 1 })
		},
		"an entry under another name": func(t *testing.T) {
			must(t, os.Rename(e.file("github"), filepath.Join(e.generation(), strings.Repeat("a", 32)+".1.json")))
		},
		"a file at the top": func(t *testing.T) {
			writeRaw(t, filepath.Join(e.data, "vault", "secrets.txt"), []byte("plain"))
		},
		"no header": func(t *testing.T) {
			must(t, os.Remove(filepath.Join(e.data, "vault", headerName)))
		},
		"no entries": func(t *testing.T) {
			must(t, os.RemoveAll(e.generation()))
		},
		"an empty generation": func(t *testing.T) {
			paths, err := filepath.Glob(filepath.Join(e.generation(), "*.json"))
			must(t, err)
			for _, p := range paths {
				must(t, os.Remove(p))
			}
		},
		"a header with a key it does not know": func(t *testing.T) {
			path := filepath.Join(e.data, "vault", headerName)
			writeRaw(t, path, bytes.Replace(readRaw(t, path), []byte("{"), []byte(`{"x":1,`), 1))
		},
	} {
		undo := e.snapshot()
		damage(t)
		if s, err := OpenSealed(e.data, e.lock); err == nil {
			s.Close()
			t.Errorf("%s: read", name)
		}
		undo()
	}
	if _, err := os.Stat(filepath.Join(e.data, "vault", generation)); err != nil {
		t.Fatal(err)
	}
}

// Reading a data directory with no vault makes none.
func TestReadingSealedFilesMakesNothing(t *testing.T) {
	data := filepath.Join(t.TempDir(), "data")
	lock := lockData(t, data)
	if s, err := OpenSealed(data, lock); err == nil {
		s.Close()
		t.Fatal("a vault out of nothing")
	}
	names, err := os.ReadDir(data)
	must(t, err)
	var got []string
	for _, n := range names {
		got = append(got, n.Name())
	}
	if !slices.Equal(got, []string{"lock"}) {
		t.Errorf("made %v", got)
	}
}

// Another generation beside the live one is counted and left alone.
func TestOtherGenerationsAreCountedNotRead(t *testing.T) {
	e := newEnv(t, SourceKeyFile)
	e.add("github", filler("gen-", 6))
	e.open()
	other := filepath.Join(e.data, "vault", "entries.9")
	must(t, os.Mkdir(other, 0o700))
	writeRaw(t, filepath.Join(other, "junk"), []byte("x"))
	s, err := OpenSealed(e.data, e.lock)
	must(t, err)
	defer s.Close()
	if s.Others != 1 {
		t.Errorf("others %d", s.Others)
	}
	for _, name := range s.Files() {
		if strings.Contains(name, "entries.9") {
			t.Errorf("read %s", name)
		}
	}
}

func TestSealedFilesNeedTheLockAndOnlyOpenTheirOwn(t *testing.T) {
	e := newEnv(t, SourceKeyFile)
	e.open()
	if s, err := OpenSealed(e.data, nil); err == nil {
		s.Close()
		t.Error("read without the lock")
	}
	s, err := OpenSealed(e.data, e.lock)
	must(t, err)
	defer s.Close()
	for _, name := range []string{"../vault.json", "vault.json/x", "entries.1/../../x", "lock", "", "entries.1/" + strings.Repeat("0", 32) + ".1.json"} {
		if f, err := s.Open(name); err == nil {
			f.Close()
			t.Errorf("opened %q", name)
		}
	}
}
