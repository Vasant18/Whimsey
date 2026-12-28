//go:build unix

package statefs

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
)

const limit = 1 << 20

func newDir(t *testing.T) (*Dir, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "data")
	d, err := Create(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d, path
}

func mode(t *testing.T, path string) fs.FileMode {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info.Mode().Perm()
}

func umask(t *testing.T, mask int) {
	old := syscall.Umask(mask)
	t.Cleanup(func() { syscall.Umask(old) })
}

func TestStateFilesPrivate(t *testing.T) {
	parents := []string{t.TempDir(), t.TempDir()}
	for i, mask := range []int{0, 0o277} {
		umask(t, mask)
		path := filepath.Join(parents[i], "data")
		d, err := Create(path)
		if err != nil {
			t.Fatal(err)
		}
		defer d.Close()
		sub, err := d.Sub("vault")
		if err != nil {
			t.Fatal(err)
		}
		defer sub.Close()
		if err := sub.WriteFile("vault.json", []byte("x")); err != nil {
			t.Fatal(err)
		}
		log, err := sub.Append("000001.jsonl")
		if err != nil {
			t.Fatal(err)
		}
		defer log.Close()
		lock, err := d.Lock()
		if err != nil {
			t.Fatal(err)
		}
		defer lock.Close()
		for p, want := range map[string]fs.FileMode{
			path: 0o700, filepath.Join(path, "vault"): 0o700, filepath.Join(path, "vault", "vault.json"): 0o600,
			filepath.Join(path, "vault", "000001.jsonl"): 0o600, filepath.Join(path, "lock"): 0o600,
		} {
			if got := mode(t, p); got != want {
				t.Errorf("umask %o: %s has mode %o", mask, filepath.Base(p), got)
			}
		}
	}
}

// Every way of reaching a file refuses one that others can touch.
func TestRefusesFilesThatAreNotPrivate(t *testing.T) {
	spoil := map[string]func(t *testing.T, p string){
		"group readable": func(t *testing.T, p string) { must(t, os.Chmod(p, 0o640)) },
		"world writable": func(t *testing.T, p string) { must(t, os.Chmod(p, 0o602)) },
		"setuid":         func(t *testing.T, p string) { must(t, os.Chmod(p, 0o600|fs.ModeSetuid)) },
		"symlink": func(t *testing.T, p string) {
			must(t, os.Rename(p, p+"-real"))
			must(t, os.Symlink(filepath.Base(p)+"-real", p))
		},
		"dangling symlink": func(t *testing.T, p string) {
			must(t, os.Remove(p))
			must(t, os.Symlink("nowhere", p))
		},
		"hard link": func(t *testing.T, p string) { must(t, os.Link(p, p+"-second")) },
		"fifo": func(t *testing.T, p string) {
			must(t, os.Remove(p))
			must(t, syscall.Mkfifo(p, 0o600))
		},
		"directory": func(t *testing.T, p string) {
			must(t, os.Remove(p))
			must(t, os.Mkdir(p, 0o700))
		},
	}
	for name, change := range spoil {
		d, path := newDir(t)
		must(t, d.WriteFile("f", []byte("old")))
		change(t, filepath.Join(path, "f"))

		if _, err := d.ReadFile("f", limit); !errors.Is(err, ErrNotPrivate) {
			t.Errorf("%s: read: %v", name, err)
		}
		if f, err := d.OpenRead("f"); !errors.Is(err, ErrNotPrivate) {
			t.Errorf("%s: open: %v", name, err)
			f.Close()
		}
		if l, err := d.Append("f"); !errors.Is(err, ErrNotPrivate) {
			t.Errorf("%s: append: %v", name, err)
			l.Close()
		}
		if err := d.WriteFile("f", []byte("new")); !errors.Is(err, ErrNotPrivate) {
			t.Errorf("%s: write: %v", name, err)
		}
		names, err := d.Names()
		if err != nil || !slices.Contains(names, "f") {
			t.Errorf("%s: the file is hidden from the list: %v %v", name, names, err)
		}
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestRefusesAnotherOwner(t *testing.T) {
	d, _ := newDir(t)
	must(t, d.WriteFile("f", []byte("x")))
	real := euid
	euid = func() int { return real() + 1 }
	t.Cleanup(func() { euid = real })
	if _, err := d.ReadFile("f", limit); !errors.Is(err, ErrNotPrivate) {
		t.Errorf("read: %v", err)
	}
	if _, err := d.Sub("s"); !errors.Is(err, ErrNotPrivate) {
		t.Errorf("sub: %v", err)
	}
}

// What is opened must be what was looked at, even if it was swapped between.
func TestRefusesASwappedFile(t *testing.T) {
	d, path := newDir(t)
	must(t, d.WriteFile("f", []byte("mine")))
	sub, err := d.Sub("s")
	must(t, err)
	sub.Close()
	swap := func(name string) {
		p := filepath.Join(path, name)
		looked = func() {
			looked = func() {}
			must(t, os.Rename(p, p+"-moved"))
			if name == "f" {
				must(t, os.WriteFile(p, []byte("theirs"), 0o600))
			} else {
				must(t, os.Mkdir(p, 0o700))
			}
		}
	}
	t.Cleanup(func() { looked = func() {} })

	swap("f")
	if _, err := d.ReadFile("f", limit); !errors.Is(err, ErrNotPrivate) {
		t.Errorf("file: %v", err)
	}
	swap("s")
	if got, err := d.Sub("s"); !errors.Is(err, ErrNotPrivate) {
		t.Errorf("directory: %v", err)
		got.Close()
	}
}

func TestRefusesDirectoriesThatAreNotPrivate(t *testing.T) {
	d, path := newDir(t)
	sub, err := d.Sub("held")
	must(t, err)
	sub.Close()

	must(t, os.Chmod(filepath.Join(path, "held"), 0o750))
	if _, err := d.Sub("held"); !errors.Is(err, ErrNotPrivate) {
		t.Errorf("group readable sub: %v", err)
	}
	must(t, os.Remove(filepath.Join(path, "held")))
	must(t, os.Symlink(t.TempDir(), filepath.Join(path, "held")))
	if _, err := d.Sub("held"); !errors.Is(err, ErrNotPrivate) {
		t.Errorf("linked sub: %v", err)
	}
	must(t, d.WriteFile("file", nil))
	if _, err := d.Sub("file"); !errors.Is(err, ErrNotPrivate) {
		t.Errorf("a file as sub: %v", err)
	}

	link := filepath.Join(t.TempDir(), "link")
	must(t, os.Symlink(path, link))
	for _, open := range []func(string) (*Dir, error){Open, Create} {
		if _, err := open(link); !errors.Is(err, ErrNotPrivate) {
			t.Errorf("linked data directory: %v", err)
		}
		if _, err := open(link + "/"); !errors.Is(err, ErrNotPrivate) {
			t.Errorf("linked data directory with a slash: %v", err)
		}
	}
	must(t, os.Chmod(path, 0o755))
	if _, err := Open(path); !errors.Is(err, ErrNotPrivate) {
		t.Errorf("open: %v", err)
	}
	if _, err := Create(path); !errors.Is(err, ErrNotPrivate) {
		t.Errorf("create over it: %v", err)
	}
	if mode(t, path) != 0o755 {
		t.Error("an existing directory was changed")
	}
	if _, err := Open(filepath.Join(path, "absent")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("absent: %v", err)
	}
}

func TestNamesCannotLeaveTheDirectory(t *testing.T) {
	d, path := newDir(t)
	outside := filepath.Join(filepath.Dir(path), "outside")
	for _, name := range []string{"", ".", "..", "../outside", "a/b", "/etc/passwd", ".hidden", "a\x00b", strings.Repeat("a", 201)} {
		if err := d.WriteFile(name, []byte("x")); !errors.Is(err, ErrName) {
			t.Errorf("write %q: %v", name, err)
		}
		if _, err := d.ReadFile(name, limit); !errors.Is(err, ErrName) {
			t.Errorf("read %q: %v", name, err)
		}
		if _, err := d.OpenRead(name); !errors.Is(err, ErrName) {
			t.Errorf("open %q: %v", name, err)
		}
		if _, err := d.Append(name); !errors.Is(err, ErrName) {
			t.Errorf("append %q: %v", name, err)
		}
		if _, err := d.Sub(name); !errors.Is(err, ErrName) {
			t.Errorf("sub %q: %v", name, err)
		}
		if err := d.Remove(name); !errors.Is(err, ErrName) {
			t.Errorf("remove %q: %v", name, err)
		}
	}
	if _, err := os.Lstat(outside); err == nil {
		t.Error("something was written outside")
	}
}

func TestWriteReadRemove(t *testing.T) {
	d, path := newDir(t)
	if _, err := d.ReadFile("f", limit); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("absent: %v", err)
	}
	for _, content := range []string{"one", "two, longer", ""} {
		must(t, d.WriteFile("f", []byte(content)))
		got, err := d.ReadFile("f", limit)
		if err != nil || string(got) != content {
			t.Fatalf("%q %v", got, err)
		}
	}
	entries, err := os.ReadDir(path)
	must(t, err)
	if len(entries) != 1 {
		t.Fatalf("temporary files left: %v", entries)
	}
	must(t, d.Remove("f"))
	if err := d.Remove("f"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("remove twice: %v", err)
	}
}

// A reader never sees half of a new file: the old one stays until the rename.
func TestWriteReplacesTheFile(t *testing.T) {
	d, _ := newDir(t)
	must(t, d.WriteFile("f", []byte("old content")))
	old, err := d.OpenRead("f")
	must(t, err)
	defer old.Close()
	must(t, d.WriteFile("f", []byte("new")))
	got, err := io.ReadAll(old)
	if err != nil || string(got) != "old content" {
		t.Fatalf("the file was rewritten in place: %q %v", got, err)
	}
}

func TestReadLimitSaysTheCount(t *testing.T) {
	d, _ := newDir(t)
	must(t, d.WriteFile("f", []byte("0123456789")))
	_, err := d.ReadFile("f", 9)
	if err == nil || !strings.Contains(err.Error(), "10 bytes") || !strings.Contains(err.Error(), "limit of 9") {
		t.Fatal(err)
	}
	if _, err := d.ReadFile("f", 10); err != nil {
		t.Fatal(err)
	}
}

func TestLeftoverTemporaryFiles(t *testing.T) {
	d, path := newDir(t)
	must(t, d.WriteFile("keep", nil))
	must(t, os.WriteFile(filepath.Join(path, tempPrefix+"abc"), []byte("half"), 0o600))
	must(t, os.WriteFile(filepath.Join(path, ".other"), nil, 0o600))
	if names, _ := d.Names(); !slices.Equal(names, []string{".other", "keep"}) {
		t.Fatalf("names %v", names)
	}
	n, err := d.RemoveTemporary()
	if err != nil || n != 1 {
		t.Fatalf("removed %d, %v", n, err)
	}
	if _, err := os.Lstat(filepath.Join(path, tempPrefix+"abc")); err == nil {
		t.Error("still there")
	}
}

// Two processes that start at once must both learn who has the directory.
func TestLockRace(t *testing.T) {
	for range 50 {
		d, _ := newDir(t)
		var wg sync.WaitGroup
		results := make(chan error, 8)
		locks := make(chan *Lock, 8)
		for range 8 {
			wg.Go(func() {
				l, err := d.Lock()
				if err == nil {
					locks <- l
				}
				results <- err
			})
		}
		wg.Wait()
		close(results)
		close(locks)
		for err := range results {
			if err != nil && !errors.Is(err, ErrLocked) {
				t.Fatal(err)
			}
		}
		if len(locks) != 1 {
			t.Fatalf("%d holders", len(locks))
		}
		(<-locks).Close()
	}
}

// The setgid bit a directory inherits from its parent gives nobody access.
func TestInheritedSetgidDirectory(t *testing.T) {
	_, path := newDir(t)
	must(t, os.Chmod(path, 0o700|fs.ModeSetgid))
	again, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	again.Close()
}

func TestLog(t *testing.T) {
	d, _ := newDir(t)
	l, err := d.Append("log")
	must(t, err)
	must(t, l.Append([]byte("one\n")))
	must(t, l.Append([]byte("two\n")))
	must(t, l.Close())
	l, err = d.Append("log")
	must(t, err)
	defer l.Close()
	must(t, l.Append([]byte("torn")))
	must(t, l.Truncate(8))
	must(t, l.Append([]byte("three\n")))
	got, err := d.ReadFile("log", limit)
	if err != nil || string(got) != "one\ntwo\nthree\n" {
		t.Fatalf("%q %v", got, err)
	}
	if err := l.Truncate(1000); err == nil {
		t.Error("truncate must not grow a log")
	}
	if err := l.Truncate(-1); err == nil {
		t.Error("negative size accepted")
	}
}

func TestOneProcessPerDirectory(t *testing.T) {
	d, path := newDir(t)
	lock, err := d.Lock()
	must(t, err)
	other, err := Open(path)
	must(t, err)
	defer other.Close()
	if _, err := other.Lock(); !errors.Is(err, ErrLocked) {
		t.Fatalf("second lock: %v", err)
	}
	must(t, lock.Close())
	again, err := other.Lock()
	if err != nil {
		t.Fatal(err)
	}
	again.Close()
}
