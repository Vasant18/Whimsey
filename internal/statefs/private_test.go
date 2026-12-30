//go:build unix

package statefs

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func put(t *testing.T, path, data string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(data), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func TestReadPrivateFileTakesOnlyAPrivateRegularFile(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good")
	put(t, good, "abc", 0o600)
	buf := make([]byte, 8)
	if n, err := ReadPrivateFileInto(good, buf); err != nil || string(buf[:n]) != "abc" {
		t.Fatalf("%q %v", buf[:n], err)
	}

	for name, mode := range map[string]os.FileMode{"group": 0o640, "other": 0o604, "world": 0o644} {
		path := filepath.Join(dir, name)
		put(t, path, "abc", mode)
		if _, err := ReadPrivateFileInto(path, buf); !errors.Is(err, ErrNotPrivate) {
			t.Errorf("%s: %v", name, err)
		}
	}

	link := filepath.Join(dir, "link")
	if err := os.Symlink(good, link); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPrivateFileInto(link, buf); !errors.Is(err, ErrLink) {
		t.Errorf("link: %v", err)
	}
	second := filepath.Join(dir, "second")
	if err := os.Link(good, second); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadPrivateFileInto(good, buf); !errors.Is(err, ErrNotPrivate) {
		t.Errorf("second name: %v", err)
	}
	if _, err := ReadPrivateFileInto(dir, buf); !errors.Is(err, ErrNotRegular) {
		t.Errorf("directory: %v", err)
	}
	if _, err := ReadPrivateFileInto(filepath.Join(dir, "absent"), buf); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("absent: %v", err)
	}

	big := filepath.Join(dir, "big")
	put(t, big, strings.Repeat("x", 9), 0o600)
	if _, err := ReadPrivateFileInto(big, buf); !errors.Is(err, ErrTooBig) {
		t.Errorf("one byte over: %v", err)
	}
	exact := filepath.Join(dir, "exact")
	put(t, exact, strings.Repeat("x", 8), 0o600)
	if n, err := ReadPrivateFileInto(exact, buf); err != nil || n != 8 {
		t.Errorf("exact: %d %v", n, err)
	}
}

func TestReadPrivateFileRefusesAnotherUsersFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "k")
	put(t, path, "abc", 0o600)
	old := euid
	euid = func() int { return os.Geteuid() + 1 }
	defer func() { euid = old }()
	if _, err := ReadPrivateFileInto(path, make([]byte, 8)); !errors.Is(err, ErrNotPrivate) {
		t.Errorf("another user's file: %v", err)
	}
}

func TestReadPrivateFileDoesNotWaitOnAPipe(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pipe")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Skip("no fifo here")
	}
	if _, err := ReadPrivateFileInto(path, make([]byte, 8)); !errors.Is(err, ErrNotRegular) {
		t.Errorf("pipe: %v", err)
	}
}

func TestWritePrivateNewNeverReplaces(t *testing.T) {
	umask(t, 0)
	dir := filepath.Join(t.TempDir(), "a", "b")
	path := filepath.Join(dir, "pairing")
	if err := WritePrivateNew(path, []byte("first")); err != nil {
		t.Fatal(err)
	}
	if mode(t, path) != 0o600 || mode(t, dir) != 0o700 {
		t.Errorf("modes %v %v", mode(t, path), mode(t, dir))
	}
	if err := WritePrivateNew(path, []byte("second")); !errors.Is(err, os.ErrExist) {
		t.Errorf("replaced: %v", err)
	}
	if got, _ := os.ReadFile(path); string(got) != "first" {
		t.Errorf("content %q", got)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(filepath.Join(dir, "elsewhere"), link); err != nil {
		t.Fatal(err)
	}
	if err := WritePrivateNew(link, []byte("x")); err == nil {
		t.Error("wrote through a dangling link")
	}
	if _, err := os.Lstat(filepath.Join(dir, "elsewhere")); err == nil {
		t.Error("a link was followed")
	}
}
