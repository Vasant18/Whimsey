//go:build unix

package vault

import (
	"bytes"
	"crypto/pbkdf2"
	"crypto/sha512"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestPassphraseKey(t *testing.T) {
	salt := bytes.Repeat([]byte{1}, saltSize)
	got, err := passphraseKey([]byte("a passphrase of length"), salt, minIterations)
	must(t, err)
	want, err := pbkdf2.Key(sha512.New, "a passphrase of length", salt, minIterations, keySize)
	must(t, err)
	if !bytes.Equal(got, want) {
		t.Error("not PBKDF2-HMAC-SHA-512")
	}
	if newIterations != 600_000 {
		t.Errorf("new vaults use %d iterations", newIterations)
	}
}

func TestNewPassphraseRules(t *testing.T) {
	for name, pass := range map[string]string{
		"13 characters": "abcdefghijklm", "13 runes": strings.Repeat("é", 13), "spaces": strings.Repeat(" ", 20),
		"padded": "   abcdefghij   ", "a newline": "abcdefghijklmnop\n", "a return": "abcdefghijklmnop\r",
		"zero width": strings.Repeat("​", 20), "blank braille": strings.Repeat("⠀", 20), "no-break space": strings.Repeat(" ", 20),
		"nul": "abcdefghijklmnop\x00", "not utf-8": "abcdefghijklmnop\xff", "too long": strings.Repeat("a", 1025),
	} {
		if err := checkNewPassphrase([]byte(pass)); err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), "abcdef") {
			t.Errorf("%s: shows the passphrase: %v", name, err)
		}
	}
	for _, pass := range []string{"abcdefghijklmn", "correct horse battery", strings.Repeat("é", 14)} {
		if err := checkNewPassphrase([]byte(pass)); err != nil {
			t.Errorf("%q: %v", pass, err)
		}
	}
}

func keyFile(t testing.TB, path string) []byte {
	t.Helper()
	key := newKEK(t)
	must(t, os.WriteFile(path, key, 0o600))
	must(t, os.Chmod(path, 0o600))
	return key
}

func TestKeyFileIsMadeOnce(t *testing.T) {
	data, path := t.TempDir(), filepath.Join(t.TempDir(), "key")
	first, err := makeKeyFile(path, data)
	must(t, err)
	info, err := os.Lstat(path)
	must(t, err)
	if info.Mode() != 0o600 || info.Size() != keySize || bytes.Equal(first, make([]byte, keySize)) {
		t.Fatalf("made %v, %d bytes", info.Mode(), info.Size())
	}
	again, err := makeKeyFile(path, data)
	must(t, err)
	if !bytes.Equal(first, again) {
		t.Error("an existing key file was replaced")
	}
	read, err := readKeyFile(path, data)
	must(t, err)
	if !bytes.Equal(first, read) {
		t.Error("read another key")
	}
}

func TestKeyFileRefusals(t *testing.T) {
	for name, spoil := range map[string]func(t *testing.T, data, path string) string{
		"group readable": func(t *testing.T, _, p string) string { must(t, os.Chmod(p, 0o640)); return p },
		"world readable": func(t *testing.T, _, p string) string { must(t, os.Chmod(p, 0o604)); return p },
		"short":          func(t *testing.T, _, p string) string { must(t, os.Truncate(p, 31)); return p },
		"long":           func(t *testing.T, _, p string) string { must(t, os.Truncate(p, 33)); return p },
		"all one byte": func(t *testing.T, _, p string) string {
			must(t, os.Truncate(p, 0))
			must(t, os.Truncate(p, 32))
			return p
		},
		"a link":        func(t *testing.T, _, p string) string { must(t, os.Symlink(p, p+"-link")); return p + "-link" },
		"a second name": func(t *testing.T, _, p string) string { must(t, os.Link(p, p+"-two")); return p },
		"a pipe":        func(t *testing.T, _, p string) string { must(t, syscall.Mkfifo(p+"-fifo", 0o600)); return p + "-fifo" },
		"a directory":   func(t *testing.T, _, p string) string { must(t, os.Mkdir(p+"-dir", 0o700)); return p + "-dir" },
		"no path":       func(t *testing.T, _, _ string) string { return "" },
		"in the data dir": func(t *testing.T, data, _ string) string {
			keyFile(t, filepath.Join(data, "k"))
			return filepath.Join(data, "k")
		},
		"deep in the data dir": func(t *testing.T, data, _ string) string {
			must(t, os.MkdirAll(filepath.Join(data, "a", "b"), 0o700))
			keyFile(t, filepath.Join(data, "a", "b", "k"))
			return filepath.Join(data, "a", "b", "k")
		},
		"through a link to the data dir": func(t *testing.T, data, p string) string {
			keyFile(t, filepath.Join(data, "k"))
			must(t, os.Symlink(data, p+"-door"))
			return filepath.Join(p+"-door", "k")
		},
		"with dots": func(t *testing.T, data, p string) string {
			keyFile(t, filepath.Join(data, "k"))
			return filepath.Dir(p) + "/../" + filepath.Base(filepath.Dir(data)) + "/" + filepath.Base(data) + "/k"
		},
	} {
		base := t.TempDir()
		data, outside := filepath.Join(base, "data"), filepath.Join(base, "outside")
		must(t, os.Mkdir(data, 0o700))
		must(t, os.Mkdir(outside, 0o700))
		path := filepath.Join(outside, "key")
		keyFile(t, path)
		used := spoil(t, data, path)
		for how, open := range map[string]func(string, string) ([]byte, error){"read": readKeyFile, "make": makeKeyFile} {
			if key, err := open(used, data); err == nil {
				t.Errorf("%s: %s accepted it (%d bytes)", name, how, len(key))
			}
		}
	}
	data := t.TempDir()
	if _, err := makeKeyFile(filepath.Join(data, "new"), data); err == nil {
		t.Error("a key was made inside the data directory")
	}
	if _, err := os.Lstat(filepath.Join(data, "new")); !errors.Is(err, fs.ErrNotExist) {
		t.Error("and left there")
	}
}

func TestKeyFileOfAnotherUser(t *testing.T) {
	data, path := t.TempDir(), filepath.Join(t.TempDir(), "key")
	keyFile(t, path)
	real := euid
	euid = func() int { return real() + 1 }
	t.Cleanup(func() { euid = real })
	if os.Getuid() != 0 {
		if _, err := readKeyFile(path, data); err == nil {
			t.Error("accepted")
		}
	}
}

func TestLockedKey(t *testing.T) {
	key := newKEK(t)
	k, err := newLockedKey(key)
	must(t, err)
	if !bytes.Equal(k.bytes(), key) {
		t.Fatal("another key")
	}
	var left []byte
	real := unmap
	unmap = func(page []byte) error {
		left = bytes.Clone(page)
		return real(page)
	}
	defer func() { unmap = real }()
	k.destroy()
	if left == nil || !bytes.Equal(left, make([]byte, len(left))) {
		t.Error("the page was not overwritten before it was given back")
	}
}

func TestLockFailureIsAFailure(t *testing.T) {
	real := mlock
	mlock = func([]byte) error { return syscall.ENOMEM }
	defer func() { mlock = real }()
	if _, err := newLockedKey(newKEK(t)); !errors.Is(err, syscall.ENOMEM) {
		t.Errorf("unlocked memory was used: %v", err)
	}
}

func TestCoreDumpsOff(t *testing.T) {
	must(t, noCoreDumps())
	var limit syscall.Rlimit
	must(t, syscall.Getrlimit(syscall.RLIMIT_CORE, &limit))
	if limit.Cur != 0 || limit.Max != 0 {
		t.Errorf("core limit %d/%d", limit.Cur, limit.Max)
	}
}

// systemd hands a credential to a service as a root file that the service's user
// reads through an ACL, which shows as group read. Only that exact shape, in the
// directory systemd names, is let through.
func TestSystemdCredentialMode(t *testing.T) {
	const dir = "/run/credentials/whimsey.service"
	root := &syscall.Stat_t{}
	for name, c := range map[string]struct {
		env, path string
		mode      fs.FileMode
		st        *syscall.Stat_t
		refused   bool
	}{
		"private":             {"", "/etc/whimsey/key", 0o400, &syscall.Stat_t{Uid: 501}, false},
		"a credential":        {dir, dir + "/key", 0o440, root, false},
		"a slash on the env":  {dir + "/", dir + "/key", 0o440, root, false},
		"no env":              {"", dir + "/key", 0o440, root, true},
		"elsewhere":           {dir, "/etc/whimsey/key", 0o440, root, true},
		"below it":            {dir, dir + "/sub/key", 0o440, root, true},
		"dots out of it":      {dir, dir + "/../other/key", 0o440, root, true},
		"writable by a group": {dir, dir + "/key", 0o460, root, true},
		"world readable":      {dir, dir + "/key", 0o444, root, true},
		"not root's":          {dir, dir + "/key", 0o440, &syscall.Stat_t{Uid: 501}, true},
		"another group":       {dir, dir + "/key", 0o440, &syscall.Stat_t{Gid: 20}, true},
	} {
		t.Setenv("CREDENTIALS_DIRECTORY", c.env)
		if got := othersHaveAccess(c.path, c.mode, c.st); got != c.refused {
			t.Errorf("%s: refused %v", name, got)
		}
	}
}
