//go:build unix

package login

import (
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var secretForm = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

func TestPairWritesANewSecretOnceAndNeverOverAFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "deep", "pairing")
	secret, err := Pair(path)
	if err != nil || !secretForm.MatchString(secret) {
		t.Fatalf("%q %v", secret, err)
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != secret+"\n" {
		t.Errorf("file %q %v", data, err)
	}
	for p, want := range map[string]os.FileMode{path: 0o600, filepath.Dir(path): 0o700} {
		if info, err := os.Stat(p); err != nil || info.Mode().Perm() != want {
			t.Errorf("%s: %v %v", p, info, err)
		}
	}
	if again, err := Pair(path); err == nil || again != "" {
		t.Errorf("a second pair: %q %v", again, err)
	}
	if after, _ := os.ReadFile(path); string(after) != secret+"\n" {
		t.Error("the secret was replaced")
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(filepath.Join(dir, "elsewhere"), link); err != nil {
		t.Fatal(err)
	}
	if _, err := Pair(link); err == nil {
		t.Error("paired through a link")
	}
	if _, err := os.Lstat(filepath.Join(dir, "elsewhere")); err == nil {
		t.Error("a link was followed")
	}
	other, err := Pair(filepath.Join(dir, "other"))
	if err != nil || other == secret {
		t.Errorf("two pairs gave the same secret")
	}
	if _, err := Pair("pairing"); err == nil {
		t.Error("a relative path")
	}
}

func TestThePairingSecretFileIsReadStrictly(t *testing.T) {
	good := strings.Repeat("Ab-_9", 8) + "xyz"
	write := func(content string, mode os.FileMode) string {
		path := filepath.Join(t.TempDir(), "pairing")
		if err := os.WriteFile(path, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
		os.Chmod(path, mode)
		return path
	}
	if got, err := readSecret(write(good+"\n", 0o600)); err != nil || string(got) != good {
		t.Fatalf("%q %v", got, err)
	}
	for name, content := range map[string]string{
		"no newline": good, "two newlines": good + "\n\n", "short": good[:42] + "\n", "long": good + "a\n", "padding": good[:42] + "=\n",
		"a plus": good[:42] + "+\n", "a slash": good[:42] + "/\n", "carriage return": good + "\r\n", "a space": good[:42] + " \n",
		"empty": "", "newline only": "\n", "binary": strings.Repeat("\x00", 44), "a pile": strings.Repeat("a", 1<<16),
	} {
		if _, err := readSecret(write(content, 0o600)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for name, mode := range map[string]os.FileMode{"group": 0o640, "world": 0o644, "other": 0o604} {
		if _, err := readSecret(write(good+"\n", mode)); err == nil {
			t.Errorf("%s: read a file others can read", name)
		}
	}
	path := write(good+"\n", 0o600)
	link := filepath.Join(filepath.Dir(path), "link")
	os.Symlink(path, link)
	if _, err := readSecret(link); err == nil {
		t.Error("read through a link")
	}
	if _, err := readSecret(filepath.Join(t.TempDir(), "absent")); err == nil {
		t.Error("absent")
	}
	_, err := readSecret(write(strings.Repeat("Qz7", 20)+"\n", 0o600))
	if err == nil || strings.Contains(err.Error(), "Qz7Qz7") {
		t.Errorf("the error quotes the file: %v", err)
	}
}

func TestAHelperThatServesNeedsItsSecretBeforeItOpensAPort(t *testing.T) {
	opened := 0
	old := listen
	listen = func(network, address string) (net.Listener, error) { opened++; return old(network, address) }
	defer func() { listen = old }()

	for name, change := range map[string]func(*world){
		"no secret file": func(w *world) { w.h.cfg.ClientSecretFile = "" },
		"an absent file": func(w *world) { os.Remove(w.cfg.ClientSecretFile) },
		"a shared file":  func(w *world) { os.Chmod(w.cfg.ClientSecretFile, 0o644) },
		"a short secret": func(w *world) { os.WriteFile(w.cfg.ClientSecretFile, []byte("abc\n"), 0o600) },
	} {
		w := newWorld(t)
		w.helper()
		change(w)
		if ln, err := w.h.Listen(); err == nil {
			ln.Close()
			t.Errorf("%s: a port was opened", name)
		}
	}
	if opened != 0 {
		t.Errorf("%d listeners were made", opened)
	}
}
