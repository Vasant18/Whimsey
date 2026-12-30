//go:build unix

package agentkey

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/gob"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"text/template"
)

// seed is made at run time, so no key is written in the code.
func seed(t testing.TB) []byte {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return priv.Seed()
}

// keyFile writes a key file as `veilctl agent keygen` does.
func keyFile(t testing.TB, content string, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "agent.key")
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func encoded(s []byte) string { return base64.StdEncoding.EncodeToString(s) }

func read(t testing.TB, path string) (Key, error) {
	t.Helper()
	k, err := Read(path)
	if err == nil {
		t.Cleanup(k.Close)
	}
	return k, err
}

func reasonOf(err error) Reason {
	var r *Refusal
	if errors.As(err, &r) {
		return r.Reason
	}
	return ""
}

func TestAKeyIsReadAndSigns(t *testing.T) {
	s := seed(t)
	priv := ed25519.NewKeyFromSeed(s)
	pub := priv.Public().(ed25519.PublicKey)
	for _, tail := range []string{"\n", ""} {
		k, err := read(t, keyFile(t, encoded(s)+tail, 0o600))
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(pub)
		if k.ID() != hex.EncodeToString(sum[:8]) {
			t.Errorf("id %s", k.ID())
		}
		msg := []byte("message " + k.ID())
		if !ed25519.Verify(pub, msg, k.Sign(msg)) {
			t.Error("the signature does not check")
		}
	}
}

func TestAKeyFileOthersCanReadIsRefused(t *testing.T) {
	good := encoded(seed(t)) + "\n"
	for name, mode := range map[string]os.FileMode{"group": 0o640, "other": 0o604, "world": 0o644, "group write": 0o620} {
		if _, err := Read(keyFile(t, good, mode)); reasonOf(err) != OthersCanRead {
			t.Errorf("%s: %v", name, err)
		}
	}

	path := keyFile(t, good, 0o600)
	link := filepath.Join(filepath.Dir(path), "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(link); reasonOf(err) != Link {
		t.Errorf("link: %v", err)
	}
	if _, err := Read(filepath.Dir(path)); reasonOf(err) != NotRegular {
		t.Errorf("directory: %v", err)
	}
	pipe := filepath.Join(t.TempDir(), "pipe")
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(pipe); reasonOf(err) != NotRegular {
		t.Errorf("pipe: %v", err)
	}
	if err := os.Link(path, filepath.Join(filepath.Dir(path), "second")); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(path); reasonOf(err) != OthersCanRead {
		t.Errorf("a second name: %v", err)
	}
	if _, err := Read(filepath.Join(t.TempDir(), "absent")); reasonOf(err) != Unreadable {
		t.Errorf("absent: %v", err)
	}

	enc := encoded(seed(t))
	for name, content := range map[string]string{
		"empty": "", "short": enc[:43], "long": enc + "AA", "two lines": enc + "\n\n",
		"a 64-byte key": encoded(append(seed(t), seed(t)...)) + "\n", "a pile": strings.Repeat("x", 1<<16),
	} {
		if _, err := Read(keyFile(t, content, 0o600)); reasonOf(err) != WrongSize {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := Read(keyFile(t, enc+"\r", 0o600)); reasonOf(err) != WrongEncoding {
		t.Errorf("a carriage return: %v", err)
	}
	// Right length, but not the base64 of 32 bytes.
	for name, content := range map[string]string{
		"not base64":      strings.Repeat("!", 44),
		"url alphabet":    strings.Repeat("-", 43) + "=",
		"loose padding":   enc[:42] + "Z=",
		"inside newline":  enc[:20] + "\n" + enc[21:],
		"unpadded base64": enc[:43],
	} {
		if len(content) != 44 {
			content += strings.Repeat("A", 44-len(content))
		}
		if _, err := Read(keyFile(t, content, 0o600)); reasonOf(err) != WrongEncoding {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestTheKeyIsKeptOutOfSwapAndCoreDumps(t *testing.T) {
	path := keyFile(t, encoded(seed(t)), 0o600)
	oldLock, oldLimit := mlock, setrlimit
	defer func() { mlock, setrlimit = oldLock, oldLimit }()

	locked, limited := false, false
	mlock = func(b []byte) error { locked = len(b) > 0; return nil }
	setrlimit = func(resource int, l *syscall.Rlimit) error {
		limited = resource == syscall.RLIMIT_CORE && l.Cur == 0 && l.Max == 0
		return nil
	}
	if _, err := read(t, path); err != nil || !locked || !limited {
		t.Fatalf("%v locked %v no core dumps %v", err, locked, limited)
	}

	mlock = func([]byte) error { return errors.New("no") }
	if _, err := Read(path); reasonOf(err) != Memory {
		t.Errorf("a key that cannot be locked: %v", err)
	}
	mlock = oldLock
	setrlimit = func(int, *syscall.Rlimit) error { return errors.New("no") }
	if _, err := Read(path); reasonOf(err) != Memory {
		t.Errorf("core dumps that stay on: %v", err)
	}
}

type outer struct {
	Exported Key
	hidden   Key
	deeper   *struct{ keys []Key }
}

// leaks reports whether out shows the key in any form a printer might use.
func leaks(out string, s []byte) bool {
	var forms []string
	for _, part := range [][]byte{s[:8], s[24:]} {
		var decimal, gosyntax []string
		for _, b := range part {
			decimal = append(decimal, fmt.Sprint(b))
			gosyntax = append(gosyntax, fmt.Sprintf("0x%x", b))
		}
		quoted := strings.Trim(strconv.Quote(string(part)), `"`)
		forms = append(forms, string(part), quoted, hex.EncodeToString(part), strings.ToUpper(hex.EncodeToString(part)),
			base64.StdEncoding.EncodeToString(part), base64.RawURLEncoding.EncodeToString(part),
			strings.Join(decimal, " "), strings.Join(decimal, ","), strings.Join(gosyntax, ", "))
	}
	forms = append(forms, encoded(s)[:12])
	for _, form := range forms {
		if strings.Contains(out, form) {
			return true
		}
	}
	return false
}

func printed(v any) string {
	var b strings.Builder
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%o", "%b", "%p", "%c", "%U", "%e", "%t", "%-20.3s", "%08v", "%T"} {
		fmt.Fprintf(&b, verb+"\n", v)
	}
	b.WriteString(fmt.Sprint(v) + fmt.Sprintln(v) + fmt.Errorf("x: %w %v", nil, v).Error())
	return b.String()
}

func TestTheAgentKeyNeverPrints(t *testing.T) {
	s := seed(t)
	k, err := read(t, keyFile(t, encoded(s), 0o600))
	if err != nil {
		t.Fatal(err)
	}
	nested := outer{Exported: k, hidden: k, deeper: &struct{ keys []Key }{[]Key{k}}}
	values := map[string]any{
		"value": k, "pointer": &k, "struct": nested, "struct pointer": &nested, "slice": []Key{k}, "map": map[string]Key{"a": k},
	}
	for name, v := range values {
		if out := printed(v); leaks(out, s) {
			t.Errorf("%s printed: %s", name, out)
		}
		var log bytes.Buffer
		for _, h := range []slog.Handler{slog.NewTextHandler(&log, nil), slog.NewJSONHandler(&log, nil)} {
			slog.New(h).Info("m", "v", v, slog.Any("w", v))
		}
		if leaks(log.String(), s) {
			t.Errorf("%s logged: %s", name, log.String())
		}
		for what, encode := range map[string]func(any) ([]byte, error){
			"json": json.Marshal, "xml": xml.Marshal,
			"gob": func(v any) ([]byte, error) {
				var b bytes.Buffer
				err := gob.NewEncoder(&b).Encode(v)
				return b.Bytes(), err
			},
		} {
			out, err := encode(v)
			if leaks(string(out), s) {
				t.Errorf("%s as %s: %s", name, what, out)
			}
			if what == "json" && name == "value" && err == nil {
				t.Errorf("a key was serialised: %s", out)
			}
		}
		var tpl bytes.Buffer
		if err := template.Must(template.New("x").Parse("{{.}} {{printf `%v` .}}")).Execute(&tpl, v); err == nil && leaks(tpl.String(), s) {
			t.Errorf("%s in a template: %s", name, tpl.String())
		}
	}
	if k.GoString() != "agentkey.Key{}" || k.String() != "agentkey.Key{}" {
		t.Errorf("%q %q", k.String(), k.GoString())
	}
}

func TestNoRefusalQuotesTheFile(t *testing.T) {
	text := "zq-file-text-" + strings.Repeat("Qz7", 12)
	for name, content := range map[string]string{"long": text, "wrong": text[:44]} {
		_, err := Read(keyFile(t, content, 0o600))
		if err == nil {
			t.Fatalf("%s: accepted", name)
		}
		if strings.Contains(err.Error(), text[:10]) || strings.Contains(fmt.Sprintf("%#v %+v", err, err), text[:10]) {
			t.Errorf("%s: the error holds the file's text: %v", name, err)
		}
	}
	path := keyFile(t, text, 0o644)
	if _, err := Read(path); strings.Contains(err.Error(), text[:10]) {
		t.Errorf("shared file: %v", err)
	}
}

func TestAClosedKeyDoesNotSign(t *testing.T) {
	var page []byte
	old := munmap
	defer func() { munmap = old }()
	munmap = func(b []byte) error { page = b; return nil }
	k, err := Read(keyFile(t, encoded(seed(t)), 0o600))
	if err != nil {
		t.Fatal(err)
	}
	id := k.ID()
	k.Close()
	k.Close()
	if len(page) == 0 || !bytes.Equal(page, make([]byte, len(page))) {
		t.Errorf("the key was not overwritten before the page was given back (%d bytes)", len(page))
	}
	if sig := k.Sign([]byte("x")); sig != nil {
		t.Errorf("signed after close: %d bytes", len(sig))
	}
	if k.ID() != id {
		t.Error("the ID changed")
	}
	var zero Key
	if zero.Sign([]byte("x")) != nil || zero.ID() != "" {
		t.Error("a zero key signs")
	}
}
