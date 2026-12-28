//go:build unix

package vault

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var sources = []Source{SourcePassphrase, SourceShamir, SourceKeyFile}

func TestEverySourceUnsealsAfterARestart(t *testing.T) {
	for _, source := range sources {
		e := newEnv(t, source)
		value := filler("tok-", 6)
		e.add("github", value)
		e.open()
		if !e.Sealed() {
			t.Fatalf("%s: a fresh vault is unsealed", source)
		}
		if _, err := e.value("github"); !errors.Is(err, ErrSealed) {
			t.Errorf("%s: used while sealed: %v", source, err)
		}
		if got, err := e.Source(); got != source || err != nil {
			t.Errorf("source %s %v", got, err)
		}
		must(t, e.unseal())
		if got, err := e.value("github"); got != value || err != nil {
			t.Errorf("%s: %v", source, err)
		}
		if err := e.unseal(); !errors.Is(err, ErrUnsealed) {
			t.Errorf("%s: unsealed twice: %v", source, err)
		}
		e.Seal()
		if _, err := e.value("github"); !errors.Is(err, ErrSealed) || !e.Sealed() {
			t.Errorf("%s: used after seal: %v", source, err)
		}
	}
}

// The data directory holds nothing that opens it.
func TestDataDirAloneOpensNothing(t *testing.T) {
	for _, source := range sources {
		e := newEnv(t, source)
		value := filler("alone-"+string(source)+"-", 6)
		e.add("github", value)
		e.open()

		var secrets []string
		switch source {
		case SourcePassphrase:
			secrets = []string{testPassphrase}
		case SourceKeyFile:
			secrets = []string{string(readRaw(t, e.key))}
		case SourceShamir:
			secrets = e.shares
			for _, s := range e.shares {
				secrets = append(secrets, strings.Split(s, ":")[4])
			}
		}
		for name, content := range e.files() {
			for _, s := range append(secrets, value) {
				for _, form := range []string{s, base64.StdEncoding.EncodeToString([]byte(s)), b64([]byte(s)), hex.EncodeToString([]byte(s))} {
					if strings.Contains(content, form) {
						t.Errorf("%s: %s holds a secret", source, name)
					}
				}
			}
		}

		other := newEnv(t, source)
		var err error
		switch source {
		case SourcePassphrase:
			err = e.UnsealPassphrase(Hide([]byte(testPassphrase + "x")))
			if err2 := e.UnsealPassphrase(Hidden{}); !errors.Is(err2, ErrWrongKey) {
				t.Errorf("no passphrase: %v", err2)
			}
		case SourceKeyFile:
			err = e.UnsealKeyFile(other.key)
		case SourceShamir:
			for _, s := range other.shares[:2] {
				_, _, err = e.UnsealShare(Hide([]byte(s)))
			}
			if err == nil {
				t.Error("another vault's shares were taken")
			}
			err = ErrWrongKey
		}
		if !errors.Is(err, ErrWrongKey) || !e.Sealed() {
			t.Errorf("%s: a wrong key: %v", source, err)
		}
		// The check value is not a key.
		var h header
		data := readRaw(t, filepath.Join(e.data, "vault", headerName))
		p, err := parseHeader(data)
		must(t, err)
		h = *p
		check, err := hex.DecodeString(h.Check)
		must(t, err)
		if matches(&h, check) {
			t.Errorf("%s: the check value opens the vault", source)
		}
		must(t, e.unseal())
	}
}

func TestEntryBindingRejectsEveryChange(t *testing.T) {
	e := newEnv(t, SourceKeyFile)
	e.add("github", filler("tok-", 6))
	_, err := e.Add("internal", KindAPIKey, []string{"https://a.internal", "https://b.internal"}, []string{"10.0.0.0/8", "192.168.0.0/16"}, apiDoc(filler("int-", 6)))
	must(t, err)
	path := e.file("internal")
	good := readRaw(t, path)
	githubFile := readRaw(t, e.file("github"))

	list := func(values ...string) []any {
		l := []any{}
		for _, v := range values {
			l = append(l, v)
		}
		return l
	}
	set := func(key string, value any) func(map[string]any) {
		return func(m map[string]any) { m[key] = value }
	}
	changes := map[string]func(map[string]any){
		"name":             set("name", "gitlab"),
		"kind":             set("kind", "oauth-client"),
		"origin changed":   set("origins", list("https://a.internal", "https://evil.example")),
		"origin added":     set("origins", list("https://a.internal", "https://b.internal", "https://evil.example")),
		"origin removed":   set("origins", list("https://a.internal")),
		"origins reorderd": set("origins", list("https://b.internal", "https://a.internal")),
		"cidr changed":     set("allow_private", list("10.0.0.0/8", "127.0.0.0/8")),
		"cidr added":       set("allow_private", list("10.0.0.0/8", "192.168.0.0/16", "169.254.0.0/16")),
		"cidr removed":     set("allow_private", list("10.0.0.0/8")),
		"cidrs emptied":    set("allow_private", list()),
		"fingerprint":      set("fingerprint", "0000"),
		"secret":           func(m map[string]any) { m["secret"] = m["key"] },
	}
	refused := func(name string) {
		t.Helper()
		// Running: the next use and the next change notice.
		if v, err := e.value("internal"); err == nil {
			t.Errorf("%s: used while running: %d bytes", name, len(v))
		}
		e.open()
		if err := e.unseal(); !errors.Is(err, ErrDamaged) {
			t.Errorf("%s: unsealed: %v", name, err)
		}
		if !e.Sealed() {
			t.Fatalf("%s: not sealed", name)
		}
	}
	restore := func() {
		t.Helper()
		writeRaw(t, path, good)
		must(t, e.restart())
	}
	for name, change := range changes {
		if name == "fingerprint" && strings.Contains(string(good), `"fingerprint":"0000"`) {
			continue
		}
		editEntry(t, path, change)
		refused(name)
		restore()
	}

	// The ID and the version are in the file name too; both are changed.
	id, _, ok := parseEntryName(filepath.Base(path))
	if !ok {
		t.Fatal("name")
	}
	for name, to := range map[string]struct {
		id      string
		version int64
	}{"id": {hex32, 1}, "version": {id, 2}, "version far ahead": {id, 1 << 30}} {
		moved := filepath.Join(filepath.Dir(path), entryName(to.id, to.version))
		editEntry(t, path, func(m map[string]any) { m["id"], m["version"] = to.id, to.version })
		must(t, os.Rename(path, moved))
		refused(name)
		must(t, os.Remove(moved))
		restore()
	}

	// One credential's sealed secret under another's name and destinations.
	var other entry
	must(t, json.Unmarshal(githubFile, &other))
	editEntry(t, path, func(m map[string]any) {
		m["key"] = map[string]any{"nonce": other.Key.Nonce, "ciphertext": other.Key.Ciphertext}
		m["secret"] = map[string]any{"nonce": other.Secret.Nonce, "ciphertext": other.Secret.Ciphertext}
		m["fingerprint"] = other.Fingerprint
	})
	refused("another entry's seals")
	restore()

	// The same key file over another vault: the entry is bound to its vault.
	second := newEnv(t, SourceKeyFile)
	second.Seal()
	must(t, os.RemoveAll(filepath.Join(second.data, "vault")))
	_, err = Init(second.data, second.lock, second.clock, KeyOptions{Source: SourceKeyFile, KeyFile: e.key}, nil)
	must(t, err)
	second.opts.KeyFile = e.key
	must(t, second.restart())
	second.add("internal", filler("x-", 8))
	must(t, os.Remove(second.file("internal")))
	writeRaw(t, filepath.Join(second.generation(), filepath.Base(path)), good)
	second.open()
	if err := second.unseal(); !errors.Is(err, ErrDamaged) {
		t.Errorf("an entry from another vault: %v", err)
	}
}
