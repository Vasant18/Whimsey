//go:build unix

package vault

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/Vasant18/krypt/keyfile"

	"github.com/Vasant18/whimsey/internal/testkit/recovery"
)

var chainHead = strings.Repeat("ab", sha256.Size)

// The secrets of the four kinds, as they are added.
var (
	exportAPI     = filler("api-", 4)
	exportRefresh = filler("refresh-", 4)
	exportOAuth   = filler("client-", 4)
	exportCron    = filler("cron-", 4)
)

// stocked holds one credential of each kind.
func stocked(t testing.TB) *env {
	t.Helper()
	e := newEnv(t, SourceKeyFile)
	e.add("tool", exportAPI)
	_, err := e.Add("app", KindAppKey, testOrigins, []string{"10.0.0.0/8"}, doc(t, map[string]any{"pem": rsaPEM()}))
	must(t, err)
	_, err = e.Add("google", KindOAuthRefresh, testOrigins, nil, []byte(`{"client_id":"id","client_secret":"`+exportOAuth+
		`","refresh_token":"`+exportRefresh+`","token_url":"https://api.example/token","scopes":["read","send"],"account":"a@b.example"}`))
	must(t, err)
	_, err = e.Add("cron", KindOAuthClient, testOrigins, nil, []byte(`{"client_id":"id","client_secret":"`+exportCron+
		`","token_url":"https://api.example/token"}`))
	must(t, err)
	return e
}

// secretsOf reads every credential as a call would use it.
func secretsOf(t testing.TB, e *env) map[string]string {
	t.Helper()
	held, err := e.Held()
	must(t, err)
	out := map[string]string{}
	for _, h := range held {
		must(t, e.Use(h.Name, func(c Credential) error {
			parts := []string{string(c.Kind), string(c.Value.Reveal()), string(c.PrivateKeyPEM.Reveal()), c.ClientID,
				string(c.ClientSecret.Reveal()), string(c.RefreshToken.Reveal()), c.TokenURL, c.RevokeURL, c.Account,
				strings.Join(c.Scopes, " "), strings.Join(c.Origins, " ")}
			for _, p := range c.AllowPrivate {
				parts = append(parts, p.String())
			}
			out[c.Name] = strings.Join(parts, "|")
			return nil
		}))
	}
	return out
}

func recipient(t testing.TB) (*Recipient, recovery.Key) {
	t.Helper()
	key := recovery.New(t)
	r, err := ParseRecipient(key.Public, key.Fingerprint)
	must(t, err)
	return r, key
}

// signExport signs as the chain does, with the vault's checkpoint key.
func signExport(t testing.TB, e *env, unsigned []byte) (file []byte, public ed25519.PublicKey) {
	t.Helper()
	version, public, err := e.SigningKey()
	must(t, err)
	signature, err := e.Sign(version, ExportSignedMessage(unsigned))
	must(t, err)
	return append(bytes.Clone(unsigned), signature...), public
}

// exported is an export of everything, signed.
func exported(t testing.TB, e *env) ([]byte, ed25519.PublicKey, recovery.Key) {
	t.Helper()
	to, key := recipient(t)
	listed, err := e.Listed()
	must(t, err)
	unsigned, err := e.Export(to, listed, 1_700_000_000_000, chainHead)
	must(t, err)
	file, public := signExport(t, e, unsigned)
	return file, public, key
}

func open(file []byte, from ed25519.PublicKey, key recovery.Key) (*Exported, error) {
	return OpenExport(file, from, key.Private, Hide(key.Passphrase))
}

func TestAnExportGoesIntoANewVault(t *testing.T) {
	source := stocked(t)
	_, err := source.Rotate("tool", apiDoc(exportAPI+"-next"))
	must(t, err)
	want := secretsOf(t, source)
	file, from, key := exported(t, source)

	info, err := CheckExport(file, from)
	must(t, err)
	id, err := source.ID()
	must(t, err)
	if info != (ExportInfo{VaultID: id, CreatedMs: 1_700_000_000_000, RecipientKeyID: key.Fingerprint, Entries: 4, ChainHead: chainHead}) {
		t.Fatalf("header %+v", info)
	}

	in, err := open(file, from, key)
	must(t, err)
	target := newEnv(t, SourcePassphrase)
	added, err := target.Import(in)
	must(t, err)
	if len(added) != 4 {
		t.Fatalf("added %v", added)
	}
	for range 2 {
		if got := secretsOf(t, target); !mapsEqual(got, want) {
			t.Fatalf("after import:\n%v\nwant:\n%v", got, want)
		}
		must(t, target.restart())
	}
	held, err := target.Held()
	must(t, err)
	if held[3].Name != "tool" || held[3].Version != 2 {
		t.Fatalf("held %v", held)
	}
	// The new vault's own keys still work, and held calls open.
	box, payload, err := target.SealPayload([]any{"x"}, []byte("tree"))
	must(t, err)
	if got, err := target.OpenPayload([]any{"x"}, box, payload); err != nil || string(got) != "tree" {
		t.Fatal(got, err)
	}
}

func mapsEqual(a, b map[string]string) bool {
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	return bytes.Equal(ja, jb)
}

func TestAnExportHoldsNoKeyOfTheVaultsOwn(t *testing.T) {
	e := stocked(t)
	file, from, key := exported(t, e)
	in, err := open(file, from, key)
	must(t, err)
	var names []string
	for _, c := range in.List() {
		names = append(names, c.Name)
	}
	if !slices.Equal(names, []string{"app", "cron", "google", "tool"}) {
		t.Fatal(names)
	}
}

func TestAnExportShowsNoSecret(t *testing.T) {
	e := stocked(t)
	file, _, _ := exported(t, e)
	for _, secret := range []string{exportAPI, exportRefresh, exportOAuth, exportCron, "PRIVATE KEY", "a@b.example", "google"} {
		if bytes.Contains(file, []byte(secret)) {
			t.Fatalf("the file shows %q", secret)
		}
	}
}

func TestAnExportIsOnlyWhatWasListed(t *testing.T) {
	e := stocked(t)
	to, _ := recipient(t)
	listed, err := e.Listed()
	must(t, err)
	change := func(f func(l []Listed) []Listed) []Listed { return f(slices.Clone(listed)) }
	for name, approved := range map[string][]Listed{
		"nothing":   nil,
		"empty":     {},
		"one fewer": listed[1:],
		"one twice": append(slices.Clone(listed), listed[0]),
		"version":   change(func(l []Listed) []Listed { l[0].Version++; return l }),
		"id":        change(func(l []Listed) []Listed { l[0].ID = l[1].ID; return l }),
		"kind":      change(func(l []Listed) []Listed { l[0].Kind = KindAPIKey; return l }),
		"name":      change(func(l []Listed) []Listed { l[0].Name = "other"; return l }),
	} {
		if _, err := e.Export(to, approved, 1, chainHead); !errors.Is(err, ErrExportChanged) {
			t.Errorf("%s: %v", name, err)
		}
	}
	e.add("late", filler("late-", 4))
	if _, err := e.Export(to, listed, 1, chainHead); !errors.Is(err, ErrExportChanged) {
		t.Fatal(err)
	}
}

func TestAnExportNeedsAnUnsealedVaultWithSomethingInIt(t *testing.T) {
	e := newEnv(t, SourceKeyFile)
	to, _ := recipient(t)
	listed, err := e.Listed()
	must(t, err)
	if _, err := e.Export(to, listed, 1, chainHead); err == nil {
		t.Fatal("an empty vault was exported")
	}
	e.add("tool", exportAPI)
	listed, err = e.Listed()
	must(t, err)
	if _, err := e.Export(nil, listed, 1, chainHead); err == nil {
		t.Fatal("exported to nobody")
	}
	e.Seal()
	if _, err := e.Export(to, listed, 1, chainHead); !errors.Is(err, ErrSealed) {
		t.Fatal(err)
	}
	if _, err := e.Listed(); !errors.Is(err, ErrSealed) {
		t.Fatal(err)
	}
}

func TestExportRefusesClassicalKeys(t *testing.T) {
	classical := recovery.Classical(t)
	if _, err := ParseRecipient(classical.Public, classical.Fingerprint); err == nil {
		t.Fatal("an X25519 recipient was taken")
	}
	e := stocked(t)
	file, from, _ := exported(t, e)
	if _, err := open(file, from, classical); err == nil || !strings.Contains(err.Error(), "MLKEM768-X25519") {
		t.Fatal(err)
	}
}

func TestARecipientMustMatchItsFingerprint(t *testing.T) {
	key, other := recovery.New(t), recovery.Other(t)
	good := string(key.Public)
	for name, c := range map[string]struct{ text, print string }{
		"another's print":  {good, other.Fingerprint},
		"another's key":    {string(other.Public), key.Fingerprint},
		"no print":         {good, ""},
		"a shorter print":  {good, key.Fingerprint[:8]},
		"capitals":         {good, strings.ToUpper(key.Fingerprint)},
		"no key":           {"", key.Fingerprint},
		"two keys":         {good + string(other.Public), key.Fingerprint},
		"text before":      {"note\n" + good, key.Fingerprint},
		"text after":       {good + "note\n", key.Fingerprint},
		"a header":         {strings.Replace(good, "-----\n", "-----\nProc: 1\n\n", 1), key.Fingerprint},
		"the private file": {string(key.Private), key.Fingerprint},
		"another label":    {strings.ReplaceAll(good, "RECIPIENT PUBLIC", "SIGNING PUBLIC"), key.Fingerprint},
	} {
		if _, err := ParseRecipient([]byte(c.text), c.print); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
}

func TestImportNeedsTheSourceSignature(t *testing.T) {
	e := stocked(t)
	file, from, key := exported(t, e)
	refused := func(name string, data []byte, from ed25519.PublicKey) {
		t.Helper()
		if _, err := CheckExport(data, from); err == nil {
			t.Errorf("%s: the header was read", name)
		}
		if _, err := open(data, from, key); err == nil {
			t.Errorf("%s: opened", name)
		}
	}
	// Another tenant, exporting to the same recovery key.
	tenant := stocked(t)
	theirs, theirKey, _ := exported(t, tenant)
	refused("another vault's file", theirs, from)
	refused("another vault's key", file, theirKey)
	refused("no key", file, nil)
	refused("a short key", file, from[:16])

	for _, at := range []int{0, len(exportMagic), len(exportMagic) + 4, len(exportMagic) + 40, len(file) / 2,
		len(file) - ed25519.SignatureSize - 1, len(file) - 1} {
		changed := bytes.Clone(file)
		changed[at] ^= 1
		refused("a changed byte", changed, from)
	}
	for n := 0; n < len(file); n += 97 {
		refused("cut short", file[:n], from)
	}
	refused("one byte short", file[:len(file)-1], from)
	refused("one byte more", append(bytes.Clone(file), 0), from)
}

// resign signs a changed file as whoever holds the source vault's key could.
func resign(t testing.TB, e *env, file []byte) []byte {
	t.Helper()
	signed, _ := signExport(t, e, file[:len(file)-ed25519.SignatureSize])
	return signed
}

func TestTheHeaderIsBoundToWhatItSeals(t *testing.T) {
	e := stocked(t)
	file, from, key := exported(t, e)
	info, err := CheckExport(file, from)
	must(t, err)
	at := bytes.Index(file, []byte(info.VaultID))
	changed := bytes.Clone(file)
	changed[at] = map[bool]byte{true: '1', false: '0'}[changed[at] == '0']
	changed = resign(t, e, changed)
	if _, err := CheckExport(changed, from); err != nil {
		t.Fatal("the change should pass the signature:", err)
	}
	if _, err := open(changed, from, key); err == nil {
		t.Fatal("a changed header opened")
	}
}

// An import runs in a process that has opened no vault when it opens a file.
func TestOpeningAnExportTurnsCoreDumpsOff(t *testing.T) {
	e := stocked(t)
	file, from, key := exported(t, e)
	real := setrlimit
	t.Cleanup(func() { setrlimit = real })
	setrlimit = func(int, *syscall.Rlimit) error { return errStopped }
	if _, err := open(file, from, key); !errors.Is(err, errStopped) {
		t.Fatal(err)
	}
}

func TestImportNeedsTheRecipientKey(t *testing.T) {
	e := stocked(t)
	file, from, key := exported(t, e)
	if _, err := open(file, from, recovery.Other(t)); err == nil {
		t.Fatal("another key opened it")
	}
	if _, err := OpenExport(file, from, key.Private, Hide([]byte("not the passphrase"))); err == nil {
		t.Fatal("a wrong passphrase opened it")
	}
	if _, err := OpenExport(file, from, key.Public, Hide(key.Passphrase)); err == nil {
		t.Fatal("a public key opened it")
	}
}

// sealedWith is a signed export of any header and payload.
func sealedWith(t testing.TB, e *env, change func(*exportHeader), payload string) ([]byte, ed25519.PublicKey, recovery.Key) {
	t.Helper()
	to, key := recipient(t)
	h := exportHeader{Schema: exportSchema, VaultID: strings.Repeat("1", 32), CreatedMs: 1,
		RecipientKeyID: key.Fingerprint, Entries: 1, ChainHead: chainHead}
	if change != nil {
		change(&h)
	}
	unsigned, err := sealExport(to, h, []byte(payload))
	must(t, err)
	file, from := signExport(t, e, unsigned)
	return file, from, key
}

func payloadEntry(name string) string {
	return `{"name":"` + name + `","kind":"api-key","version":1,"origins":["https://api.example"],"allow_private":[],` +
		`"secret":{"value":"` + exportAPI + `"}}`
}

func TestAPayloadIsReadStrictly(t *testing.T) {
	e := newEnv(t, SourceKeyFile)
	open := func(change func(*exportHeader), payload string) error {
		file, from, key := sealedWith(t, e, change, payload)
		_, err := open(file, from, key)
		return err
	}
	list := func(entries ...string) string { return `{"entries":[` + strings.Join(entries, ",") + `]}` }
	must(t, open(nil, list(payloadEntry("a"))))
	edit := func(old, new string) string {
		changed := strings.Replace(payloadEntry("a"), old, new, 1)
		if changed == payloadEntry("a") {
			t.Fatal("nothing replaced", old)
		}
		return list(changed)
	}
	for name, payload := range map[string]string{
		"nothing":            ``,
		"no list":            `{}`,
		"a null list":        `{"entries":null}`,
		"another key":        `{"entries":[` + payloadEntry("a") + `],"more":1}`,
		"data after":         list(payloadEntry("a")) + `{}`,
		"two names":          list(payloadEntry("a"), payloadEntry("a")),
		"no name":            edit(`"name":"a",`, ``),
		"a reserved name":    list(payloadEntry(signingKeyName)),
		"a bad name":         list(payloadEntry("../a")),
		"a key of the vault": edit(`"kind":"api-key"`, `"kind":"signing-key"`),
		"a whole key of the vault": list(`{"name":"a","kind":"held-key","version":1,"origins":[],"allow_private":[],` +
			`"secret":{"seed":"` + strings.Repeat("A", 43) + `"}}`),
		"no kind":             edit(`"kind":"api-key",`, ``),
		"version nought":      edit(`"version":1`, `"version":0`),
		"a fraction":          edit(`"version":1`, `"version":1.5`),
		"a version in text":   edit(`"version":1`, `"version":"1"`),
		"no origins":          edit(`"origins":["https://api.example"],`, ``),
		"null origins":        edit(`["https://api.example"]`, `null`),
		"empty origins":       edit(`["https://api.example"]`, `[]`),
		"a path in an origin": edit(`https://api.example`, `https://api.example/x`),
		"no allow_private":    edit(`"allow_private":[],`, ``),
		"null allow_private":  edit(`"allow_private":[]`, `"allow_private":null`),
		"every address":       edit(`"allow_private":[]`, `"allow_private":["0.0.0.0/0"]`),
		"no secret":           edit(`,"secret":{"value":"`+exportAPI+`"}`, ``),
		"a secret of nothing": edit(`{"value":"`+exportAPI+`"}`, `{}`),
		"another kind's":      edit(`{"value":"`+exportAPI+`"}`, `{"pem":"x"}`),
		"a secret in text":    edit(`{"value":"`+exportAPI+`"}`, `"value"`),
		"a repeated key":      edit(`"version":1`, `"version":1,"version":1`),
		"an unknown key":      edit(`"version":1`, `"version":1,"state":"current"`),
	} {
		count := func(h *exportHeader) { h.Entries = strings.Count(payload, `"secret"`) }
		if name != "two names" {
			count = nil
		}
		if err := open(count, payload); err == nil {
			t.Errorf("%s: read", name)
		}
	}
	for name, change := range map[string]func(*exportHeader){
		"a count too high":       func(h *exportHeader) { h.Entries = 2 },
		"a count of none":        func(h *exportHeader) { h.Entries = 0 },
		"another schema":         func(h *exportHeader) { h.Schema = "whimsey.export/2" },
		"no vault":               func(h *exportHeader) { h.VaultID = "" },
		"no chain head":          func(h *exportHeader) { h.ChainHead = "" },
		"another recipient's id": func(h *exportHeader) { h.RecipientKeyID = recovery.Other(t).Fingerprint },
	} {
		if err := open(change, list(payloadEntry("a"))); err == nil {
			t.Errorf("%s: read", name)
		}
	}
}

func TestImportNeverOverwrites(t *testing.T) {
	source := stocked(t)
	file, from, key := exported(t, source)
	in, err := open(file, from, key)
	must(t, err)
	for _, name := range []string{"tool", "unrelated"} {
		target := newEnv(t, SourceKeyFile)
		kept := filler("kept-", 4)
		target.add(name, kept)
		before := target.files()
		if _, err := target.Import(in); !errors.Is(err, ErrNotEmpty) {
			t.Fatal(err)
		}
		if got, err := target.value(name); err != nil || got != kept || !mapsEqual(target.files(), before) {
			t.Fatal("the vault was changed", err)
		}
	}
	// Nor over what it has just written, nor into the vault it came from.
	target := newEnv(t, SourceKeyFile)
	_, err = target.Import(in)
	must(t, err)
	for _, e := range []*env{target, source} {
		if _, err := e.Import(in); !errors.Is(err, ErrNotEmpty) {
			t.Fatal(err)
		}
	}
	sealed := newEnv(t, SourceKeyFile)
	sealed.Seal()
	if _, err := sealed.Import(in); !errors.Is(err, ErrSealed) {
		t.Fatal(err)
	}
}

func TestAnImportThatStopsLeavesAllOrNothing(t *testing.T) {
	source := newEnv(t, SourceKeyFile)
	source.add("one", exportAPI)
	source.add("two", exportCron)
	file, from, key := exported(t, source)
	in, err := open(file, from, key)
	must(t, err)
	target := newEnv(t, SourceKeyFile)
	restore := target.snapshot()
	for n := 1; ; n++ {
		restore()
		stopped, done := stopAt(n)
		_, err := target.Import(in)
		done()
		must(t, target.restart())
		held, herr := target.Held()
		must(t, herr)
		if len(held) != 0 && len(held) != 2 {
			t.Fatalf("stopped at %q: %d credentials", *stopped, len(held))
		}
		if *stopped == "" {
			must(t, err)
			return
		}
		if err == nil && len(held) != 2 {
			t.Fatalf("stopped at %q: it said it worked", *stopped)
		}
		if len(held) == 0 {
			_, err := target.Import(in)
			must(t, err)
		}
	}
}

func TestWipeEmptiesAnExport(t *testing.T) {
	source := stocked(t)
	file, from, key := exported(t, source)
	in, err := open(file, from, key)
	must(t, err)
	in.Wipe()
	target := newEnv(t, SourceKeyFile)
	if _, err := target.Import(in); err == nil {
		t.Fatal("a wiped export was imported")
	}
}

// The reader is given a whole file, hostile in every part.
func FuzzOpenExport(f *testing.F) {
	e := newEnv(f, SourceKeyFile)
	e.add("tool", exportAPI)
	file, from, key := exported(f, e)
	// Opened once: the passphrase of a key file is slow to stretch.
	private, err := keyfile.OpenRecipient(key.Private, key.Passphrase)
	must(f, err)
	unsigned := file[:len(file)-ed25519.SignatureSize]
	f.Add(unsigned)
	f.Add(unsigned[:len(unsigned)/2])
	f.Add([]byte(exportMagic))
	f.Add([]byte(exportMagic + "\xff\xff\xff\xff"))
	_, info, err := verified(file, from)
	must(f, err)
	f.Fuzz(func(t *testing.T, data []byte) {
		if _, err := CheckExport(data, from); err == nil && !bytes.Equal(data, file) {
			t.Fatal("a file the vault did not sign was read")
		}
		// Past the signature, as whoever holds the signing key.
		signed, public := signExport(t, e, data)
		fr, got, err := verified(signed, public)
		if err != nil {
			return
		}
		in, err := openSealed(private, fr, got)
		if err == nil && (!bytes.Equal(data, unsigned) || got != info || len(in.List()) != 1) {
			t.Fatal("a changed file opened")
		}
	})
}

// The payload is what a signed and sealed file may still hold.
func FuzzExportPayload(f *testing.F) {
	f.Add([]byte(`{"entries":[` + payloadEntry("a") + `]}`))
	f.Add([]byte(`{"entries":[` + payloadEntry("a") + `,` + payloadEntry("b") + `]}`))
	f.Add([]byte(`{"entries":[]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		entries, err := parsePayload(data)
		if err != nil {
			return
		}
		seen := map[string]bool{}
		for _, x := range entries {
			if seen[x.Name] || userName(x.Name) != nil || x.Kind.ownKey() || !knownKind(x.Kind) || x.Version < 1 ||
				checkDestinations(x.Kind, x.Origins, x.AllowPrivate) != nil {
				t.Fatalf("read %q of kind %q", x.Name, x.Kind)
			}
			seen[x.Name] = true
			d, err := parseDocument(x.Kind, x.secret)
			if err != nil {
				t.Fatal(err)
			}
			d.wipe()
		}
	})
}

// The frame is what can be read with no key at all.
func FuzzExportFrame(f *testing.F) {
	frame := binary.BigEndian.AppendUint32([]byte(exportMagic), 2)
	frame = binary.BigEndian.AppendUint16(append(frame, '{', '}'), 1)
	f.Add(append(frame, 'k', 's'))
	f.Fuzz(func(t *testing.T, data []byte) {
		got, err := readFrame(data)
		if err == nil && len(exportMagic)+4+len(got.header)+2+len(got.wrapped)+len(got.stream) != len(data) {
			t.Fatal("parts were lost")
		}
	})
}

func TestARecoveryKeyFileOnDiskIsNotNeeded(t *testing.T) {
	e := stocked(t)
	before := e.files()
	exported(t, e)
	if !mapsEqual(before, e.files()) {
		t.Fatal("an export wrote into the data directory")
	}
	if _, err := os.Stat(filepath.Join(e.data, "export")); err == nil {
		t.Fatal("something was left")
	}
}
