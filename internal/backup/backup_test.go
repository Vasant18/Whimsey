//go:build unix

package backup

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/broker"
	"github.com/Vasant18/whimsey/internal/chain"
	"github.com/Vasant18/whimsey/internal/clock"
	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/connector/github"
	"github.com/Vasant18/whimsey/internal/testkit"
	"github.com/Vasant18/whimsey/internal/vault"
)

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func filler(prefix string, n int) string { return prefix + strings.Repeat("Qz7", n) }

// host is a data directory that a broker has used and stopped, with two
// credentials in it, and the file that opens it.
type host struct {
	root, data, key string
	secrets         []string
	public          ed25519.PublicKey
}

func newHost(t testing.TB) *host {
	t.Helper()
	root, err := os.MkdirTemp("", "wbk")
	must(t, err)
	t.Cleanup(func() { os.RemoveAll(root) })
	h := &host{root: root, data: filepath.Join(root, "data"), key: filepath.Join(root, "kek")}
	registry, err := connector.NewRegistry(github.New())
	must(t, err)
	o := broker.Options{DataDir: h.data, Clock: clock.System{}, Registry: registry, Shield: &testkit.Plane{}}
	h.public, err = broker.Init(o, vault.KeyOptions{Source: vault.SourceKeyFile, KeyFile: h.key}, nil)
	must(t, err)
	b, err := broker.New(o)
	must(t, err)
	must(t, b.UnsealKeyFile(h.key))
	for _, name := range []string{"first", "second"} {
		secret := filler(name+"-", 8)
		h.secrets = append(h.secrets, secret)
		_, err = b.CredentialAdd(name, vault.KindAPIKey, []string{"https://api.example.com"}, nil, []byte(`{"value":"`+secret+`"}`))
		must(t, err)
	}
	b.Close()
	state := filepath.Join(h.data, "state")
	must(t, os.MkdirAll(state, 0o700))
	must(t, os.WriteFile(filepath.Join(state, "taint.json"), []byte(`{"schema":"whimsey.taint/1","agents":{}}`), 0o600))
	must(t, os.WriteFile(filepath.Join(state, "limits.json"), []byte(`{"schema":"whimsey.limits/1","day":"2027-01-01","external_writes":{}}`), 0o600))
	return h
}

func configSet() ConfigSet {
	return ConfigSet{
		Dir:         "connections",
		Connections: []Connection{{"alpha", "0123456789abcdef"}, {"beta", "fedcba9876543210"}},
		Files: []ConfigFile{
			{"ca.pem", []byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")},
			{"connections/alpha.toml", []byte("schema = \"whimsey.connection/1\"\nconnector = \"github\"\n")},
			{"connections/beta.toml", []byte("schema = \"whimsey.connection/1\"\nconnector = \"slack\"\n")},
			{"connections/api.json", []byte(`{"openapi":"3.0.0"}`)},
		},
	}
}

func (h *host) archive(t testing.TB) []byte {
	t.Helper()
	var out bytes.Buffer
	_, err := Create(&out, h.data, configSet(), clock.System{})
	must(t, err)
	return out.Bytes()
}

// restoreInto restores into a home under a new folder and returns its path.
func restoreInto(t testing.TB, archive []byte, change func(*Options)) (string, Result, error) {
	t.Helper()
	root, err := os.MkdirTemp("", "wbr")
	must(t, err)
	t.Cleanup(func() { os.RemoveAll(root) })
	o := Options{Home: filepath.Join(root, "home")}
	if change != nil {
		change(&o)
	}
	res, err := Restore(bytes.NewReader(archive), o)
	return o.Home, res, err
}

type parsed struct {
	m      Manifest
	bodies [][]byte
}

func parse(t testing.TB, archive []byte) parsed {
	t.Helper()
	var p parsed
	m, _, err := Read(bytes.NewReader(archive), DefaultMaxBytes, func(f File, r io.Reader) error {
		data, err := io.ReadAll(r)
		p.bodies = append(p.bodies, data)
		return err
	})
	must(t, err)
	p.m = *m
	return p
}

// build writes an archive of a manifest and bodies as they stand, with the
// digests that match them unless the manifest says otherwise.
func build(t testing.TB, m Manifest, bodies [][]byte, keep ...bool) []byte {
	t.Helper()
	m.Files = slices.Clone(m.Files)
	for i := range m.Files {
		if i < len(bodies) && len(keep) == 0 {
			sum := sha256.Sum256(bodies[i])
			m.Files[i].Size, m.Files[i].SHA256 = int64(len(bodies[i])), hex.EncodeToString(sum[:])
		}
	}
	head, err := m.encode()
	must(t, err)
	var out bytes.Buffer
	out.WriteString(Magic)
	out.Write(binary.BigEndian.AppendUint32(nil, uint32(len(head))))
	out.Write(head)
	for _, b := range bodies {
		out.Write(b)
	}
	sum := sha256.Sum256(out.Bytes())
	out.Write(sum[:])
	return out.Bytes()
}

func read(t testing.TB, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	must(t, err)
	return data
}

// tree is every file and folder under a path, with its mode and content.
func tree(t testing.TB, root string) map[string]string {
	t.Helper()
	got := map[string]string{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		info, err := d.Info()
		if err != nil {
			return err
		}
		content := ""
		if info.Mode().IsRegular() {
			content = string(read(t, p))
		}
		got[rel] = info.Mode().String() + " " + content
		return nil
	})
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	must(t, err)
	return got
}

func TestAnArchiveRestoresWhatWasBackedUp(t *testing.T) {
	h := newHost(t)
	var archive bytes.Buffer
	made, err := Create(&archive, h.data, configSet(), clock.System{})
	must(t, err)
	home, res, err := restoreInto(t, archive.Bytes(), nil)
	must(t, err)

	if res.SHA256 != made.SHA256 || res.Chain != made.Chain || res.VaultID != made.VaultID || res.KeySource != "keyfile" {
		t.Errorf("made %+v, restored %+v", made, res)
	}
	sum := sha256.Sum256(archive.Bytes())
	if made.SHA256 != hex.EncodeToString(sum[:]) || made.Bytes != int64(archive.Len()) {
		t.Errorf("the archive is %d bytes of %s, said %d of %s", archive.Len(), hex.EncodeToString(sum[:]), made.Bytes, made.SHA256)
	}
	if res.DataDir != filepath.Join(home, "data") || res.ConnectionsDir != filepath.Join(home, "config", "connections") {
		t.Errorf("%s %s", res.DataDir, res.ConnectionsDir)
	}
	for _, f := range made.Files {
		var from string
		switch f.Area {
		case AreaVault, AreaChain, AreaState:
			from = filepath.Join(h.data, string(f.Area), filepath.FromSlash(f.Path))
		case AreaConfig:
			continue
		}
		to := filepath.Join(home, "data", string(f.Area), filepath.FromSlash(f.Path))
		if !bytes.Equal(read(t, from), read(t, to)) {
			t.Errorf("%s/%s is not as it was", f.Area, f.Path)
		}
	}
	for _, f := range configSet().Files {
		if !bytes.Equal(read(t, filepath.Join(home, "config", filepath.FromSlash(f.Path))), f.Data) {
			t.Errorf("%s is not as it was", f.Path)
		}
	}
	// Private, whatever the umask was.
	for name, mode := range tree(t, home) {
		perm, _, _ := strings.Cut(mode, " ")
		switch {
		case strings.HasPrefix(perm, "d") && perm != "drwx------":
			t.Errorf("%s is %s", name, perm)
		case !strings.HasPrefix(perm, "d") && perm != "-rw-------":
			t.Errorf("%s is %s", name, perm)
		}
	}
	report, err := chain.Verify(filepath.Join(home, "data"), chain.Options{Pinned: h.public})
	must(t, err)
	if report.Head != made.Chain.Head || report.Records != made.Chain.Records {
		t.Errorf("%+v", report)
	}
}

// What is lent is not in a backup, as held calls are not.
func TestLeasesAreNotBackedUp(t *testing.T) {
	h := newHost(t)
	must(t, os.MkdirAll(filepath.Join(h.data, "leases"), 0o700))
	must(t, os.WriteFile(filepath.Join(h.data, "leases", "call_"+strings.Repeat("0a", 16)+".json"), []byte(`{"lent":1}`), 0o600))
	var archive bytes.Buffer
	made, err := Create(&archive, h.data, configSet(), clock.System{})
	must(t, err)
	for _, f := range made.Files {
		if strings.Contains(f.Path, "call_") || f.Area == "leases" {
			t.Errorf("%s/%s is in the backup", f.Area, f.Path)
		}
	}
	home, _, err := restoreInto(t, archive.Bytes(), nil)
	must(t, err)
	if entries, err := os.ReadDir(filepath.Join(home, "data", "leases")); err == nil && len(entries) != 0 {
		t.Error("a lease was restored")
	}
}

// The archive is a function of the files, so that two backups of one state agree.
func TestTwoBackupsOfOneStateAgree(t *testing.T) {
	h := newHost(t)
	var a, b bytes.Buffer
	fixed := clock.NewManual(clock.System{}.Now())
	_, err := Create(&a, h.data, configSet(), fixed)
	must(t, err)
	_, err = Create(&b, h.data, configSet(), fixed)
	must(t, err)
	if !bytes.Equal(a.Bytes(), b.Bytes()) {
		t.Error("they differ")
	}
}

func TestABackupStopsAtAnUnsealedSecret(t *testing.T) {
	token := "gh" + "p_" + strings.Repeat("Ab3", 12)
	pem := "-----BEGIN RSA " + "PRIVATE KEY-----\nAAAA\n-----END RSA " + "PRIVATE KEY-----\n"
	for name, change := range map[string]func(t *testing.T, h *host, c *ConfigSet){
		"a token in a connection file": func(t *testing.T, h *host, c *ConfigSet) {
			c.Files[1].Data = append(c.Files[1].Data, "token = \""+token+"\"\n"...)
		},
		"a private key in a file a connection names": func(t *testing.T, h *host, c *ConfigSet) {
			c.Files[0].Data = []byte(pem)
		},
		"a token cut by an unseen character": func(t *testing.T, h *host, c *ConfigSet) {
			c.Files[3].Data = []byte(token[:8] + "\u200b" + token[8:])
		},
		"a plain file in the vault": func(t *testing.T, h *host, c *ConfigSet) {
			must(t, os.WriteFile(filepath.Join(h.data, "vault", "plain.txt"), []byte(h.secrets[0]), 0o600))
		},
		"a plain file among the entries": func(t *testing.T, h *host, c *ConfigSet) {
			gen, err := filepath.Glob(filepath.Join(h.data, "vault", "entries.*"))
			must(t, err)
			must(t, os.WriteFile(filepath.Join(gen[0], "plain.json"), []byte(h.secrets[0]), 0o600))
		},
		"an entry that holds a plain field": func(t *testing.T, h *host, c *ConfigSet) {
			paths, err := filepath.Glob(filepath.Join(h.data, "vault", "entries.*", "*.json"))
			must(t, err)
			data := read(t, paths[0])
			must(t, os.WriteFile(paths[0], bytes.Replace(data, []byte("{"), []byte(`{"secret_plain":"`+h.secrets[0]+`",`), 1), 0o600))
		},
		"something else in the chain folder": func(t *testing.T, h *host, c *ConfigSet) {
			must(t, os.WriteFile(filepath.Join(h.data, "chain", "content"), []byte(h.secrets[0]), 0o600))
		},
	} {
		h := newHost(t)
		c := configSet()
		change(t, h, &c)
		var out bytes.Buffer
		if _, err := Create(&out, h.data, c, clock.System{}); err == nil {
			t.Errorf("%s: backed up", name)
		}
		if out.Len() != 0 {
			t.Errorf("%s: %d bytes written before the refusal", name, out.Len())
		}
	}
	// The refusal for a secret names the file and not the secret.
	h := newHost(t)
	c := configSet()
	c.Files[1].Data = append(c.Files[1].Data, "token = \""+token+"\"\n"...)
	_, err := Create(io.Discard, h.data, c, clock.System{})
	if !errors.Is(err, ErrSecret) || !strings.Contains(err.Error(), "connections/alpha.toml") || strings.Contains(err.Error(), token) {
		t.Errorf("%v", err)
	}
}

func TestABackupIsRefusedWhileTheDirectoryIsInUse(t *testing.T) {
	h := newHost(t)
	registry, err := connector.NewRegistry(github.New())
	must(t, err)
	b, err := broker.New(broker.Options{DataDir: h.data, Clock: clock.System{}, Registry: registry, Shield: &testkit.Plane{}})
	must(t, err)
	defer b.Close()
	var out bytes.Buffer
	if _, err := Create(&out, h.data, configSet(), clock.System{}); !errors.Is(err, ErrRunning) || out.Len() != 0 {
		t.Errorf("%v, %d bytes", err, out.Len())
	}
}

func TestABackupOfADamagedChainIsRefused(t *testing.T) {
	h := newHost(t)
	path := filepath.Join(h.data, "chain", "000001.jsonl")
	data := read(t, path)
	must(t, os.WriteFile(path, bytes.Replace(data, []byte(`"kind":"vault.init"`), []byte(`"kind":"vault.seal"`), 1), 0o600))
	var out bytes.Buffer
	if _, err := Create(&out, h.data, configSet(), clock.System{}); !errors.Is(err, ErrChain) || out.Len() != 0 {
		t.Errorf("%v, %d bytes", err, out.Len())
	}
}

// Every cut of an archive, and every change to one byte of it, is refused.
func TestATruncatedOrChangedArchiveIsRefused(t *testing.T) {
	archive := newHost(t).archive(t)
	read := func(data []byte) error {
		_, _, err := Read(bytes.NewReader(data), DefaultMaxBytes, func(_ File, r io.Reader) error {
			_, err := io.Copy(io.Discard, r)
			return err
		})
		return err
	}
	if err := read(archive); err != nil {
		t.Fatal(err)
	}
	for n := range archive {
		if err := read(archive[:n]); !errors.Is(err, ErrArchive) {
			t.Fatalf("cut to %d of %d bytes: %v", n, len(archive), err)
		}
	}
	for i := range archive {
		changed := slices.Clone(archive)
		changed[i] ^= 0x01
		if err := read(changed); !errors.Is(err, ErrArchive) {
			t.Fatalf("byte %d changed: %v", i, err)
		}
	}
	if err := read(append(slices.Clone(archive), 0)); !errors.Is(err, ErrArchive) {
		t.Errorf("a byte after the trailer: %v", err)
	}
	// And into a home: nothing is made.
	for _, cut := range []int{0, 10, len(archive) / 2, len(archive) - 1} {
		home, _, err := restoreInto(t, archive[:cut], nil)
		if !errors.Is(err, ErrArchive) || len(tree(t, filepath.Dir(home))) != 1 {
			t.Errorf("cut %d: %v %v", cut, err, tree(t, filepath.Dir(home)))
		}
	}
	// The digest that the operator wrote down.
	sum := sha256.Sum256(archive)
	if _, _, err := restoreInto(t, archive, func(o *Options) { o.SHA256 = hex.EncodeToString(sum[:]) }); err != nil {
		t.Error(err)
	}
	other := sum
	other[0] ^= 1
	for _, wrong := range []string{hex.EncodeToString(other[:]), "abc", strings.ToUpper(hex.EncodeToString(sum[:]))} {
		if _, _, err := restoreInto(t, archive, func(o *Options) { o.SHA256 = wrong }); !errors.Is(err, ErrArchive) {
			t.Errorf("sha256 %q: %v", wrong, err)
		}
	}
}

// Archives that are whole in every digest and still wrong are refused by what
// they say.
func TestAHostileArchiveWritesNothingOutsideItsHome(t *testing.T) {
	good := parse(t, newHost(t).archive(t))
	var configAt int
	for i, f := range good.m.Files {
		if f.Area == AreaConfig {
			configAt = i
			break
		}
	}
	// A file added is put where the order of the format puts it, so that only
	// what is wrong with the file itself is left to refuse it.
	extra := func(area Area, path string) func(*parsed) {
		return func(p *parsed) {
			add := File{Area: area, Path: path}
			x, y := sortKey(add)
			at := len(p.m.Files)
			for i, f := range p.m.Files {
				if a, b := sortKey(f); a > x || a == x && b > y {
					at = i
					break
				}
			}
			p.m.Files = slices.Insert(p.m.Files, at, add)
			p.bodies = slices.Insert(p.bodies, at, []byte("planted"))
		}
	}
	without := func(keep func(File) bool) func(*parsed) {
		return func(p *parsed) {
			var files []File
			var bodies [][]byte
			for i, f := range p.m.Files {
				if keep(f) {
					files, bodies = append(files, f), append(bodies, p.bodies[i])
				}
			}
			p.m.Files, p.bodies = files, bodies
		}
	}
	isHeader := func(f File) bool { return f.Area == AreaVault && f.Path == "vault.json" }
	rename := func(i int, path string) func(*parsed) {
		return func(p *parsed) { p.m.Files[i].Path = path }
	}
	long := strings.Repeat("a", 65)
	const cannot = "has a name that an archive cannot hold"
	type hostile struct {
		change func(*parsed)
		want   string
	}
	for name, c := range map[string]hostile{
		"up and out":              {extra(AreaConfig, "../planted"), cannot},
		"up in the middle":        {extra(AreaConfig, "connections/../../planted"), cannot},
		"an absolute path":        {extra(AreaConfig, "/tmp/planted"), cannot},
		"a backslash":             {extra(AreaConfig, `connections\..\planted`), cannot},
		"a null byte":             {extra(AreaConfig, "connections/a\x00b"), cannot},
		"a hidden name":           {extra(AreaConfig, ".planted"), cannot},
		"a name over its length":  {extra(AreaConfig, long), cannot},
		"seven parts":             {extra(AreaConfig, "a/b/c/d/e/f/g"), cannot},
		"a path over its length":  {extra(AreaConfig, strings.Repeat(strings.Repeat("a", 40)+"/", 5)+"a"), cannot},
		"an empty part":           {extra(AreaConfig, "connections//a"), cannot},
		"a dot part":              {extra(AreaConfig, "connections/./a"), cannot},
		"a space":                 {extra(AreaConfig, "a b"), cannot},
		"an unseen character":     {extra(AreaConfig, "a\u202eb"), cannot},
		"the vault out of place":  {extra(AreaVault, "../chain/000001.jsonl"), cannot},
		"another vault folder":    {extra(AreaVault, "entries.99/"+strings.Repeat("a", 32)+".1.json"), cannot},
		"a chain file too many":   {extra(AreaChain, "content"), cannot},
		"a state file too many":   {extra(AreaState, "held.json"), cannot},
		"an area that is not one": {extra("held", "a.json"), cannot},
		"an entry renamed":        {rename(1, "../"+good.m.Files[1].Path), cannot},
		"a config file as a path": {rename(configAt, "../../etc/passwd"), cannot},
		"the same file twice": {func(p *parsed) {
			p.m.Files = append(p.m.Files, p.m.Files[len(p.m.Files)-1])
			p.bodies = append(p.bodies, p.bodies[len(p.bodies)-1])
		}, "out of order or listed twice"},
		"the same name in another case": {extra(AreaConfig, "Ca.pem"), "same name as another in a different case"},
		"a file that is also a folder":  {extra(AreaConfig, "connections/api.json/inner"), "a file is also a folder"},
		"out of order": {func(p *parsed) {
			p.m.Files[0], p.m.Files[1] = p.m.Files[1], p.m.Files[0]
			p.bodies[0], p.bodies[1] = p.bodies[1], p.bodies[0]
		}, "out of order or listed twice"},
		"a connection with no file": {func(p *parsed) { p.m.Connections = append(p.m.Connections, Connection{"gamma", "0123456789abcdef"}) },
			"connection gamma has no file"},
		"a connection file not listed":  {func(p *parsed) { p.m.Connections = p.m.Connections[:1] }, "a connection file is not listed"},
		"a connection of a bad name":    {func(p *parsed) { p.m.Connections[0].Name = "../x" }, "not valid or is listed twice"},
		"a connection of a bad version": {func(p *parsed) { p.m.Connections[0].Version = "xyz" }, "not valid or is listed twice"},
		"a connection listed twice": {func(p *parsed) { p.m.Connections = append(p.m.Connections, p.m.Connections[1]) },
			"not valid or is listed twice"},
		"connections out of order":            {func(p *parsed) { slices.Reverse(p.m.Connections) }, "connections are not in order"},
		"a connection file of a bad name":     {extra(AreaConfig, "connections/Bad.toml"), "is not a connection file"},
		"a schema of another thing":           {func(p *parsed) { p.m.Schema = "other/1" }, `not "whimsey.backup/1"`},
		"another schema":                      {func(p *parsed) { p.m.Schema = "whimsey.backup/2" }, "newer release"},
		"another vault ID":                    {func(p *parsed) { p.m.VaultID = "xyz" }, "vault ID is not 32 hex"},
		"another key source":                  {func(p *parsed) { p.m.KeySource = "kms" }, "key source is not one"},
		"a generation of zero":                {func(p *parsed) { p.m.Generation = 0 }, "generation is out of range"},
		"no entries":                          {without(func(f File) bool { return f.Area != AreaVault || isHeader(f) }), "missing its header or its entries"},
		"no header":                           {without(func(f File) bool { return !isHeader(f) }), "missing its header or its entries"},
		"no chain file":                       {without(func(f File) bool { return f.Path != "keys.json" }), "the chain is not its 3 files"},
		"a connections folder that is a path": {func(p *parsed) { p.m.ConnectionsDir = "../connections" }, "not a plain name"},
		"a vault of another ID":               {func(p *parsed) { p.m.VaultID = strings.Repeat("a", 32) }, "not the one the manifest names"},
		"a vault of another key source":       {func(p *parsed) { p.m.KeySource = "shamir" }, "not the one the manifest names"},
		"a chain with another head":           {func(p *parsed) { p.m.Chain.Head = strings.Repeat("b", 64) }, "not the chain the manifest names"},
		"a chain with another count":          {func(p *parsed) { p.m.Chain.Records++ }, "not the chain the manifest names"},
		"another last checkpoint":             {func(p *parsed) { p.m.Chain.LastCheckpoint += "x" }, "not the chain the manifest names"},
	} {
		p := parsed{m: good.m, bodies: slices.Clone(good.bodies)}
		p.m.Files = slices.Clone(good.m.Files)
		p.m.Connections = slices.Clone(good.m.Connections)
		c.change(&p)
		home, _, err := restoreInto(t, build(t, p.m, p.bodies), nil)
		if err == nil || !strings.Contains(err.Error(), c.want) || !errors.Is(err, ErrArchive) && !errors.Is(err, ErrChain) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
		// Nothing: no home, and nothing beside it, and nothing above.
		parent := filepath.Dir(home)
		if got := tree(t, parent); len(got) != 1 {
			t.Errorf("%s: left %v", name, got)
		}
		if _, err := os.Lstat(filepath.Join(filepath.Dir(parent), "planted")); err == nil {
			t.Errorf("%s: wrote outside", name)
		}
	}

	// What the manifest claims about size is held before any byte is written.
	for name, size := range map[string]int64{"negative": -1, "over a file's limit": maxEntry + 1, "over the archive's": DefaultMaxBytes + 1} {
		p := parsed{m: good.m, bodies: slices.Clone(good.bodies)}
		p.m.Files = slices.Clone(good.m.Files)
		p.m.Files[1].Size = size
		home, _, err := restoreInto(t, build(t, p.m, p.bodies, true), nil)
		if !errors.Is(err, ErrArchive) || !strings.Contains(err.Error(), "over the limit") || len(tree(t, filepath.Dir(home))) != 1 {
			t.Errorf("%s: %v", name, err)
		}
	}
	many := parsed{m: good.m, bodies: slices.Clone(good.bodies)}
	many.m.Files = slices.Clone(good.m.Files)
	for i := range maxFiles {
		many.m.Files = append(many.m.Files, File{Area: AreaConfig, Path: "f" + strings.Repeat("a", 1) + hex.EncodeToString([]byte{byte(i >> 8), byte(i)})})
	}
	if _, _, err := restoreInto(t, build(t, many.m, many.bodies, true), nil); !errors.Is(err, ErrArchive) || !strings.Contains(err.Error(), "over the limit of 2000") {
		t.Errorf("many files: %v", err)
	}

	// A manifest too long to read, and a length that claims four gibibytes.
	for name, n := range map[string]uint32{"over the limit": maxManifest + 1, "four gibibytes": 1<<32 - 1, "zero": 0} {
		raw := append([]byte(Magic), binary.BigEndian.AppendUint32(nil, n)...)
		raw = append(raw, make([]byte, 100)...)
		if _, _, err := restoreInto(t, raw, nil); !errors.Is(err, ErrArchive) || !strings.Contains(err.Error(), "which is not from 1 to") {
			t.Errorf("manifest length %s: %v", name, err)
		}
	}

	// Another release's file says so.
	newer := bytes.Replace(good.m.encodeT(t), []byte(Schema), []byte("whimsey.backup/2"), 1)
	raw := append([]byte(Magic), binary.BigEndian.AppendUint32(nil, uint32(len(newer)))...)
	_, _, err := restoreInto(t, append(raw, newer...), nil)
	if !errors.Is(err, ErrArchive) || !strings.Contains(err.Error(), "newer release") {
		t.Errorf("a later manifest: %v", err)
	}
	later := append([]byte("whimsey-backup/2\n"), raw[len(Magic):]...)
	if _, _, err := restoreInto(t, later, nil); !errors.Is(err, ErrArchive) || !strings.Contains(err.Error(), "newer release") {
		t.Errorf("a later magic: %v", err)
	}
	if _, _, err := restoreInto(t, []byte("not a backup at all"), nil); !errors.Is(err, ErrArchive) {
		t.Errorf("junk: %v", err)
	}

	// A manifest that says the same in another form is not the one written.
	for name, mutate := range map[string]func([]byte) []byte{
		"an unknown key": func(b []byte) []byte { return bytes.Replace(b, []byte(`{"schema"`), []byte(`{"x":1,"schema"`), 1) },
		"a repeated key": func(b []byte) []byte {
			return bytes.Replace(b, []byte(`"generation"`), []byte(`"generation":1,"generation"`), 1)
		},
		"a case variant": func(b []byte) []byte { return bytes.Replace(b, []byte(`"schema"`), []byte(`"Schema"`), 1) },
		"a space":        func(b []byte) []byte { return bytes.Replace(b, []byte(`"schema":`), []byte(`"schema": `), 1) },
		"a null": func(b []byte) []byte {
			return bytes.Replace(b, []byte(`"connections":[`), []byte(`"connections":null,"x":[`), 1)
		},
		"trailing data": func(b []byte) []byte { return append(b, ' ') },
		"a fraction": func(b []byte) []byte {
			return bytes.Replace(b, []byte(`"generation":1`), []byte(`"generation":1.0`), 1)
		},
		"another escape": func(b []byte) []byte {
			return bytes.Replace(b, []byte(`"area":"vault"`), []byte(`"area":"v\u0061ult"`), 1)
		},
	} {
		head := mutate(good.m.encodeT(t))
		if bytes.Equal(head, good.m.encodeT(t)) {
			t.Fatalf("%s: nothing changed", name)
		}
		raw := append([]byte(Magic), binary.BigEndian.AppendUint32(nil, uint32(len(head)))...)
		raw = append(raw, head...)
		for _, b := range good.bodies {
			raw = append(raw, b...)
		}
		sum := sha256.Sum256(raw)
		raw = append(raw, sum[:]...)
		if _, _, err := restoreInto(t, raw, nil); !errors.Is(err, ErrArchive) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func (m Manifest) encodeT(t testing.TB) []byte {
	t.Helper()
	data, err := m.encode()
	must(t, err)
	return data
}

func TestARestoreNeverWritesOverAHome(t *testing.T) {
	archive := newHost(t).archive(t)
	whole := func(t *testing.T, root string) {
		t.Helper()
		if _, err := chain.Verify(filepath.Join(root, "data"), chain.Options{}); err != nil {
			t.Error(err)
		}
	}

	// Not empty: nothing in it changes.
	root := t.TempDir()
	home := filepath.Join(root, "home")
	must(t, os.Mkdir(home, 0o700))
	must(t, os.WriteFile(filepath.Join(home, "mine"), []byte("kept"), 0o600))
	before := tree(t, root)
	if _, err := Restore(bytes.NewReader(archive), Options{Home: home}); !errors.Is(err, ErrHome) || !strings.Contains(err.Error(), "holds 1 files") {
		t.Errorf("a home with a file: %v", err)
	}
	if after := tree(t, root); !maps(before, after) {
		t.Errorf("changed %v to %v", before, after)
	}

	// A file, and a link, in the place of a home.
	must(t, os.Remove(filepath.Join(home, "mine")))
	file := filepath.Join(root, "file")
	must(t, os.WriteFile(file, []byte("x"), 0o600))
	if _, err := Restore(bytes.NewReader(archive), Options{Home: file}); !errors.Is(err, ErrHome) || !strings.Contains(err.Error(), "is not a folder") {
		t.Errorf("a file: %v", err)
	}
	link := filepath.Join(root, "link")
	must(t, os.Symlink(home, link))
	if _, err := Restore(bytes.NewReader(archive), Options{Home: link}); !errors.Is(err, ErrHome) {
		t.Errorf("a link: %v", err)
	}
	if entries, _ := os.ReadDir(home); len(entries) != 0 {
		t.Error("it was restored through a link")
	}

	// An empty one is filled, and then it is not empty.
	if _, err := Restore(bytes.NewReader(archive), Options{Home: home}); err != nil {
		t.Fatal(err)
	}
	whole(t, home)
	done := tree(t, home)
	if _, err := Restore(bytes.NewReader(archive), Options{Home: home}); !errors.Is(err, ErrHome) {
		t.Errorf("twice: %v", err)
	}
	if !maps(done, tree(t, home)) {
		t.Error("the second restore changed the first")
	}

	// A home that is made non-empty after it was looked at.
	root = t.TempDir()
	home = filepath.Join(root, "home")
	beforeMove = func(_, home string) {
		must(t, os.MkdirAll(home, 0o700))
		must(t, os.WriteFile(filepath.Join(home, "raced"), []byte("kept"), 0o600))
	}
	defer func() { beforeMove = func(_, _ string) {} }()
	if _, err := Restore(bytes.NewReader(archive), Options{Home: home}); !errors.Is(err, ErrHome) {
		t.Errorf("a race: %v", err)
	}
	if got := tree(t, root); len(got) != 3 || !strings.HasSuffix(got["home/raced"], "kept") {
		t.Errorf("after a race: %v", got)
	}

	// A refusal on the way leaves no folder behind, and no home.
	beforeMove = func(_, _ string) {}
	root = t.TempDir()
	if _, err := Restore(bytes.NewReader(archive[:len(archive)-1]), Options{Home: filepath.Join(root, "home")}); err == nil {
		t.Fatal("a cut archive")
	}
	if got := tree(t, root); len(got) != 1 {
		t.Errorf("left %v", got)
	}
	// The parent is made if it is not there.
	deep := filepath.Join(t.TempDir(), "a", "b", "home")
	if _, err := Restore(bytes.NewReader(archive), Options{Home: deep}); err != nil {
		t.Error(err)
	}
}

func maps(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

func TestARestoreChecksTheChainAgainstWhatItIsGiven(t *testing.T) {
	h := newHost(t)
	archive := h.archive(t)

	if _, _, err := restoreInto(t, archive, func(o *Options) { o.Pinned = h.public }); err != nil {
		t.Errorf("the right key: %v", err)
	}
	other, _, err := ed25519.GenerateKey(nil)
	must(t, err)
	if _, _, err := restoreInto(t, archive, func(o *Options) { o.Pinned = other }); !errors.Is(err, ErrChain) {
		t.Errorf("another key: %v", err)
	}

	// A checkpoint that a later state printed, held against an older backup.
	report, err := chain.Verify(h.data, chain.Options{})
	must(t, err)
	if _, _, err := restoreInto(t, archive, func(o *Options) { o.Anchor = report.LastCheckpoint }); err != nil {
		t.Errorf("the archive's own checkpoint: %v", err)
	}
	later := append([]byte{}, report.LastCheckpoint...)
	later = bytes.Replace(later, []byte(`"seq":`), []byte(`"seq":9`), 1)
	if _, _, err := restoreInto(t, archive, func(o *Options) { o.Anchor = later }); !errors.Is(err, ErrChain) {
		t.Errorf("a checkpoint from the future: %v", err)
	}
	if _, _, err := restoreInto(t, archive, func(o *Options) { o.Anchor = []byte{} }); !errors.Is(err, ErrChain) {
		t.Errorf("an empty checkpoint: %v", err)
	}

	// Digests that are right for a chain that is not: it is the chain that refuses.
	good := parse(t, archive)
	for name, change := range map[string]func(p *parsed, at int){
		"a record changed": func(p *parsed, at int) {
			p.bodies[at] = bytes.Replace(p.bodies[at], []byte(`"kind":"vault.init"`), []byte(`"kind":"vault.seal"`), 1)
		},
		"the last record cut": func(p *parsed, at int) {
			lines := bytes.SplitAfter(bytes.TrimSuffix(p.bodies[at], []byte("\n")), []byte("\n"))
			p.bodies[at] = bytes.Join(lines[:len(lines)-1], nil)
			p.bodies[at] = append(p.bodies[at], '\n')
		},
	} {
		p := parsed{m: good.m, bodies: slices.Clone(good.bodies)}
		at := slices.IndexFunc(p.m.Files, func(f File) bool { return f.Area == AreaChain && f.Path == "000001.jsonl" })
		change(&p, at)
		if _, _, err := restoreInto(t, build(t, p.m, p.bodies), nil); !errors.Is(err, ErrChain) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, change := range map[string]func(m *Manifest){
		"another head":            func(m *Manifest) { m.Chain.Head = strings.Repeat("0", 64) },
		"more records":            func(m *Manifest) { m.Chain.Records++ },
		"another last checkpoint": func(m *Manifest) { m.Chain.LastCheckpoint = "{}" },
	} {
		p := parsed{m: good.m, bodies: good.bodies}
		change(&p.m)
		if _, _, err := restoreInto(t, build(t, p.m, p.bodies), nil); !errors.Is(err, ErrChain) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The vault of another host, with this host's chain.
	other2 := parse(t, newHost(t).archive(t))
	p := parsed{m: good.m, bodies: slices.Clone(good.bodies)}
	for i, f := range p.m.Files {
		if f.Area == AreaVault {
			p.bodies[i] = other2.bodies[i]
		}
	}
	if _, _, err := restoreInto(t, build(t, p.m, p.bodies), nil); err == nil {
		t.Error("another vault's files were taken")
	}
}

func TestACheckOfTheConnectionsRefusesAndLeavesNothing(t *testing.T) {
	archive := newHost(t).archive(t)
	var sawDir string
	home, _, err := restoreInto(t, archive, func(o *Options) {
		o.Check = func(m *Manifest, dir string) error {
			sawDir = dir
			if len(m.Connections) != 2 || !bytes.Equal(read(t, filepath.Join(dir, "alpha.toml")), configSet().Files[1].Data) {
				return errors.New("not what was backed up")
			}
			return nil
		}
	})
	must(t, err)
	if filepath.Base(sawDir) != "connections" {
		t.Error(sawDir)
	}
	_ = home
	home, _, err = restoreInto(t, archive, func(o *Options) {
		o.Check = func(*Manifest, string) error { return errors.New("refused") }
	})
	if !errors.Is(err, ErrArchive) || len(tree(t, filepath.Dir(home))) != 1 {
		t.Errorf("%v %v", err, tree(t, filepath.Dir(home)))
	}
}

func TestTheManifestMatchesItsSchema(t *testing.T) {
	var schema map[string]any
	must(t, json.Unmarshal(read(t, "../../docs/architecture/formats/backup.schema.json"), &schema))
	fields := func(v any) []string {
		var out []string
		for f := range reflect.TypeOf(v).Fields() {
			out = append(out, f.Tag.Get("json"))
		}
		slices.Sort(out)
		return out
	}
	listed := func(node any) (properties, required []string) {
		object := node.(map[string]any)
		for name := range object["properties"].(map[string]any) {
			properties = append(properties, name)
		}
		for _, name := range object["required"].([]any) {
			required = append(required, name.(string))
		}
		slices.Sort(properties)
		slices.Sort(required)
		return properties, required
	}
	property := func(name string) map[string]any { return schema["properties"].(map[string]any)[name].(map[string]any) }
	for what, node := range map[string]struct {
		node any
		of   any
	}{
		"manifest":    {schema, Manifest{}},
		"chain":       {property("chain"), Chain{}},
		"connections": {property("connections")["items"], Connection{}},
		"files":       {property("files")["items"], File{}},
	} {
		properties, required := listed(node.node)
		if want := fields(node.of); !slices.Equal(want, properties) || !slices.Equal(want, required) {
			t.Errorf("%s: fields %v, schema %v, required %v", what, want, properties, required)
		}
	}
	var enum []string
	for _, v := range property("key_source")["enum"].([]any) {
		enum = append(enum, v.(string))
	}
	if !slices.Equal(enum, sources) {
		t.Errorf("sources %v, schema %v", sources, enum)
	}
	var areas []string
	items := property("files")["items"].(map[string]any)["properties"].(map[string]any)
	for _, v := range items["area"].(map[string]any)["enum"].([]any) {
		areas = append(areas, v.(string))
	}
	var have []string
	for _, a := range areaOrder {
		have = append(have, string(a))
	}
	if !slices.Equal(areas, have) {
		t.Errorf("areas %v, schema %v", have, areas)
	}
	if schema["properties"].(map[string]any)["schema"].(map[string]any)["const"] != Schema {
		t.Error("the schema's own name")
	}
}

func FuzzReadArchive(f *testing.F) {
	h := newHost(f)
	archive := h.archive(f)
	f.Add(archive)
	f.Add(archive[:len(archive)/2])
	f.Add([]byte(Magic))
	f.Add(append([]byte(Magic), 0, 0, 0, 2, '{', '}'))
	f.Fuzz(func(t *testing.T, data []byte) {
		var got int64
		m, sum, err := Read(bytes.NewReader(data), 1<<20, func(file File, r io.Reader) error {
			n, err := io.Copy(io.Discard, r)
			got += n
			return err
		})
		if err != nil {
			return
		}
		// What is accepted is exactly what a writer would write.
		if m.check(1<<20) != nil || got > 1<<20 || int64(len(data)) < got {
			t.Fatalf("accepted a manifest that does not hold: %v", m.check(1<<20))
		}
		before := sha256.Sum256(data[:len(data)-sha256.Size])
		whole := sha256.Sum256(data)
		if sum != hex.EncodeToString(whole[:]) || !bytes.HasSuffix(data, before[:]) {
			t.Fatal("accepted an archive whose trailer is not the digest of what comes before it")
		}
	})
}

// A file that is not what its digest said when it is written stops the backup.
func TestABackupStopsWhenAFileChangesUnderIt(t *testing.T) {
	h := newHost(t)
	path := filepath.Join(h.data, "state", "taint.json")
	afterDigests = func() {
		must(t, os.WriteFile(path, []byte(`{"schema":"whimsey.taint/1","agents":{"a":1}}`), 0o600))
	}
	defer func() { afterDigests = func() {} }()
	if _, err := Create(io.Discard, h.data, configSet(), clock.System{}); err == nil || !strings.Contains(err.Error(), "changed while it was written") {
		t.Errorf("%v", err)
	}
}

// zeros never ends, and says how much of it was read.
type zeros struct{ read int }

func (z *zeros) Read(p []byte) (int, error) {
	z.read += len(p)
	clear(p)
	return len(p), nil
}

// A manifest that claims four gibibytes is refused without reading them.
func TestAManifestLengthIsHeldBeforeItIsRead(t *testing.T) {
	z := &zeros{}
	head := append([]byte(Magic), binary.BigEndian.AppendUint32(nil, 1<<32-1)...)
	_, _, err := Read(io.MultiReader(bytes.NewReader(head), z), DefaultMaxBytes, func(File, io.Reader) error { return nil })
	if !errors.Is(err, ErrArchive) || z.read > 1<<17 {
		t.Errorf("%v after %d bytes", err, z.read)
	}
}

// Each count has its own limit, and the refusal gives the count and the limit.
func TestEveryLimitIsHeldAndReportsItsCount(t *testing.T) {
	archive := newHost(t).archive(t)
	good := parse(t, archive)
	refusal := func(m Manifest, want string) {
		t.Helper()
		_, err := parseManifest(m.encodeT(t), DefaultMaxBytes)
		if !errors.Is(err, ErrArchive) || !strings.Contains(err.Error(), want) {
			t.Errorf("want %q: %v", want, err)
		}
	}
	many := func(area Area, name func(i int) string, n int) Manifest {
		m := good.m
		m.Files = slices.Clone(good.m.Files)
		for i := range n {
			m.Files = append(m.Files, File{Area: area, Path: name(i), SHA256: strings.Repeat("0", 64)})
		}
		slices.SortFunc(m.Files, func(a, b File) int {
			x, y := sortKey(a)
			z, v := sortKey(b)
			if x != z {
				return x - z
			}
			return strings.Compare(y, v)
		})
		return m
	}
	entry := func(i int) string {
		return "entries." + fmt.Sprint(good.m.Generation) + "/" + hex.EncodeToString(binary.BigEndian.AppendUint64(make([]byte, 8), uint64(i))) + ".1.json"
	}
	refusal(many(AreaVault, entry, maxVaultEntries), "vault files, over the limit of 1000")
	refusal(many(AreaConfig, func(i int) string { return fmt.Sprintf("f%d", i) }, maxConfigFiles+1), "configuration files, over the limit of 1000")
	conns := good.m
	conns.Files = slices.Clone(good.m.Files)
	for i := range maxConnections + 1 {
		conns.Connections = append(slices.Clone(conns.Connections), Connection{Name: fmt.Sprintf("c%03d", i), Version: "0123456789abcdef"})
	}
	refusal(conns, "connections, over the limit of 100")

	var total int64
	for _, f := range good.m.Files {
		total += f.Size
	}
	_, _, err := Read(bytes.NewReader(archive), total-1, func(_ File, r io.Reader) error { return nil })
	if !errors.Is(err, ErrArchive) || !strings.Contains(err.Error(), "the files hold") {
		t.Errorf("the total: %v", err)
	}
	if _, _, err := Read(bytes.NewReader(archive), total, func(_ File, r io.Reader) error { return nil }); err != nil {
		t.Errorf("exactly the total: %v", err)
	}
}

// What is wrong inside an archive whose trailer is right is still found, file by file.
func TestAnArchiveThatIsWrongInsideItselfIsRefused(t *testing.T) {
	good := parse(t, newHost(t).archive(t))
	flip := func(i int) func(*Manifest) {
		return func(m *Manifest) {
			m.Files[i].SHA256 = strings.Repeat("c", 64)
		}
	}
	m := good.m
	m.Files = slices.Clone(good.m.Files)
	flip(1)(&m)
	if _, _, err := restoreInto(t, build(t, m, good.bodies, true), nil); !errors.Is(err, ErrArchive) || !strings.Contains(err.Error(), "its digest differs") {
		t.Errorf("a digest that is not the file's: %v", err)
	}

	// The archive ends inside a file: the last body is cut and the rest is not there.
	whole := build(t, good.m, good.bodies)
	last := good.bodies[len(good.bodies)-1]
	cut := whole[:len(whole)-sha256.Size-len(last)/2]
	if _, _, err := restoreInto(t, cut, nil); !errors.Is(err, ErrArchive) || !strings.Contains(err.Error(), "the archive ends inside") {
		t.Errorf("a cut inside a file: %v", err)
	}
}

// A backup of a host that has no connection still has the folder for them.
func TestARestoreMakesTheConnectionsFolderWhenThereIsNone(t *testing.T) {
	h := newHost(t)
	var out bytes.Buffer
	if _, err := Create(&out, h.data, ConfigSet{Dir: "connections", Connections: []Connection{}}, clock.System{}); err != nil {
		t.Fatal(err)
	}
	home, res, err := restoreInto(t, out.Bytes(), nil)
	must(t, err)
	if info, err := os.Stat(filepath.Join(home, "config", "connections")); err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
		t.Errorf("%v %v", info, err)
	}
	if entries, _ := os.ReadDir(res.ConnectionsDir); len(entries) != 0 {
		t.Errorf("%v", entries)
	}
}

// A backup that no reader would take is not written at all.
func TestABackupThatBreaksALimitWritesNothing(t *testing.T) {
	h := newHost(t)
	set := ConfigSet{Dir: "connections", Connections: []Connection{}}
	for i := range maxConfigFiles + 1 {
		set.Files = append(set.Files, ConfigFile{Path: fmt.Sprintf("f%d", i), Data: []byte("x")})
	}
	var out bytes.Buffer
	if _, err := Create(&out, h.data, set, clock.System{}); !errors.Is(err, ErrArchive) || !strings.Contains(err.Error(), "over the limit") || out.Len() != 0 {
		t.Errorf("%v, %d bytes", err, out.Len())
	}
}
