//go:build unix

package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/backup"
	"github.com/Vasant18/whimsey/internal/clock"
	"github.com/Vasant18/whimsey/internal/config"
	"github.com/Vasant18/whimsey/internal/fakegithub"
	"github.com/Vasant18/whimsey/internal/testkit"
)

// allower stands for AgentShield: it lets every call through for one agent.
type allower struct{ issuer testkit.Issuer }

func (a *allower) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/v1/agent/keys":
		json.NewEncoder(w).Encode([]map[string]any{{"kid": "k", "public": base64.StdEncoding.EncodeToString(a.issuer.Public),
			"created_ms": 1, "retired_ms": 0}})
	case "/v1/plane/authorize":
		json.NewEncoder(w).Encode(map[string]any{"decision": "allow", "step": "role", "agent": testkit.Agent})
	default:
		w.WriteHeader(404)
	}
}

// provider is the fake GitHub the connection points at.
type provider struct {
	server *fakegithub.Server
	url    string
	ca     []byte
}

func newProvider(t *testing.T) *provider {
	t.Helper()
	block, _ := pem.Decode(testkit.AppPEM())
	key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	fake := fakegithub.New(fakegithub.App{ID: 123456, InstallationID: 7654321, Key: &key.PublicKey, Account: "acme",
		Permissions: map[string]string{"issues": "write"}}, clock.System{})
	fake.Add("support", fakegithub.Repo{Branches: []string{"main"}, Issues: []fakegithub.Issue{
		{Number: 1, Title: "Login fails", Body: "It says no.", State: "open", Author: "pat"}}})
	server := httptest.NewUnstartedServer(fake)
	server.StartTLS()
	t.Cleanup(server.Close)
	return &provider{fake, server.URL, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})}
}

// drill is a host with a control plane that allows its agent, and the agent's token.
type drill struct {
	*env
	token  string
	issuer testkit.Issuer
}

// newDrill sets up a host whose AgentShield is control.
func newDrill(t *testing.T, control *allower) *drill {
	t.Helper()
	e := setup(t)
	server := httptest.NewServer(control)
	t.Cleanup(server.Close)
	config, err := os.ReadFile(e.config)
	if err != nil {
		t.Fatal(err)
	}
	changed := regexp.MustCompile(`(?m)^url = .*$`).ReplaceAllString(string(config), `url = "`+server.URL+`"`)
	changed = regexp.MustCompile(`(?m)^issuer_keys = .*$`).ReplaceAllString(changed, `issuer_keys = ["`+fingerprint(control.issuer.Public)+`"]`)
	e.write("whimsey.toml", changed)
	return &drill{env: e, token: control.issuer.Token(t, testkit.Agent), issuer: control.issuer}
}

var servingAt = regexp.MustCompile(`serving (http://127\.0\.0\.1:[0-9]+)`)

// call makes the read that the connection exists for, as the agent.
func (d *drill) call(t *testing.T, base string) (int, string) {
	t.Helper()
	body := `{"connection":"github","tool":"get_issue","args":{"repo":"acme/support","number":1}}`
	req, err := http.NewRequest(http.MethodPost, base+"/v1/call", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+d.token)
	req.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	data, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(data)
}

func baseOf(t *testing.T, log *buffer) string {
	t.Helper()
	m := servingAt.FindStringSubmatch(log.String())
	if m == nil {
		t.Fatal(log)
	}
	return m[1]
}

// used is a host that served a connection to a fake GitHub, was backed up and
// stopped. secrets are every value that must stay out of the backup.
type used struct {
	*drill
	provider *provider
	archive  string
	public   string
	answer   string
	summary  string
	secrets  [][]byte
	key      []byte
	control  *allower
}

const githubFile = `schema = "whimsey.connection/1"
connector = "github"
credential = "github-app"
mode = "shared"
app_id = 123456
installation_id = 7654321
base_url = "%URL%"
ca_file = "../ca.pem"

[bounds]
repos = ["acme/support"]
permissions_max = { issues = "write" }
`

func useAHost(t *testing.T, source string) *used {
	t.Helper()
	control := &allower{testkit.NewIssuer(t)}
	d := newDrill(t, control)
	u := &used{drill: d, provider: newProvider(t), control: control}
	passphrase := "a long passphrase of " + strings.Repeat("word ", 3)
	var out string
	switch source {
	case "passphrase":
		out = d.ok(passphrase+"\n", "init", "--key", "passphrase")
	default:
		out = d.ok("", "init", "--key", "keyfile")
		u.key, _ = os.ReadFile(filepath.Join(d.dir, "kek"))
	}
	u.public = lastLine(out)
	d.write("ca.pem", string(u.provider.ca))
	stop, log := d.serve()
	if source == "passphrase" {
		d.ok(passphrase+"\n", "unseal")
	}
	pemText := string(testkit.AppPEM())
	apiKey := "gk-" + strings.Repeat("Rv6y", 8)
	d.ok(pemText, "cred", "add", "github-app", "--kind", "app-key", "--origin", u.provider.url, "--allow-private", "127.0.0.1/32")
	d.ok(apiKey, "cred", "add", "api", "--kind", "api-key", "--origin", "https://api.example.com")
	d.ok("", "connector", "enable", "github", "--connection", "github", "--file",
		d.write("c.toml", strings.Replace(githubFile, "%URL%", u.provider.url, 1)))
	code, answer := d.call(t, baseOf(t, log))
	if code != 200 || !strings.Contains(answer, "Login fails") {
		t.Fatal(code, answer)
	}
	u.answer = answer
	d.exit(1, "", "backup", "--out", filepath.Join(d.dir, "early.bak")) // while the server runs
	if _, err := os.Stat(filepath.Join(d.dir, "early.bak")); err == nil {
		t.Fatal("a refused backup left a file")
	}
	stop()

	u.archive = filepath.Join(d.dir, "host.bak")
	u.summary = d.ok("", "backup", "--out", u.archive)
	u.secrets = [][]byte{[]byte(apiKey), []byte(passphrase), []byte(strings.Repeat("plane-", 4))}
	block, _ := pem.Decode(testkit.AppPEM())
	u.secrets = append(u.secrets, block.Bytes)
	for _, line := range strings.Split(strings.TrimSpace(string(testkit.AppPEM())), "\n")[1:3] {
		u.secrets = append(u.secrets, []byte(line))
	}
	if u.key != nil {
		u.secrets = append(u.secrets, u.key)
	}
	return u
}

// forms are the ways a secret is likely to be written.
func forms(secret []byte) [][]byte {
	return [][]byte{secret, []byte(base64.StdEncoding.EncodeToString(secret)), []byte(base64.RawURLEncoding.EncodeToString(secret)),
		[]byte(base64.URLEncoding.EncodeToString(secret)), []byte(hex.EncodeToString(secret))}
}

// aNewHost is a host with nothing on it but the means to restore.
func (u *used) aNewHost(t *testing.T) *drill {
	t.Helper()
	return newDrill(t, u.control)
}

// restored puts the backup into a new host's home, makes it the host's data
// directory and connections folder, and gives it the key it would have.
func (u *used) restored(t *testing.T, key []byte) *drill {
	t.Helper()
	n := u.aNewHost(t)
	pin := n.write("checkpoint.pub", u.public+"\n")
	got := n.ok("", "restore", u.archive, "--home", filepath.Join(n.dir, "home"), "--key", pin)
	if !strings.Contains(got, "chain: ") || !strings.Contains(got, "head ") {
		t.Fatal(got)
	}
	config, err := os.ReadFile(n.config)
	if err != nil {
		t.Fatal(err)
	}
	changed := strings.Replace(string(config), `data_dir = "data"`, `data_dir = "`+filepath.Join(n.dir, "home", "data")+`"`, 1)
	changed = strings.Replace(changed, `connections_dir = "connections"`, `connections_dir = "`+filepath.Join(n.dir, "home", "config", "connections")+`"`, 1)
	n.write("whimsey.toml", changed)
	n.data = filepath.Join(n.dir, "home", "data")
	if key != nil {
		n.write("kek", string(key))
	}
	return n
}

func TestARestoreIntoANewHostServesTheSameConnections(t *testing.T) {
	u := useAHost(t, "keyfile")
	head := regexp.MustCompile(`head ([0-9a-f]{64})`).FindStringSubmatch(u.summary)
	records := regexp.MustCompile(`chain: ([0-9]+) records`).FindStringSubmatch(u.summary)
	if head == nil || records == nil {
		t.Fatal(u.summary)
	}
	n := u.restored(t, u.key)

	// The chain is the one that was backed up.
	if verified := n.ok("", "log", "verify", "--key", n.write("pin", u.public)); !strings.Contains(verified, "head "+head[1]) {
		t.Fatal(verified)
	}
	// The same connection, with the same credential, serves the same answer.
	stop, log := n.serve()
	status := n.ok("", "status")
	if !strings.Contains(status, "vault: unsealed (keyfile)") || !strings.Contains(status, "connection github: github, credential github-app") {
		t.Fatal(status)
	}
	if listed := n.ok("", "cred", "list"); !strings.Contains(listed, "github-app  app-key") || !strings.Contains(listed, "api  api-key") {
		t.Fatal(listed)
	}
	before := len(u.provider.server.Ledger())
	code, answer := n.call(t, baseOf(t, log))
	if code != 200 || resultOf(t, answer) != resultOf(t, u.answer) {
		t.Fatalf("%d %s, was %s", code, answer, u.answer)
	}
	if len(u.provider.server.Ledger()) <= before {
		t.Fatal("the provider was not asked")
	}
	stop()

	// The records go on from the head that the backup printed.
	exported := n.ok("", "log", "export")
	var found bool
	for _, line := range strings.Split(strings.TrimSpace(exported), "\n") {
		var r struct {
			Seq  int64  `json:"seq"`
			Prev string `json:"prev"`
		}
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatal(err)
		}
		if r.Seq == mustInt(t, records[1])+1 {
			found = true
			if r.Prev != head[1] {
				t.Errorf("record %d follows %s, not the head %s", r.Seq, r.Prev, head[1])
			}
		}
	}
	if !found {
		t.Error("no record after the head")
	}
	n.ok("", "log", "verify", "--key", n.write("pin", u.public))

	// A backup of the restored host is a backup of the same vault.
	again := filepath.Join(n.dir, "again.bak")
	if got := n.ok("", "backup", "--out", again); !strings.Contains(got, "connections: 1") {
		t.Fatal(got)
	}
}

// resultOf is what a call answered, without the ID of the call.
func resultOf(t *testing.T, answer string) string {
	t.Helper()
	var a struct {
		Result json.RawMessage `json:"result"`
	}
	if err := json.Unmarshal([]byte(answer), &a); err != nil || len(a.Result) == 0 {
		t.Fatal(answer, err)
	}
	return string(a.Result)
}

func mustInt(t *testing.T, s string) int64 {
	t.Helper()
	var n int64
	for _, c := range s {
		n = n*10 + int64(c-'0')
	}
	return n
}

func TestABackupHoldsNothingUnsealed(t *testing.T) {
	for _, source := range []string{"keyfile", "passphrase"} {
		u := useAHost(t, source)
		data, err := os.ReadFile(u.archive)
		if err != nil {
			t.Fatal(err)
		}
		for _, secret := range u.secrets {
			if len(secret) == 0 {
				continue
			}
			for _, form := range forms(secret) {
				if bytes.Contains(data, form) {
					t.Errorf("%s: the backup holds a secret of %d bytes", source, len(secret))
				}
			}
		}
		for _, word := range []string{"BEGIN RSA", "PRIVATE KEY", "plane-token"} {
			if bytes.Contains(data, []byte(word)) {
				t.Errorf("%s: the backup holds %q", source, word)
			}
		}
		if strings.Contains(u.summary, "Rv6y") || strings.Contains(u.summary, "word word") {
			t.Errorf("%s: the command printed a secret: %s", source, u.summary)
		}
		info, err := os.Stat(u.archive)
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v", source, info, err)
		}
		sum := sha256.Sum256(data)
		if !strings.Contains(u.summary, "sha256 "+hex.EncodeToString(sum[:])) {
			t.Errorf("%s: the digest printed is not the file's: %s", source, u.summary)
		}
	}
}

func TestARestoredVaultNeedsItsKey(t *testing.T) {
	u := useAHost(t, "keyfile")

	wrong := make([]byte, 32)
	rand.Read(wrong)
	for name, key := range map[string][]byte{"another key file": wrong, "a short one": []byte("short")} {
		n := u.restored(t, key)
		vaultBefore, chainBefore := dirContents(t, filepath.Join(n.dir, "home", "data", "vault")), dirContents(t, filepath.Join(n.dir, "home", "data", "chain"))
		n.exit(1, "", "serve")
		if dirContents(t, filepath.Join(n.dir, "home", "data", "vault")) != vaultBefore || dirContents(t, filepath.Join(n.dir, "home", "data", "chain")) != chainBefore {
			t.Errorf("%s: a refused key changed files", name)
		}
	}
	n := u.restored(t, nil)
	os.Remove(filepath.Join(n.dir, "kek"))
	n.exit(1, "", "serve")

	// A passphrase vault stays sealed until the passphrase is given.
	p := useAHost(t, "passphrase")
	m := p.restored(t, nil)
	m.serve()
	if out := m.ok("", "status"); !strings.Contains(out, "vault: sealed (passphrase)") {
		t.Fatal(out)
	}
	m.exit(1, "not the passphrase at all\n", "unseal")
	if out := m.ok("", "status"); !strings.Contains(out, "sealed") {
		t.Fatal(out)
	}
	if code, _, _ := m.run("", "cred", "list"); code != 0 {
		t.Error("the sealed names are still listed")
	}
	m.ok("a long passphrase of "+strings.Repeat("word ", 3)+"\n", "unseal")
	if out := m.ok("", "status"); !strings.Contains(out, "vault: unsealed") {
		t.Fatal(out)
	}
}

func dirContents(t *testing.T, dir string) string {
	t.Helper()
	var b strings.Builder
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(p)
		b.WriteString(p + "\x00" + string(data) + "\x00")
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestBackupAndRestoreRefusals(t *testing.T) {
	u := useAHost(t, "keyfile")
	d := u.drill

	// Wrong use.
	for _, args := range [][]string{
		{"backup"}, {"backup", "--out"}, {"backup", "--out", "x", "extra"}, {"restore"}, {"restore", u.archive},
		{"restore", u.archive, "--home", ""}, {"restore", u.archive, "--home", filepath.Join(d.dir, "h"), "--key", ""},
		{"restore", u.archive, "--home", filepath.Join(d.dir, "h"), "--checkpoint", ""},
		{"restore", u.archive, "--home", filepath.Join(d.dir, "h"), "--sha256", ""},
		{"restore", u.archive, "--home", filepath.Join(d.dir, "h"), "--key", "/nonexistent"},
	} {
		d.exit(2, "", args...)
	}
	// Never over a file, and never into the data directory.
	d.exit(2, "", "backup", "--out", u.archive)
	d.exit(2, "", "backup", "--out", filepath.Join(d.dir, "data", "x.bak"))
	if _, err := os.Stat(filepath.Join(d.dir, "data", "x.bak")); err == nil {
		t.Error("a backup in the data directory")
	}
	// Restore needs no configuration.
	n := u.aNewHost(t)
	home := filepath.Join(n.dir, "home")
	var out, errs bytes.Buffer
	if code := run(t.Context(), []string{"--config", "/nonexistent/whimsey.toml", "restore", u.archive, "--home", home}, os.Stdin, &out, &errs); code != 0 {
		t.Fatal(code, out.String(), errs.String())
	}
	if !strings.Contains(errs.String(), "proves nothing against someone who could write it") {
		t.Error("no warning that nothing is pinned: ", errs.String())
	}
	// Not over a home, nor into a file.
	n.exit(2, "", "restore", u.archive, "--home", home)
	n.exit(2, "", "restore", u.archive, "--home", n.write("file", "x"))
	// A wrong pinned key, and a checkpoint from the future, are verification failures.
	other := n.write("other", base64.RawURLEncoding.EncodeToString(make([]byte, 32)))
	n.exit(3, "", "restore", u.archive, "--home", filepath.Join(n.dir, "h2"), "--key", other)
	n.exit(3, "", "restore", u.archive, "--home", filepath.Join(n.dir, "h2"), "--checkpoint",
		n.write("future", `{"schema":"whimsey.checkpoint/1","seq":99999,"head":"`+strings.Repeat("0", 64)+`","time_ms":1,"kid":"0000000000000000","signature":"x"}`))
	// A digest that is not the archive's, and one that is.
	n.exit(2, "", "restore", u.archive, "--home", filepath.Join(n.dir, "h2"), "--sha256", strings.Repeat("0", 64))
	data, _ := os.ReadFile(u.archive)
	sum := sha256.Sum256(data)
	n.ok("", "restore", u.archive, "--home", filepath.Join(n.dir, "h3"), "--sha256", hex.EncodeToString(sum[:]), "--key", n.write("pin", u.public))
	// A changed or cut archive is refused and leaves no folder.
	data[len(data)/2] ^= 1
	n.exit(2, "", "restore", n.write("changed.bak", string(data)), "--home", filepath.Join(n.dir, "h4"))
	n.exit(2, "", "restore", n.write("cut.bak", string(data[:len(data)-40])), "--home", filepath.Join(n.dir, "h4"))
	n.exit(2, "", "restore", n.write("junk.bak", "junk"), "--home", filepath.Join(n.dir, "h4"))
	n.exit(2, "", "restore", filepath.Join(n.dir, "no-such-file"), "--home", filepath.Join(n.dir, "h4"))
	if got := n.exit(2, "", "restore", n.dir, "--home", filepath.Join(n.dir, "h4")); !strings.Contains(got, "not a regular file") {
		t.Error(got)
	}
	entries, _ := os.ReadDir(n.dir)
	for _, e := range entries {
		if e.Name() == "h4" || strings.HasPrefix(e.Name(), ".whimsey-restore-") {
			t.Errorf("a refusal left %s", e.Name())
		}
	}
	// The failure line names the reason and passes through the sanitiser.
	if got := n.exit(2, "", "restore", n.write("junk2.bak", "junk"), "--home", filepath.Join(n.dir, "h4")); !strings.HasPrefix(got, "whimsey: restore: ") {
		t.Error(got)
	}
}

// What a connection names is held to the folder it is in.
func TestABackupRefusesWhatAConnectionNamesOutsideItsFolders(t *testing.T) {
	for name, change := range map[string]func(u *used) string{
		"a CA file in another folder": func(u *used) string {
			other := filepath.Join(os.TempDir(), "wbk-other-ca.pem")
			os.WriteFile(other, u.provider.ca, 0o600)
			return other
		},
		"the configuration file": func(u *used) string { return u.config },
		"the plane token":        func(u *used) string { return filepath.Join(u.dir, "plane-token") },
		"a file in the data directory": func(u *used) string {
			return filepath.Join(u.dir, "data", "chain", "keys.json")
		},
		"a hard link to the configuration file": func(u *used) string {
			f, err := os.OpenFile(u.config, os.O_APPEND|os.O_WRONLY, 0)
			if err != nil {
				t.Fatal(err)
			}
			f.WriteString("\n# -----BEGIN CERTIFICATE-----\n")
			f.Close()
			link := filepath.Join(u.dir, "linked.pem")
			if err := os.Link(u.config, link); err != nil {
				t.Fatal(err)
			}
			return link
		},
		"a certificate in the data directory": func(u *used) string {
			inside := filepath.Join(u.dir, "data", "ca-copy.pem")
			os.WriteFile(inside, u.provider.ca, 0o600)
			return inside
		},
	} {
		u := useAHost(t, "keyfile")
		path := filepath.Join(u.dir, "connections", "github.toml")
		data, _ := os.ReadFile(path)
		named := change(u)
		os.WriteFile(path, bytes.Replace(data, []byte(`ca_file = "../ca.pem"`), []byte(`ca_file = "`+named+`"`), 1), 0o600)
		u.exit(2, "", "backup", "--out", filepath.Join(u.dir, "second.bak"))
		if _, err := os.Stat(filepath.Join(u.dir, "second.bak")); err == nil {
			t.Errorf("%s: a backup was left", name)
		}
	}

	// A link on the way is not followed.
	u := useAHost(t, "keyfile")
	if err := os.Rename(filepath.Join(u.dir, "ca.pem"), filepath.Join(u.dir, "real.pem")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(u.dir, "real.pem"), filepath.Join(u.dir, "ca.pem")); err != nil {
		t.Fatal(err)
	}
	u.exit(2, "", "backup", "--out", filepath.Join(u.dir, "second.bak"))

	// A secret in a file that a connection names stops the backup, unnamed.
	u = useAHost(t, "keyfile")
	token := "gh" + "p_" + strings.Repeat("Ab3", 12)
	os.WriteFile(filepath.Join(u.dir, "ca.pem"), append(u.provider.ca, []byte("# "+token+"\n")...), 0o600)
	got := u.exit(2, "", "backup", "--out", filepath.Join(u.dir, "second.bak"))
	if strings.Contains(got, token) || !strings.Contains(got, "ca.pem") {
		t.Error(got)
	}
}

// A damaged chain is not backed up, and says so with the code of a failed check.
func TestABackupOfADamagedChainExitsThree(t *testing.T) {
	u := useAHost(t, "keyfile")
	path := filepath.Join(u.dir, "data", "chain", "000001.jsonl")
	data, _ := os.ReadFile(path)
	os.WriteFile(path, bytes.Replace(data, []byte(`"kind":"vault.init"`), []byte(`"kind":"vault.seal"`), 1), 0o600)
	u.exit(3, "", "backup", "--out", filepath.Join(u.dir, "second.bak"))
	if _, err := os.Stat(filepath.Join(u.dir, "second.bak")); err == nil {
		t.Error("a backup of a damaged chain was left")
	}
}

// A connection that this release reads differently from the backup is refused.
func TestARestoreRefusesAConnectionThatChangedItsVersion(t *testing.T) {
	u := useAHost(t, "keyfile")
	file := filepath.Join(u.dir, "made.bak")
	out, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	connection, _ := os.ReadFile(filepath.Join(u.dir, "connections", "github.toml"))
	ca, _ := os.ReadFile(filepath.Join(u.dir, "ca.pem"))
	for name, set := range map[string]backup.ConfigSet{
		"another version": {Dir: "connections", Connections: []backup.Connection{{Name: "github", Version: "0123456789abcdef"}},
			Files: []backup.ConfigFile{{Path: "ca.pem", Data: ca}, {Path: "connections/github.toml", Data: connection}}},
		"a file this release refuses": {Dir: "connections", Connections: []backup.Connection{{Name: "github", Version: "0123456789abcdef"}},
			Files: []backup.ConfigFile{{Path: "connections/github.toml", Data: append([]byte("force = true\n"), connection...)}}},
	} {
		out.Truncate(0)
		out.Seek(0, 0)
		if _, err := backup.Create(out, filepath.Join(u.dir, "data"), set, clock.System{}); err != nil {
			t.Fatal(name, err)
		}
		u.exit(2, "", "restore", file, "--home", filepath.Join(u.dir, "home-"+strings.ReplaceAll(name, " ", "-")))
		entries, _ := os.ReadDir(u.dir)
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), "home-") || strings.HasPrefix(e.Name(), ".whimsey-restore-") {
				t.Errorf("%s: left %s", name, e.Name())
			}
		}
	}
}

// A backup from another host names files as that host chose; restore opens none outside the folders it restores.
func TestARestoreOpensNoFileTheArchiveNamesOutsideItsFolders(t *testing.T) {
	u := useAHost(t, "keyfile")
	other := filepath.Join(t.TempDir(), "elsewhere.pem")
	if err := os.WriteFile(other, u.provider.ca, 0o600); err != nil {
		t.Fatal(err)
	}
	connection, _ := os.ReadFile(filepath.Join(u.dir, "connections", "github.toml"))
	connection = bytes.Replace(connection, []byte(`ca_file = "../ca.pem"`), []byte(`ca_file = "`+other+`"`), 1)
	connectors, err := registry()
	if err != nil {
		t.Fatal(err)
	}
	link, err := config.ParseConnection("github", connection, filepath.Join(u.dir, "connections"), connectors)
	if err != nil {
		t.Fatal(err)
	}
	set := backup.ConfigSet{Dir: "connections", Connections: []backup.Connection{{Name: "github", Version: link.Connection.Version}},
		Files: []backup.ConfigFile{{Path: "connections/github.toml", Data: connection}}}
	file := filepath.Join(u.dir, "made.bak")
	out, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	if _, err := backup.Create(out, filepath.Join(u.dir, "data"), set, clock.System{}); err != nil {
		t.Fatal(err)
	}
	u.exit(2, "", "restore", file, "--home", filepath.Join(u.dir, "home"))
	if _, err := os.Stat(filepath.Join(u.dir, "home")); err == nil {
		t.Error("a refused restore left a home")
	}
}

// A backup does not hold more of the configuration in memory than its limit.
func TestABackupStopsAtTheLimitOfTheConfigurationFiles(t *testing.T) {
	u := useAHost(t, "keyfile")
	out := filepath.Join(u.dir, "second.bak")
	defer func(was int) { maxConfigTotal = was }(maxConfigTotal)
	connection, _ := os.ReadFile(filepath.Join(u.dir, "connections", "github.toml"))
	maxConfigTotal = len(connection) + len(u.provider.ca) - 1
	got := u.exit(2, "", "backup", "--out", out)
	if !strings.Contains(got, "over the limit of") {
		t.Error(got)
	}
	if _, err := os.Stat(out); err == nil {
		t.Error("a refused backup left a file")
	}
	maxConfigTotal = len(connection) + len(u.provider.ca)
	u.ok("", "backup", "--out", out)
}
