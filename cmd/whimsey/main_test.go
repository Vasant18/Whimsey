//go:build unix

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Vasant18/whimsey/internal/testkit"
	"github.com/Vasant18/whimsey/internal/token"
)

type env struct {
	t      *testing.T
	dir    string
	config string
}

// issuerKeys stands for AgentShield as far as serve needs it at start.
func issuerKeys(t *testing.T) (*httptest.Server, string) {
	t.Helper()
	issuer := testkit.NewIssuer(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/agent/keys" {
			w.WriteHeader(404)
			return
		}
		json.NewEncoder(w).Encode([]map[string]any{{"kid": "k", "public": base64.StdEncoding.EncodeToString(issuer.Public),
			"created_ms": 1, "retired_ms": 0}})
	}))
	t.Cleanup(server.Close)
	return server, fingerprint(issuer.Public)
}

func setup(t *testing.T) *env {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "wcli")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	e := &env{t: t, dir: dir, config: filepath.Join(dir, "whimsey.toml")}
	control, print := issuerKeys(t)
	e.write("whimsey.toml", `schema = "whimsey.config/1"
data_dir = "data"
connections_dir = "connections"
listen = "127.0.0.1:0"

[agentshield]
url = "`+control.URL+`"
plane_token_file = "plane-token"
issuer_keys = ["`+print+`"]

[key]
file = "kek"
`)
	e.write("plane-token", strings.Repeat("plane-", 4)+"\n")
	if err := os.Mkdir(filepath.Join(dir, "connections"), 0o700); err != nil {
		t.Fatal(err)
	}
	return e
}

func (e *env) write(name, content string) string {
	e.t.Helper()
	path := filepath.Join(e.dir, name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		e.t.Fatal(err)
	}
	return path
}

// run runs a command with stdin as its input.
func (e *env) run(stdin string, args ...string) (int, string, string) {
	e.t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		e.t.Fatal(err)
	}
	go func() {
		io.WriteString(w, stdin)
		w.Close()
	}()
	defer r.Close()
	var out, errs bytes.Buffer
	code := run(context.Background(), append([]string{"--config", e.config}, args...), r, &out, &errs)
	return code, out.String(), errs.String()
}

func (e *env) ok(stdin string, args ...string) string {
	e.t.Helper()
	code, out, errs := e.run(stdin, args...)
	if code != 0 {
		e.t.Fatalf("%v: exit %d: %s%s", args, code, out, errs)
	}
	return out
}

func (e *env) exit(want int, stdin string, args ...string) string {
	e.t.Helper()
	code, out, errs := e.run(stdin, args...)
	if code != want {
		e.t.Fatalf("%v: exit %d, want %d: %s%s", args, code, want, out, errs)
	}
	return errs
}

type buffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *buffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *buffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

// serve runs the broker until the test ends.
func (e *env) serve() (stop func(), log *buffer) {
	e.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	log = &buffer{}
	done := make(chan int, 1)
	go func() { done <- run(ctx, []string{"--config", e.config, "serve"}, os.Stdin, io.Discard, log) }()
	deadline := time.Now().Add(20 * time.Second)
	for {
		if conn, err := net.Dial("unix", filepath.Join(e.dir, "data", "admin.sock")); err == nil && strings.Contains(log.String(), "serving ") {
			conn.Close()
			break
		}
		select {
		case code := <-done:
			e.t.Fatalf("serve ended with %d: %s", code, log)
		default:
		}
		if time.Now().After(deadline) {
			e.t.Fatal("serve did not start: ", log)
		}
		time.Sleep(10 * time.Millisecond)
	}
	var once sync.Once
	stop = func() {
		once.Do(func() {
			cancel()
			if code := <-done; code != 0 {
				e.t.Errorf("serve: exit %d: %s", code, log)
			}
		})
	}
	e.t.Cleanup(stop)
	return stop, log
}

func TestWrongUseAndUnreachable(t *testing.T) {
	e := setup(t)
	for _, args := range [][]string{
		{}, {"approve", "call_x"}, {"cred"}, {"cred", "show", "x"}, {"cred", "add"}, {"init"}, {"init", "--key", "kms"},
		{"init", "--key", "shamir"}, {"init", "--key", "passphrase", "--shares", "3"}, {"revoke"}, {"revoke", "--all", "--connection", "x"},
		{"calls", "resolve", "call_x"}, {"calls", "resolve", "call_x", "--sent", "--not-sent"}, {"taint", "clear", "a b"},
		{"status", "extra"}, {"connector", "disable", "../whimsey"}, {"vault", "export"}, {"vault", "import"}, {"selftest"},
		{"log", "show", "--since", "yesterday"}, {"unseal", "--force"},
	} {
		if code, out, errs := e.run("", args...); code != 2 || !strings.HasPrefix(errs, "whimsey: ") {
			t.Errorf("%v: exit %d %s%s", args, code, out, errs)
		}
	}
	for _, args := range [][]string{{"status"}, {"seal"}, {"calls"}, {"reload"}, {"taint", "list"}, {"log", "rotate-key"}} {
		e.exit(4, "", args...)
	}
	if out := e.ok("", "--version"); !strings.HasPrefix(out, "whimsey v0.1.0 (") {
		t.Error(out)
	}
	if out := e.ok("", "policy", "print"); !strings.Contains(out, `name   = "whimsey-floor"`) {
		t.Error(out)
	}
	if out := e.ok("", "help"); !strings.Contains(out, "usage") || strings.Contains(out, "approve") {
		t.Error(out)
	}
	bad := e.write("bad.toml", "schema = \"whimsey.config/1\"\nsecret = 1\n")
	var errs bytes.Buffer
	if code := run(context.Background(), []string{"--config=" + bad, "status"}, os.Stdin, io.Discard, &errs); code != 2 {
		t.Error(code, errs.String())
	}
}

const connection = `schema = "whimsey.connection/1"
connector = "github"
credential = "github-app"
mode = "shared"
app_id = 123456
installation_id = 7654321
base_url = "https://127.0.0.1:1"

[bounds]
repos = ["acme/support"]
permissions_max = { issues = "write" }
`

func TestTheCommandsAgainstAServer(t *testing.T) {
	e := setup(t)
	out := e.ok("", "init", "--key", "keyfile")
	if !strings.Contains(out, "Public checkpoint key") {
		t.Fatal(out)
	}
	public := strings.TrimSpace(out[strings.LastIndex(strings.TrimSpace(out), "\n")+1:])
	e.exit(2, "", "init", "--key", "keyfile")
	stop, log := e.serve()

	if out := e.ok("", "status"); !strings.Contains(out, "vault: unsealed (keyfile)") || !strings.Contains(out, "AgentShield: reachable") {
		t.Fatal(out)
	}
	pemText := string(testkit.AppPEM())
	added := e.ok(pemText, "cred", "add", "github-app", "--kind", "app-key", "--origin", "https://127.0.0.1:1", "--allow-private", "127.0.0.1/32")
	if !strings.Contains(added, "version 1") {
		t.Fatal(added)
	}
	e.exit(2, pemText, "cred", "add", "github-app", "--kind", "app-key", "--origin", "https://127.0.0.1:1")
	e.exit(2, "x", "cred", "add", "other", "--kind", "oauth-refresh", "--origin", "https://a.example")
	key := "gk-" + strings.Repeat("Rv6y", 8)
	file := e.write("key.txt", key+"\n")
	e.ok("", "cred", "add", "api", "--kind", "api-key", "--origin", "https://api.example.com", "--file", file)
	e.ok(key+`"\x`, "cred", "rotate", "api")
	e.ok("", "cred", "rotate", "api", "--confirm")
	listed := e.ok("", "cred", "list")
	if !strings.Contains(listed, "api  api-key  version 2 current") || strings.Contains(listed, key) || strings.Contains(listed, "BEGIN") {
		t.Fatal(listed)
	}

	enabled := e.ok("", "connector", "enable", "github", "--connection", "github", "--file", e.write("c.toml", connection))
	if !strings.Contains(enabled, "enabled github") {
		t.Fatal(enabled)
	}
	e.exit(2, "", "connector", "enable", "slack", "--connection", "github", "--file", e.write("c.toml", connection))
	e.exit(2, "", "connector", "enable", "github", "--connection", "gh2", "--file", e.write("d.toml", connection+"force = true\n"))
	if _, err := os.Stat(filepath.Join(e.dir, "connections", "gh2.toml")); err == nil {
		t.Error("a refused file was installed")
	}
	if tools := e.ok("", "connector", "tools", "github"); !strings.Contains(tools, "github:comment_issue  write  needs issues:write") {
		t.Error(tools)
	}
	e.exit(1, "", "cred", "remove", "github-app") // in use
	e.ok("", "cred", "remove", "api")
	e.exit(3, "", "policy", "check", e.write("loose.toml", "anonymous = \"allow\"\n"))
	e.ok("", "policy", "check", e.write("shipped.toml", e.ok("", "policy", "print")))
	// A file that breaks after the start changes nothing.
	e.write("connections/broken.toml", "x")
	e.exit(2, "", "reload")
	if out := e.ok("", "status"); !strings.Contains(out, "connection github:") {
		t.Error(out)
	}
	// What the server refuses is undone: a new file goes, a changed one returns.
	changed := e.write("c.toml", strings.Replace(connection, "acme/support", "acme/docs", 1))
	e.exit(2, "", "connector", "enable", "github", "--connection", "gh2", "--file", changed)
	e.exit(2, "", "connector", "enable", "github", "--connection", "github", "--file", changed)
	e.exit(2, "", "connector", "disable", "github")
	if _, err := os.Stat(filepath.Join(e.dir, "connections", "gh2.toml")); err == nil {
		t.Error("a refused file stayed")
	}
	if kept, err := os.ReadFile(filepath.Join(e.dir, "connections", "github.toml")); err != nil || string(kept) != connection {
		t.Error("the old file was not put back: ", err)
	}
	os.Remove(filepath.Join(e.dir, "connections", "broken.toml"))
	e.ok("", "reload")
	if out := e.ok("", "calls", "--json"); strings.TrimSpace(out) != "[]" {
		t.Error(out)
	}
	e.exit(1, "", "calls", "resolve", "call_"+strings.Repeat("0", 32), "--sent")
	e.ok("", "taint", "list")
	e.exit(1, "", "taint", "clear", "nobody")

	e.ok("", "seal")
	e.exit(4, key, "cred", "add", "api", "--kind", "api-key", "--origin", "https://api.example.com")
	e.ok("", "unseal")
	shares := e.ok("", "vault", "rekey", "--key", "shamir", "--shares", "3", "--threshold", "2")
	var share []string
	for _, line := range strings.Split(shares, "\n") {
		if strings.HasPrefix(line, "  whimsey-share-1:") {
			share = append(share, strings.TrimSpace(line))
		}
	}
	if len(share) != 3 {
		t.Fatal(shares)
	}
	e.ok("", "seal")
	e.exit(2, share[0]+"\n", "unseal") // shares need the flag
	if out := e.ok(share[0]+"\n", "unseal", "--share"); !strings.Contains(out, "1 of 2") {
		t.Error(out)
	}
	e.ok(share[1]+"\n", "unseal", "--share")
	e.exit(1, "", "vault", "rekey", "--key", "passphrase")
	e.ok("another long passphrase "+strings.Repeat("here ", 2)+"\n", "vault", "rekey", "--key", "passphrase")
	rotated := e.ok("", "log", "rotate-key")

	verified := e.ok("", "log", "verify", "--key", e.write("pin", public))
	if !strings.Contains(verified, "verified ") || strings.Contains(verified, "UNPROVEN") {
		t.Fatal(verified)
	}
	newKey := strings.TrimSpace(rotated[strings.LastIndex(strings.TrimSpace(rotated), "\n")+1:])
	e.ok("", "log", "verify", "--key", e.write("pin", newKey))
	e.exit(3, "", "log", "verify", "--key", e.write("other", base64.RawURLEncoding.EncodeToString(make([]byte, ed25519.PublicKeySize))))
	e.exit(2, "", "log", "verify", "--key", e.write("other", "junk"))
	shown := e.ok("", "log", "show")
	if !strings.Contains(shown, "vault.init") || !strings.Contains(shown, "cred.add") || strings.Contains(shown, key) {
		t.Fatal(shown)
	}
	if after := e.ok("", "log", "show", "--since", "2999-01-01T00:00:00Z"); after != "" {
		t.Error(after)
	}
	exported := e.ok("", "log", "export")
	if first, _, _ := strings.Cut(exported, "\n"); !json.Valid([]byte(first)) {
		t.Error(first)
	}
	stop()
	if strings.Contains(log.String(), key) || strings.Contains(log.String(), "BEGIN") {
		t.Error("a secret in the server's log: ", log)
	}
	// The socket is gone, and the chain closed cleanly.
	e.exit(4, "", "status")
	e.ok("", "log", "verify")
	records := e.ok("", "log", "show")
	if last := records[strings.LastIndex(strings.TrimSpace(records), "\n")+1:]; !strings.Contains(last, "log.close") {
		t.Error("not closed: ", last)
	}
}

func TestAPassphraseFromAPipe(t *testing.T) {
	e := setup(t)
	e.exit(1, "short\n", "init", "--key", "passphrase")
	passphrase := "a long passphrase of " + strings.Repeat("word ", 3)
	e.ok(passphrase+"\n", "init", "--key", "passphrase")
	e.serve()
	if out := e.ok("", "status"); !strings.Contains(out, "vault: sealed (passphrase)") {
		t.Fatal(out)
	}
	e.exit(1, "not the passphrase at all\n", "unseal")
	e.ok(passphrase+"\n", "unseal")
}

func TestDecisionsMatchOneForOne(t *testing.T) {
	record := func(plane, decision, step string) string {
		body, _ := json.Marshal(map[string]string{"plane": plane, "agent": "a", "jti": "j", "server": "github", "tool": "get_issue",
			"args_sha256": "h", "decision": decision, "step": step})
		return `{"kind":"decision","body":` + strconv.Quote(string(body)) + `}`
	}
	page := `{"records":[` + record("whimsey", "allow", "role") + "," + record("whimsey", "deny", "role") + "," +
		record("laptop", "allow", "role") + "," + `{"kind":"policy","body":"x"}` + `],"head":{}}`
	got, err := decisions([]byte(page+"\n"+page), "whimsey")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[decisionKey{"a", "j", "github", "get_issue", "h", "role"}] != 2 {
		t.Errorf("%v", got)
	}
	for _, bad := range []string{"x", `{"records":[{"kind":"decision","body":"x"}]}`, `{"records":1}`} {
		if _, err := decisions([]byte(bad), "whimsey"); err == nil {
			t.Errorf("%s: read", bad)
		}
	}
}

func TestOutputIsMadeSafe(t *testing.T) {
	var out bytes.Buffer
	c := &cli{out: &out, err: &out}
	c.printf("%s %s %s\n", "a\x1b[2Jb", []string{"c\rd"}, io.ErrUnexpectedEOF)
	c.note("%s", "e‮f")
	if got := out.String(); strings.ContainsAny(got, "\x1b\r‮") || !strings.Contains(got, `\x1b`) || !strings.Contains(got, `\u{202e}`) {
		t.Errorf("%q", got)
	}
}

func fingerprint(public ed25519.PublicKey) string { return token.Fingerprint(public) }
