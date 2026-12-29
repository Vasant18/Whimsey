//go:build unix

package main

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Vasant18/whimsey/internal/testkit"
	"github.com/Vasant18/whimsey/internal/testkit/recovery"
)

// approver stands for AgentShield: it holds every call until a person says yes.
type approver struct {
	issuer testkit.Issuer
	mu     sync.Mutex
	yes    bool
}

func (a *approver) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	switch r.URL.Path {
	case "/v1/agent/keys":
		json.NewEncoder(w).Encode([]map[string]any{{"kid": "k",
			"public": base64.StdEncoding.EncodeToString(a.issuer.Public), "created_ms": 1, "retired_ms": 0}})
	case "/v1/plane/authorize":
		answer := map[string]any{"decision": "ask", "step": "plane-ask", "agent": "ops-agent",
			"approval": strings.Repeat("a", 32), "expires_ms": time.Now().Add(10 * time.Minute).UnixMilli()}
		if a.yes {
			answer = map[string]any{"decision": "allow", "step": "approved", "agent": "ops-agent", "approval": strings.Repeat("a", 32)}
		}
		json.NewEncoder(w).Encode(answer)
	default:
		w.WriteHeader(404)
	}
}

func (a *approver) approve() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.yes = true
}

var resumeID = regexp.MustCompile(`--resume (call_[0-9a-f]{32})`)

// host is one broker host with its own control plane and recovery key.
func host(t *testing.T) (*env, *approver, recovery.Key) {
	t.Helper()
	e := setup(t)
	control := &approver{issuer: testkit.NewIssuer(t)}
	server := httptest.NewServer(control)
	t.Cleanup(server.Close)
	key := recovery.New(t)
	e.write("glass.key", string(key.Private))
	e.write("glass.key.pub", string(key.Public))
	config, err := os.ReadFile(e.config)
	if err != nil {
		t.Fatal(err)
	}
	changed := regexp.MustCompile(`(?m)^url = .*$`).ReplaceAllString(string(config), `url = "`+server.URL+`"`)
	changed = regexp.MustCompile(`(?m)^issuer_keys = .*$`).ReplaceAllString(changed, `issuer_keys = ["`+fingerprint(control.issuer.Public)+`"]`)
	e.write("whimsey.toml", changed+"\n[export]\nrecipient_file = \"glass.key.pub\"\nfingerprint = \""+key.Fingerprint+"\"\n")
	e.write("token", control.issuer.Token(t, "ops-agent")+"\n")
	return e, control, key
}

func lastLine(s string) string {
	s = strings.TrimSpace(s)
	return s[strings.LastIndex(s, "\n")+1:]
}

func TestAnExportAndAnImportAtTheCommandLine(t *testing.T) {
	old, control, key := host(t)
	public := lastLine(old.ok("", "init", "--key", "keyfile"))
	stop, log := old.serve()
	secret := "gk-" + strings.Repeat("Rv6y", 8)
	old.ok(secret, "cred", "add", "api", "--kind", "api-key", "--origin", "https://api.example.com")

	out := filepath.Join(old.dir, "vault.wxp")
	token := filepath.Join(old.dir, "token")
	export := func(args ...string) []string {
		return append([]string{"vault", "export", "--agent-token-file", token, "-out", out}, args...)
	}
	code, held, errs := old.run("", export()...)
	found := resumeID.FindStringSubmatch(held)
	if code != 6 || found == nil {
		t.Fatal(code, held, errs)
	}
	if _, err := os.Stat(out); err == nil {
		t.Fatal("a file was left while the export waits")
	}
	old.exit(6, "", export("--resume", found[1])...)
	control.approve()

	// A file that is there is not written over, and nothing is spent on it.
	old.write("vault.wxp", "kept")
	old.exit(2, "", export("--resume", found[1])...)
	if data, _ := os.ReadFile(out); string(data) != "kept" {
		t.Fatal("written over")
	}
	if err := os.Remove(out); err != nil {
		t.Fatal(err)
	}

	wrote := old.ok("", export("--resume", found[1])...)
	if !strings.Contains(wrote, "1 credentials, sealed to the key "+key.Fingerprint) || lastLine(wrote) != public {
		t.Fatal(wrote)
	}
	info, err := os.Stat(out)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatal(info, err)
	}
	old.exit(1, "", "vault", "export", "--agent-token-file", token, "-out", out+"2", "--resume", found[1])
	if _, err := os.Stat(out + "2"); err == nil {
		t.Fatal("a refused export left a file")
	}
	shown := old.ok("", "log", "show")
	// An export with no decision behind it is reported.
	none := old.write("decisions.json", "")
	code, verified, errs := old.run("", "log", "verify", "--decisions", none)
	if code != 3 || !strings.Contains(verified, "NO DECISION: "+found[1]) {
		t.Fatal(code, verified, errs)
	}
	stop()
	said := held + wrote + shown + log.String()
	file, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(said+string(file), secret) || !strings.Contains(shown, "vault.export") {
		t.Fatal(said)
	}

	// The new host.
	fresh, _, _ := host(t)
	fresh.ok("", "init", "--key", "keyfile")
	pin := fresh.write("checkpoint.pub", public+"\n")
	glass := filepath.Join(fresh.dir, "glass.key")
	imports := []string{"vault", "import", out, "-key", glass, "--from", pin}
	pass := string(key.Passphrase) + "\n"

	wrong := fresh.write("wrong.pub", base64.RawURLEncoding.EncodeToString(make([]byte, 32)))
	fresh.exit(1, pass, "vault", "import", out, "-key", glass, "--from", wrong)
	fresh.exit(1, "not the passphrase\n", imports...)
	fresh.exit(2, pass, "vault", "import", out, "-key", glass)

	got := fresh.ok(pass, imports...)
	if !strings.Contains(got, "imported 1 credentials") || !strings.Contains(got, "api  api-key  version 1") || strings.Contains(got, secret) {
		t.Fatal(got)
	}
	fresh.exit(1, pass, imports...) // never over what is there
	if listed := fresh.ok("", "cred", "list"); !strings.Contains(listed, "api  api-key") {
		t.Fatal(listed)
	}
	stop, _ = fresh.serve()
	if status := fresh.ok("", "status"); strings.Contains(status, "warning") || !strings.Contains(status, "unsealed") {
		t.Fatal(status)
	}
	fresh.exit(1, pass, imports...) // nor while a server holds the directory
	stop()
	fresh.ok("", "log", "verify")
}
