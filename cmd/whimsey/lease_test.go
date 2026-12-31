//go:build unix

package main

import (
	"crypto/rsa"
	"crypto/x509"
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

	"github.com/Vasant18/whimsey/internal/clock"
	"github.com/Vasant18/whimsey/internal/fakegithub"
	"github.com/Vasant18/whimsey/internal/testkit"
)

var served = regexp.MustCompile(`serving http://(127\.0\.0\.1:\d+)`)

func TestLeaseListAndRevokeAtTheCommandLine(t *testing.T) {
	e, control, _ := host(t)
	block, _ := pem.Decode(testkit.AppPEM())
	parsed, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	var public rsa.PublicKey = parsed.PublicKey
	github := fakegithub.New(fakegithub.App{ID: 123456, InstallationID: 7654321, Key: &public, Account: "acme",
		Permissions: map[string]string{"contents": "write"}}, clock.System{})
	github.Add("support", fakegithub.Repo{Branches: []string{"main"}})
	provider := httptest.NewTLSServer(github)
	t.Cleanup(provider.Close)
	refuse := false
	github.Override(func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method == http.MethodDelete && refuse {
			w.WriteHeader(500)
			return true
		}
		return false
	})

	e.ok("", "init", "--key", "keyfile")
	_, log := e.serve()
	if err := os.Chmod(e.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	e.ok(string(testkit.AppPEM()), "cred", "add", "app", "--kind", "app-key", "--origin", provider.URL, "--allow-private", "127.0.0.1/32")
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: provider.Certificate().Raw})
	e.write(filepath.Join("connections", "ca.pem"), string(ca))
	e.ok("", "connector", "enable", "github", "--connection", "github", "--file", e.write("c.toml", `schema = "whimsey.connection/1"
connector = "github"
credential = "app"
mode = "shared"
base_url = "`+provider.URL+`"
ca_file = "ca.pem"
app_id = 123456
installation_id = 7654321

[bounds]
repos = ["acme/support"]
permissions_max = { contents = "write" }

[[lease.grant]]
name = "push-fix"
agents = ["ops-agent"]
max_minutes = 30
repositories = ["acme/support"]
permissions = { contents = "write" }
`))
	address := served.FindStringSubmatch(log.String())[1]
	token := control.issuer.Token(t, "ops-agent")
	post := func(path, body string) map[string]any {
		t.Helper()
		request, err := http.NewRequest("POST", "http://"+address+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Authorization", "Bearer "+token)
		request.Header.Set("Content-Type", "application/json")
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		data, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatal(err)
		}
		var out map[string]any
		if err := json.Unmarshal(data, &out); err != nil || response.StatusCode > 299 {
			t.Fatal(response.StatusCode, string(data))
		}
		return out
	}
	borrow := func() (id, value string) {
		t.Helper()
		control.mu.Lock()
		control.yes = false
		control.mu.Unlock()
		held := post("/v1/connections/github/lease", `{"grant":"push-fix","minutes":10,"reason":"push"}`)
		control.approve()
		id, _ = held["call_id"].(string)
		done := post("/v1/calls/"+id+"/resume", "")
		result, _ := done["result"].(map[string]any)
		value, _ = result["token"].(string)
		if value == "" {
			t.Fatal(done)
		}
		return id, value
	}

	if out := e.ok("", "lease", "list"); out != "" {
		t.Fatal(out)
	}
	id, value := borrow()
	listed := e.ok("", "lease", "list")
	if !strings.HasPrefix(listed, id+"  ops-agent  github:push-fix  live  ends ") || strings.Contains(listed, value[4:]) {
		t.Fatal(listed)
	}
	if out := e.ok("", "lease", "list", "--json"); !strings.Contains(out, id) || strings.Contains(out, value[4:]) {
		t.Fatal(out)
	}
	e.exit(2, "", "lease", "revoke")
	e.exit(2, "", "lease", "revoke", "--all", id)
	e.exit(2, "", "lease", "revoke", "../x")
	e.exit(1, "", "lease", "revoke", "call_"+strings.Repeat("0", 32))

	refuse = true
	failed := e.exit(1, "", "lease", "revoke", id)
	if !strings.Contains(failed, "may still work") || !github.Works(value) || !strings.Contains(e.ok("", "lease", "list"), "revoke_failed") {
		t.Fatal(failed)
	}
	refuse = false
	if out := e.ok("", "lease", "revoke", "--all"); !strings.Contains(out, id+"  ops-agent  github:push-fix  revoked") || github.Works(value) {
		t.Fatal(out)
	}
	if out := e.ok("", "lease", "list"); out != "" {
		t.Fatal(out)
	}

	// Removing the connection ends what it lent.
	_, value = borrow()
	e.ok("", "connector", "disable", "github")
	if github.Works(value) {
		t.Fatal("kept")
	}
	if strings.Contains(log.String(), value[4:]) {
		t.Fatal("logged")
	}
}
