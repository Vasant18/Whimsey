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
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/clock"
	"github.com/Vasant18/whimsey/internal/fakeaws"
	"github.com/Vasant18/whimsey/internal/fakegithub"
	"github.com/Vasant18/whimsey/internal/testkit"
)

var served = regexp.MustCompile(`serving http://(127\.0\.0\.1:\d+)`)

func TestAWSLeaseRevokeAtTheCommandLine(t *testing.T) {
	e, control, _ := host(t)
	const roleARN = "arn:aws:iam::123456789012:role/whimsey-support"
	keyID, secretKey := "AKIA"+strings.Repeat("J6", 8), "secret/"+strings.Repeat("u4+D", 9)
	aws := fakeaws.New(fakeaws.Config{Region: "eu-west-1", RoleARN: roleARN, KeyID: keyID, Secret: secretKey}, clock.System{})
	aws.AddBucket("acme-reports")
	provider := httptest.NewTLSServer(aws)
	t.Cleanup(provider.Close)

	e.ok("", "init", "--key", "keyfile")
	_, log := e.serve()
	if err := os.Chmod(e.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	e.ok(`{"access_key_id":"`+keyID+`","secret_access_key":"`+secretKey+`"}`,
		"cred", "add", "aws", "--kind", "aws-access-key", "--origin", provider.URL, "--allow-private", "127.0.0.1/32")
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: provider.Certificate().Raw})
	e.write(filepath.Join("connections", "ca.pem"), string(ca))
	e.ok("", "connector", "enable", "awss3", "--connection", "reports", "--file", e.write("c.toml", `schema = "whimsey.connection/1"
connector = "awss3"
credential = "aws"
mode = "shared"
base_url = "`+provider.URL+`"
ca_file = "ca.pem"
region = "eu-west-1"
role_arn = "`+roleARN+`"

[bounds]
s3_read = ["acme-reports/daily/"]

[[lease.grant]]
name = "read-daily"
agents = ["ops-agent"]
max_minutes = 30
s3_read = ["acme-reports/daily/"]
`))
	post := poster(t, log.String(), control.issuer.Token(t, "ops-agent"))
	var parts []string
	borrow := func() (id string) {
		t.Helper()
		control.mu.Lock()
		control.yes = false
		control.mu.Unlock()
		held := post("/v1/connections/reports/lease", `{"grant":"read-daily","minutes":15,"reason":"fetch"}`)
		control.approve()
		id, _ = held["call_id"].(string)
		// Over MCP, so that the answer an agent's client reads is the one looked at.
		answer := post("/mcp", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"whimsey.resume","arguments":{"call_id":"`+id+`"}}}`)
		said, _ := answer["result"].(map[string]any)
		done, _ := said["structuredContent"].(map[string]any)
		result, _ := done["result"].(map[string]any)
		for _, name := range []string{"access_key_id", "secret_access_key", "session_token"} {
			value, _ := result[name].(string)
			if !slices.Contains(aws.Credentials(), value) {
				t.Fatal("not as AWS made it: ", name, answer)
			}
			parts = append(parts, value)
		}
		return id
	}
	shows := func(text string) {
		t.Helper()
		for _, part := range parts {
			if strings.Contains(text, part[4:]) {
				t.Fatal("shows what was lent: ", text)
			}
		}
	}

	id := borrow()
	listed := e.ok("", "lease", "list")
	if !strings.HasPrefix(listed, id+"  ops-agent  reports:read-daily  live  ends ") {
		t.Fatal(listed)
	}
	shows(listed)
	policy := `{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"*","Resource":"*",` +
		`"Condition":{"StringEquals":{"aws:userid":"AROAFAKE:lease-` + id + `"}}}]}`
	both := func(args ...string) string {
		t.Helper()
		code, out, errs := e.run("", args...)
		if code != 1 {
			t.Fatalf("%v: exit %d: %s%s", args, code, out, errs)
		}
		return out + errs
	}
	for _, args := range [][]string{{"lease", "revoke", id}, {"lease", "revoke", "--all"}} {
		out := both(args...)
		for _, want := range []string{
			id + "  ops-agent  reports:read-daily  not_possible", "no AWS call ends one", "still works until AWS ends it, at 20",
			"add this policy to the role " + roleARN, policy, "cannot be revoked by whimsey",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("%v does not say %q: %s", args, want, out)
			}
		}
		if strings.Contains(out, "revoked\n") || strings.Contains(out, "tries again") {
			t.Error(args, " says more than it did: ", out)
		}
		shows(out)
	}
	if out := e.ok("", "lease", "list"); !strings.Contains(out, "not_revocable") {
		t.Fatal(out)
	}
	if out := e.ok("", "lease", "list", "--json"); !strings.Contains(out, id) {
		t.Fatal(out)
	}

	// Revoking the credential says the same of what it lent.
	out := both("revoke", "--connection", "reports")
	for _, want := range []string{"aws: erased", "AWS still holds the access key", "1 AWS leases from it cannot be revoked",
		"no AWS call ends one", policy, "1 AWS leases still work"} {
		if !strings.Contains(out, want) {
			t.Errorf("revoke does not say %q: %s", want, out)
		}
	}
	shows(out)
	shows(log.String())
}

// poster sends an agent's requests to the served address.
func poster(t *testing.T, log, token string) func(path, body string) map[string]any {
	t.Helper()
	address := served.FindStringSubmatch(log)[1]
	return func(path, body string) map[string]any {
		t.Helper()
		request, err := http.NewRequest("POST", "http://"+address+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Authorization", "Bearer "+token)
		request.Header.Set("Content-Type", "application/json")
		if path == "/mcp" {
			request.Header.Set("MCP-Protocol-Version", "2025-11-25")
		}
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
}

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
	post := poster(t, log.String(), control.issuer.Token(t, "ops-agent"))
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
