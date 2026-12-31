package archtest

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestImportRules(t *testing.T) {
	found, err := check("../..")
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range found {
		t.Error(v)
	}
}

func expect(t *testing.T, got, want []string) {
	t.Helper()
	for _, w := range want {
		found := false
		for _, g := range got {
			found = found || strings.HasPrefix(g, w)
		}
		if !found {
			t.Errorf("not caught: %s", w)
		}
	}
	if t.Failed() {
		t.Logf("caught:\n%s", strings.Join(got, "\n"))
	}
}

// The planted module breaks each rule once.
func TestPlantedViolationsAreCaught(t *testing.T) {
	got, err := check("testdata/planted")
	if err != nil {
		t.Fatal(err)
	}
	expect(t, got, []string{
		"go.mod: example.com/dep is not an allowed dependency",
		"internal/token: imports example.com/dep, which is not allowed here",
		"internal/token: depends on os/exec",
		"internal/safeout: may not import internal/schema",
		"internal/chain: may not import internal/egress",
		"internal/shield: may not import internal/vault",
		"internal/connector/github: may not import internal/connector/slack",
		"internal/respond: a pure package may not import os",
		"internal/respond: a pure package may not import net/http",
		"internal/respond: may not import the network package net/http",
		"internal/broker: may not import the network package net/http",
		"internal/broker: may not import the network package net",
		"internal/broker/broker.go:11: names vault.Secret",
		"internal/broker/broker.go:14: names vault.Secret",
		"internal/broker/broker.go:18: may not dial (Get)",
		"internal/broker/broker.go:19: may not listen (Listen)",
		"internal/broker/broker.go:20: takes the time from the system (Now)",
		"internal/server/server.go:8: may not dial (DefaultClient)",
		"internal/server/server.go:8: may not dial (Do)",
		"internal/shield/shield.go:7: names vault.Secret",
		"internal/held: may not import os/exec",
		"internal/held/held.go:12: may not start a process (StartProcess)",
		"internal/held/held.go:9: may not dial (Connect)",
		"internal/held/held.go:9: may not listen (Bind)",
		"internal/broker/broker.go:23: names vault.Secret",
		"internal/broker/broker.go:25: names vault.Secret",
		"internal/respond: may not import internal/shield",
		"internal/server: may not import the network package net/smtp",
		"internal/config: imports test-only internal/testkit outside a test",
		"internal/strictjson: may not import unsafe",
		"internal/weird: not in the layer table",
		"internal/statefs/hidden.go: not built for linux or darwin",
		"internal/server: may not import internal/fakegithub",
		"internal/login: depends on internal/vault, which the login helper may not reach",
		"internal/agentlogin: depends on internal/egress, which the login helper may not reach",
		"internal/agentlogin: depends on internal/vault, which the login helper may not reach",
		"cmd/whimsey: depends on the login helper package internal/login",
		"internal/broker/key.go:5: names agentkey.Key",
		"internal/connector/gmail: may not import internal/sigv4",
	})
	for _, g := range got {
		// A type that names itself and holds no secret is not one.
		if strings.HasPrefix(g, "internal/broker/broker.go:27:") {
			t.Errorf("allowed, but reported: %s", g)
		}
		for _, allowed := range []string{"internal/agentkey", "internal/admin", "internal/egress", "internal/mint", "internal/vault", "internal/clock"} {
			if strings.HasPrefix(g, allowed+":") || strings.HasPrefix(g, allowed+"/") {
				t.Errorf("allowed, but reported: %s", g)
			}
		}
	}
}

func TestEveryPromiseHasItsTest(t *testing.T) {
	found, rows, err := checkPromises("../..")
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range found {
		t.Error(v)
	}
	if rows < 40 {
		t.Errorf("only %d promises were read from security.md", rows)
	}
}

func TestPlantedPromisesAreCaught(t *testing.T) {
	got, rows, err := checkPromises("testdata/promises")
	if err != nil {
		t.Fatal(err)
	}
	if rows != 6 {
		t.Errorf("read %d rows", rows)
	}
	expect(t, got, []string{
		"TestMissing is promised and not in internal/vault",
		"TestEach is promised and not in internal/connector/slack",
		"TestContract is promised and not in contracttest",
		"TestTypo: nothing is called valut",
		"cannot read the row: | A row with no test",
		"a test is named outside the tables: `TestLoose`",
	})
	if len(got) != 6 {
		t.Errorf("%d findings: %q", len(got), got)
	}
}

// A promise of a part not built yet is due as soon as the part is.
func TestAPromiseOfALaterPartIsDueWithIt(t *testing.T) {
	root := t.TempDir()
	for name, content := range map[string]string{
		"docs/architecture/security.md": "| Invariant | Test | Where |\n|---|---|---|\n| x | `TestExport` | `export` |\n",
		"internal/broker/b_test.go":     "package broker\n",
		"go.mod":                        "module m\n",
	} {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	due := func() []string {
		t.Helper()
		found, rows, err := checkPromises(root)
		if err != nil || rows != 1 {
			t.Fatal(rows, err)
		}
		return found
	}
	if got := due(); len(got) != 0 {
		t.Errorf("due before the part: %q", got)
	}
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module m\nrequire github.com/Vasant18/krypt v0.1.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	expect(t, due(), []string{"TestExport is promised and not in internal/broker"})
}

func TestWorkflows(t *testing.T) {
	files, err := filepath.Glob("../../.github/workflows/*")
	if err != nil || len(files) == 0 {
		t.Fatalf("no workflow: %v", err)
	}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range checkWorkflow(filepath.Base(f), string(data)) {
			t.Errorf("%s: %s", filepath.Base(f), v)
		}
	}
	bad := "on: pull_request_target\njobs:\n  a:\n    permissions:\n      contents: write\n    steps:\n" +
		"      - uses: actions/checkout@v7\n      - uses: a/b@3d3c42e5aac5ba805825da76410c181273ba90b1 # v1\n" +
		"      - run: echo ${{ secrets.X }}\n"
	got := checkWorkflow("ci.yml", bad)
	expect(t, got, []string{"no top-level", "an action is not pinned", "not allowed: on: pull_request_target",
		"not allowed: - run", "asks to write"})
	if len(got) != 5 {
		t.Errorf("%d findings: %q", len(got), got)
	}
}

func TestTheReleaseWorkflowMayAskOnlyForItsScopes(t *testing.T) {
	head := "name: x\n\non:\n  push:\n    tags: [\"v*\"]\n\npermissions:\n  contents: read\n\njobs:\n  a:\n    permissions:\n"
	good := head + "      id-token: write\n      attestations: write\n    steps: []\n"
	if got := checkWorkflow("release.yml", good); len(got) != 0 {
		t.Errorf("the scopes of the release workflow: %q", got)
	}
	for name, c := range map[string]struct{ file, text string }{
		"the same scopes in another workflow": {"ci.yml", good},
		"another scope in the release":        {"release.yml", head + "      issues: write\n    steps: []\n"},
		"write-all in the release":            {"release.yml", head + "      write-all\n    steps: []\n"},
		"a release on a pull request":         {"release.yml", strings.Replace(good, "push:\n    tags: [\"v*\"]", "pull_request:", 1)},
		"a release on any push":               {"release.yml", strings.Replace(good, "    tags: [\"v*\"]\n", "    branches: [main]\n", 1)},
		"a secret in the release":             {"release.yml", good + "      - run: echo ${{ secrets.X }}\n"},
		"an unpinned action in the release":   {"release.yml", good + "      - uses: a/b@v1\n"},
		"a release with no top-level read":    {"release.yml", strings.Replace(good, "permissions:\n  contents: read\n\n", "", 1)},
	} {
		if len(checkWorkflow(c.file, c.text)) == 0 {
			t.Errorf("accepted %s", name)
		}
	}
}

// The go tool reports resolved directories, so a checkout reached through a
// link, as /tmp is on macOS, must still match its files.
func TestRulesThroughASymlink(t *testing.T) {
	planted, err := filepath.Abs("testdata/planted")
	if err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(planted, link); err != nil {
		t.Fatal(err)
	}
	got, err := check(link)
	if err != nil {
		t.Fatal(err)
	}
	expect(t, got, []string{"internal/weird: not in the layer table", "internal/statefs/hidden.go: not built"})
	for _, g := range got {
		if strings.HasPrefix(g, "internal/vault/") {
			t.Errorf("a built file was not recognised: %s", g)
		}
	}
}

// The helper runs on the client's host. Whatever it imports, however far down,
// holds no provider credential, on either platform; the planted module shows
// that a way in is seen.
func TestTheHelperHoldsNoProviderCredential(t *testing.T) {
	module := "github.com/Vasant18/whimsey/"
	for _, goos := range targets {
		for _, pkg := range loginHelper {
			out, err := goTool("../..", goos, "list", "-deps", "./"+pkg)
			if err != nil {
				t.Fatal(err)
			}
			deps := strings.Fields(string(out))
			if !slices.Contains(deps, module+"internal/token") && pkg != "internal/agentkey" {
				t.Errorf("%s (%s): the list of dependencies looks empty: %q", pkg, goos, deps)
			}
			for _, dep := range deps {
				rel, ours := strings.CutPrefix(dep, module)
				for _, no := range notForHelper {
					if ours && (rel == no || strings.HasPrefix(rel, no+"/")) {
						t.Errorf("%s (%s) depends on %s", pkg, goos, rel)
					}
				}
				if !ours && brokerModule(dep) != "" {
					t.Errorf("%s (%s) depends on %s", pkg, goos, dep)
				}
			}
		}
	}
	out, err := goTool("../..", targets[0], "list", "-deps", "./"+brokerBinary)
	if err != nil {
		t.Fatal(err)
	}
	for _, dep := range strings.Fields(string(out)) {
		if rel, ours := strings.CutPrefix(dep, module); ours && slices.Contains(loginHelper, rel) {
			t.Errorf("%s depends on the helper package %s", brokerBinary, rel)
		}
	}
}
