//go:build unix

package login

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const goodConfig = `{
  "schema": "whimsey.login/1",
  "agent": "desktop-client",
  "key_file": "/home/user/.config/whimsey-login/agent.key",
  "state_dir": "/home/user/.local/state/whimsey-login",
  "agentshield": {"url": "https://shield.acme.example:8790", "issuer_keys": ["sha256:%s"]},
  "whimsey": {"url": "https://whimsey.acme.example:8443", "plane": "whimsey"},
  "scopes": ["github:get_issue", "github:list_issues"],
  "ttl_s": 300,
  "listen": "127.0.0.1:18109",
  "client_secret_file": "/home/user/.config/whimsey-login/pairing"
}`

func zeros() string { return strings.Repeat("0", 64) }

func config(t testing.TB, change func(string) string) string {
	t.Helper()
	text := strings.Replace(goodConfig, "%s", zeros(), 1)
	if change != nil {
		text = change(text)
	}
	return text
}

func swap(old, new string) func(string) string {
	return func(s string) string {
		if !strings.Contains(s, old) {
			panic("not in the config: " + old)
		}
		return strings.Replace(s, old, new, 1)
	}
}

func TestTheConfigurationOfThePageIsRead(t *testing.T) {
	data, err := os.ReadFile("../../docs/architecture/login-helper.md")
	if err != nil {
		t.Fatal(err)
	}
	block := regexp.MustCompile("(?s)```json\n(.*?)\n```").FindSubmatch(data)
	if block == nil {
		t.Fatal("the page has no example")
	}
	c, err := ParseConfig(block[1])
	if err != nil {
		t.Fatalf("the example of the page is refused: %v", err)
	}
	if c.Agent != "desktop-client" || c.Plane != "whimsey" || c.TTLSeconds != 300 || c.Listen != "127.0.0.1:18109" || len(c.Scopes) != 2 || c.AllScopes {
		t.Errorf("%+v", c)
	}
	c, err = ParseConfig([]byte(config(t, nil)))
	if err != nil || c.ShieldURL != "https://shield.acme.example:8790" || c.WhimseyURL != "https://whimsey.acme.example:8443" || len(c.IssuerKeys) != 1 {
		t.Errorf("%+v %v", c, err)
	}
}

func TestDefaultsAreTheOnesOfTheSchema(t *testing.T) {
	c, err := ParseConfig([]byte(`{"schema":"whimsey.login/1","agent":"a","key_file":"/k","state_dir":"/s",
		"agentshield":{"url":"https://s.example","issuer_keys":["sha256:` + zeros() + `"]},
		"whimsey":{"url":"https://w.example","plane":"whimsey"},"all_scopes":true}`))
	if err != nil {
		t.Fatal(err)
	}
	if c.TTLSeconds != 300 || c.Listen != "127.0.0.1:18109" || !c.AllScopes || c.Scopes != nil || c.ClientSecretFile != "" {
		t.Errorf("%+v", c)
	}
}

func TestAHelperStartsOnlyWithNarrowedScopes(t *testing.T) {
	scopesGone := func(s string) string {
		return strings.Replace(s, `"scopes": ["github:get_issue", "github:list_issues"],`, "", 1)
	}
	for name, change := range map[string]func(string) string{
		"no scopes and no all_scopes": scopesGone,
		"empty scopes":                swap(`["github:get_issue", "github:list_issues"]`, `[]`),
		"scopes and all_scopes":       swap(`"ttl_s"`, `"all_scopes": true, "ttl_s"`),
		"empty scopes and all_scopes": func(s string) string {
			return swap(`"ttl_s"`, `"all_scopes": true, "ttl_s"`)(swap(`["github:get_issue", "github:list_issues"]`, `[]`)(s))
		},
		"all_scopes false, no scopes": func(s string) string { return swap(`"ttl_s"`, `"all_scopes": false, "ttl_s"`)(scopesGone(s)) },
		"all_scopes as a word":        func(s string) string { return swap(`"ttl_s"`, `"all_scopes": "true", "ttl_s"`)(scopesGone(s)) },
		"a wildcard scope":            swap(`"github:get_issue"`, `"github:*"`),
		"an upper case scope":         swap(`"github:get_issue"`, `"GitHub:get_issue"`),
		"a scope with no tool":        swap(`"github:get_issue"`, `"github:"`),
		"a scope with two colons":     swap(`"github:get_issue"`, `"github:get:issue"`),
		"a scope twice":               swap(`"github:list_issues"`, `"github:get_issue"`),
		"thirty-three scopes":         swap(`["github:get_issue", "github:list_issues"]`, manyScopes(33)),
	} {
		if c, err := ParseConfig([]byte(config(t, change))); err == nil {
			t.Errorf("%s: read %+v", name, c)
		}
	}
	c, err := ParseConfig([]byte(config(t, func(s string) string { return swap(`"ttl_s"`, `"all_scopes": true, "ttl_s"`)(scopesGone(s)) })))
	if err != nil || !c.AllScopes || len(c.Scopes) != 0 {
		t.Errorf("all_scopes alone: %+v %v", c, err)
	}

	// The same from code: no helper is made, and nothing is written.
	for name, change := range map[string]func(*Config){
		"no scopes":             func(c *Config) { c.Scopes = nil },
		"scopes and all scopes": func(c *Config) { c.AllScopes = true },
	} {
		w := newWorld(t, change)
		if h, err := New(w.options()); err == nil {
			h.Close()
			t.Errorf("%s: a helper was made", name)
		}
		if _, err := os.Stat(w.cfg.StateDir); err == nil {
			t.Errorf("%s: a state directory was made", name)
		}
		w.nothingHappened(name)
	}
}

func TestTheHelperListensOnLoopbackOnly(t *testing.T) {
	for _, listen := range []string{
		"0.0.0.0:18109", "[::]:18109", "[::1]:18109", "127.0.0.2:18109", "localhost:18109", "127.0.0.1", ":18109", "127.0.0.1:",
		"127.0.0.1:65536", "127.0.0.1:-1", "127.0.0.1:0x50", "127.0.0.1: 80", "127.0.0.1:80 ", " 127.0.0.1:80", "127.1:80",
		"127.0.0.01:80", "127.0.0.1:80:80", "192.168.1.5:80", "10.0.0.1:18109", "127.0.0.1:18109\n", "[::ffff:127.0.0.1]:80", "127.0.0.1:123456",
	} {
		if c, err := ParseConfig([]byte(config(t, swap(`"127.0.0.1:18109"`, `"`+strings.ReplaceAll(listen, "\n", `\n`)+`"`)))); err == nil {
			t.Errorf("%q: read %+v", listen, c)
		}
	}
	for _, listen := range []string{"127.0.0.1:18109", "127.0.0.1:1", "127.0.0.1:65535", "127.0.0.1:0"} {
		if _, err := ParseConfig([]byte(config(t, swap(`"127.0.0.1:18109"`, `"`+listen+`"`)))); err != nil {
			t.Errorf("%q: %v", listen, err)
		}
	}

	// A configuration made in code is held to the same rule, where the port opens.
	w := newWorld(t, func(c *Config) { c.Listen = "0.0.0.0:0" })
	h, err := New(w.options())
	if err == nil {
		defer h.Close()
		if ln, err := h.Listen(); err == nil {
			ln.Close()
			t.Error("a listener was made on 0.0.0.0")
		}
	}

	good := newWorld(t)
	good.serve()
	if !strings.HasPrefix(good.addr, "127.0.0.1:") {
		t.Errorf("listening on %s", good.addr)
	}
}

func TestTheConfigurationIsStrict(t *testing.T) {
	marker := "zq-hostile-" + strings.Repeat("Qz7", 8)
	cases := map[string]func(string) string{
		"unknown key":              swap(`"ttl_s"`, `"`+marker+`": 1, "ttl_s"`),
		"unknown key inside":       swap(`"plane"`, `"`+marker+`": 1, "plane"`),
		"a key twice":              swap(`"ttl_s": 300`, `"ttl_s": 300, "ttl_s": 300`),
		"keys that differ in case": swap(`"ttl_s": 300`, `"ttl_s": 300, "TTL_S": 300`),
		"trailing data":            func(s string) string { return s + ` {}` },
		"a null":                   swap(`"ttl_s": 300`, `"ttl_s": null`),
		"a list":                   func(string) string { return `[]` },
		"another schema":           swap(`whimsey.login/1`, `whimsey.login/2`),
		"no schema":                swap(`"schema": "whimsey.login/1",`, ``),
		"no agent":                 swap(`"agent": "desktop-client",`, ``),
		"an agent with a space":    swap(`desktop-client`, `desktop client`),
		"an agent of 65":           swap(`desktop-client`, strings.Repeat("a", 65)),
		"no key file":              swap(`"key_file": "/home/user/.config/whimsey-login/agent.key",`, ``),
		"a relative key file":      swap(`/home/user/.config/whimsey-login/agent.key`, `agent.key`),
		"a relative state dir":     swap(`/home/user/.local/state/whimsey-login`, `state`),
		"no state dir":             swap(`"state_dir": "/home/user/.local/state/whimsey-login",`, ``),
		"a relative secret":        swap(`/home/user/.config/whimsey-login/pairing`, `pairing`),
		"an empty key file":        swap(`/home/user/.config/whimsey-login/agent.key`, ``),
		"a ttl of 59":              swap(`300`, `59`),
		"a ttl of 901":             swap(`300`, `901`),
		"a ttl of 0":               swap(`300`, `0`),
		"a ttl of text":            swap(`300`, `"300"`),
		"a ttl of a fraction":      swap(`300`, `300.5`),
		"no pins":                  swap(`["sha256:`+zeros()+`"]`, `[]`),
		"a short pin":              swap(zeros(), `abc`),
		"a pin in capitals":        swap(zeros(), strings.Repeat("A", 64)),
		"a pin of another kind":    swap(`sha256:`, `sha512:`),
		"nine pins":                swap(`["sha256:`+zeros()+`"]`, `[`+strings.TrimSuffix(strings.Repeat(`"sha256:`+zeros()+`",`, 9), ",")+`]`),
		"plain http to a host":     swap(`https://shield.acme.example:8790`, `http://shield.acme.example`),
		"a path on a url":          swap(`https://shield.acme.example:8790`, `https://shield.acme.example:8790/v1`),
		"a user on a url":          swap(`https://shield.acme.example:8790`, `https://user@shield.acme.example:8790`),
		"a whimsey on ftp":         swap(`https://whimsey.acme.example:8443`, `ftp://whimsey.acme.example`),
		"a bad plane":              swap(`"plane": "whimsey"`, `"plane": "a b"`),
		"no plane":                 swap(`, "plane": "whimsey"`, ``),
	}
	for name, change := range cases {
		c, err := ParseConfig([]byte(config(t, change)))
		if err == nil {
			t.Errorf("%s: read %+v", name, c)
			continue
		}
		if strings.Contains(err.Error(), marker[:12]) {
			t.Errorf("%s: the error quotes the file: %v", name, err)
		}
	}
	if _, err := ParseConfig([]byte(config(t, func(s string) string { return s + strings.Repeat(" ", 70<<10) }))); err == nil {
		t.Error("a file over 64 KiB")
	}
	if _, err := ParseConfig(nil); err == nil {
		t.Error("an empty file")
	}
}

func TestAConfigurationFileIsReadAsAnyHostileFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "whimsey-login.json")
	if err := os.WriteFile(path, []byte(config(t, nil)), 0o644); err != nil {
		t.Fatal(err)
	}
	// It holds no secret, so another user may read it.
	if _, err := LoadConfig(path); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(filepath.Join(dir, "absent.json")); err == nil {
		t.Error("an absent file")
	}
	if _, err := LoadConfig(dir); err == nil {
		t.Error("a directory")
	}
	pipe := filepath.Join(dir, "pipe")
	if out, err := exec.Command("mkfifo", pipe).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	if _, err := LoadConfig(pipe); err == nil {
		t.Error("a pipe was read")
	}
	big := filepath.Join(dir, "big.json")
	if err := os.WriteFile(big, []byte(config(t, func(s string) string { return s + strings.Repeat(" ", 70<<10) })), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(big); err == nil {
		t.Error("a file over 64 KiB")
	}
}

func manyScopes(n int) string {
	var list []string
	for i := range n {
		list = append(list, `"a:t`+strings.Repeat("x", i%7)+string(rune('a'+i%26))+string(rune('a'+i/26))+`"`)
	}
	return "[" + strings.Join(list, ",") + "]"
}
