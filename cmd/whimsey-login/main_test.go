//go:build unix

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/whimsey/internal/clock"
	"github.com/Vasant18/whimsey/internal/testkit/loginworld"
)

type rig struct {
	t       *testing.T
	shield  *loginworld.Shield
	whimsey *loginworld.Whimsey
	key     loginworld.Pair
	dir     string
	config  string
	secret  string
}

func newRig(t *testing.T) *rig {
	t.Helper()
	clk := clock.NewManual(time.Now())
	shield := loginworld.NewShield(t, clk)
	key := loginworld.NewKey(t)
	shield.AddAgent(loginworld.Agent, key.Public)
	r := &rig{t: t, shield: shield, whimsey: loginworld.NewWhimsey(t, shield), key: key, dir: t.TempDir()}
	r.whimsey.Reply = func(rw http.ResponseWriter, q *loginworld.Received) bool {
		if !strings.Contains(string(q.Body), `"tools/list"`) {
			return false
		}
		rw.Header().Set("Content-Type", "application/json")
		rw.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"a"},{"name":"b"}]}}`))
		return true
	}
	r.secret = filepath.Join(r.dir, "pairing")
	r.write(map[string]any{})
	return r
}

// write makes the configuration file, with changes on top of a good one.
func (r *rig) write(change map[string]any) {
	cfg := map[string]any{
		"schema": "whimsey.login/1", "agent": loginworld.Agent, "key_file": r.key.File, "state_dir": filepath.Join(r.dir, "state"),
		"agentshield": map[string]any{"url": r.shield.URL, "issuer_keys": []string{r.shield.Pin()}},
		"whimsey":     map[string]any{"url": r.whimsey.URL, "plane": loginworld.Plane},
		"scopes":      []string{"github:get_issue"}, "listen": "127.0.0.1:17952", "client_secret_file": r.secret,
	}
	for k, v := range change {
		cfg[k] = v
	}
	data, _ := json.Marshal(cfg)
	r.config = filepath.Join(r.dir, "whimsey-login.json")
	if err := os.WriteFile(r.config, data, 0o600); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rig) pair() *rig {
	if code, _, errs := r.run("", "pair", "--config", r.config); code != 0 {
		r.t.Fatalf("pair: %d %s", code, errs)
	}
	return r
}

func (r *rig) run(stdin string, args ...string) (int, string, string) {
	var out, errs bytes.Buffer
	// A command that is wrongly accepted would serve until this ends.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	code := run(ctx, args, strings.NewReader(stdin), &out, &errs)
	return code, out.String(), errs.String()
}

func TestVersionLine(t *testing.T) {
	var out, errs bytes.Buffer
	if code := run(context.Background(), []string{"--version"}, nil, &out, &errs); code != 0 || errs.Len() != 0 ||
		!strings.HasPrefix(out.String(), "whimsey-login v") || strings.Count(out.String(), "\n") != 1 {
		t.Errorf("%d %q %q", code, out.String(), errs.String())
	}
}

func TestWrongUseIsExitTwo(t *testing.T) {
	r := newRig(t).pair()
	for _, args := range [][]string{
		nil, {"serve"}, {"serve", "--config"}, {"serve", "--config", ""}, {"nothing", "--config", r.config},
		{"serve", "--config", r.config, "extra"}, {"--config", r.config, "serve"}, {"serve", "--config", "--version"},
		{"serve", "--config", filepath.Join(r.dir, "missing.json")},
	} {
		if code, out, _ := r.run("", args...); code != 2 || out != "" {
			t.Errorf("%q: %d %q", args, code, out)
		}
	}
	r.write(map[string]any{"surprise": 1})
	if code, _, errs := r.run("", "check", "--config", r.config); code != 2 || !strings.HasPrefix(errs, "whimsey-login: ") {
		t.Errorf("%d %q", code, errs)
	}
}

func TestPairPrintsTheSecretOnceAndNeverReplacesIt(t *testing.T) {
	r := newRig(t)
	code, out, errs := r.run("", "pair", "--config", r.config)
	if code != 0 || errs != "" || len(strings.TrimSpace(out)) != 43 {
		t.Fatalf("%d %q %q", code, out, errs)
	}
	data, err := os.ReadFile(r.secret)
	if err != nil || strings.TrimSpace(string(data)) != strings.TrimSpace(out) {
		t.Errorf("the file and the printed secret differ: %v", err)
	}
	info, _ := os.Stat(r.secret)
	if info.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", info.Mode())
	}
	code, out2, errs := r.run("", "pair", "--config", r.config)
	if code != 2 || out2 != "" || strings.Contains(errs, strings.TrimSpace(out)) {
		t.Errorf("a second pair: %d %q %q", code, out2, errs)
	}
	if again, _ := os.ReadFile(r.secret); !bytes.Equal(again, data) {
		t.Error("the secret file changed")
	}
	r.write(map[string]any{"client_secret_file": ""})
	if code, _, _ := r.run("", "pair", "--config", r.config); code != 2 {
		t.Errorf("no secret file named: %d", code)
	}
}

func TestCheckAndItsExitCodes(t *testing.T) {
	r := newRig(t).pair()
	code, out, errs := r.run("", "check", "--config", r.config)
	if code != 0 || errs != "" || !strings.Contains(out, "Whimsey lists 2 tools") || !strings.Contains(out, "scopes github:get_issue") {
		t.Fatalf("%d %q %q", code, out, errs)
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "token ") && len(line) <= len("token ") {
			t.Errorf("no token ID: %q", out)
		}
	}
	seed := string(r.key.Seed)
	if strings.Contains(out, seed) || strings.Contains(errs, seed) {
		t.Error("the key is in the output")
	}
	for _, q := range r.whimsey.Requests() {
		if q.Bearer != "" && strings.Contains(out+errs, q.Bearer) {
			t.Error("the token is in the output")
		}
	}

	r.shield.RemoveKey(loginworld.Agent, r.key.Public)
	if code, out, errs := r.run("", "check", "--config", r.config); code != 3 || out != "" || errs == "" {
		t.Errorf("a refused login: %d %q %q", code, out, errs)
	}

	dead := newRig(t).pair()
	dead.write(map[string]any{"agentshield": map[string]any{"url": "http://127.0.0.1:1", "issuer_keys": []string{dead.shield.Pin()}}})
	if code, out, _ := dead.run("", "check", "--config", dead.config); code != 4 || out != "" {
		t.Errorf("nothing to reach: %d %q", code, out)
	}

	loose := newRig(t).pair()
	if err := os.Chmod(loose.key.File, 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, errs := loose.run("", "check", "--config", loose.config); code != 2 || strings.Contains(errs, loose.key.File+"\x00") {
		t.Errorf("a key others can read: %d %q", code, errs)
	}
}

func TestStdioAnswersOnStandardOutputOnly(t *testing.T) {
	r := newRig(t)
	line := `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`
	code, out, errs := r.run(line+"\n", "stdio", "--config", r.config)
	if code != 0 || errs != "" || strings.Count(out, "\n") != 1 || !strings.Contains(out, `"tools"`) {
		t.Fatalf("%d %q %q", code, out, errs)
	}
	if strings.Contains(out, string(r.key.Seed)) {
		t.Error("the key is in the output")
	}
}

func TestAnErrorHoldsNoControlCharacter(t *testing.T) {
	r := newRig(t)
	hostile := filepath.Join(r.dir, "\x1b[31mred\x07\u202e"+"name.json")
	code, _, errs := r.run("", "check", "--config", hostile)
	if code != 2 || strings.ContainsAny(errs, "\x1b\x07\u202e") || strings.Count(errs, "\n") != 1 {
		t.Errorf("%d %q", code, errs)
	}
}
