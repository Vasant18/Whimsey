//go:build unix

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// An unset shell variable must not turn a check off.
func TestLogVerifyTakesNoEmptyFile(t *testing.T) {
	e := setup(t)
	e.ok("", "init", "--key", "keyfile")
	for _, args := range [][]string{{"--key", ""}, {"--key="}, {"--decisions", ""}, {"--checkpoint", ""}} {
		e.exit(2, "", append([]string{"log", "verify"}, args...)...)
	}
}

func TestLogVerifyHoldsTheChainToASavedCheckpoint(t *testing.T) {
	e := setup(t)
	e.ok("", "init", "--key", "keyfile")
	path := func(name string) string { return filepath.Join(e.dir, "data", "chain", name) }
	read := func(name string) []byte {
		data, err := os.ReadFile(path(name))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	records, checkpoints := read("000001.jsonl"), read("checkpoints.jsonl")
	forged(t, e) // grows the chain past what was kept
	_, unproven, _ := e.run("", "log", "verify")
	_, hash, _ := strings.Cut(unproven, "(3-3:")
	hash, _, _ = strings.Cut(hash, ")")
	stop, _ := e.serve()
	stop()
	out := e.ok("", "log", "verify", "--accept-unproven", "3-3:"+hash)
	_, line, found := strings.Cut(out, "last checkpoint (keep it outside this host): ")
	if !found {
		t.Fatal(out)
	}
	line, _, _ = strings.Cut(line, "\n")
	saved := e.write("saved", line+"\n")
	e.ok("", "log", "verify", "--accept-unproven", "3-3:"+hash, "--checkpoint", saved)

	for name, data := range map[string][]byte{"000001.jsonl": records, "checkpoints.jsonl": checkpoints} {
		if err := os.WriteFile(path(name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	e.ok("", "log", "verify")
	e.exit(3, "", "log", "verify", "--checkpoint", saved)
	for _, bad := range []string{"", "\n", "{}"} {
		if code, _, _ := e.run("", "log", "verify", "--checkpoint", e.write("bad", bad)); code == 0 {
			t.Errorf("%q passed as a checkpoint", bad)
		}
	}
}
