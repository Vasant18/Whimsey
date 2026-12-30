//go:build unix

package chain

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A chain written before the guard record existed still verifies, with the key
// it names, and one more record on it does not disturb it.
func TestAChainOfTheFirstReleaseStillVerifies(t *testing.T) {
	data := t.TempDir()
	must(t, os.Chmod(data, 0o700))
	dir := filepath.Join(data, chainDirName)
	must(t, os.Mkdir(dir, 0o700))
	entries, err := os.ReadDir("testdata/v01/chain")
	must(t, err)
	for _, e := range entries {
		content, err := os.ReadFile(filepath.Join("testdata/v01/chain", e.Name()))
		must(t, err)
		must(t, os.WriteFile(filepath.Join(dir, e.Name()), content, 0o600))
	}
	text, err := os.ReadFile("testdata/v01/public.hex")
	must(t, err)
	pinned, err := hex.DecodeString(strings.TrimSpace(string(text)))
	must(t, err)

	report, err := Verify(data, Options{Pinned: pinned})
	if err != nil {
		t.Fatal(err)
	}
	if report.Records != 13 || report.Unsigned != 0 || report.Checkpoints < 2 {
		t.Fatalf("%+v", report)
	}
	kinds := map[Kind]bool{}
	_, err = Verify(data, Options{Pinned: pinned, Each: func(r Record) error { kinds[r.Kind] = true; return nil }})
	must(t, err)
	for _, k := range []Kind{KindCallIntent, KindCallResult, KindCallRefused, KindCallHeld, KindCallCancelled, KindCredAdd, KindLeakResponse} {
		if !kinds[k] {
			t.Errorf("the fixture holds no %s", k)
		}
	}
}

// A guard's record is a record of the chain: it is written, signed over and
// verified like the others, and one with a body that is not one object is not.
func TestTheGuardRecordIsPartOfTheChain(t *testing.T) {
	e := newEnv(t)
	body := map[string]any{
		"call_id": "call_1", "host": "api.example", "method": "GET", "path_template": "/issues/{}", "status": int64(200),
		"outcome": "admitted", "response_sha256": strings.Repeat("0", 64), "bytes_in": int64(12),
	}
	r, err := e.Append(KindCallGuard, body)
	must(t, err)
	if r.Kind != "call.guard" {
		t.Fatalf("kind %q", r.Kind)
	}
	must(t, e.Checkpoint())
	report := e.report()
	if report.Unsigned != 0 || report.Records != 2 {
		t.Fatalf("%+v", report)
	}
	line := r
	line.Kind = "call.guards"
	line.Hash = line.sum()
	if _, err := parseRecord(line.encode()); err == nil {
		t.Error("a kind that is not listed was read")
	}
}
