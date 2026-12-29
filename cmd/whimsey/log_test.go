//go:build unix

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/chain"
	"github.com/Vasant18/whimsey/internal/clock"
	"github.com/Vasant18/whimsey/internal/statefs"
	"github.com/Vasant18/whimsey/internal/vault"
)

// forged appends a record that nothing signs, as someone who can write the data
// directory would. It is record 3, after the two init wrote.
func forged(t *testing.T, e *env) { forgedAs(t, e, "call_forged") }

func forgedAs(t *testing.T, e *env, callID string) {
	t.Helper()
	data := filepath.Join(e.dir, "data")
	dir, err := statefs.Open(data)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	lock, err := dir.Lock()
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	v, err := vault.Open(data, lock, clock.System{})
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	c, err := chain.Open(data, lock, v, clock.System{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Append(chain.KindCallRefused, map[string]any{"call_id": callID, "code": "denied"}); err != nil {
		t.Fatal(err)
	}
	// Sealed, it cannot sign, and says so.
	_ = c.Close()
}

// A chain with records that may be someone else's does not pass.
func TestUnprovenRecordsFailVerify(t *testing.T) {
	e := setup(t)
	e.ok("", "init", "--key", "keyfile")
	e.ok("", "log", "verify")
	forged(t, e)
	code, out, errs := e.run("", "log", "verify")
	if code != 3 || !strings.Contains(out, "UNPROVEN: records 3 to 3") {
		t.Fatalf("exit %d: %s%s", code, out, errs)
	}
	// Accepting a span takes its range and the hash of its last record.
	_, hash, found := strings.Cut(out, "UNPROVEN: records 3 to 3 (3-3:")
	if !found {
		t.Fatal("the line does not give what to accept: ", out)
	}
	hash, _, _ = strings.Cut(hash, ")")
	if len(hash) != 64 {
		t.Fatal(hash)
	}
	other := strings.Repeat("0", 64)
	for _, wrong := range []string{"1-3:" + hash, "3-4:" + hash, "2-2:" + hash, "4-4:" + hash, "3-3:" + other} {
		e.exit(3, "", "log", "verify", "--accept-unproven", wrong)
	}
	for _, bad := range []string{"3", "3-3", "3-:" + hash, "a-b:" + hash, "4-3:" + hash, "0-3:" + hash, "3-3:", "3-3:abc",
		"3-3:" + strings.ToUpper(hash)} {
		e.exit(2, "", "log", "verify", "--accept-unproven", bad)
	}
	accepted := e.ok("", "log", "verify", "--accept-unproven", "3-3:"+hash)
	if !strings.Contains(accepted, "records 3 to 3 (3-3:"+hash+", accepted)") {
		t.Error(accepted)
	}

	// Another record of the same number is not the one that was accepted.
	path := filepath.Join(e.dir, "data", "chain", "000001.jsonl")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.SplitAfter(string(data), "\n")
	if err := os.WriteFile(path, []byte(lines[0]+lines[1]), 0o600); err != nil {
		t.Fatal(err)
	}
	forgedAs(t, e, "call_other")
	code, out, errs = e.run("", "log", "verify", "--accept-unproven", "3-3:"+hash)
	if code != 3 || !strings.Contains(out, "UNPROVEN: records 3 to 3 (3-3:") || strings.Contains(out, "accepted") {
		t.Fatalf("a replaced record passed: exit %d: %s%s", code, out, errs)
	}
}

// Whoever reads the records is told which of them may be someone else's.
func TestShowAndExportMarkUnprovenRecords(t *testing.T) {
	e := setup(t)
	e.ok("", "init", "--key", "keyfile")
	for _, args := range [][]string{{"log", "show"}, {"log", "export"}} {
		if _, out, errs := e.run("", args...); strings.Contains(strings.ToLower(out+errs), "unproven") {
			t.Fatalf("%v: %s%s", args, out, errs)
		}
	}
	forged(t, e)
	code, out, errs := e.run("", "log", "show")
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if code != 0 || len(lines) != 3 || !strings.HasPrefix(lines[2], "UNPROVEN ") || strings.Contains(lines[0]+lines[1], "UNPROVEN") {
		t.Fatalf("show: exit %d:\n%s", code, out)
	}
	if !strings.Contains(errs, "records 3 to 3 are unproven") {
		t.Error("show: no warning: ", errs)
	}
	code, out, errs = e.run("", "log", "export")
	lines = strings.Split(strings.TrimSpace(out), "\n")
	if code != 0 || len(lines) != 3 || !strings.Contains(lines[2], `"unproven":true`) || strings.Contains(lines[0]+lines[1], "unproven") {
		t.Fatalf("export: exit %d:\n%s", code, out)
	}
	if !strings.Contains(errs, "records 3 to 3 are unproven") {
		t.Error("export: no warning: ", errs)
	}
	// One call asked for by name is marked too.
	if _, out, _ := e.run("", "log", "show", "--call", "call_forged"); !strings.HasPrefix(out, "UNPROVEN ") {
		t.Error(out)
	}
}

// The hash is the last record's, so it covers the whole range.
func TestAnAcceptedRangeIsBoundToItsLastRecord(t *testing.T) {
	e := setup(t)
	e.ok("", "init", "--key", "keyfile")
	forgedAs(t, e, "call_first")
	forgedAs(t, e, "call_second")
	_, out, _ := e.run("", "log", "verify")
	_, after, found := strings.Cut(out, "records 3 to 4 (")
	if !found {
		t.Fatal(out)
	}
	accept, _, _ := strings.Cut(after, ")")
	e.ok("", "log", "verify", "--accept-unproven", accept)
	path := filepath.Join(e.dir, "data", "chain", "000001.jsonl")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.SplitAfter(string(data), "\n")
	if err := os.WriteFile(path, []byte(lines[0]+lines[1]+lines[2]), 0o600); err != nil {
		t.Fatal(err)
	}
	forgedAs(t, e, "call_replaced")
	e.exit(3, "", "log", "verify", "--accept-unproven", accept)
}
