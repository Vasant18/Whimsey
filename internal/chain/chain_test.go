//go:build unix

package chain

import (
	"crypto/ed25519"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Vasant18/whimsey/internal/clock"
	"github.com/Vasant18/whimsey/internal/statefs"
	"github.com/Vasant18/whimsey/internal/vault"
)

// env is a data directory with its lock, an unsealed vault and a chain.
type env struct {
	t         testing.TB
	data, key string
	lock      *statefs.Lock
	clock     *clock.Manual
	vault     *vault.Vault
	public    ed25519.PublicKey
	*Chain
}

func newVault(t testing.TB) *env {
	t.Helper()
	base := t.TempDir()
	e := &env{t: t, data: filepath.Join(base, "data"), key: filepath.Join(base, "key"),
		clock: clock.NewManual(time.UnixMilli(1_700_000_000_000))}
	d, err := statefs.Create(e.data)
	must(t, err)
	e.lock, err = d.Lock()
	must(t, err)
	must(t, d.Close())
	t.Cleanup(func() { e.lock.Close() })
	e.public, err = vault.Init(e.data, e.lock, e.clock, vault.KeyOptions{Source: vault.SourceKeyFile, KeyFile: e.key}, nil)
	must(t, err)
	e.vault, err = vault.Open(e.data, e.lock, e.clock)
	must(t, err)
	t.Cleanup(func() { e.vault.Close() })
	e.unseal()
	return e
}

func (e *env) unseal() { e.t.Helper(); must(e.t, e.vault.UnsealKeyFile(e.key)) }

var initBody = map[string]any{"source": "keyfile"}

func newEnv(t testing.TB) *env {
	t.Helper()
	e := newVault(t)
	c, err := Create(e.data, e.lock, e.vault, e.clock, initBody)
	must(t, err)
	e.Chain = c
	t.Cleanup(func() { e.Chain.Close() })
	return e
}

// reopen is a restart of the chain.
func (e *env) reopen() error {
	c, err := Open(e.data, e.lock, e.vault, e.clock)
	if err == nil {
		e.Chain = c
	}
	return err
}

// crash leaves the files as they are: nothing is signed on the way out.
func (e *env) crash() {
	e.Chain.records.Close()
	e.Chain.checkpoints.Close()
	e.Chain.dir.Close()
}

func (e *env) add(n int) {
	e.t.Helper()
	for range n {
		seq, _ := e.Head()
		_, err := e.Append(KindCallIntent, map[string]any{"call_id": "c", "n": seq})
		must(e.t, err)
	}
}

func (e *env) report() Report {
	e.t.Helper()
	r, err := Verify(e.data, Options{Pinned: e.public})
	must(e.t, err)
	return r
}

func (e *env) file(name string) string { return filepath.Join(e.data, chainDirName, name) }

func (e *env) content(name string) string {
	e.t.Helper()
	data, err := os.ReadFile(e.file(name))
	must(e.t, err)
	return string(data)
}

func (e *env) put(name, content string) {
	e.t.Helper()
	must(e.t, os.WriteFile(e.file(name), []byte(content), 0o600))
}

func TestCreatedChainVerifies(t *testing.T) {
	e := newEnv(t)
	r := e.report()
	if r.Records != 1 || r.Checkpoints != 1 || r.Unsigned != 0 || !r.Keys[0].Equal(e.public) {
		t.Fatalf("%+v", r)
	}
	record, err := e.Append(KindCallIntent, map[string]any{"b": int64(2), "a": "<x>"})
	must(t, err)
	if record.Seq != 2 || record.Prev != r.Head || record.Body != `{"a":"\u003cx\u003e","b":2}` ||
		record.TimeMs != 1_700_000_000_000 || record.Kind != KindCallIntent {
		t.Errorf("%+v", record)
	}
	if seq, head := e.Head(); seq != 2 || head != record.Hash {
		t.Error("the head did not move")
	}
	if got := e.report(); got.Records != 2 || got.Unsigned != 1 {
		t.Errorf("%+v", got)
	}
}

func TestCreateRefuses(t *testing.T) {
	e := newVault(t)
	if _, err := Create(e.data, nil, e.vault, e.clock, initBody); err == nil {
		t.Error("made without the lock")
	}
	if _, err := Open(e.data, e.lock, e.vault, e.clock); !errors.Is(err, ErrNoChain) {
		t.Errorf("opened nothing: %v", err)
	}
	e.vault.Seal()
	if _, err := Create(e.data, e.lock, e.vault, e.clock, initBody); !errors.Is(err, vault.ErrSealed) {
		t.Errorf("while sealed: %v", err)
	}
	if _, err := os.Stat(e.file("")); err == nil {
		t.Error("a sealed vault left a directory")
	}
	e.unseal()
	c, err := Create(e.data, e.lock, e.vault, e.clock, initBody)
	must(t, err)
	must(t, c.Close())
	before := e.content(recordsName)
	if _, err := Create(e.data, e.lock, e.vault, e.clock, initBody); !errors.Is(err, ErrExists) {
		t.Errorf("made twice: %v", err)
	}
	if e.content(recordsName) != before {
		t.Error("the chain was written over")
	}
}

// A chain that is gone or emptied is never started again by opening it.
func TestOpenNeverStartsAChain(t *testing.T) {
	for name, change := range map[string]func(e *env){
		"the directory": func(e *env) { must(t, os.RemoveAll(e.file(""))) },
		"the records":   func(e *env) { must(t, os.Remove(e.file(recordsName))) },
		"emptied":       func(e *env) { e.put(recordsName, ""); e.put(checkpointsName, "") },
		"checkpoints":   func(e *env) { e.put(checkpointsName, "") },
		"only torn":     func(e *env) { e.put(recordsName, `{"seq"`) },
		"keys":          func(e *env) { must(t, os.Remove(e.file(keysName))) },
	} {
		e := newEnv(t)
		must(t, e.Close())
		change(e)
		if err := e.reopen(); !errors.Is(err, ErrDamaged) && !errors.Is(err, ErrNoChain) {
			t.Errorf("%s: %v", name, err)
		}
		if name == "only torn" && e.content(recordsName) != `{"seq"` {
			t.Errorf("%s: a damaged chain was cut", name)
		}
	}
}

func TestAppendRefuses(t *testing.T) {
	e := newEnv(t)
	for name, c := range map[string]struct {
		kind Kind
		body map[string]any
	}{
		"a key change":  {KindLogKey, map[string]any{}},
		"no kind":       {"", map[string]any{}},
		"unknown kind":  {"call.other", map[string]any{}},
		"no body":       {KindCallIntent, nil},
		"a plain int":   {KindCallIntent, map[string]any{"n": 1}},
		"a float":       {KindCallIntent, map[string]any{"n": 1.5}},
		"bad text":      {KindCallIntent, map[string]any{"n": "\xff"}},
		"a large body":  {KindCallIntent, map[string]any{"n": strings.Repeat("a", maxBody)}},
		"case variants": {KindCallIntent, map[string]any{"n": "", "N": ""}},
	} {
		if _, err := e.Append(c.kind, c.body); err == nil {
			t.Errorf("%s: written", name)
		}
	}
	if seq, _ := e.Head(); seq != 1 {
		t.Fatalf("%d records", seq)
	}
	// The largest body, in characters that each take six bytes on the line.
	_, err := e.Append(KindCallIntent, map[string]any{"n": strings.Repeat("<", (maxBody-10)/6)})
	must(t, err)
	_, err = e.Append(KindVaultSeal, map[string]any{})
	must(t, err)
	must(t, e.Close())
	must(t, e.reopen())
	if r := e.report(); r.Records != 4 {
		t.Errorf("%+v", r)
	}
}

func TestCheckpointsAreWrittenInTime(t *testing.T) {
	e := newEnv(t)
	count := func() (int64, int64) { r := e.report(); return r.Checkpoints, r.Unsigned }
	check := func(when string, checkpoints, unsigned int64) {
		t.Helper()
		if c, u := count(); c != checkpoints || u != unsigned {
			t.Errorf("%s: %d checkpoints and %d unsigned, want %d and %d", when, c, u, checkpoints, unsigned)
		}
	}
	e.add(maxTail - 1)
	check("99 records", 1, maxTail-1)
	e.add(1)
	check("100 records", 2, 0)

	e.add(1)
	e.clock.Advance(time.Minute - time.Millisecond)
	must(t, e.Tick())
	check("not yet a minute", 2, 1)
	e.clock.Advance(time.Millisecond)
	must(t, e.Tick())
	check("a minute", 3, 0)
	e.clock.Advance(time.Hour)
	must(t, e.Tick())
	check("nothing new", 3, 0)
	e.add(1) // the hour has passed
	check("appended late", 4, 0)

	e.add(1)
	e.clock.Advance(-time.Hour)
	must(t, e.Tick())
	check("the clock went back", 5, 0)

	e.add(2)
	must(t, e.Checkpoint())
	check("asked for", 6, 0)
	must(t, e.Checkpoint())
	check("asked again", 6, 0)
	e.add(1)
	must(t, e.Close())
	check("shutdown", 7, 0)
	must(t, e.Close())
	if _, err := e.Append(KindVaultSeal, map[string]any{}); err == nil {
		t.Error("written after Close")
	}
	if e.Checkpoint() == nil || e.Tick() == nil {
		t.Error("signed after Close")
	}
}

func TestRestartGoesOn(t *testing.T) {
	e := newEnv(t)
	e.add(3)
	e.crash()
	must(t, e.reopen())
	if e.Recovered() {
		t.Error("nothing was torn")
	}
	e.add(maxTail - 4)
	if r := e.report(); r.Unsigned != maxTail-1 || r.Checkpoints != 1 {
		t.Errorf("before the limit: %+v", r)
	}
	e.add(1)
	if r := e.report(); r.Unsigned != 0 {
		t.Errorf("the count was lost over the restart: %+v", r)
	}
}

func TestTornLineRecovers(t *testing.T) {
	for name, torn := range map[string][2]string{
		"a record":          {`{"seq":5,"prev":"`, ""},
		"a checkpoint":      {"", `{"schema":"whimsey.checkpoint/1","se`},
		"both":              {"{", "{"},
		"a record of zeros": {strings.Repeat("\x00", 4096), ""},
	} {
		e := newEnv(t)
		e.add(3)
		e.crash()
		records, checkpoints := e.content(recordsName), e.content(checkpointsName)
		e.put(recordsName, records+torn[0])
		e.put(checkpointsName, checkpoints+torn[1])
		must(t, e.reopen())
		if !e.Recovered() || e.content(recordsName) != records || e.content(checkpointsName) != checkpoints {
			t.Errorf("%s: not cut back", name)
		}
		e.add(1)
		must(t, e.Close())
		if r := e.report(); r.Records != 6 || r.Torn || r.Unsigned != 0 || r.Unproven != nil {
			t.Errorf("%s: %+v", name, r)
		}
	}
}

func TestOpenLeavesADamagedChainAsItIs(t *testing.T) {
	e := newEnv(t)
	e.add(3)
	must(t, e.Close())
	records := strings.Replace(e.content(recordsName), `\"n\":2`, `\"n\":9`, 1) + "{torn"
	e.put(recordsName, records)
	if err := e.reopen(); !errors.Is(err, ErrDamaged) {
		t.Fatalf("opened: %v", err)
	}
	if e.content(recordsName) != records {
		t.Error("the evidence was changed")
	}
}

// Whoever can write the directory can build a chain that hangs together. The
// broker must not carry it on and sign it.
func TestAnotherKeysChainIsNotCarriedOn(t *testing.T) {
	e, other := newEnv(t), newEnv(t)
	e.add(2)
	other.add(2)
	must(t, e.Close())
	must(t, other.Close())
	for _, name := range []string{recordsName, checkpointsName, keysName} {
		e.put(name, other.content(name))
	}
	records := e.content(recordsName)
	if err := e.reopen(); !errors.Is(err, ErrWrongKey) {
		t.Fatalf("opened: %v", err)
	}
	e.vault.Seal()
	must(t, e.reopen())
	e.unseal()
	if _, err := e.Append(KindVaultUnseal, map[string]any{}); !errors.Is(err, ErrWrongKey) {
		t.Errorf("appended: %v", err)
	}
	if err := e.Checkpoint(); !errors.Is(err, ErrWrongKey) {
		t.Errorf("signed: %v", err)
	}
	if e.content(recordsName) != records {
		t.Error("something was written")
	}
}

func TestSealedVaultStopsTheChainAtTheLimit(t *testing.T) {
	e := newEnv(t)
	e.add(2)
	must(t, e.Checkpoint())
	e.vault.Seal()
	if err := e.Checkpoint(); !errors.Is(err, vault.ErrSealed) {
		t.Errorf("signed while sealed: %v", err)
	}
	e.add(maxTail)
	e.clock.Advance(time.Hour)
	if err := e.Tick(); !errors.Is(err, vault.ErrSealed) {
		t.Errorf("tick while sealed: %v", err)
	}
	_, err := e.Append(KindCallRefused, map[string]any{})
	if !errors.Is(err, ErrUnsigned) || !errors.Is(err, vault.ErrSealed) {
		t.Fatalf("past the limit: %v", err)
	}
	if r := e.report(); r.Unsigned != maxTail {
		t.Errorf("%+v", r)
	}
	e.unseal()
	e.add(1)
	// The last ones are signed before the new one is written.
	if r := e.report(); r.Unsigned != 1 || r.Records != maxTail+4 || r.Unproven != nil {
		t.Errorf("after unsealing: %+v", r)
	}
}

// failing writes part of a line and fails, as a full disk does.
type failing struct {
	appender
	fail *bool
}

func (f failing) Append(data []byte) error {
	if !*f.fail {
		return f.appender.Append(data)
	}
	if err := f.appender.Append(data[:len(data)/2]); err != nil {
		return err
	}
	return errors.New("no space left")
}

func TestAWriteThatFailsStopsTheChain(t *testing.T) {
	for _, name := range []string{recordsName, checkpointsName} {
		fail := false
		real := openLog
		openLog = func(d *statefs.Dir, n string) (appender, error) {
			log, err := real(d, n)
			if err == nil && n == name {
				log = failing{log, &fail}
			}
			return log, err
		}
		t.Cleanup(func() { openLog = real })
		e := newEnv(t)
		e.add(2)
		fail = true
		if name == recordsName {
			if _, err := e.Append(KindCallIntent, map[string]any{}); !errors.Is(err, ErrBroken) {
				t.Errorf("%s: %v", name, err)
			}
		} else if err := e.Checkpoint(); !errors.Is(err, ErrBroken) {
			t.Errorf("%s: %v", name, err)
		}
		fail = false
		// Writing on would put a line after half of one.
		if _, err := e.Append(KindCallIntent, map[string]any{}); !errors.Is(err, ErrBroken) {
			t.Errorf("%s: written after a failure: %v", name, err)
		}
		if err := e.Checkpoint(); !errors.Is(err, ErrBroken) {
			t.Errorf("%s: signed after a failure: %v", name, err)
		}
		if err := e.Close(); !errors.Is(err, ErrBroken) {
			t.Errorf("%s: closed quietly: %v", name, err)
		}
		must(t, e.reopen())
		if !e.Recovered() {
			t.Errorf("%s: nothing was cut", name)
		}
		e.add(1)
		must(t, e.Close())
		if r := e.report(); r.Records != 5 || r.Unsigned != 0 {
			t.Errorf("%s: %+v", name, r)
		}
		openLog = real
	}
}

// unsynced skips the fsync, which is slow enough to hide what is measured.
type unsynced struct{ *os.File }

func (u unsynced) Append(data []byte) error { _, err := u.Write(data); return err }

func TestTenThousandRecordsVerify(t *testing.T) {
	e := newVault(t)
	real := openLog
	openLog = func(_ *statefs.Dir, name string) (appender, error) {
		f, err := os.OpenFile(e.file(name), os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
		if err != nil {
			return nil, err
		}
		return unsynced{f}, nil
	}
	t.Cleanup(func() { openLog = real })
	c, err := Create(e.data, e.lock, e.vault, e.clock, initBody)
	must(t, err)
	e.Chain = c
	e.add(9998)
	must(t, e.Close())
	r := e.report()
	if r.Records != 10_000 || r.Unsigned != 0 || r.Checkpoints != 101 {
		t.Errorf("%+v", r)
	}
	must(t, e.reopen())
	e.add(1)
	must(t, e.Close())
}

func TestManyWritersAndAReader(t *testing.T) {
	e := newEnv(t)
	var writers sync.WaitGroup
	for range 4 {
		writers.Go(func() {
			for range 60 {
				if _, err := e.Append(KindCallIntent, map[string]any{}); err != nil {
					t.Error(err)
				}
				if err := e.Tick(); err != nil {
					t.Error(err)
				}
			}
		})
	}
	done := make(chan struct{})
	go func() { writers.Wait(); close(done) }()
	for running := true; running; {
		select {
		case <-done:
			running = false
		default:
		}
		if _, err := Verify(e.data, Options{Pinned: e.public}); err != nil {
			t.Fatal(err)
		}
	}
	must(t, e.Close())
	if r := e.report(); r.Records != 242 || r.Unsigned != 0 {
		t.Errorf("%+v", r)
	}
}

func TestALogThatCannotBeOpenedIsAnError(t *testing.T) {
	for _, name := range []string{recordsName, checkpointsName} {
		e := newEnv(t)
		must(t, e.Close())
		must(t, os.Chmod(e.file(name), 0o400))
		if err := e.reopen(); !errors.Is(err, fs.ErrPermission) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A lease is lent and ended only with the vault open: its records are signed.
func TestALeaseRecordIsNeverUnsigned(t *testing.T) {
	e := newEnv(t)
	e.add(1)
	must(t, e.Checkpoint())
	for _, kind := range []Kind{KindLeaseIssued, KindLeaseExpired, KindLeaseRevoked} {
		_, err := e.Append(kind, map[string]any{})
		must(t, err)
		e.vault.Seal()
		if _, err := e.Append(kind, map[string]any{}); err == nil {
			t.Errorf("%s was written while sealed", kind)
		}
		e.unseal()
	}
}
