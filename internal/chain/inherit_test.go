//go:build unix

package chain

import (
	"crypto/ed25519"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/vault"
)

// forgeTail writes records after the last one, hashed and linked as anyone who
// can write the file can.
func (e *env) forgeTail(n int, kind Kind, body, sig string) {
	e.t.Helper()
	lines := e.content(recordsName)
	all := strings.Split(strings.TrimSuffix(lines, "\n"), "\n")
	last, err := decode[Record]([]byte(all[len(all)-1]))
	must(e.t, err)
	seq, head := last.Seq, last.Hash
	for range n {
		r := Record{Seq: seq + 1, Prev: head, TimeMs: 1, Kind: kind, Body: body, Sig: sig}
		r.Hash = r.sum()
		seq, head = r.Seq, r.Hash
		lines += string(r.encode()) + "\n"
	}
	e.put(recordsName, lines)
}

func (e *env) forge(n int) { e.forgeTail(n, KindCallResult, `{"call_id":"forged"}`, "") }

func (e *env) unproven(want ...Span) {
	e.t.Helper()
	if got := e.report().Unproven; !slices.Equal(got, want) {
		e.t.Errorf("unproven %v, want %v", got, want)
	}
}

func TestForgedTailIsNotSignedAway(t *testing.T) {
	e := newEnv(t)
	e.add(2)
	must(t, e.Close()) // records 1 to 4, the last one the close
	e.forge(3)
	forged := Span{5, 7, true}
	e.unproven(forged) // before any restart

	must(t, e.reopen())
	if got, ok := e.Inherited(); !ok || got != forged {
		t.Errorf("inherited %v %v", got, ok)
	}
	must(t, e.Checkpoint())
	if _, ok := e.Inherited(); ok {
		t.Error("still to be named")
	}
	r := e.report()
	if r.Unsigned != 0 || r.Records != 8 {
		t.Errorf("%+v", r)
	}
	e.unproven(forged)
	// Nothing done later takes the doubt away.
	e.add(2)
	e.rotate()
	must(t, e.Close())
	must(t, e.reopen())
	e.add(maxTail + 1)
	must(t, e.Close())
	if r, err := Verify(e.data, Options{Pinned: e.public}); err != nil || !slices.Equal(r.Unproven, []Span{forged}) {
		t.Errorf("later: %v %v", r.Unproven, err)
	}
}

func TestForgedAfterACrashIsFlagged(t *testing.T) {
	e := newEnv(t)
	e.add(2) // signed one by one, not yet by a checkpoint
	e.crash()
	e.forge(2)
	must(t, e.reopen())
	if got, ok := e.Inherited(); !ok || got != (Span{4, 5, false}) {
		t.Errorf("inherited %v %v", got, ok)
	}
	e.add(1) // written and signed before the doubt is recorded
	e.clock.Advance(signEvery)
	must(t, e.Tick())
	e.unproven(Span{4, 5, false})
}

// What the broker itself wrote before a crash carries its signature.
func TestOwnRecordsAreProvenAfterACrash(t *testing.T) {
	e := newEnv(t)
	e.add(3)
	e.crash()
	must(t, e.reopen())
	if got, ok := e.Inherited(); ok {
		t.Errorf("inherited %v", got)
	}
	must(t, e.Checkpoint())
	e.unproven()
}

// While sealed nothing is signed. The server that wrote such records vouches
// for them with its next checkpoint; one that finds them on disk cannot.
func TestRecordsWrittenWhileSealed(t *testing.T) {
	e := newEnv(t)
	must(t, e.Close())
	must(t, e.reopen())
	e.vault.Seal()
	r, err := e.Append(KindCallRefused, map[string]any{})
	must(t, err)
	if r.Sig != "" {
		t.Fatal("signed while sealed")
	}
	e.unproven(Span{3, 3, true})
	e.unseal()
	must(t, e.Checkpoint())
	e.unproven()

	e.vault.Seal()
	e.add(2) // 4 and 5
	e.crash()
	e.forge(1) // 6
	must(t, e.reopen())
	e.unseal()
	must(t, e.Checkpoint())
	e.unproven(Span{4, 6, false})
}

func TestSealedStartNamesTheTailAfterUnsealing(t *testing.T) {
	e := newEnv(t)
	must(t, e.Close())
	e.forge(2) // 3 and 4
	e.vault.Seal()
	must(t, e.reopen())
	e.add(2) // this server's own, 5 and 6
	if err := e.Checkpoint(); !errors.Is(err, vault.ErrSealed) {
		t.Fatalf("signed while sealed: %v", err)
	}
	e.unproven(Span{3, 6, true})
	e.unseal()
	must(t, e.Checkpoint())
	e.unproven(Span{3, 4, true})
}

func TestTheDoubtOutlivesACrashBeforeItsCheckpoint(t *testing.T) {
	e := newEnv(t)
	must(t, e.Close())
	e.forge(2)
	must(t, e.reopen())
	fail := true
	e.Chain.checkpoints = failing{e.Chain.checkpoints, &fail}
	if err := e.Checkpoint(); !errors.Is(err, ErrBroken) {
		t.Fatalf("%v", err)
	}
	e.crash()
	must(t, e.reopen())
	if _, ok := e.Inherited(); ok {
		t.Error("named twice")
	}
	must(t, e.Checkpoint())
	e.unproven(Span{3, 4, true})
	if n := strings.Count(e.content(recordsName), `"kind":"log.recovery"`); n != 1 {
		t.Errorf("%d recovery records", n)
	}
}

func TestAFullTailCanStillBeNamed(t *testing.T) {
	e := newEnv(t)
	must(t, e.Close())
	e.forge(maxTail)
	must(t, e.reopen())
	e.add(1) // signs the hundred first
	must(t, e.Close())
	e.unproven(Span{3, maxTail + 2, true})
	e = newEnv(t)
	must(t, e.Close())
	e.forge(maxTail + 1)
	if err := e.reopen(); !errors.Is(err, ErrDamaged) {
		t.Errorf("over the limit: %v", err)
	}
}

func TestForgedRecordsThatAreRefused(t *testing.T) {
	for name, c := range map[string]struct {
		kind      Kind
		body, sig string
	}{
		"a revoked credential":     {KindCredRevoke, `{"id":"` + entryID("a") + `","name":"github","version":1}`, ""},
		"a close":                  {KindLogClose, `{}`, ""},
		"a recovery":               {KindLogRecovery, `{"from":1,"to":1}`, ""},
		"a signature not ours":     {KindCallResult, `{}`, encodeKey(make([]byte, 64))},
		"a signature of another's": {KindCallResult, `{}`, encodeKey(ed25519.Sign(testKey(9), []byte("m")))},
	} {
		e := newEnv(t)
		must(t, e.Close())
		e.forgeTail(1, c.kind, c.body, c.sig)
		if _, err := Verify(e.data, Options{Pinned: e.public}); !errors.Is(err, ErrDamaged) {
			t.Errorf("%s: verified: %v", name, err)
		}
		if err := e.reopen(); !errors.Is(err, ErrDamaged) {
			t.Errorf("%s: opened: %v", name, err)
		}
	}
}

func TestOnlyTheChainWritesItsOwnKinds(t *testing.T) {
	e := newEnv(t)
	for _, kind := range []Kind{KindLogKey, KindLogClose, KindLogRecovery} {
		if _, err := e.Append(kind, map[string]any{}); err == nil {
			t.Errorf("%s appended", kind)
		}
	}
	e.vault.Seal()
	if _, err := e.Append(KindCredRevoke, map[string]any{"name": "github", "id": entryID("a"), "version": int64(1)}); !errors.Is(err, vault.ErrSealed) {
		t.Errorf("an unsigned credential record: %v", err)
	}
	if seq, _ := e.Head(); seq != 1 {
		t.Errorf("%d records", seq)
	}
}

// A recovery or close record signed with the key, as only the broker could, is
// still held to its form.
func TestSignedRecordsOfTheChainAreChecked(t *testing.T) {
	for name, c := range map[string]struct {
		kind Kind
		body string
	}{
		"names a signed checkpoint": {KindLogRecovery, `{"from":1,"to":2}`},
		"names itself":              {KindLogRecovery, `{"from":2,"to":3}`},
		"backwards":                 {KindLogRecovery, `{"from":2,"to":1}`},
		"names nothing":             {KindLogRecovery, `{}`},
		"an extra key":              {KindLogRecovery, `{"from":2,"to":2,"x":1}`},
		"a full close":              {KindLogClose, `{"x":1}`},
	} {
		f := newForge(t, 1)
		f.record(KindVaultInit, `{}`)
		f.sign()
		f.add(1)
		f.record(c.kind, c.body)
		f.sign()
		if _, err := f.write().verify(f.pinned()); !errors.Is(err, ErrDamaged) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The close is the last record a server writes, also when it has a doubt to
// record on the way out.
func TestCloseRecordComesLast(t *testing.T) {
	e := newEnv(t)
	must(t, e.Close())
	e.forge(1) // 3
	must(t, e.reopen())
	must(t, e.Close()) // 4 names it, 5 closes
	e.forge(1)         // 6
	e.unproven(Span{3, 3, true}, Span{6, 6, true})
}
