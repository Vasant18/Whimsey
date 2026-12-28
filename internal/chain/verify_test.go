//go:build unix

package chain

import (
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/strictjson"
)

// forge builds a chain by hand, as someone holding the keys would. The tests
// then change what an attacker without them could change.
type forge struct {
	t           testing.TB
	keys        []ed25519.PrivateKey
	records     []string
	checkpoints []string
	seq         int64
	head        string
	data        string
}

func newForge(t testing.TB, key byte) *forge {
	return &forge{t: t, keys: []ed25519.PrivateKey{testKey(key)}, head: zeroHash}
}

func (f *forge) key() ed25519.PrivateKey { return f.keys[len(f.keys)-1] }

func (f *forge) record(kind Kind, body string) Record {
	r := Record{Seq: f.seq + 1, Prev: f.head, TimeMs: 1000 + f.seq, Kind: kind, Body: body}
	r.Hash = r.sum()
	r.Sig = encodeKey(ed25519.Sign(f.key(), recordMessage(r.Hash)))
	f.seq, f.head = r.Seq, r.Hash
	f.records = append(f.records, string(r.encode()))
	return r
}

func body(t testing.TB, tree map[string]any) string {
	t.Helper()
	b, err := strictjson.Canonical(tree)
	must(t, err)
	return string(b)
}

// add writes n records of calls, each different.
func (f *forge) add(n int) {
	for range n {
		f.record(KindCallIntent, body(f.t, map[string]any{"call_id": strconv.FormatInt(f.seq+1, 10)}))
	}
}

func (f *forge) sign() {
	k, at := f.key(), 2000+f.seq
	c := newCheckpoint(f.seq, f.head, at, public(k), ed25519.Sign(k, checkpointMessage(f.seq, f.head, at)))
	f.checkpoints = append(f.checkpoints, string(c.encode()))
}

func (f *forge) rotate(next byte) {
	old, fresh := f.key(), testKey(next)
	m := keyChangeMessage(f.seq+1, f.head, 1000+f.seq, public(old), public(fresh))
	f.keys = append(f.keys, fresh)
	f.record(KindLogKey, string(encode(keyChange{
		NewKey: encodeKey(public(fresh)), NewKid: keyID(public(fresh)), NewSignature: encodeKey(ed25519.Sign(fresh, m)),
		OldKey: encodeKey(public(old)), OldKid: keyID(public(old)), OldSignature: encodeKey(ed25519.Sign(old, m)),
	})))
	f.sign()
}

// sample is five records, two checkpoints and one record after the last.
func sample(t testing.TB, key byte) *forge {
	f := newForge(t, key)
	f.record(KindVaultInit, `{"source":"keyfile"}`)
	f.sign()
	f.add(3)
	f.sign()
	f.add(1)
	return f
}

func joined(lines []string) string {
	if len(lines) == 0 {
		return ""
	}
	return strings.Join(lines, "\n") + "\n"
}

func (f *forge) path(name string) string { return filepath.Join(f.data, chainDirName, name) }

func (f *forge) put(name, content string) {
	f.t.Helper()
	must(f.t, os.WriteFile(f.path(name), []byte(content), 0o600))
}

func (f *forge) write() *forge {
	f.t.Helper()
	if f.data == "" {
		f.data = filepath.Join(f.t.TempDir(), "data")
		must(f.t, os.MkdirAll(filepath.Join(f.data, chainDirName), 0o700))
		must(f.t, os.Chmod(f.data, 0o700))
		must(f.t, os.Chmod(filepath.Join(f.data, chainDirName), 0o700))
	}
	var publics []ed25519.PublicKey
	for _, k := range f.keys {
		publics = append(publics, public(k))
	}
	f.put(keysName, string(encodeKeys(publics)))
	f.put(recordsName, joined(f.records))
	f.put(checkpointsName, joined(f.checkpoints))
	return f
}

func (f *forge) verify(opts Options) (Report, error) { return Verify(f.data, opts) }

func (f *forge) pinned() Options { return Options{Pinned: public(f.keys[0])} }

func TestWholeChainVerifies(t *testing.T) {
	f := sample(t, 1).write()
	for name, opts := range map[string]Options{"pinned": f.pinned(), "unpinned": {}} {
		var seen []int64
		opts.Each = func(r Record) error { seen = append(seen, r.Seq); return nil }
		report, err := f.verify(opts)
		must(t, err)
		if report.Records != 5 || report.Checkpoints != 2 || report.Unsigned != 1 || report.Head != f.head ||
			report.Torn || len(report.Keys) != 1 || string(report.LastCheckpoint) != f.checkpoints[1] ||
			!slices.Equal(seen, []int64{1, 2, 3, 4, 5}) {
			t.Errorf("%s: %+v, saw %v", name, report, seen)
		}
	}
	stop := errors.New("stop")
	if _, err := f.verify(Options{Each: func(Record) error { return stop }}); !errors.Is(err, stop) {
		t.Errorf("the callback's error was lost: %v", err)
	}
}

func TestChainTamperDetected(t *testing.T) {
	other := func() *forge {
		// The same key, a different history: a copy that went its own way.
		o := newForge(t, 1)
		o.record(KindVaultInit, `{"source":"keyfile"}`)
		o.sign()
		o.record(KindVaultSeal, `{}`)
		o.add(2)
		o.sign()
		o.add(1)
		return o
	}()
	// rehash recomputes the records from the one at index i, as anyone can.
	rehash := func(f *forge, i int) {
		prev := zeroHash
		for j, line := range f.records {
			r, err := decode[Record]([]byte(line))
			must(t, err)
			if j >= i {
				r.Seq, r.Prev = int64(j+1), prev
				r.Hash = r.sum()
				f.records[j] = string(r.encode())
			}
			prev = r.Hash
		}
	}
	edit := func(f *forge, i int) {
		f.records[i] = strings.Replace(f.records[i], `\"call_id\":\"`, `\"call_id\":\"9`, 1)
	}
	for name, change := range map[string]func(f *forge){
		"a record edited":            func(f *forge) { edit(f, 1) },
		"edited and hashed again":    func(f *forge) { edit(f, 1); rehash(f, 1) },
		"the signed record edited":   func(f *forge) { edit(f, 3); rehash(f, 3) },
		"a time changed":             func(f *forge) { f.records[1] = strings.Replace(f.records[1], `"time_ms":1001`, `"time_ms":1`, 1) },
		"the first record deleted":   func(f *forge) { f.records = f.records[1:] },
		"a record deleted":           func(f *forge) { f.records = slices.Delete(f.records, 2, 3) },
		"deleted and renumbered":     func(f *forge) { f.records = slices.Delete(f.records, 2, 3); rehash(f, 2) },
		"records reordered":          func(f *forge) { f.records[1], f.records[2] = f.records[2], f.records[1] },
		"reordered and hashed again": func(f *forge) { f.records[1], f.records[2] = f.records[2], f.records[1]; rehash(f, 1) },
		"a record repeated":          func(f *forge) { f.records = slices.Insert(f.records, 2, f.records[1]) },
		"a record put in":            func(f *forge) { f.records = slices.Insert(f.records, 2, f.records[1]); rehash(f, 2) },
		"cut before a checkpoint":    func(f *forge) { f.records = f.records[:3] },
		"cut and continued": func(f *forge) {
			f.records, f.seq = f.records[:3], 3
			r, err := decode[Record]([]byte(f.records[2]))
			must(t, err)
			f.head = r.Hash
			f.record(KindVaultSeal, `{}`)
		},
		"another chain spliced on":   func(f *forge) { f.records = append(f.records[:2], other.records[2:]...) },
		"another chain's records":    func(f *forge) { f.records = other.records },
		"another chain's checkpoint": func(f *forge) { f.checkpoints[1] = other.checkpoints[1] },
		"every record gone":          func(f *forge) { f.records = nil },
		"everything gone":            func(f *forge) { f.records, f.checkpoints = nil, nil },
		"every checkpoint gone":      func(f *forge) { f.checkpoints = nil },
		"a checkpoint repeated":      func(f *forge) { f.checkpoints = append(f.checkpoints, f.checkpoints[1]) },
		"an old checkpoint replayed": func(f *forge) { f.checkpoints = append(f.checkpoints, f.checkpoints[0]) },
		"checkpoints reordered":      func(f *forge) { slices.Reverse(f.checkpoints) },
		"a checkpoint edited": func(f *forge) {
			f.checkpoints[0] = strings.Replace(f.checkpoints[0], `"time_ms":2001`, `"time_ms":2`, 1)
		},
		"an empty line among records":     func(f *forge) { f.records = slices.Insert(f.records, 2, "") },
		"an empty line among checkpoints": func(f *forge) { f.checkpoints = slices.Insert(f.checkpoints, 1, "") },
		"an empty line at the end":        func(f *forge) { f.records = append(f.records, "") },
		"checkpoints changed to records":  func(f *forge) { f.checkpoints = f.records },
		"a record with a carriage return": func(f *forge) { f.records[4] += "\r" },
		"a line too long":                 func(f *forge) { f.records[4] = strings.Repeat("a", maxLine+2) },
	} {
		f := sample(t, 1)
		change(f)
		f.write()
		for how, opts := range map[string]Options{"pinned": f.pinned(), "unpinned": {}} {
			report, err := f.verify(opts)
			if !errors.Is(err, ErrDamaged) {
				t.Errorf("%s, %s: %v", name, how, err)
			}
			if report.Records != 0 || report.Head != "" {
				t.Errorf("%s: a report of a damaged chain: %+v", name, report)
			}
		}
	}
}

func TestChainFilesAreChecked(t *testing.T) {
	for name, change := range map[string]func(f *forge){
		"no records file":     func(f *forge) { must(t, os.Remove(f.path(recordsName))) },
		"no checkpoints file": func(f *forge) { must(t, os.Remove(f.path(checkpointsName))) },
		"no keys file":        func(f *forge) { must(t, os.Remove(f.path(keysName))) },
		"empty keys file":     func(f *forge) { f.put(keysName, "") },
		"a second segment":    func(f *forge) { f.put("000002.jsonl", "") },
		"a strange name":      func(f *forge) { f.put("x\r\x1b[2J", "") },
		"records shared":      func(f *forge) { must(t, os.Chmod(f.path(recordsName), 0o644)) },
		"records a link": func(f *forge) {
			moved := filepath.Join(t.TempDir(), "r")
			must(t, os.Rename(f.path(recordsName), moved))
			must(t, os.Symlink(moved, f.path(recordsName)))
		},
	} {
		f := sample(t, 1).write()
		change(f)
		_, err := f.verify(f.pinned())
		if err == nil {
			t.Errorf("%s: verified", name)
			continue
		}
		if strings.ContainsAny(err.Error(), "\r\x1b") {
			t.Errorf("%s: a raw control character in %q", name, err)
		}
	}
	f := sample(t, 1).write()
	must(t, os.Mkdir(f.path(contentName), 0o700))
	if _, err := f.verify(f.pinned()); err != nil {
		t.Errorf("sealed content: %v", err)
	}
	must(t, os.RemoveAll(filepath.Join(f.data, chainDirName)))
	if _, err := f.verify(f.pinned()); !errors.Is(err, ErrNoChain) {
		t.Errorf("no chain: %v", err)
	}
	if _, err := os.Stat(filepath.Join(f.data, chainDirName)); err == nil {
		t.Error("verifying made the directory")
	}
}

func TestVerifyNeedsPinnedKey(t *testing.T) {
	ours := sample(t, 1).write()
	theirs := sample(t, 2).write()
	// Someone who can write the directory can sign a whole chain of their own.
	if _, err := theirs.verify(Options{}); err != nil {
		t.Fatalf("unpinned: %v", err)
	}
	if _, err := theirs.verify(ours.pinned()); !errors.Is(err, ErrWrongKey) {
		t.Errorf("another key's chain: %v", err)
	}
	for name, key := range map[string]ed25519.PublicKey{"empty": {}, "short": public(testKey(1))[:31]} {
		if _, err := ours.verify(Options{Pinned: key}); !errors.Is(err, ErrWrongKey) {
			t.Errorf("an %s pinned key: %v", name, err)
		}
	}

	// Listing our key in keys.json does not make their chain ours.
	theirs.put(keysName, string(encodeKeys([]ed25519.PublicKey{public(testKey(2)), public(testKey(1))})))
	if _, err := theirs.verify(ours.pinned()); !errors.Is(err, ErrWrongKey) {
		t.Errorf("our key listed: %v", err)
	}
	theirs.put(keysName, string(encodeKeys([]ed25519.PublicKey{public(testKey(1))})))
	if _, err := theirs.verify(ours.pinned()); !errors.Is(err, ErrDamaged) {
		t.Errorf("our key listed first: %v", err)
	}
}

func TestKeyChanges(t *testing.T) {
	f := newForge(t, 1)
	f.record(KindVaultInit, `{}`)
	f.sign()
	f.add(2)
	f.rotate(2)
	f.add(2)
	f.sign()
	f.rotate(3)
	f.add(1)
	f.sign()
	f.write()
	for i, k := range f.keys {
		report, err := f.verify(Options{Pinned: public(k)})
		if err != nil || len(report.Keys) != 3 {
			t.Errorf("pinned to key %d: %v", i, err)
		}
	}
	if _, err := f.verify(Options{Pinned: public(testKey(9))}); !errors.Is(err, ErrWrongKey) {
		t.Errorf("a key outside the line: %v", err)
	}
	// keys.json behind by one change, as after an interrupted one, is fine.
	f.put(keysName, string(encodeKeys([]ed25519.PublicKey{public(f.keys[0]), public(f.keys[1])})))
	if _, err := f.verify(Options{}); err != nil {
		t.Errorf("keys.json behind: %v", err)
	}
	f.put(keysName, string(encodeKeys([]ed25519.PublicKey{public(f.keys[0]), public(testKey(9))})))
	if _, err := f.verify(Options{}); !errors.Is(err, ErrDamaged) {
		t.Errorf("keys.json lists another key: %v", err)
	}
}

func TestForgedKeyChangeIsRefused(t *testing.T) {
	start := func() *forge {
		f := newForge(t, 1)
		f.record(KindVaultInit, `{}`)
		f.sign()
		return f
	}
	// change writes a log.key record with any keys and signers.
	change := func(f *forge, old, next, oldSigner, newSigner ed25519.PrivateKey, seq int64, prev string) {
		m := keyChangeMessage(seq, prev, 1000+f.seq, public(old), public(next))
		f.keys = append(f.keys, next)
		f.record(KindLogKey, string(encode(keyChange{
			NewKey: encodeKey(public(next)), NewKid: keyID(public(next)), NewSignature: encodeKey(ed25519.Sign(newSigner, m)),
			OldKey: encodeKey(public(old)), OldKid: keyID(public(old)), OldSignature: encodeKey(ed25519.Sign(oldSigner, m)),
		})))
		f.sign()
	}
	k1, k2, evil := testKey(1), testKey(2), testKey(66)
	real := start()
	change(real, k1, k2, k1, k2, 2, real.head)
	if _, err := real.write().verify(Options{Pinned: public(k1)}); err != nil {
		t.Fatalf("a real change: %v", err)
	}
	for name, forged := range map[string]func(f *forge){
		"the old signature by another": func(f *forge) { change(f, k1, evil, evil, evil, 2, f.head) },
		"the new signature by another": func(f *forge) { change(f, k1, k2, k1, evil, 2, f.head) },
		"signed for another place":     func(f *forge) { change(f, k1, k2, k1, k2, 7, f.head) },
		"signed for another history":   func(f *forge) { change(f, k1, k2, k1, k2, 2, zeroHash) },
		"from a key not in use":        func(f *forge) { change(f, evil, k2, evil, k2, 2, f.head) },
		"to the same key":              func(f *forge) { change(f, k1, k1, k1, k1, 2, f.head) },
		"an empty body":                func(f *forge) { f.record(KindLogKey, `{}`); f.keys = []ed25519.PrivateKey{k1}; f.sign() },
		"a real change moved here": func(f *forge) {
			r, err := decode[Record]([]byte(real.records[1]))
			must(t, err)
			f.add(1)
			f.keys = append(f.keys, k2)
			f.record(KindLogKey, r.Body)
			f.sign()
		},
	} {
		f := start()
		forged(f)
		if _, err := f.write().verify(Options{}); !errors.Is(err, ErrDamaged) {
			t.Errorf("%s: %v", name, err)
		}
	}

	// Once changed, the old key signs nothing more.
	f := start()
	f.rotate(2)
	f.add(1)
	f.keys = append(f.keys, k1)
	f.sign()
	f.keys = f.keys[:2]
	if _, err := f.write().verify(f.pinned()); !errors.Is(err, ErrDamaged) {
		t.Errorf("the old key still signs: %v", err)
	}
}

func TestOnlyTheLastRecordsMayBeUnsigned(t *testing.T) {
	f := newForge(t, 1)
	f.record(KindVaultInit, `{}`)
	f.sign()
	f.add(maxTail)
	report, err := f.write().verify(f.pinned())
	if err != nil || report.Unsigned != maxTail {
		t.Fatalf("%d unsigned: %v", report.Unsigned, err)
	}
	// One more means checkpoints were taken away.
	f.add(1)
	if _, err := f.write().verify(f.pinned()); !errors.Is(err, ErrDamaged) {
		t.Errorf("%d unsigned: %v", maxTail+1, err)
	}
	f.sign()
	if _, err := f.write().verify(f.pinned()); !errors.Is(err, ErrDamaged) {
		t.Errorf("signed too late: %v", err)
	}
}

func TestTornLineIsLeftOut(t *testing.T) {
	f := sample(t, 1).write()
	whole := joined(f.records)
	f.put(recordsName, whole+f.records[4][:20])
	report, err := f.verify(f.pinned())
	if err != nil || !report.Torn || report.Records != 5 {
		t.Errorf("torn record: %+v %v", report, err)
	}
	// A whole record without its newline was never synced as one.
	f.put(recordsName, strings.TrimSuffix(whole, "\n"))
	report, err = f.verify(f.pinned())
	if err != nil || !report.Torn || report.Records != 4 {
		t.Errorf("no newline: %+v %v", report, err)
	}
	f.put(recordsName, whole)
	f.put(checkpointsName, joined(f.checkpoints)+`{"schema`)
	report, err = f.verify(f.pinned())
	if err != nil || !report.Torn || report.Checkpoints != 2 {
		t.Errorf("torn checkpoint: %+v %v", report, err)
	}
	// Taking the newline off a signed record does not hide the cut.
	f.put(checkpointsName, joined(f.checkpoints))
	f.put(recordsName, strings.TrimSuffix(joined(f.records[:4]), "\n"))
	if _, err := f.verify(f.pinned()); !errors.Is(err, ErrDamaged) {
		t.Errorf("a signed record torn off: %v", err)
	}
}

// A server appends while the files are read. Nothing it writes may look like
// damage.
func TestVerifyBesideAWriter(t *testing.T) {
	f := sample(t, 1).write()
	written := 0
	opts := f.pinned()
	opts.Each = func(r Record) error {
		// Behind the record just read, the writer goes far ahead.
		if written < 300 && r.Seq == f.seq {
			for range 3 {
				f.add(60)
				f.sign()
				written += 60
			}
			f.add(1)
			f.write()
		}
		return nil
	}
	report, err := f.verify(opts)
	must(t, err)
	if report.Records < 100 {
		t.Fatalf("the writer did not run: %+v", report)
	}
}

func TestSavedCheckpointShowsACutAndARollback(t *testing.T) {
	f := sample(t, 1).write()
	saved := []byte(f.checkpoints[1])
	with := f.pinned()
	with.Anchor = saved
	if _, err := f.verify(with); err != nil {
		t.Fatalf("the chain it was taken from: %v", err)
	}
	f.add(5)
	f.sign()
	f.write()
	if _, err := f.verify(with); err != nil {
		t.Fatalf("a longer chain: %v", err)
	}
	// Cut back to the first checkpoint, the chain is whole and signed.
	f.records, f.checkpoints = f.records[:1], f.checkpoints[:1]
	f.write()
	if _, err := f.verify(f.pinned()); err != nil {
		t.Fatalf("an earlier state: %v", err)
	}
	if _, err := f.verify(with); !errors.Is(err, ErrDamaged) {
		t.Errorf("an earlier state with a saved checkpoint: %v", err)
	}
	// The earlier state goes on in another way.
	f.seq = 1
	r, err := decode[Record]([]byte(f.records[0]))
	must(t, err)
	f.head = r.Hash
	f.record(KindVaultSeal, `{}`)
	f.add(8)
	f.sign()
	f.write()
	if _, err := f.verify(with); !errors.Is(err, ErrDamaged) {
		t.Errorf("another history: %v", err)
	}

	whole := sample(t, 1).write()
	for name, anchor := range map[string][]byte{
		"empty": {}, "not a checkpoint": []byte(`{}`),
		"signed by another": []byte(sample(t, 2).checkpoints[1]),
		"edited":            []byte(strings.Replace(string(saved), `"time_ms":2004`, `"time_ms":2`, 1)),
	} {
		opts := whole.pinned()
		opts.Anchor = anchor
		if _, err := whole.verify(opts); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// These are signed by the right key, so only the rules of the walk refuse them.
func TestSignedRecordsOutOfPlaceAreRefused(t *testing.T) {
	for name, change := range map[string]func(f *forge){
		"a number skipped":         func(f *forge) { f.seq++; f.record(KindVaultSeal, `{}`) },
		"a number repeated":        func(f *forge) { f.seq--; f.record(KindVaultSeal, `{}`) },
		"a link to another record": func(f *forge) { f.head = zeroHash; f.record(KindVaultSeal, `{}`) },
		"back to an earlier key": func(f *forge) {
			f.rotate(2)
			f.rotate(1)
		},
		"a wrong old key ID": func(f *forge) { f.badKids(keyID(public(testKey(9))), keyID(public(testKey(2)))) },
		"a wrong new key ID": func(f *forge) { f.badKids(keyID(public(testKey(1))), keyID(public(testKey(9)))) },
	} {
		f := sample(t, 1)
		change(f)
		f.write()
		f.put(keysName, string(encodeKeys([]ed25519.PublicKey{public(testKey(1))})))
		if _, err := f.verify(f.pinned()); !errors.Is(err, ErrDamaged) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// badKids changes to key 2, rightly signed, under the IDs given.
func (f *forge) badKids(oldKid, newKid string) {
	old, next := f.key(), testKey(2)
	m := keyChangeMessage(f.seq+1, f.head, 1000+f.seq, public(old), public(next))
	f.keys = append(f.keys, next)
	f.record(KindLogKey, string(encode(keyChange{
		NewKey: encodeKey(public(next)), NewKid: newKid, NewSignature: encodeKey(ed25519.Sign(next, m)),
		OldKey: encodeKey(public(old)), OldKid: oldKid, OldSignature: encodeKey(ed25519.Sign(old, m)),
	})))
	f.sign()
}

// The writer signs a record after the reader has reached the end of the records.
func TestACheckpointAheadOfTheReaderIsNotACut(t *testing.T) {
	f := sample(t, 1).write()
	opts := f.pinned()
	opts.Each = func(r Record) error {
		if r.Seq == 5 {
			f.add(1)
			f.sign()
			f.put(checkpointsName, joined(f.checkpoints))
		}
		return nil
	}
	report, err := f.verify(opts)
	if err != nil || report.Records != 5 {
		t.Errorf("%+v %v", report.Records, err)
	}
}

// Whatever lines are dropped, repeated, moved or taken from a fork, a chain that
// verifies holds nothing but a beginning of one of the two histories.
func FuzzLinesMoved(f *testing.F) {
	ours := sample(f, 1)
	// The same key and first record, then another way.
	fork := newForge(f, 1)
	fork.record(KindVaultInit, `{"source":"keyfile"}`)
	fork.sign()
	fork.record(KindVaultSeal, `{}`)
	fork.add(3)
	fork.sign()
	ours.write()
	f.Add([]byte{0, 0, 2})
	f.Add([]byte{1, 1, 0, 3, 2, 3, 2, 1, 4})
	f.Fuzz(func(t *testing.T, script []byte) {
		if len(script) > 60 {
			return
		}
		records, checkpoints := slices.Clone(ours.records), slices.Clone(ours.checkpoints)
		for ; len(script) >= 3; script = script[3:] {
			list, other := &records, fork.records
			if script[0]&1 == 1 {
				list, other = &checkpoints, fork.checkpoints
			}
			if len(*list) == 0 {
				continue
			}
			i, j := int(script[1])%len(*list), int(script[2])
			switch script[0] >> 1 % 4 {
			case 0:
				*list = slices.Delete(*list, i, i+1)
			case 1:
				*list = slices.Insert(*list, i, (*list)[j%len(*list)])
			case 2:
				(*list)[i], (*list)[j%len(*list)] = (*list)[j%len(*list)], (*list)[i]
			case 3:
				(*list)[i] = other[j%len(other)]
			}
		}
		for name, lines := range map[string][]string{recordsName: records, checkpointsName: checkpoints} {
			if err := os.WriteFile(ours.path(name), []byte(joined(lines)), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := ours.verify(ours.pinned()); err != nil {
			return
		}
		beginning := func(of []string) bool { return len(records) <= len(of) && slices.Equal(records, of[:len(records)]) }
		if !beginning(ours.records) && !beginning(fork.records) {
			t.Fatalf("verified:\n%s", joined(records))
		}
	})
}
