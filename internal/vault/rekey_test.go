//go:build unix

package vault

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"hash"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

var errStopped = errors.New("the process stopped here")

// stopAt makes the nth disk step, and every one after it, fail: nothing more
// happens to the disk, as when the process dies. It reports what it stopped at.
func stopAt(n int) (stopped *string, done func()) {
	stopped = new(string)
	count := 0
	step = func(op string) error {
		if count++; count < n {
			return nil
		}
		if *stopped == "" {
			*stopped = op
		}
		return errStopped
	}
	return stopped, func() { step = func(string) error { return nil } }
}

// rekeyTo changes the vault's key source and returns how to unseal it after.
func (e *env) rekeyTo(to Source) (KeyOptions, *[]string, func() error) {
	e.t.Helper()
	var opts KeyOptions
	switch to {
	case SourceKeyFile:
		opts = KeyOptions{Source: to, KeyFile: e.key + "-next"}
	case SourcePassphrase:
		fastPassphrase(e.t)
		opts = KeyOptions{Source: to, Passphrase: Hide([]byte("next " + testPassphrase))}
	case SourceShamir:
		opts = KeyOptions{Source: to, Threshold: 2, Shares: 4}
	}
	shares := new([]string)
	return opts, shares, func() error {
		return e.Rekey(opts, func(s Shares) error {
			*shares = s.Reveal()
			return nil
		})
	}
}

// filled is a vault with a credential in each state a change can leave.
func filled(t *testing.T, source Source) (*env, map[string]string) {
	t.Helper()
	e := newEnv(t, source)
	values := map[string]string{"plain": filler("plain-", 4), "rotated": filler("after-", 4)}
	e.add("plain", values["plain"])
	e.add("rotated", filler("before-", 4))
	_, err := e.Rotate("rotated", apiDoc(values["rotated"]))
	must(t, err)
	return e, values
}

func (e *env) holds(values map[string]string) {
	e.t.Helper()
	for name, want := range values {
		if got, err := e.value(name); got != want || err != nil {
			e.t.Fatalf("%s: wrong or lost: %v", name, err)
		}
	}
	if got := e.versions("rotated"); !slices.Equal(got, []string{"1 previous", "2 unconfirmed"}) {
		e.t.Fatalf("versions %v", got)
	}
}

// clean fails if anything is left of a generation or a write that did not finish.
func (e *env) clean() {
	e.t.Helper()
	current := filepath.Base(e.generation())
	for name := range e.files() {
		dir := filepath.Dir(name)
		if name != "lock" && name != filepath.Join("vault", headerName) && dir != filepath.Join("vault", current) ||
			strings.HasPrefix(filepath.Base(name), ".") {
			e.t.Errorf("left behind: %s", name)
		}
	}
	entries, err := os.ReadDir(filepath.Join(e.data, "vault"))
	must(e.t, err)
	if len(entries) != 2 {
		e.t.Errorf("%d things in the vault directory", len(entries))
	}
}

// quickStretch stands in for PBKDF2 where a test unseals hundreds of times and
// is not about the derivation.
func quickStretch(t *testing.T) {
	real := stretch
	stretch = func(_ func() hash.Hash, pass string, salt []byte, _, _ int) ([]byte, error) {
		sum := sha256.Sum256(append([]byte(pass), salt...))
		return sum[:], nil
	}
	t.Cleanup(func() { stretch = real })
}

func TestRekeyMovesEverySourceToEveryOther(t *testing.T) {
	quickStretch(t)
	for _, from := range sources {
		for _, to := range sources {
			e, values := filled(t, from)
			signed, err := e.Sign(1, []byte("m"))
			must(t, err)
			oldHeader := readRaw(t, filepath.Join(e.data, "vault", headerName))
			oldEntry := readRaw(t, e.file("plain"))
			old, oldShares := e.opts, e.shares

			opts, shares, rekey := e.rekeyTo(to)
			must(t, rekey())
			e.holds(values) // still unsealed, under the new key
			e.clean()
			if bytes.Contains(readRaw(t, e.file("plain")), oldEntry) || string(oldHeader) == string(readRaw(t, filepath.Join(e.data, "vault", headerName))) {
				t.Errorf("%s to %s: nothing changed", from, to)
			}

			e.open()
			e.opts, e.shares = old, oldShares
			if err := e.unseal(); err == nil {
				t.Fatalf("%s to %s: the old key still opens", from, to)
			}
			e.open()
			e.opts, e.shares = opts, *shares
			must(t, e.unseal())
			e.holds(values)
			again, err := e.Sign(1, []byte("m"))
			must(t, err)
			if !bytes.Equal(signed, again) {
				t.Errorf("%s to %s: the signing key changed", from, to)
			}
		}
	}
}

func TestInterruptedRekeyRecovers(t *testing.T) {
	quickStretch(t)
	for _, pair := range [][2]Source{{SourceKeyFile, SourceKeyFile}, {SourceKeyFile, SourceShamir}, {SourceShamir, SourcePassphrase}} {
		from, to := pair[0], pair[1]
		seen := map[string]bool{}
		e, values := filled(t, from)
		reset := e.snapshot()
		for n := 1; ; n++ {
			reset()
			old, oldShares := e.opts, e.shares
			opts, shares, rekey := e.rekeyTo(to)
			stopped, done := stopAt(n)
			err := rekey()
			done()
			if *stopped == "" {
				must(t, err)
				break
			}
			seen[*stopped] = true
			if errors.Is(err, ErrRekeyUnsure) && !e.Sealed() {
				t.Fatalf("%s to %s stopped at %q: unsealed on a key that may not be the one", from, to, *stopped)
			}
			// A write that stopped halfway leaves its temporary file.
			dirs, _ := filepath.Glob(filepath.Join(e.data, "vault", "entries.*"))
			for _, dir := range append(dirs, filepath.Join(e.data, "vault")) {
				writeRaw(t, filepath.Join(dir, ".tmp-0123"), []byte("half"))
			}

			// The process is gone. A new one opens the disk.
			e.open()
			e.opts, e.shares = old, oldShares
			oldWorks := e.unseal() == nil
			if !oldWorks {
				e.open()
				e.opts, e.shares = opts, *shares
				if err := e.unseal(); err != nil {
					t.Fatalf("%s to %s stopped at %q: neither key opens: %v", from, to, *stopped, err)
				}
			}
			if err == nil && oldWorks {
				t.Fatalf("%s to %s stopped at %q: reported done, and the old key still opens", from, to, *stopped)
			}
			committed := *stopped != "write "+headerName && (err == nil || errors.Is(err, ErrRekeyUnsure) || errors.Is(err, ErrOldFilesRemain))
			if committed == oldWorks {
				t.Fatalf("%s to %s stopped at %q: old key works %v, error %v", from, to, *stopped, oldWorks, err)
			}
			e.holds(values)
			e.clean()
			// And it can be done again.
			if oldWorks {
				_, _, again := e.rekeyTo(to)
				must(t, again())
				e.holds(values)
				e.clean()
			}
		}
		for _, want := range []string{"open entries.2", "write vault.json", "wrote vault.json", "remove entries.1"} {
			if !seen[want] {
				t.Errorf("%s to %s: never stopped at %q: %v", from, to, want, seen)
			}
		}
	}
}

// The tidying after a stopped rekey can itself be stopped.
func TestInterruptedRecoveryRecovers(t *testing.T) {
	for _, first := range []string{"write vault.json", "wrote vault.json"} {
		e, values := filled(t, SourceKeyFile)
		reset := e.snapshot()
		for n := 1; ; n++ {
			reset()
			old := e.opts
			opts, _, rekey := e.rekeyTo(SourceKeyFile)
			step = func(op string) error {
				if op == first {
					step = func(string) error { return errStopped }
					return errStopped
				}
				return nil
			}
			rekey()
			step = func(string) error { return nil }
			if first == "wrote vault.json" {
				e.opts = opts
			} else {
				e.opts = old
			}
			e.open()
			stopped, done := stopAt(n)
			err := e.unseal()
			done()
			if *stopped == "" {
				must(t, err)
				break
			}
			if err == nil && !strings.HasPrefix(*stopped, "wrote ") {
				t.Fatalf("stopped at %q and unsealed", *stopped)
			}
			must(t, e.restart())
			e.holds(values)
			e.clean()
		}
	}
}

func TestInterruptedChangesRecover(t *testing.T) {
	fields := goodDocuments(t)[KindOAuthRefresh][0]
	token := func(v string) []byte {
		fields["refresh_token"] = v
		return doc(t, fields)
	}
	one, two, three := filler("one-", 4), filler("two-", 4), filler("tri-", 4)
	api := func(e *env) string {
		got, err := e.value("c")
		if errors.Is(err, ErrNotFound) {
			return "gone"
		}
		must(e.t, err)
		return got
	}
	refresh := func(e *env) (got string) {
		must(e.t, e.Use("c", func(c Credential) error { got = string(c.RefreshToken.Reveal()); return nil }))
		return got
	}
	rotateTo := func(e *env, v string) { _, err := e.Rotate("c", apiDoc(v)); must(e.t, err) }
	for name, c := range map[string]struct {
		before func(e *env)
		change func(e *env) error
		read   func(e *env) string
		may    []string
	}{
		"add": {func(e *env) {}, func(e *env) error { _, err := e.Add("c", KindAPIKey, testOrigins, nil, apiDoc(one)); return err },
			api, []string{"gone", one}},
		"rotate": {func(e *env) { e.add("c", one) }, func(e *env) error { _, err := e.Rotate("c", apiDoc(two)); return err },
			api, []string{one, two}},
		"rotate again": {func(e *env) { e.add("c", one); rotateTo(e, two) },
			func(e *env) error { _, err := e.Rotate("c", apiDoc(three)); return err }, api, []string{two, three}},
		"confirm": {func(e *env) { e.add("c", one); rotateTo(e, two) }, func(e *env) error { return e.Confirm("c") },
			api, []string{two}},
		"remove": {func(e *env) { e.add("c", one); rotateTo(e, two) }, func(e *env) error { return e.Remove("c") },
			api, []string{two, "gone"}},
		"replace": {func(e *env) { _, err := e.Add("c", KindOAuthRefresh, testOrigins, nil, token(one)); must(e.t, err) },
			func(e *env) error { _, err := e.Replace("c", 1, []byte(two)); return err }, refresh, []string{one, two}},
		"replace while rotating": {func(e *env) {
			_, err := e.Add("c", KindOAuthRefresh, testOrigins, nil, token(one))
			must(e.t, err)
			_, err = e.Rotate("c", token(two))
			must(e.t, err)
		}, func(e *env) error { _, err := e.Replace("c", 2, []byte(three)); return err }, refresh, []string{two, three}},
		"signing key": {func(e *env) { e.add("c", one) }, func(e *env) error { _, _, err := e.RotateSigningKey(); return err },
			api, []string{one}},
	} {
		e := newEnv(t, SourceKeyFile)
		c.before(e)
		reset := e.snapshot()
		for n := 1; ; n++ {
			reset()
			stopped, done := stopAt(n)
			err := c.change(e)
			done()
			if *stopped == "" {
				must(t, err)
				break
			}
			if err == nil {
				t.Fatalf("%s stopped at %q and reported done", name, *stopped)
			}
			if err := e.restart(); err != nil {
				t.Fatalf("%s stopped at %q: %v", name, *stopped, err)
			}
			if got := c.read(e); !slices.Contains(c.may, got) {
				t.Fatalf("%s stopped at %q: another value", name, *stopped)
			}
			_, _, err = e.SigningKey()
			must(t, err)
		}
	}
}

func TestRekeyRefusalsChangeNothing(t *testing.T) {
	e, values := filled(t, SourceKeyFile)
	gone := errors.New("nobody there")
	before := e.files()
	unchanged := func(label string, err error) {
		t.Helper()
		if err == nil {
			t.Errorf("%s: rekeyed", label)
		}
		after := e.files()
		if len(after) != len(before) {
			t.Errorf("%s: %d files, were %d", label, len(after), len(before))
		}
		for name, content := range before {
			if after[name] != content {
				t.Errorf("%s: %s changed", label, name)
			}
		}
		e.holds(values)
	}
	shamir := KeyOptions{Source: SourceShamir, Threshold: 2, Shares: 3}
	unchanged("no receiver", e.Rekey(shamir, nil))
	err := e.Rekey(shamir, func(Shares) error { return gone })
	if !errors.Is(err, gone) {
		t.Error(err)
	}
	unchanged("not delivered", err)
	unchanged("the key in use", e.Rekey(KeyOptions{Source: SourceKeyFile, KeyFile: e.key}, nil))
	unchanged("short passphrase", e.Rekey(KeyOptions{Source: SourcePassphrase, Passphrase: Hide([]byte("short"))}, nil))
	unchanged("bad source", e.Rekey(KeyOptions{Source: "kms"}, nil))

	// Seal does not wait for a rekey, and a rekey does not undo a seal.
	err = e.Rekey(shamir, func(Shares) error {
		e.holds(values) // and calls go on while the shares are handed out
		e.Seal()
		return nil
	})
	if !errors.Is(err, ErrSealed) || !e.Sealed() {
		t.Errorf("sealed during a rekey: %v", err)
	}
	if err := e.Rekey(shamir, func(Shares) error { return nil }); !errors.Is(err, ErrSealed) {
		t.Errorf("rekey while sealed: %v", err)
	}
	must(t, e.restart())
	e.holds(values)
}

// A generation is only removed once the current one has been opened in full.
func TestNothingIsRemovedUnlessTheCurrentEntriesOpen(t *testing.T) {
	e, _ := filled(t, SourceKeyFile)
	header := readRaw(t, filepath.Join(e.data, "vault", headerName))
	_, _, rekey := e.rekeyTo(SourceKeyFile)
	step = func(op string) error {
		if op == "remove temporary files" && e.head.Generation == 2 {
			return errStopped
		}
		return nil
	}
	err := rekey()
	step = func(string) error { return nil }
	if !errors.Is(err, ErrOldFilesRemain) {
		t.Fatalf("%v", err)
	}
	// An old header put back, over old entries that were damaged.
	writeRaw(t, filepath.Join(e.data, "vault", headerName), header)
	old, _ := filepath.Glob(filepath.Join(e.data, "vault", "entries.1", "*.json"))
	writeRaw(t, old[0], []byte("{}"))
	before := len(e.files())
	e.open()
	if err := e.unseal(); !errors.Is(err, ErrDamaged) {
		t.Fatalf("%v", err)
	}
	if len(e.files()) != before {
		t.Error("files were removed")
	}
}

// One write fails and the process lives on: nothing sealed under the new key
// may stay behind.
func TestFailedRekeyRemovesWhatItWrote(t *testing.T) {
	for _, when := range []string{"write ", "wrote "} {
		e, values := filled(t, SourceKeyFile)
		reset := e.snapshot()
		tried := 0
		for n := 1; ; n++ {
			reset()
			_, _, rekey := e.rekeyTo(SourceKeyFile)
			writes, failed := 0, false
			step = func(op string) error {
				if strings.HasPrefix(op, when) && op != when+headerName && op != "write key file" && op != "wrote key file" {
					if writes++; writes == n {
						failed = true
						return errStopped
					}
				}
				return nil
			}
			err := rekey()
			step = func(string) error { return nil }
			if !failed {
				must(t, err)
				break
			}
			tried++
			if !errors.Is(err, errStopped) {
				t.Fatalf("%s%d: %v", when, n, err)
			}
			if _, err := os.Lstat(filepath.Join(e.data, "vault", generationName(2))); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("%s%d: the new entries are still there: %v", when, n, err)
			}
			e.holds(values)
		}
		if tried < 3 {
			t.Errorf("%s: only %d writes were failed", when, tried)
		}
	}
}

func TestFailedCleanupIsReported(t *testing.T) {
	stuck := errors.New("cannot remove")
	for _, failAt := range []string{"an entry", "delivery"} {
		e, values := filled(t, SourceKeyFile)
		step = func(op string) error {
			switch {
			case strings.HasPrefix(op, "remove ") && op != "remove temporary files":
				return stuck
			case failAt == "an entry" && strings.HasPrefix(op, "wrote ") && op != "wrote "+headerName:
				return errStopped
			}
			return nil
		}
		err := e.Rekey(KeyOptions{Source: SourceShamir, Threshold: 2, Shares: 3}, func(Shares) error { return errStopped })
		step = func(string) error { return nil }
		if !errors.Is(err, errStopped) || !errors.Is(err, stuck) {
			t.Errorf("%s: %v", failAt, err)
		}
		e.holds(values)
	}
}
