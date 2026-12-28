//go:build unix

package chain

import (
	"crypto/ed25519"
	"errors"
	"testing"

	"github.com/Vasant18/whimsey/internal/vault"
)

func (e *env) rotate() ed25519.PublicKey {
	e.t.Helper()
	key, err := e.Rotate()
	must(e.t, err)
	return key
}

// verifiesFor checks the chain under each of the keys it has had.
func (e *env) verifiesFor(keys ...ed25519.PublicKey) Report {
	e.t.Helper()
	var r Report
	for i, k := range keys {
		var err error
		if r, err = Verify(e.data, Options{Pinned: k}); err != nil {
			e.t.Fatalf("pinned to key %d: %v", i, err)
		}
	}
	if len(r.Keys) != len(keys) {
		e.t.Fatalf("%d keys, want %d", len(r.Keys), len(keys))
	}
	if _, err := Verify(e.data, Options{}); err != nil {
		e.t.Fatalf("unpinned: %v", err)
	}
	return r
}

func TestKeyRotation(t *testing.T) {
	e := newEnv(t)
	first := e.public
	if !e.PublicKey().Equal(first) {
		t.Fatal("not the vault's key")
	}
	e.add(3)
	old, _, err := e.vault.SigningKey()
	must(t, err)
	second := e.rotate()
	if second.Equal(first) || !e.PublicKey().Equal(second) {
		t.Fatal("the key did not change")
	}
	if _, err := e.vault.Sign(old, []byte("m")); err == nil {
		t.Error("the old key was kept")
	}
	if r := e.verifiesFor(first, second); r.Unsigned != 0 || r.Records != 5 {
		t.Errorf("%+v", r)
	}
	e.add(2)
	third := e.rotate()
	e.add(1)
	must(t, e.Close())
	must(t, e.reopen())
	e.add(1)
	must(t, e.Close())
	if r := e.verifiesFor(first, second, third); r.Records != 12 || r.Unsigned != 0 {
		t.Errorf("%+v", r)
	}
}

// signer fails where a test says, as a seal or a full disk would.
type signer struct {
	Signer
	sign    func(version int64) error
	confirm error // once there is a new key
	rotated bool
}

func (s *signer) RotateSigningKey() (int64, ed25519.PublicKey, error) {
	s.rotated = true
	return s.Signer.RotateSigningKey()
}

func (s *signer) Sign(version int64, message []byte) ([]byte, error) {
	if s.sign != nil {
		if err := s.sign(version); err != nil {
			return nil, err
		}
	}
	return s.Signer.Sign(version, message)
}

func (s *signer) ConfirmSigningKey() error {
	if s.confirm != nil && s.rotated {
		return s.confirm
	}
	return s.Signer.ConfirmSigningKey()
}

func TestRotationInterruptedBeforeTheRecord(t *testing.T) {
	e := newEnv(t)
	first := e.public
	e.add(2)
	stop := errors.New("interrupted")
	current, _, err := e.vault.SigningKey()
	must(t, err)
	flaky := &signer{Signer: e.vault, sign: func(v int64) error {
		if v != current {
			return stop
		}
		return nil
	}}
	e.Chain.signer = flaky
	for range 2 {
		if _, err := e.Rotate(); !errors.Is(err, stop) {
			t.Fatalf("rotated: %v", err)
		}
	}
	// The vault now has a newer key than the chain; the old one goes on.
	e.add(1)
	must(t, e.Checkpoint())
	e.verifiesFor(first)
	e.crash()
	must(t, e.reopen())
	e.add(1)
	must(t, e.Checkpoint())
	second := e.rotate()
	must(t, e.Close())
	e.verifiesFor(first, second)
}

func TestRotationInterruptedAfterTheRecord(t *testing.T) {
	for name, fault := range map[string]func(e *env) func(){
		"the old key is not erased": func(e *env) func() {
			flaky := &signer{Signer: e.vault, confirm: errors.New("interrupted")}
			e.Chain.signer = flaky
			return func() { flaky.confirm = nil }
		},
		"no checkpoint": func(e *env) func() {
			fail := false
			e.Chain.checkpoints = failing{e.Chain.checkpoints, &fail}
			fail = true
			return func() {}
		},
	} {
		e := newEnv(t)
		first := e.public
		e.add(2)
		mend := fault(e)
		second, err := e.Rotate()
		if err == nil || second == nil {
			t.Fatalf("%s: %v, %v", name, second, err)
		}
		mend()
		e.crash()
		must(t, e.reopen())
		e.add(1)
		must(t, e.Checkpoint())
		e.verifiesFor(first, second)
		// The next change must not drop the key in use, which the vault still
		// holds as unconfirmed.
		third := e.rotate()
		e.add(1)
		must(t, e.Close())
		e.verifiesFor(first, second, third)
	}
}

func TestOpenBringsTheKeyListUpToDate(t *testing.T) {
	e := newEnv(t)
	before := e.content(keysName)
	second := e.rotate()
	after := e.content(keysName)
	must(t, e.Close())
	e.put(keysName, before)
	must(t, e.reopen())
	if e.content(keysName) != after || !e.PublicKey().Equal(second) {
		t.Error("keys.json was left behind")
	}
}

func TestRotationWhileSealed(t *testing.T) {
	e := newEnv(t)
	e.add(1)
	must(t, e.Checkpoint())
	before := e.content(recordsName)
	e.vault.Seal()
	if _, err := e.Rotate(); !errors.Is(err, vault.ErrSealed) {
		t.Errorf("rotated: %v", err)
	}
	if e.content(recordsName) != before {
		t.Error("something was written")
	}
	must(t, e.Close())
	if _, err := e.Rotate(); err == nil {
		t.Error("rotated after Close")
	}
}

func TestRotationAtTheLimit(t *testing.T) {
	e := newEnv(t)
	first := e.public
	fail := true
	e.Chain.signer = &signer{Signer: e.vault, sign: func(int64) error {
		if fail {
			return vault.ErrSealed
		}
		return nil
	}}
	e.add(maxTail)
	fail = false
	second := e.rotate()
	must(t, e.Close())
	if r := e.verifiesFor(first, second); r.Records != maxTail+3 || r.Unproven != nil {
		t.Errorf("%+v", r)
	}
}

// A copy from before a change of key no longer matches the vault, which has
// erased the old one.
func TestChainPutBackAcrossARotationIsRefused(t *testing.T) {
	e := newEnv(t)
	e.add(2)
	must(t, e.Checkpoint())
	old := [3]string{e.content(recordsName), e.content(checkpointsName), e.content(keysName)}
	e.rotate()
	must(t, e.Close())
	e.put(recordsName, old[0])
	e.put(checkpointsName, old[1])
	e.put(keysName, old[2])
	if err := e.reopen(); !errors.Is(err, ErrWrongKey) {
		t.Errorf("opened: %v", err)
	}
}

var _ Signer = (*vault.Vault)(nil)
