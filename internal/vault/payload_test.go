//go:build unix

package vault

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"testing"
)

func TestPayloadOpensOnlyAsItWasSealed(t *testing.T) {
	e := newEnv(t, SourceKeyFile)
	bound := []any{"call_1", "agent", int64(7)}
	plain := []byte(`{"effect":{}}`)
	key, payload, err := e.SealPayload(bound, plain)
	must(t, err)
	got, err := e.OpenPayload(bound, key, payload)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("%q %v", got, err)
	}
	for _, other := range [][]any{{"call_2", "agent", int64(7)}, {"call_1", "other", int64(7)}, {"call_1", "agent", int64(8)}, {"call_1", "agent"}} {
		if _, err := e.OpenPayload(other, key, payload); !errors.Is(err, ErrDamaged) {
			t.Errorf("opened as %v: %v", other, err)
		}
	}
	// A vault of its own has another key and another ID.
	stranger := newEnv(t, SourceKeyFile)
	if _, err := stranger.OpenPayload(bound, key, payload); !errors.Is(err, ErrDamaged) {
		t.Errorf("another vault opened it: %v", err)
	}
	e.Seal()
	if _, err := e.OpenPayload(bound, key, payload); !errors.Is(err, ErrSealed) {
		t.Errorf("opened while sealed: %v", err)
	}
	if _, _, err := e.SealPayload(bound, plain); !errors.Is(err, ErrSealed) {
		t.Errorf("sealed while sealed: %v", err)
	}
}

// A held call outlives a change of key, also one stopped at any step, and the
// old key then unwraps nothing of it.
func TestPayloadsSurviveARekey(t *testing.T) {
	bound := []any{"call_1", "agent", int64(7)}
	plain := []byte(`{"effect":{}}`)
	for n := 1; ; n++ {
		e := newEnv(t, SourceKeyFile)
		key, payload, err := e.SealPayload(bound, plain)
		must(t, err)
		oldKEK := bytes.Clone(e.Vault.key.bytes())
		aad, err := payloadData(payloadLabel, e.head.VaultID, bound)
		must(t, err)
		next := KeyOptions{Source: SourceKeyFile, KeyFile: e.key + "-next"}
		stopped, done := stopAt(n)
		rekeyed := e.Rekey(next, nil)
		done()

		// The process starts again, and whichever key the header names opens it.
		e.open()
		moved := e.Vault.UnsealKeyFile(next.KeyFile) == nil
		if !moved {
			must(t, e.Vault.UnsealKeyFile(e.key))
		}
		got, err := e.OpenPayload(bound, key, payload)
		if err != nil || !bytes.Equal(got, plain) {
			t.Fatalf("stopped at %q, moved %v: the held call does not open: %v", *stopped, moved, err)
		}
		if moved {
			if _, err := gcmOpen(oldKEK, sealed(key), aad); err == nil {
				t.Fatalf("stopped at %q: the old key still unwraps the held call", *stopped)
			}
			for name, content := range e.files() {
				if !strings.HasPrefix(name, "vault") || strings.HasSuffix(name, headerName) {
					continue
				}
				entry, err := parseEntry([]byte(content))
				must(t, err)
				if _, err := entry.dataKey(oldKEK, e.head.VaultID); err == nil {
					t.Fatalf("stopped at %q: the old key still opens %s", *stopped, name)
				}
			}
		}
		if rekeyed == nil && *stopped == "" {
			if !moved {
				t.Fatal("a rekey that succeeded left the old key in use")
			}
			return
		}
	}
}

func TestTheHeldKeyIsNoCredential(t *testing.T) {
	e := newEnv(t, SourceKeyFile)
	if _, err := e.Add(heldKeyName, KindAPIKey, testOrigins, nil, apiDoc(filler("key-", 4))); err == nil {
		t.Error("its name was taken")
	}
	seed, _ := newSigningDocument()
	if _, err := e.Add("n", KindHeldKey, nil, nil, seed); err == nil {
		t.Error("a second held key was added")
	}
	for _, err := range []error{
		e.Use(heldKeyName, func(Credential) error { t.Error("it was given out"); return nil }),
		e.Remove(heldKeyName), e.Confirm(heldKeyName),
	} {
		if err == nil {
			t.Error("it was used, removed or confirmed")
		}
	}
	list, err := e.List()
	must(t, err)
	holds, err := e.Held()
	must(t, err)
	if len(list) != 0 || len(holds) != 0 {
		t.Errorf("listed: %v %v", list, holds)
	}
	must(t, os.Remove(e.file(heldKeyName)))
	e.open()
	if err := e.Vault.UnsealKeyFile(e.key); !errors.Is(err, ErrDamaged) {
		t.Errorf("unsealed without it: %v", err)
	}
}
