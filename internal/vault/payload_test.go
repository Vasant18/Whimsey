//go:build unix

package vault

import (
	"bytes"
	"errors"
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
