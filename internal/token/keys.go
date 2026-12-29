package token

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"sync"
	"time"

	"github.com/Vasant18/whimsey/internal/clock"
	"github.com/Vasant18/whimsey/internal/model"
)

// Key is an issuer key as AgentShield publishes it.
type Key struct {
	Public ed25519.PublicKey
	// Retired is zero for the key that signs now.
	Retired time.Time
}

var pinForm = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// Fingerprint is what an operator pins: the SHA-256 of the whole public key.
func Fingerprint(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// KeyID is how a token names the key that signed it.
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}

// Verifier checks tokens for one plane. It is safe for concurrent use.
type Verifier struct {
	plane string
	pins  map[string]bool
	clock clock.Clock

	mu   sync.RWMutex
	keys []Key
}

// NewVerifier makes a verifier that accepts nothing until SetKeys.
func NewVerifier(plane string, pins []string, c clock.Clock) (*Verifier, error) {
	if !model.ValidPlaneName(plane) {
		return nil, errors.New("token: bad plane name")
	}
	if c == nil || len(pins) == 0 {
		return nil, errors.New("token: a clock and at least one pinned issuer key are needed")
	}
	v := &Verifier{plane: plane, pins: map[string]bool{}, clock: c}
	for i, pin := range pins {
		if !pinForm.MatchString(pin) {
			return nil, fmt.Errorf("token: issuer key %d is not sha256: and 64 hex digits", i+1)
		}
		v.pins[pin] = true
	}
	return v, nil
}

// SetKeys replaces the keys with those served that are pinned, and returns the
// fingerprints of served keys that could sign a token but are not pinned.
func (v *Verifier) SetKeys(served []Key) (unpinned []string) {
	now := v.clock.Now()
	var keys []Key
	at := map[string]int{}
	for _, k := range served {
		if len(k.Public) != ed25519.PublicKeySize {
			continue
		}
		print := Fingerprint(k.Public)
		if !v.pins[print] {
			if live(k, now) {
				unpinned = append(unpinned, print)
			}
			continue
		}
		i, seen := at[print]
		if !seen {
			at[print] = len(keys)
			keys = append(keys, Key{Public: append(ed25519.PublicKey(nil), k.Public...), Retired: k.Retired})
			continue
		}
		// Listed twice: the earlier retirement holds.
		if !k.Retired.IsZero() && (keys[i].Retired.IsZero() || k.Retired.Before(keys[i].Retired)) {
			keys[i].Retired = k.Retired
		}
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	v.keys = keys
	return unpinned
}

// Usable reports whether any token could verify now.
func (v *Verifier) Usable() bool { return len(v.usable()) > 0 }

func (v *Verifier) usable() []Key {
	now := v.clock.Now()
	v.mu.RLock()
	defer v.mu.RUnlock()
	var out []Key
	for _, k := range v.keys {
		if live(k, now) {
			out = append(out, k)
		}
	}
	return out
}

// live: a retired key counts while a token it signed could still be valid.
func live(k Key, now time.Time) bool {
	return k.Retired.IsZero() || now.Before(k.Retired.Add(MaxTTL+Skew))
}
