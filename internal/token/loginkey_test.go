package token

import (
	"errors"
	"testing"
	"time"

	"github.com/Vasant18/whimsey/internal/clock"
)

// A client that holds a token reads which key logged in for it, and tells a
// token that lives too long from one that is malformed.
func TestVerifiedClaimsNameTheLoginKeyAndALongLifeIsTold(t *testing.T) {
	s := newSigner(t)
	v := verifier(t, clock.NewManual(epoch.Add(time.Minute)), s)
	c, err := v.Verify(s.sign(t, s.claims()))
	if err != nil {
		t.Fatal(err)
	}
	if c.LoginKey != "b2b2b2b2b2b2b2b2" {
		t.Errorf("login key %q", c.LoginKey)
	}

	long := s.with(t, map[string]any{"exp": epoch.Unix() + int64(MaxTTL/time.Second) + 1})
	_, err = v.Verify(long)
	if !errors.Is(err, ErrTooLong) || !errors.Is(err, ErrClaims) {
		t.Errorf("a token of 15 minutes and a second: %v", err)
	}
	if _, err := v.Verify(s.with(t, map[string]any{"exp": epoch.Unix() + int64(MaxTTL/time.Second)})); err != nil {
		t.Errorf("a token of exactly 15 minutes: %v", err)
	}
	if _, err := v.Verify(s.with(t, map[string]any{"exp": epoch.Unix() - 1})); errors.Is(err, ErrTooLong) || !errors.Is(err, ErrClaims) {
		t.Errorf("a token that ends before it starts: %v", err)
	}
}
