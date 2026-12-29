package token

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/whimsey/internal/clock"
)

func FuzzVerify(f *testing.F) {
	s := newSigner(f)
	v := verifier(f, clock.NewManual(epoch), s)
	good := s.sign(f, s.claims())
	for _, seed := range []string{good, "", "v1..", "v1.e30.AAAA", good + "\r", strings.Replace(good, ".", "..", 1)} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, tok string) {
		c, err := v.Verify(tok)
		// The key is new each run, so no seed or mutation of one is signed by it
		// unless it is the good token itself.
		if err == nil && tok != good {
			t.Fatalf("accepted %q", tok)
		}
		if err != nil && (c.Agent != "" || c.Bearer() != "") {
			t.Fatal("claims from a refused token")
		}
	})
}

// The claims are signed here, so the fuzzer reaches what reads them.
func FuzzClaims(f *testing.F) {
	s := newSigner(f)
	v := verifier(f, clock.NewManual(epoch), s)
	good, err := json.Marshal(s.claims())
	if err != nil {
		f.Fatal(err)
	}
	f.Add(good)
	f.Add([]byte(`{"iss":"veilcp","scopes":[]}`))
	f.Add([]byte(`[null]`))
	f.Fuzz(func(t *testing.T, payload []byte) {
		c, err := v.Verify(s.signRaw(payload))
		if err != nil {
			return
		}
		life := c.Expires.Sub(c.Issued)
		if c.Agent == "" || c.ID == "" || life <= 0 || life > 15*time.Minute ||
			!c.Expires.After(epoch) || c.Issued.After(epoch.Add(time.Minute)) {
			t.Fatalf("accepted %q", payload)
		}
	})
}
