//go:build unix

package signin

import (
	"strings"
	"testing"
)

// Only an address that carries this sign-in's state gives a code, and a code is
// one visible word.
func FuzzPasted(f *testing.F) {
	for _, line := range []string{"?state=STATE&code=4/abc", "?code=x&state=y", "?state=STATE&error=no",
		"?state=STATE&code=a%0ab", "?state=STATE&state=STATE&code=a", "#state=STATE&code=a", ""} {
		f.Add(line, true)
		f.Add(line, false)
	}
	f.Fuzz(func(t *testing.T, line string, ours bool) {
		flow := &Flow{state: "s3cr3t-state", redirect: "http://127.0.0.1:1/callback", result: make(chan result, 1)}
		if ours {
			line = flow.redirect + strings.ReplaceAll(line, "STATE", flow.state)
		}
		code, err := flow.Pasted(line)
		if err != nil {
			return
		}
		if !strings.Contains(strings.ToLower(line), "state=") || len(code) == 0 || len(code) > maxCode ||
			strings.ContainsFunc(string(code), func(r rune) bool { return r <= ' ' || r > '~' }) {
			t.Fatalf("%q gave %q", line, code)
		}
		if again, err := flow.Pasted(line); err == nil {
			t.Fatalf("%q answered twice: %q", line, again)
		}
	})
}
