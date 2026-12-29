package scan

import (
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"strings"
	"testing"
)

func FuzzFind(f *testing.F) {
	for _, form := range forms(secretOf("", "fuzz", 30)) {
		f.Add(form, "", "")
	}
	f.Add(`%2\u12\x4%%\`, "=+/", "-----BEGIN ")
	secret := secretOf("", "fuzz secret", 40)
	s := setWith(secret)
	f.Fuzz(func(t *testing.T, a, b, c string) {
		if _, err := s.Find(a + b + c); err != nil && len(a+b+c) < 1<<16 {
			t.Fatal(err)
		}
		Redact(a + b + c)
		if _, err := Hidden(a + b + c); err != nil && len(a+b+c) < 1<<16 {
			t.Fatal(err)
		}
		// Whatever surrounds it, the secret is found.
		for _, form := range []string{
			secret, base64.StdEncoding.EncodeToString([]byte(secret)),
			url.QueryEscape(secret), hex.EncodeToString([]byte(secret)),
		} {
			// An encoded form is told from its surroundings by a byte that no
			// encoding uses; a plain one needs nothing.
			text := a + "\x00;" + form + ";\x00" + c
			if form == secret {
				text = a + form + c
			}
			if len(text) > 1<<16 || strings.ContainsAny(b, "x") {
				continue
			}
			hits, err := s.Find(text)
			if err != nil || len(hits) == 0 {
				t.Fatalf("lost in %q: %v", text, err)
			}
		}
	})
}

func FuzzRedact(f *testing.F) {
	for _, token := range shaped() {
		f.Add(token, "")
	}
	f.Fuzz(func(t *testing.T, a, b string) {
		out, n := Redact(a + b)
		if n == 0 && out != a+b {
			t.Fatal("changed without saying so")
		}
		if again, m := Redact(out); m != 0 {
			t.Fatalf("%q still holds %q", out, again)
		}
	})
}
