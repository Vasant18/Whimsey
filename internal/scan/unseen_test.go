package scan

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
)

// Controls, separators and characters that show as nothing. The plain space is
// left out: it is what ends a token in prose.
var unseenChars = []string{
	"\x00", "\x01", "\t", "\n", "\r", "\r\n", "\x7f", "\u0085", "\u00a0", "\u00ad", "\u115f",
	"\u200b", "\u200d", "\u2028", "\u202e", "\u2060", "\u2800", "\ufe0f", "\ufeff", "\U000e0041",
}

type step func(string) string

func b64(s string) string   { return base64.StdEncoding.EncodeToString([]byte(s)) }
func words(s string) string { return "result: " + s }
func hexed(s string) string { return hex.EncodeToString([]byte(s)) }
func urled(s string) string { return percentAll(s, "%%%02X") }

func jsoned(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r > 0xffff {
			b.WriteRune(r)
			continue
		}
		fmt.Fprintf(&b, `\u%04x`, r)
	}
	return b.String()
}

var chains = map[string][]step{
	"plain":                {},
	"base64":               {b64},
	"base64 after words":   {b64, words},
	"base64 twice":         {b64, b64},
	"base64 twice, words":  {b64, b64, words},
	"url":                  {urled},
	"url of base64":        {b64, urled},
	"json":                 {jsoned},
	"hex":                  {hexed},
	"hex twice":            {hexed, hexed},
	"base64 of url":        {urled, b64},
	"base64 of hex, words": {hexed, b64, words},
}

// broken puts c at every position of the text, before each step of the chain and
// after the last.
func broken(token, c string, chain []step, every int, check func(where, text string)) {
	for layer := 0; layer <= len(chain); layer++ {
		text := token
		for _, f := range chain[:layer] {
			text = f(text)
		}
		for at := 1; at < len(text); at += every {
			out := text[:at] + c + text[at:]
			for _, f := range chain[layer:] {
				out = f(out)
			}
			check(fmt.Sprintf("%q at %d of layer %d", c, at, layer), out)
		}
	}
}

// Every shape in every encoding with every character at every position would
// take minutes, so three shapes get every position and the rest a sample.
func TestNoUnseenCharacterAnywhereHidesAToken(t *testing.T) {
	full := map[string]bool{"github classic": true, "jwt": true, "aws": true}
	for name, token := range shaped() {
		for encoding, chain := range chains {
			every := 1
			if !full[name] && encoding != "plain" {
				every = 29
			}
			t.Run(name+"/"+encoding, func(t *testing.T) {
				t.Parallel()
				for _, c := range unseenChars {
					broken(token, c, chain, every*sampled, func(where, text string) {
						out, n := Redact(text)
						hidden, err := Hidden(out)
						left := ""
						if encoding == "plain" {
							left = survivor(out, token)
						}
						if err != nil || n == 0 && !hidden || left != "" {
							t.Fatalf("%s: %d %v %q %v", where, n, hidden, left, err)
						}
					})
				}
			})
		}
	}
}

func TestNoUnseenCharacterAnywhereHidesAKnownSecret(t *testing.T) {
	secret := secretOf("", "unseen", 40)
	s := setWith(secret)
	for encoding, chain := range chains {
		t.Run(encoding, func(t *testing.T) {
			t.Parallel()
			for _, c := range unseenChars {
				broken(secret, c, chain, sampled, func(where, text string) {
					if hits, err := s.Find(text); err != nil || len(hits) == 0 {
						t.Fatalf("%s: not found: %v", where, err)
					}
				})
			}
		})
	}
}
