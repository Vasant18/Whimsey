package scan

import (
	"math"
	"testing"
)

// Where two parts meet must stay in place through every decoding.
func TestAMatchIsPlacedAmongTheParts(t *testing.T) {
	secret := secretOf("", "placed", 40)
	token := secretOf("ghp_", "placed token", 36)
	s := setWith(secret)
	spelled := map[string]step{}
	for name, chain := range chains {
		spelled[name] = func(text string) string {
			for _, f := range chain {
				text = f(text)
			}
			return text
		}
	}
	// Bytes that are no text send the decoding down its other road.
	spelled["url beside noise"] = func(text string) string { return "%ff%00%01 " + urled(b64(text)) }
	spelled["base64 beside noise"] = func(text string) string { return b64("\xff\xfe\x00 " + urled(text)) }
	for name, spell := range spelled {
		for what, value := range map[string]string{"a held secret": secret, "a token": token} {
			text := spell(value)
			crossing := func(parts ...string) bool {
				t.Helper()
				hits, crossed, err := s.Crossing(parts)
				if err != nil {
					t.Fatal(err)
				}
				if value == secret && len(hits) == 0 && len(parts) > 2 {
					t.Errorf("%s: the secret is not reported", name)
				}
				return crossed
			}
			// A shape runs on into whatever is decoded next, so its neighbours
			// here hold nothing that would decode.
			if crossing("a; ", text, "; b; ", "") {
				t.Errorf("%s, %s: whole in one part, taken as cut", name, what)
			}
			// Inside the second piece of the secret, and of the token's body.
			for _, share := range []float64{0.37, 0.62} {
				at := int(math.Round(float64(len(text)) * share))
				if !crossing(text[:at], text[at:]) {
					t.Errorf("%s, %s: cut at %d of %d, not seen", name, what, at, len(text))
				}
				if !crossing("a note; ", text[:at], "", text[at:], "; more") {
					t.Errorf("%s, %s: cut among others at %d, not seen", name, what, at)
				}
			}
		}
	}
	s.Close()
	if _, _, err := s.Crossing([]string{"a", "b"}); err == nil {
		t.Error("a closed set searched")
	}
}
