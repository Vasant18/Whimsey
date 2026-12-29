package scan

import (
	"math"
	"slices"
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

// The edges decide: a match that ends where a part does has not left it.
func TestWallEdges(t *testing.T) {
	for _, c := range []struct {
		wall       wall
		start, end int
		want       bool
	}{
		{wall{5, 5}, 0, 5, false}, {wall{5, 5}, 5, 9, false}, {wall{5, 5}, 4, 6, true},
		{wall{5, 6}, 0, 5, false}, {wall{5, 6}, 6, 9, false}, {wall{5, 6}, 5, 6, true},
	} {
		if got := crosses([]wall{c.wall}, c.start, c.end); got != c.want {
			t.Errorf("%v %d %d: %v", c.wall, c.start, c.end, got)
		}
	}
}

// Each decoding moves a wall to the bytes made from its two sides.
func TestADecodingMovesTheWalls(t *testing.T) {
	at := func(places ...int) (w []wall) {
		for _, p := range places {
			w = append(w, wall{p, p})
		}
		return w
	}
	for name, c := range map[string]struct {
		in     []wall
		decode func(*trace)
		want   []wall
	}{
		"percent":     {at(2, 3, 5, 6), func(t *trace) { percent([]byte("ab%43d"), t) }, []wall{{2, 2}, {2, 3}, {3, 3}, {4, 4}}},
		"backslash":   {at(1, 3, 7), func(t *trace) { unescape([]byte(`a\u0062c`), t) }, []wall{{1, 1}, {1, 2}, {2, 2}}},
		"base64":      {at(2, 4), func(t *trace) { fromBase64([]byte("TWFuTWFu"), 0, t) }, []wall{{1, 2}, {3, 3}}},
		"hex":         {at(1, 2, 6), func(t *trace) { fromHex([]byte("41424344"), 0, t) }, []wall{{0, 1}, {1, 1}, {3, 3}}},
		"white space": {at(2, 4), func(t *trace) { compact([]byte(" a b"), t) }, []wall{{1, 1}, {2, 2}}},
		"controls":    {at(2), func(t *trace) { seen([]byte("a\x00b"), nil, t) }, []wall{{1, 1}}},
	} {
		tr := follow(c.in)
		c.decode(tr)
		if got := tr.walls(); !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}
