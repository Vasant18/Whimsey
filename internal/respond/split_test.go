package respond

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/model"
)

// refused fails unless a read of this answer is refused with nothing of the token
// shown.
func refused(t *testing.T, name string, with tool, a Answer, token string) {
	t.Helper()
	r, err := Process(with, a, known(t))
	out := shown(t, r, err)
	if code(err) != model.CodeUpstreamError || r.Data != nil {
		t.Errorf("%s: %v %s", name, err, out)
	}
	for i := 0; i+12 <= len(token); i++ {
		if strings.Contains(out, token[i:i+12]) {
			t.Errorf("%s: %q is shown", name, token[i:i+12])
			return
		}
	}
}

// A token nobody holds is known only by its shape, which no one part may have.
func TestATokenShapeCutIntoPartsIsRefused(t *testing.T) {
	token := "ghp_" + random("another")[:36]
	lines := []any{"-----BEGIN " + "PRIVATE KEY-----", random("line 1"), random("line 2"), "-----END " + "PRIVATE KEY-----"}
	key := random("line 1") + random("line 2")
	with := reads("a", "b", "list", "deep.er.v", "deep.er.w")

	refused(t, "a key in lines", with, body(map[string]any{"list": lines}), key)
	refused(t, "a key with no end", with, body(map[string]any{"list": lines[:3]}), key)
	refused(t, "a key in lines of records", with, body(map[string]any{"deep": map[string]any{"er": records(lines)}}), key)
	for _, at := range []int{2, 4, 10, 20, 30, 38} {
		first, rest := token[:at], token[at:]
		name := fmt.Sprint("a token cut at ", at)
		refused(t, name+", two items", with, body(map[string]any{"list": []any{first, rest}}), token[4:])
		refused(t, name+", two records", with, body(map[string]any{"deep": map[string]any{"er": records([]any{first, rest})}}), token[4:])
		refused(t, name+", a name and its value", with, body(map[string]any{"a": first, "b": rest}), token[4:])
		refused(t, name+", unseen at the cut", with, body(map[string]any{"list": []any{first + "\u200b", "\x00" + rest}}), token[4:])
	}
	encoded := base64.StdEncoding.EncodeToString([]byte("token " + token))
	refused(t, "encoded and cut", with, body(map[string]any{"list": []any{encoded[:20], encoded[20:]}}), encoded)

	// Names the provider chose are not shown at all, so no part of one is.
	for name, v := range map[string]any{
		"two names":          map[string]any{token[:20]: 1, token[20:]: 2},
		"two names in a map": map[string]any{"a": map[string]any{token[:20]: "", token[20:]: ""}},
		"a name and value":   map[string]any{token[:20]: token[20:]},
		"deeper":             map[string]any{"deep": map[string]any{"er": map[string]any{token[:20]: token[20:]}}},
	} {
		out := shown(t, process(t, with, body(v)), nil)
		if strings.Contains(out, token[4:16]) || strings.Contains(out, token[20:32]) {
			t.Errorf("%s: %s", name, out)
		}
	}

	// A write is done all the same, with nothing shown.
	r := process(t, writes("list"), body(map[string]any{"list": lines}))
	if r.Data != nil || !noted(r, "accepted the call") {
		t.Errorf("%+v", r)
	}
}

// Whole tokens are replaced where no neighbour could be the rest of one.
func TestWholeTokensInNeighbouringValuesAreReplaced(t *testing.T) {
	one, two := "ghp_"+random("one")[:36], "ghp_"+random("two")[:36]
	r := process(t, reads("list"), body(map[string]any{"list": []any{one, " " + two, " see " + one, " (" + two + ") revoked"}}))
	want := `{"list":["[secret]"," [secret]"," see [secret]"," ([secret]) revoked"]}`
	if got := canonical(t, r.Data); got != want {
		t.Errorf("%s", got)
	}
	// A neighbour that could be the rest of a token cannot be told from one.
	refused(t, "a word after a token", reads("list"), body(map[string]any{"list": []any{one, "open"}}), one[4:])
}

func TestAShapeTheCutBringsTogetherIsRefused(t *testing.T) {
	token := "ghp_" + random("brought")[:36]
	with := reads("a", "b", "c")
	with.info.MaxResult = 150
	a := body(map[string]any{"a": token[:10], "b": strings.Repeat("x ", 200), "c": token[10:]})
	refused(t, "parts either side of a field left out", with, a, token[4:])
}

// A part the cut will drop is still a part.
func TestAHeldSecretCutAcrossItemsIsRefusedWhenTheCutDropsOne(t *testing.T) {
	with := reads("list")
	with.info.MaxResult = 120
	for _, at := range []int{5, 9, 12, 15, 22, 27} {
		a := body(map[string]any{"list": []any{stored[:at], stored[at:] + strings.Repeat(" x", 200)}})
		refused(t, fmt.Sprint("cut at ", at), with, a, stored[10:])
	}
}

func TestAnEncodedTokenCutAtAnyOffsetIsRefused(t *testing.T) {
	token := "ghp_" + random("encoded")[:36]
	encoded := base64.StdEncoding.EncodeToString([]byte(token))
	for at := 1; at < len(encoded); at++ {
		a := body(map[string]any{"list": []any{encoded[:at], encoded[at:]}})
		r, err := Process(reads("list"), a, known(t))
		if out := shown(t, r, err); code(err) != model.CodeUpstreamError && strings.Contains(out, encoded[min(at, 40):min(at, 40)+8]) {
			t.Errorf("cut at %d: %v %s", at, err, out)
		}
	}
}

func TestAnEncodedKeyWrappedIntoLinesIsRefused(t *testing.T) {
	key := "-----BEGIN " + "PRIVATE KEY-----\n" + random("w1") + random("w2") + "\n" + random("w3") + "\n-----END " + "PRIVATE KEY-----\n"
	encoded := base64.StdEncoding.EncodeToString([]byte(key))
	var lines []any
	for _, l := range split(encoded, 20) {
		lines = append(lines, l)
	}
	refused(t, "wrapped", reads("list"), body(map[string]any{"list": lines}), encoded[40:])
}

// A space of another kind ends no token, though it is shown as a plain one.
func TestAnotherKindOfSpaceDoesNotHideAToken(t *testing.T) {
	token := "ghp_" + random("spaced")[:36]
	for _, space := range []string{"\u00a0", "\u2000", "\u3000", "\u2028", "\r"} {
		r := process(t, reads("a"), body(map[string]any{"a": token[:12] + space + token[12:]}))
		if got := canonical(t, r.Data); got != `{"a":"[secret]"}` {
			t.Errorf("%q: %s", space, got)
		}
	}
}

// The header is read as written once the space in it is made plain.
func TestAKeyHeaderWithAnotherSpaceCutFromItsBodyIsRefused(t *testing.T) {
	body1 := random("k1") + random("k2")
	for _, space := range []string{"\u00a0", "\u2000", "\u3000", "\u2028", "\r"} {
		header := "-----BEGIN" + space + "PRIVATE" + space + "KEY-----"
		for _, limit := range []int{0, 150} {
			with := reads("a", "b", "list")
			with.info.MaxResult = limit
			name := fmt.Sprintf("%q, cap %d", space, limit)
			refused(t, name+", two fields", with, body(map[string]any{"a": strings.Repeat("x ", 200) + header, "b": body1}), body1)
			refused(t, name+", two items", with, body(map[string]any{"list": []any{header, body1, strings.Repeat("x ", 200)}}), body1)
		}
	}
}

// A whole copy elsewhere is no excuse for the parts.
func TestAWholeCopyDoesNotExcuseACutOne(t *testing.T) {
	token := "ghp_" + random("copied")[:36]
	for name, spell := range map[string]func(string) string{
		"plain": func(s string) string { return s }, "base64": b64,
		"hex": func(s string) string { return hex.EncodeToString([]byte(s)) },
		"url": func(s string) string { return eachByte(s, "%%%02X") },
	} {
		for _, secret := range []string{token, stored} {
			text := spell(secret + ";") // so that the copies do not run together
			for at := 1; at < len(text); at++ {
				with := reads("a", "b", "c")
				with.info.MaxResult = 130
				a := body(map[string]any{"a": text, "b": text[:at], "c": text[at:] + strings.Repeat(" ;", 400)})
				r, err := Process(with, a, known(t))
				if err != nil {
					continue
				}
				out, window := shown(t, r, nil), len(spell(secret[:12]))
				for i := len(spell(secret[:4])); i+window <= len(text); i++ {
					if strings.Contains(out, text[i:i+window]) {
						t.Fatalf("%s cut at %d: %q is shown", name, at, text[i:i+window])
					}
				}
			}
		}
	}
}

// A part may be a number, and may hold a space that is not a plain one.
func TestANumberOrAnotherSpaceIsStillAPart(t *testing.T) {
	digits := "4815162342108154"
	token := "ghp_" + random("numbered")[:20] + digits
	refused(t, "a number", reads("a", "b"), answer(200, `{"a":"`+token[:24]+`","b":`+digits+`}`), token[4:])
	spaced := token[:12] + "\u00a0" + token[12:24]
	refused(t, "another space", reads("list"), body(map[string]any{"list": []any{spaced, token[24:]}}), token[24:])
}
