package scan

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"testing"
)

const letters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

// filler builds n letters and digits that differ by seed, so that no whole
// secret is ever written in a file.
func filler(seed string, n int) string {
	var b strings.Builder
	for i := 0; b.Len() < n; i++ {
		for _, c := range sha256.Sum256(fmt.Appendf(nil, "%s %d", seed, i)) {
			b.WriteByte(letters[int(c)%len(letters)])
		}
	}
	return b.String()[:n]
}

func secretOf(prefix, seed string, n int) string { return prefix + filler(seed, n) }

func setWith(secrets ...string) *Set {
	s := New()
	s.Open()
	for i, secret := range secrets {
		// Some tests hand over what is too short to mark.
		_ = s.Add(fmt.Sprintf("entry-%d", i), []byte(secret))
	}
	return s
}

func found(t testing.TB, s *Set, text string) string {
	t.Helper()
	hits, err := s.Find(text)
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) == 0 {
		return ""
	}
	return hits[0].Encoding
}

func percentAll(s string, format string) string {
	var b strings.Builder
	for _, c := range []byte(s) {
		fmt.Fprintf(&b, format, c)
	}
	return b.String()
}

func wrap(s string, n int) string {
	var b strings.Builder
	for len(s) > n {
		b.WriteString(s[:n] + "\r\n")
		s = s[n:]
	}
	return b.String() + s
}

// forms are the ways a provider could give a secret back.
func forms(secret string) map[string]string {
	std := base64.StdEncoding
	quoted, _ := json.Marshal("x" + secret)
	out := map[string]string{
		"plain":           secret,
		"inside":          "the key is " + secret + ".",
		"glued":           "xyz" + secret + "xyz",
		"wrapped":         wrap(secret, 7),
		"spaced":          strings.Join(strings.Split(secret, ""), " "),
		"zero width":      secret[:len(secret)/2] + "\u200b" + secret[len(secret)/2:],
		"base64":          std.EncodeToString([]byte(secret)),
		"base64 raw":      base64.RawStdEncoding.EncodeToString([]byte(secret)),
		"base64 url":      base64.URLEncoding.EncodeToString([]byte(secret)),
		"base64 after a":  std.EncodeToString([]byte("a" + secret)),
		"base64 after ab": std.EncodeToString([]byte("ab" + secret + "cd")),
		"basic":           "Basic " + std.EncodeToString([]byte("user:"+secret)),
		"base64 glued":    "path/abc" + std.EncodeToString([]byte(secret)),
		"base64 wrapped":  wrap(std.EncodeToString([]byte("some text before "+secret+" and after")), 20),
		"base64 twice":    std.EncodeToString([]byte(std.EncodeToString([]byte(secret)))),
		"url":             url.QueryEscape("a b&" + secret + "=/+"),
		"url every byte":  percentAll(secret, "%%%02X"),
		"url lower":       percentAll(secret, "%%%02x"),
		"url twice":       url.QueryEscape(percentAll(secret, "%%%02X")),
		"json":            string(quoted),
		"json escapes":    percentAll(secret, `\u%04x`),
		"hex":             hex.EncodeToString([]byte(secret)),
		"hex upper":       "0x" + strings.ToUpper(hex.EncodeToString([]byte(secret))),
		"url of base64":   url.QueryEscape(std.EncodeToString([]byte("??>" + secret))),
		"base64 of url":   std.EncodeToString([]byte(percentAll(secret, "%%%02X"))),
	}
	return out
}

func TestAKnownSecretIsFoundInEveryForm(t *testing.T) {
	for _, secret := range []string{
		secretOf("", "plain", 40), secretOf("ghp_", "classic", 36), secretOf("", "short", 8),
		secretOf("", "eleven", 11), filler("a", 10) + "/+=&" + filler("b", 10), "pass word " + filler("c", 12),
	} {
		s := setWith(secret)
		for name, form := range forms(secret) {
			if found(t, s, form) == "" {
				t.Errorf("%d bytes, %s: not found", len(secret), name)
			}
		}
		if got := found(t, s, "ordinary text, and "+filler("other", 60)); got != "" {
			t.Errorf("found %s in other text", got)
		}
	}
}

func TestAPieceOfASecretIsFound(t *testing.T) {
	secret := secretOf("", "piece", 64)
	s := setWith(secret)
	for from := 0; from+19 <= len(secret); from++ {
		if found(t, s, "before "+secret[from:from+19]+" after") == "" {
			t.Fatalf("19 bytes from %d: not found", from)
		}
	}
	for _, half := range []string{secret[:20], secret[len(secret)-12:]} {
		if found(t, s, half) == "" {
			t.Errorf("%d bytes of an end: not found", len(half))
		}
	}
}

// A provider's own prefix is on every token of its kind, so it is no evidence.
func TestAKnownPrefixAloneIsNotAMatch(t *testing.T) {
	for _, prefix := range []string{"github_pat_", "sk_live_", "GOCSPX-", "whsec_"} {
		s := setWith(secretOf(prefix, "owned", 40))
		if found(t, s, prefix+filler("someone else", 40)) != "" || found(t, s, "the "+prefix+" prefix") != "" {
			t.Errorf("%s: matched on the prefix", prefix)
		}
	}
	jwt := "eyJ" + filler("header", 40) + "." + filler("claims", 40) + "." + filler("sig", 40)
	other := "eyJ" + filler("header", 40) + "." + filler("claims 2", 40) + "." + filler("sig 2", 40)
	s := setWith(jwt)
	if found(t, s, other) != "" || found(t, s, jwt[len(jwt)-30:]) == "" {
		t.Error("a JWT is told apart by what follows its header")
	}
}

// The armor of a PEM is in every PEM, so only the body is kept.
func TestAPrivateKeyIsFoundByItsBody(t *testing.T) {
	armor := func(edge string) string { return "-----" + edge + " RSA " + "PRIVATE KEY-----\n" }
	body := func(seed string) string {
		return "MIIEowIBAAKCAQEA" + filler(seed+" 0", 48) + "\n" + filler(seed+" 1", 64) + "\n" + filler(seed+" 2", 64) + "\n"
	}
	s := setWith(armor("BEGIN") + body("mine") + armor("END"))
	for _, text := range []string{armor("BEGIN"), armor("END"), armor("BEGIN") + body("theirs") + armor("END")} {
		if found(t, s, text) != "" {
			t.Errorf("another key matched: %q", text[:20])
		}
	}
	line := strings.Split(body("mine"), "\n")[1]
	for _, text := range []string{line, strings.ReplaceAll(body("mine"), "\n", ""), armor("BEGIN") + body("mine")} {
		if found(t, s, text) == "" {
			t.Error("a line of the body was not found")
		}
	}
}

func TestAClosedSetRefusesToSearch(t *testing.T) {
	secret := secretOf("", "closed", 30)
	s := New()
	if _, err := s.Find("text"); !errors.Is(err, ErrClosed) {
		t.Errorf("a set never opened: %v", err)
	}
	s.Add("a", []byte(secret))
	if _, err := s.Find("text"); !errors.Is(err, ErrClosed) {
		t.Errorf("adding opened it: %v", err)
	}
	marks, err := s.Mark("b", []byte(secretOf("", "b", 30)))
	if err != nil {
		t.Fatal(err)
	}
	s.Open(marks)
	if found(t, s, secret) == "" || found(t, s, secretOf("", "b", 30)) == "" {
		t.Error("opening lost an entry")
	}
	s.Close()
	if _, err := s.Find(secret); !errors.Is(err, ErrClosed) {
		t.Errorf("after close: %v", err)
	}
	s.Open()
	if found(t, s, secret) != "" {
		t.Error("close kept a mark")
	}
}

func TestEveryLabelIsReported(t *testing.T) {
	a, b := secretOf("", "one", 30), secretOf("", "two", 30)
	s := setWith(a, b)
	hits, err := s.Find(a + " " + base64.StdEncoding.EncodeToString([]byte(b)) + " " + a)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, h := range hits {
		got[h.Label+" "+h.Encoding] = true
	}
	if len(hits) != 2 || !got["entry-0 plain"] || !got["entry-1 base64"] {
		t.Errorf("%v", hits)
	}
}

func TestTooShortToMarkIsNotMarked(t *testing.T) {
	s := setWith("abc", "")
	if found(t, s, "abc and nothing") != "" {
		t.Error("three bytes were marked")
	}
}

func TestASetPrintsNothing(t *testing.T) {
	s := setWith(secretOf("", "printed", 30))
	for _, text := range []string{fmt.Sprint(s), fmt.Sprintf("%+v", s), fmt.Sprintf("%#v", s)} {
		if text != "[scan]" {
			t.Errorf("printed %q", text)
		}
	}
}

// Deeply nested encodings cost work; past the budget the answer is an error.
func TestTheWorkOfOneSearchIsBounded(t *testing.T) {
	s := setWith(secretOf("", "budget", 30))
	// Text with nothing to decode, then text that is all encoding.
	for _, text := range []string{strings.Repeat(". ", 100), strings.Repeat("%41", 100)} {
		work := newWork(len(text))
		work.left = 50
		if err := work.walk([]byte(text), nil, "plain", 0, func([]byte, []wall, string) {}); !errors.Is(err, ErrTooMuch) {
			t.Errorf("%q: %v", text[:6], err)
		}
	}
	if _, err := s.Find(strings.Repeat(`\\%25`+filler("x", 40)+" ", 20000)); err != nil {
		t.Errorf("ordinary escapes: %v", err)
	}
}

// Bytes that are no text must not stop the decoding of what lies beside them.
func TestNoiseBesideAnEncodingDoesNotHideIt(t *testing.T) {
	secret := secretOf("", "noise", 40)
	s := setWith(secret)
	std := base64.StdEncoding
	hexed := func(s string) string { return hex.EncodeToString([]byte(s)) }
	sum := sha256.Sum256([]byte("a commit"))
	sha := hex.EncodeToString(sum[:20])
	controls := strings.Repeat("\x01\x02\x03", 40)
	for name, text := range map[string]string{
		"url beside a byte":      "%ff" + url.QueryEscape(percentAll(secret, "%%%02X")),
		"url beside controls":    url.QueryEscape(controls) + url.QueryEscape(percentAll(secret, "%%%02X")),
		"url then base64":        "%ff%20" + url.QueryEscape(std.EncodeToString([]byte(secret))),
		"json beside a byte":     `\xff` + strings.ReplaceAll(percentAll(secret, `\u%04x`), `\`, `\\`),
		"json then base64":       `\xff ` + percentAll(std.EncodeToString([]byte(secret)), `\u%04x`),
		"hex beside a byte":      "ff" + hexed(hexed(secret)),
		"hex beside a commit":    sha + " " + hexed(hexed(secret)),
		"hex then base64":        "ff" + hexed(" "+std.EncodeToString([]byte(secret))),
		"base64 beside a commit": sha + " " + std.EncodeToString([]byte(std.EncodeToString([]byte(secret)))),
		"base64 after words":     "see the notes of the last meeting here " + std.EncodeToString([]byte(std.EncodeToString([]byte(secret)))),
		"base64 around a byte":   std.EncodeToString([]byte("\xff\xfe " + std.EncodeToString([]byte(secret)))),
	} {
		if found(t, s, text) == "" {
			t.Errorf("%s: not found", name)
		}
	}
}

// Half a surrogate pair must not swallow the escape that follows it.
func TestALoneSurrogateDoesNotHideWhatFollows(t *testing.T) {
	secret := secretOf("", "surrogate", 8)
	s := setWith(secret)
	escaped := percentAll(secret, `\u%04x`)
	for name, text := range map[string]string{
		"high then token":     `\ud800` + escaped,
		"low then token":      `\udc00` + escaped,
		"two high then token": `\ud800\ud800` + escaped,
		"high then plain":     `\ud800` + secret,
	} {
		if found(t, s, text) == "" {
			t.Errorf("%s: not found", name)
		}
	}
	if got := string(unescape([]byte(`\ud83d\ude00 \ud800\u0041`), nil)); got != "\U0001F600 \ufffdA" {
		t.Errorf("%q", got)
	}
}

// A key is often stored with its breaks written out, or on one line.
func TestAPrivateKeyIsKnownHoweverItIsLaidOut(t *testing.T) {
	begin, end := "-----BEGIN "+"PRIVATE KEY-----", "-----END "+"PRIVATE KEY-----"
	lines := []string{begin, filler("k0", 64), filler("k1", 64), filler("k2", 64), end}
	for name, laid := range map[string]string{
		"lines":           strings.Join(lines, "\n"),
		"written out":     strings.Join(lines, `\n`),
		"written out crs": strings.Join(lines, `\r\n`),
		"one line":        strings.Join(lines, ""),
		"spaced":          strings.Join(lines, " "),
		"indented":        "  " + strings.Join(lines, "\n  "),
		"inside json":     `{"private_key":"` + strings.Join(lines, `\n`) + `"}`,
	} {
		s := setWith(laid)
		for what, text := range map[string]string{"a line": lines[2], "the body": strings.Join(lines[1:4], "\n")} {
			if found(t, s, text) == "" {
				t.Errorf("%s: %s not found", name, what)
			}
		}
		for _, armor := range []string{begin, end, begin + "\n" + end} {
			if found(t, s, armor) != "" {
				t.Errorf("%s: the armor alone matched", name)
			}
		}
	}
}

// A key too short to have a body of its own is fingerprinted as the text it is.
func TestAShortKeyIsKnownAsText(t *testing.T) {
	secret := "-----BEGIN " + "PRIVATE KEY-----" + filler("tiny", 6) + "-----END " + "PRIVATE KEY-----"
	if found(t, setWith(secret), secret) == "" {
		t.Error("not found")
	}
}

func TestASecretThatCannotBeKnownIsAnError(t *testing.T) {
	s := New()
	s.Open()
	for _, secret := range []string{"", "abc", "   ", "a      b", "\r\n\r\n\r\n"} {
		_, err := s.Mark("x", []byte(secret))
		if !errors.Is(err, ErrNoMarks) || !errors.Is(s.Add("x", []byte(secret)), ErrNoMarks) || Markable([]byte(secret)) {
			t.Errorf("%q: %v", secret, err)
		}
	}
	if err := s.Add("x", []byte("abcd")); err != nil || !Markable([]byte("abcd")) {
		t.Errorf("four bytes: %v", err)
	}
}

// A character nobody sees inside an encoding within an encoding, after words.
func TestUnseenCharactersInsideANestedEncoding(t *testing.T) {
	secret := secretOf("", "nested", 40)
	s := setWith(secret)
	std := base64.StdEncoding
	inner := std.EncodeToString([]byte(secret))
	for name, c := range map[string]string{"zero width space": "\u200b", "soft hyphen": "\u00ad", "no-break space": "\u00a0"} {
		var broken strings.Builder
		for i := 0; i < len(inner); i += 5 {
			broken.WriteString(inner[i:min(i+5, len(inner))] + c)
		}
		if found(t, s, "result: "+std.EncodeToString([]byte(broken.String()))) == "" {
			t.Errorf("%s: not found", name)
		}
	}
}

// A form writes each space as "+", which would otherwise break every piece.
func TestASecretOfShortWordsIsFoundInAForm(t *testing.T) {
	secret := strings.Join(strings.Split(filler("words", 24), ""), " ")
	if found(t, setWith(secret), "value="+url.QueryEscape(secret)) == "" {
		t.Error("not found")
	}
}

// The URL alphabet differs in two characters, which letters rarely reach.
func TestTheURLFormOfBase64IsRead(t *testing.T) {
	secret := filler("low", 9) + strings.Repeat("?>?~??", 4) + filler("high", 9)
	encoded := base64.RawURLEncoding.EncodeToString([]byte(secret))
	if !strings.Contains(encoded, "-") || !strings.Contains(encoded, "_") {
		t.Fatalf("the form holds neither: %s", encoded)
	}
	for _, text := range []string{encoded, "key=" + encoded + "&"} {
		if found(t, setWith(secret), text) == "" {
			t.Errorf("%s: not found", text)
		}
	}
}
