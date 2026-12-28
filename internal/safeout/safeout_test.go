package safeout

import (
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

// unescape reverses Line, which shows that the escaped form is unambiguous.
func unescape(t *testing.T, s string) string {
	t.Helper()
	var b strings.Builder
	for i := 0; i < len(s); {
		if s[i] != '\\' {
			b.WriteByte(s[i])
			i++
			continue
		}
		switch s[i+1] {
		case '\\':
			b.WriteByte('\\')
			i += 2
		case 'x':
			n, err := strconv.ParseUint(s[i+2:i+4], 16, 8)
			if err != nil {
				t.Fatal(err)
			}
			b.WriteByte(byte(n))
			i += 4
		case 'u':
			end := i + strings.IndexByte(s[i:], '}')
			n, err := strconv.ParseUint(s[i+3:end], 16, 32)
			if err != nil {
				t.Fatal(err)
			}
			b.WriteRune(rune(n))
			i = end + 1
		default:
			t.Fatalf("unknown escape in %q", s)
		}
	}
	return b.String()
}

// blank lists code points that show as nothing, or move or reorder what is
// around them. It is written out so the tests do not trust Invisible.
var blank = []rune{
	0, 0x07, '\b', 0x0b, 0x0c, '\r', 0x1b, 0x7f, 0x85, 0x9b, 0xa0, 0xad, 0x34f, 0x61c, 0x115f, 0x1160, 0x180e,
	0x200b, 0x200d, 0x200e, 0x2028, 0x2029, 0x202a, 0x202e, 0x2060, 0x2066, 0x2069, 0x2800, 0x3000, 0x3164,
	0x13441, 0x13442, 0x16fe4, 0x1d159, 0xe000, 0xfe0f, 0xfeff, 0xffa0, 0xfff9, 0xe0001, 0xe0041, 0xe0100, 0x10ffff,
}

var hostile = append([]rune{'\t', '\n'}, blank...)

// mustNotAppear reports a rune that may not reach a terminal raw.
func mustNotAppear(r rune) bool {
	return slices.Contains(blank, r) || unicode.IsControl(r) && r != '\t' && r != '\n' ||
		unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp)
}

// clean fails on a raw blank rune; allowed lists the white space that may stay.
func clean(t *testing.T, out string, allowed string) {
	t.Helper()
	if !utf8.ValidString(out) {
		t.Fatalf("invalid UTF-8 in %q", out)
	}
	for _, r := range out {
		if mustNotAppear(r) || r == '\t' || r == '\n' {
			if !strings.ContainsRune(allowed, r) {
				t.Errorf("%U left raw in %q", r, out)
			}
		}
	}
}

// jsonSpace is what may stay between JSON values. A carriage return may not.
const jsonSpace = " \t\n"

func TestTerminalOutputSanitised(t *testing.T) {
	for _, r := range hostile {
		in := "a" + string(r) + "b"
		line := Line(in)
		clean(t, line, "")
		if line == in {
			t.Errorf("%U passed Line", r)
		}
		if got := unescape(t, line); got != in {
			t.Errorf("%U: %q does not read back", r, line)
		}
		lines := Lines(in)
		clean(t, lines, "\n")
		if r != '\n' && lines == in {
			t.Errorf("%U passed Lines", r)
		}
		encoded, err := json.Marshal(in)
		if err != nil {
			t.Fatal(err)
		}
		safe := JSON(encoded)
		clean(t, string(safe), "")
		var back string
		if err := json.Unmarshal(safe, &back); err != nil || back != in {
			t.Errorf("%U: JSON %s changed the meaning", r, safe)
		}
		// Raw bytes that are not valid JSON must not get through either.
		clean(t, string(JSON([]byte(in))), jsonSpace)
	}
	cases := map[string]string{
		"\x1b]0;title\x07": `\x1b]0;title\x07`,
		"a\\x41":           `a\\x41`,
		"bad\xffbyte":      `bad\xffbyte`,
		"admin\u202etxt":   `admin\u{202e}txt`,
		"plain é 界 😀":      "plain é 界 😀",
	}
	for in, want := range cases {
		if got := Line(in); got != want {
			t.Errorf("Line(%q) = %q, want %q", in, got, want)
		}
	}
	if got := Lines("one\r\ntwo"); got != "one\\x0d\ntwo" {
		t.Errorf("Lines = %q", got)
	}
	if got := string(JSON([]byte("{\n\t\"a\": \"\xff\"}"))); got != "{\n\t\"a\": \"\\ufffd\"}" {
		t.Errorf("JSON = %q", got)
	}
	// A carriage return between values becomes a space; inside a string it is
	// escaped, as are the other breaks an unfinished string can hold.
	for in, want := range map[string]string{
		"{\r\n\"a\":1}\r":          "{ \n\"a\":1} ",
		"\"ok\rforged\"":           "\"ok\\rforged\"",
		"\"a\\\"\r\n\t\"\r":        "\"a\\\"\\r\\n\\t\" ",
		"\"a\\\\\"\r":              "\"a\\\\\" ",
		"ALLOW\rDENY \"unclosed\r": "ALLOW DENY \"unclosed\\r",
	} {
		if got := string(JSON([]byte(in))); got != want {
			t.Errorf("JSON(%q) = %q, want %q", in, got, want)
		}
	}
}

func FuzzSanitise(f *testing.F) {
	f.Add("a\x1b[31mb\\x\u202e\u2800\U0001d159\xff\n")
	f.Add("\"a\r\n\" \r{\r}")
	f.Fuzz(func(t *testing.T, in string) {
		line := Line(in)
		clean(t, line, "")
		if got := unescape(t, line); got != in {
			t.Fatalf("%q -> %q -> %q", in, line, got)
		}
		clean(t, Lines(in), "\n")
		clean(t, string(JSON([]byte(in))), jsonSpace)
	})
}
