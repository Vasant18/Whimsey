package safeout

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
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

var hostile = []rune{
	0, 0x07, '\b', '\t', '\r', '\n', 0x1b, 0x7f, 0x85, 0x9b, 0xa0, 0xad, 0x34f, 0x61c, 0x115f, 0x180e,
	0x200b, 0x200d, 0x200e, 0x2028, 0x2029, 0x202a, 0x202e, 0x2060, 0x2066, 0x2069, 0x3000, 0x3164,
	0xe000, 0xfe0f, 0xfeff, 0xfff9, 0xe0001, 0xe0041, 0xe0100, 0x10ffff,
}

func clean(t *testing.T, out string, keepNewline bool) {
	t.Helper()
	if !utf8.ValidString(out) {
		t.Fatalf("invalid UTF-8 in %q", out)
	}
	for _, r := range out {
		if Invisible(r) && !(keepNewline && r == '\n') {
			t.Fatalf("%U left raw in %q", r, out)
		}
	}
}

func TestTerminalOutputSanitised(t *testing.T) {
	for _, r := range hostile {
		in := "a" + string(r) + "b"
		line := Line(in)
		clean(t, line, false)
		if line == in {
			t.Errorf("%U passed Line", r)
		}
		if got := unescape(t, line); got != in {
			t.Errorf("%U: %q does not read back", r, line)
		}
		lines := Lines(in)
		clean(t, lines, true)
		if r != '\n' && lines == in {
			t.Errorf("%U passed Lines", r)
		}
		encoded, err := json.Marshal(in)
		if err != nil {
			t.Fatal(err)
		}
		safe := JSON(encoded)
		clean(t, string(safe), false)
		var back string
		if err := json.Unmarshal(safe, &back); err != nil || back != in {
			t.Errorf("%U: JSON %s changed the meaning", r, safe)
		}
		// Raw bytes that are not valid JSON must not get through either.
		if r != '\t' && r != '\r' && r != '\n' {
			clean(t, string(JSON([]byte(in))), false)
		}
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
}

func FuzzSanitise(f *testing.F) {
	f.Add("a\x1b[31mb\\x\u202e\xff\n")
	f.Fuzz(func(t *testing.T, in string) {
		line := Line(in)
		clean(t, line, false)
		if got := unescape(t, line); got != in {
			t.Fatalf("%q -> %q -> %q", in, line, got)
		}
		clean(t, Lines(in), true)
		for _, r := range string(JSON([]byte(in))) {
			if Invisible(r) && r != '\t' && r != '\r' && r != '\n' && r != ' ' {
				t.Fatalf("%U left raw by JSON for %q", r, in)
			}
		}
	})
}
