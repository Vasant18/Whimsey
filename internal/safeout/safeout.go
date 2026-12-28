// Package safeout is the one sanitiser for everything Whimsey writes to a
// terminal or a log. Tool arguments, provider replies and file names are
// hostile, and must not drive the terminal or hide from the reader.
package safeout

import (
	"fmt"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// blankSymbols are graphic code points that show as nothing: the blank braille
// pattern, the null notehead, the Egyptian blanks and the Khitan filler.
var blankSymbols = &unicode.RangeTable{
	R16: []unicode.Range16{{Lo: 0x2800, Hi: 0x2800, Stride: 1}},
	R32: []unicode.Range32{
		{Lo: 0x13441, Hi: 0x13442, Stride: 1},
		{Lo: 0x16fe4, Hi: 0x16fe4, Stride: 1},
		{Lo: 0x1d159, Hi: 0x1d159, Stride: 1},
	},
}

// Invisible reports runes a reader cannot see or that reorder text: controls,
// format characters (bidi, zero-width, tags), separators and spaces other than
// the plain one, private-use and unassigned code points, variation selectors
// and fillers, which can hide data in plain sight.
func Invisible(r rune) bool {
	return !unicode.IsPrint(r) || unicode.Is(blankSymbols, r) ||
		unicode.Is(unicode.Variation_Selector, r) ||
		unicode.Is(unicode.Other_Default_Ignorable_Code_Point, r)
}

// Line makes s one visible line: every invisible rune and invalid byte becomes
// \xNN or \u{NNNN}, and "\" is doubled so the result reads only one way.
func Line(s string) string { return escape(s, false) }

// Lines is Line with "\n" kept. A "\r" is still escaped, so a line cannot
// overwrite the one before it.
func Lines(s string) string { return escape(s, true) }

func escape(s string, keepNewline bool) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			fmt.Fprintf(&b, `\x%02x`, s[i])
		case r == '\\':
			b.WriteString(`\\`)
		case r == '\n' && keepNewline:
			b.WriteByte('\n')
		case !Invisible(r):
			b.WriteString(s[i : i+size])
		case r < utf8.RuneSelf:
			fmt.Fprintf(&b, `\x%02x`, r)
		default:
			fmt.Fprintf(&b, `\u{%04s}`, strconv.FormatInt(int64(r), 16))
		}
		i += size
	}
	return b.String()
}

// JSON rewrites encoded JSON so that no invisible character is left raw. In a
// string the \uNNNN form means the same. A carriage return never passes: between
// values it becomes a space, so it cannot overwrite what was shown before it.
func JSON(data []byte) []byte {
	out := make([]byte, 0, len(data))
	inString, escaped := false, false
	for i := 0; i < len(data); {
		r, size := utf8.DecodeRune(data[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			out = append(out, `\ufffd`...)
		case inString && (r == '\r' || r == '\n' || r == '\t'):
			// Not valid JSON raw. After a backslash this gives a literal one.
			out = append(out, '\\', map[rune]byte{'\r': 'r', '\n': 'n', '\t': 't'}[r])
		case r == '\r':
			out = append(out, ' ')
		case r == '\n' || r == '\t' || !Invisible(r):
			out = append(out, data[i:i+size]...)
		default:
			for _, u := range utf16.Encode([]rune{r}) {
				out = fmt.Appendf(out, `\u%04x`, u)
			}
		}
		if inString {
			inString = escaped || r != '"'
			escaped = !escaped && r == '\\'
		} else {
			inString = r == '"'
		}
		i += size
	}
	return out
}
