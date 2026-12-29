package scan

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"strconv"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/Vasant18/whimsey/internal/safeout"
)

const (
	depth     = 3       // encodings inside one another that are undone
	spread    = 40      // bytes of decoded text allowed for each byte given
	allowance = 1 << 20 // and this much more, for short text
)

// compact leaves out what a reader would not count: white space and unseen
// characters, so that a wrapped or broken secret is whole again.
func compact(text []byte, t *trace) []byte {
	out := make([]byte, 0, len(text))
	for i := 0; i < len(text); {
		c := text[i]
		if c < utf8.RuneSelf {
			if c > ' ' && c != 0x7f {
				out = append(out, c)
				t.wrote(i, i+1)
			}
			i++
			continue
		}
		r, size := utf8.DecodeRune(text[i:])
		if size == 1 || !safeout.Invisible(r) {
			out = append(out, text[i:i+size]...)
			for k := range size {
				t.wrote(i+k, i+k+1)
			}
		}
		i += size
	}
	return out
}

// work counts what one search has decoded.
type work struct{ left int }

func newWork(n int) *work { return &work{spread*n + allowance} }

// walk gives visit the text and every decoding of it, each with the walls as
// they lie there.
func (w *work) walk(text []byte, walls []wall, encoding string, level int, visit func([]byte, []wall, string)) error {
	if w.left -= len(text); w.left < 0 {
		return ErrTooMuch
	}
	visit(text, walls, encoding)
	if level == depth {
		return nil
	}
	next := func(from, decoded []byte, t *trace, as string) error {
		if len(decoded) == 0 || bytes.Equal(decoded, from) {
			return nil
		}
		walls := t.walls()
		if isText(decoded) {
			return w.walk(decoded, walls, as, level+1, visit)
		}
		// Noise may lie beside encoded text, so what reads as text is decoded
		// further on its own. The whole is searched as it is.
		if w.left -= len(decoded); w.left < 0 {
			return ErrTooMuch
		}
		visit(decoded, walls, as)
		if rest, walls := printable(decoded, walls); len(rest) > 0 {
			return w.walk(rest, walls, as, level+1, visit)
		}
		return nil
	}
	// An unseen character inside an escape must not stop it being read.
	t := follow(walls)
	clean := seen(text, nil, t)
	cleaned := t.walls()
	if bytes.IndexByte(clean, '%') >= 0 {
		t = follow(cleaned)
		if err := next(clean, percent(clean, t), t, "url"); err != nil {
			return err
		}
	}
	if bytes.IndexByte(clean, '\\') >= 0 {
		t = follow(cleaned)
		if err := next(clean, unescape(clean, t), t, "json"); err != nil {
			return err
		}
	}
	t = follow(walls)
	joined := compact(text, t)
	compacted := t.walls()
	for offset := range 4 {
		t = follow(compacted)
		if err := next(text, fromBase64(joined, offset, t), t, "base64"); err != nil {
			return err
		}
	}
	for offset := range 2 {
		t = follow(compacted)
		if err := next(text, fromHex(joined, offset, t), t, "hex"); err != nil {
			return err
		}
	}
	return nil
}

func isText(b []byte) bool {
	odd := 0
	for _, c := range b {
		if c < ' ' && c != '\n' && c != '\r' && c != '\t' || c == 0x7f {
			odd++
		}
	}
	return utf8.Valid(b) && odd*10 < len(b)
}

// printable is every stretch of the bytes that could spell an encoding, once
// what a search does not count is left out.
func printable(b []byte, walls []wall) ([]byte, []wall) {
	first := follow(walls)
	whole := compact(b, first)
	t := follow(first.walls())
	var out []byte
	in := func(c byte) bool { return c > ' ' && c <= '~' }
	runs(whole, 6, in, func(start int, run []byte) {
		for i, c := range run {
			out = append(out, c)
			t.wrote(start+i, start+i+1)
		}
		out = append(out, '\n')
		t.wrote(start+len(run), start+len(run))
	})
	return out, t.walls()
}

// percent undoes %XX and leaves what is not that as it is.
func percent(text []byte, t *trace) []byte {
	out := make([]byte, 0, len(text))
	for i := 0; i < len(text); i++ {
		if text[i] == '%' && i+2 < len(text) {
			if b, err := hex.DecodeString(string(text[i+1 : i+3])); err == nil {
				out = append(out, b[0])
				t.wrote(i, i+3)
				i += 2
				continue
			}
		}
		out = append(out, text[i])
		t.wrote(i, i+1)
	}
	return out
}

// unescape undoes the backslash forms of JSON and of most languages.
func unescape(text []byte, t *trace) []byte {
	out := make([]byte, 0, len(text))
	number := func(from, n int) (rune, bool) {
		if from+n > len(text) {
			return 0, false
		}
		v, err := strconv.ParseUint(string(text[from:from+n]), 16, 32)
		return rune(v), err == nil
	}
	start, noted := 0, 0
	for i := 0; i <= len(text); i++ {
		// What the last escape wrote was made of all of it.
		for ; noted < len(out); noted++ {
			t.wrote(start, min(i, len(text)))
		}
		if i == len(text) {
			break
		}
		start = i
		if text[i] != '\\' || i+1 == len(text) {
			out = append(out, text[i])
			continue
		}
		i++
		switch c := text[i]; c {
		case 'n', 'r', 't', 'b', 'f':
			out = append(out, ' ')
		case '"', '\'', '/', '\\':
			out = append(out, c)
		case 'x':
			if r, ok := number(i+1, 2); ok {
				out, i = append(out, byte(r)), i+2
			} else {
				out = append(out, '\\', c)
			}
		case 'u':
			r, ok := number(i+1, 4)
			if !ok {
				out = append(out, '\\', c)
				continue
			}
			i += 4
			if utf16.IsSurrogate(r) && i+2 < len(text) && text[i+1] == '\\' && text[i+2] == 'u' {
				if low, ok := number(i+3, 4); ok {
					// Only a pair is taken together; anything else is read again.
					if pair := utf16.DecodeRune(r, low); pair != utf8.RuneError {
						r, i = pair, i+6
					}
				}
			}
			out = utf8.AppendRune(out, r)
		default:
			out = append(out, '\\', c)
		}
	}
	return out
}

// runs calls f with each longest stretch of bytes that in reports.
func runs(text []byte, shortest int, in func(byte) bool, f func(start int, run []byte)) {
	start := 0
	for i := 0; i <= len(text); i++ {
		if i < len(text) && in(text[i]) {
			continue
		}
		if i-start >= shortest {
			f(start, text[start:i])
		}
		start = i + 1
	}
}

func alnum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

// fromBase64 decodes every run, of either alphabet, from an offset: what comes
// before an encoded value often belongs to the same alphabet.
func fromBase64(text []byte, offset int, t *trace) (decoded []byte) {
	runs(text, 6, func(c byte) bool { return alnum(c) || c == '+' || c == '/' || c == '-' || c == '_' }, func(start int, run []byte) {
		if offset >= len(run) {
			return
		}
		in := bytes.Clone(run[offset:])
		if len(in)%4 == 1 {
			in = in[:len(in)-1]
		}
		for i, c := range in {
			switch c {
			case '-':
				in[i] = '+'
			case '_':
				in[i] = '/'
			}
		}
		out, err := base64.RawStdEncoding.AppendDecode(nil, in)
		if err != nil {
			return
		}
		decoded = append(append(decoded, out...), '\n')
		// Byte k is made of the characters that hold its eight bits.
		for k := range out {
			t.wrote(start+offset+k*8/6, start+offset+(k*8+7)/6+1)
		}
		t.wrote(start+len(run), start+len(run))
	})
	return decoded
}

func fromHex(text []byte, offset int, t *trace) []byte {
	var out []byte
	isHex := func(c byte) bool { return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' }
	runs(text, 8, isHex, func(start int, run []byte) {
		if offset >= len(run) {
			return
		}
		in := run[offset:]
		if decoded, err := hex.AppendDecode(nil, in[:len(in)/2*2]); err == nil {
			out = append(append(out, decoded...), '\n')
			for k := range decoded {
				t.wrote(start+offset+2*k, start+offset+2*k+2)
			}
			t.wrote(start+len(run), start+len(run))
		}
	})
	return out
}
