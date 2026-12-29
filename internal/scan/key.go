package scan

import (
	"bytes"
	"encoding/base64"
	"regexp"
)

var (
	begin = regexp.MustCompile(`-----BEGIN [A-Za-z0-9 ]*PRIVATE KEY[A-Za-z0-9 ]*-----`)
	armor = regexp.MustCompile(`-----(?:BEGIN|END)[A-Za-z0-9 ]*-----`)
)

// keyBodies takes a secret that holds private keys apart: what each key holds
// after the part every key of its kind starts with, and what stands around
// them. The breaks may be real, written out or missing. It reports false when
// no key has a body long enough to tell it by.
func keyBodies(secret []byte) ([][]byte, bool) {
	if !bytes.Contains(secret, []byte("PRIVATE KEY")) || !armor.Match(secret) {
		return nil, false
	}
	text := bytes.Clone(secret)
	defer func() { clear(text) }()
	for _, written := range []string{`\r`, `\n`} {
		spaced := bytes.ReplaceAll(text, []byte(written), []byte(" "))
		clear(text)
		text = spaced
	}
	var keys [][]byte
	var around []byte
	for rest := text; ; {
		at := begin.FindIndex(rest)
		if at == nil {
			around = append(around, rest...)
			break
		}
		around = append(around, rest[:at[0]]...)
		block, next := rest[at[1]:], []byte(nil)
		if end := armor.FindIndex(block); end != nil {
			block, next = block[:end[0]], block[end[1]:]
		}
		body := compact(block, nil)
		if skip := framing(body); len(body)-skip >= piece {
			keys = append(keys, body[skip:])
		}
		rest = next
	}
	if len(keys) == 0 {
		clear(around)
		return nil, false
	}
	rest := compact(armor.ReplaceAll(around, []byte(" ")), nil)
	clear(around)
	if len(rest) >= piece {
		keys = append(keys, rest)
	}
	return keys, true
}

// framing is how many characters of a key's base64 say only what kind of key it
// is. Text that is no DER has none that can be told, so all of it is kept.
func framing(body []byte) int {
	der := make([]byte, 192)
	defer clear(der)
	n, err := base64.StdEncoding.Decode(der, body[:min(len(body), 256)&^3])
	if err != nil {
		return 0
	}
	// Rounded up: a character that holds any framing is left out.
	return min((derFraming(der[:n])*4+2)/3, len(body))
}

// derFraming walks the start of a DER key to the first value that differs from
// key to key: the modulus, the private number or the seed.
func derFraming(der []byte) int {
	wrapped := false
	for at := 0; at+2 <= len(der); {
		tag, size, content, ok := element(der, at)
		switch {
		case !ok:
			return 0
		case tag == 0x30:
			at = content
		case tag == 0x02 && size == 1, tag == 0x05, tag == 0x06:
			at = content + size
		case tag == 0x04 && !wrapped && wraps(der, content, size):
			at, wrapped = content, true
		case tag == 0x02:
			if content < len(der) && der[content] == 0 {
				content++
			}
			return content
		case tag == 0x04:
			return content
		default:
			return 0
		}
	}
	return 0
}

// element reads the tag and length at a place in DER.
func element(der []byte, at int) (tag byte, size, content int, ok bool) {
	if at+2 > len(der) {
		return 0, 0, 0, false
	}
	tag, size, content = der[at], int(der[at+1]), at+2
	if size < 0x80 {
		return tag, size, content, true
	}
	n := size & 0x7f
	if n < 1 || n > 2 || content+n > len(der) {
		return 0, 0, 0, false
	}
	size = 0
	for _, b := range der[content : content+n] {
		size = size<<8 | int(b)
	}
	return tag, size, content + n, true
}

// wraps reports an octet string that holds one more DER value and nothing else.
func wraps(der []byte, at, size int) bool {
	tag, inner, content, ok := element(der, at)
	return ok && (tag == 0x30 || tag == 0x04) && content-at+inner == size
}
