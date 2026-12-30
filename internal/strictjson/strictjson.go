// Package strictjson decodes JSON that has only one reading, and writes the
// canonical bytes that are hashed, approved and sealed.
package strictjson

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// MaxDepth is how many objects and lists may be inside one another.
const MaxDepth = 64

// Reason says why input was refused.
type Reason string

const (
	ReasonSize           Reason = "size"
	ReasonSyntax         Reason = "syntax"
	ReasonUTF8           Reason = "utf8"
	ReasonDepth          Reason = "depth"
	ReasonDuplicateKey   Reason = "duplicate_key"
	ReasonCaseVariantKey Reason = "case_variant_key"
	ReasonNumber         Reason = "number"
	ReasonTrailing       Reason = "trailing_data"
	ReasonUnknownKey     Reason = "unknown_key"
	ReasonNull           Reason = "null"
	ReasonType           Reason = "type"
	ReasonValues         Reason = "values"
)

var messages = map[Reason]string{
	ReasonSize:           "the input is too large",
	ReasonSyntax:         "not valid JSON",
	ReasonUTF8:           "not valid UTF-8",
	ReasonDepth:          "nested more than " + strconv.Itoa(MaxDepth) + " levels",
	ReasonDuplicateKey:   "an object key is repeated",
	ReasonCaseVariantKey: "two object keys differ only in case",
	ReasonNumber:         "a number is not a plain 64-bit integer",
	ReasonTrailing:       "there is data after the value",
	ReasonValues:         "more than " + strconv.Itoa(MaxAnswerValues) + " values",
	ReasonUnknownKey:     "an object has an unknown key",
	ReasonNull:           "null is not allowed",
	ReasonType:           "a value has the wrong type",
}

// Error never quotes the input: it may hold a secret, in a key as well as in a
// value.
type Error struct {
	Reason Reason
	Offset int64
	detail string
	// Limit is the depth that was over, where a decoder was given its own.
	Limit int
}

func (e *Error) Error() string {
	msg := messages[e.Reason]
	if e.Reason == ReasonDepth && e.Limit > 0 {
		msg = "nested more than " + strconv.Itoa(e.Limit) + " levels"
	}
	if e.detail != "" {
		msg += ": " + e.detail
	}
	if e.Offset > 0 {
		msg += " (near byte " + strconv.FormatInt(e.Offset, 10) + ")"
	}
	return "json: " + msg
}

// Decode reads exactly one value: nil, bool, string, int64, []any or
// map[string]any. Input longer than maxBytes is refused.
func Decode(data []byte, maxBytes int) (any, error) {
	return read(data, maxBytes, false, MaxDepth)
}

// MaxAnswerValues bounds the values of one answer: each takes far more memory
// than the bytes it came as.
const MaxAnswerValues = 250_000

// DecodeAnswer is Decode for what a provider answered: a number may also come
// as a Number or an Overlong, and there are at most MaxAnswerValues values.
func DecodeAnswer(data []byte, maxBytes int) (any, error) {
	return read(data, maxBytes, true, MaxDepth)
}

// DecodeAnswerDeep is DecodeAnswer for an answer that holds a tree of its own,
// which may be nested up to depth levels.
func DecodeAnswerDeep(data []byte, maxBytes, depth int) (any, error) {
	return read(data, maxBytes, true, depth)
}

func read(data []byte, maxBytes int, answer bool, depth int) (any, error) {
	if len(data) > maxBytes {
		return nil, &Error{Reason: ReasonSize, detail: fmt.Sprintf("%d bytes, over the limit of %d", len(data), maxBytes)}
	}
	if !utf8.Valid(data) {
		return nil, &Error{Reason: ReasonUTF8}
	}
	d := &decoder{Decoder: jsontext.NewDecoder(bytes.NewReader(data), jsontext.AllowDuplicateNames(true)), answer: answer, depth: depth}
	v, err := d.value(0)
	if err != nil {
		return nil, err
	}
	if _, err := d.ReadToken(); err != io.EOF {
		return nil, d.fail(ReasonTrailing)
	}
	return v, nil
}

type decoder struct {
	*jsontext.Decoder
	answer bool
	values int
	depth  int
}

func (d *decoder) fail(r Reason) error {
	return &Error{Reason: r, Offset: d.InputOffset(), Limit: d.depth}
}

func (d *decoder) value(depth int) (any, error) {
	if d.values++; d.answer && d.values > MaxAnswerValues {
		return nil, d.fail(ReasonValues)
	}
	tok, err := d.ReadToken()
	if err != nil {
		return nil, d.fail(ReasonSyntax)
	}
	switch tok.Kind() {
	case 'n':
		return nil, nil
	case 't':
		return true, nil
	case 'f':
		return false, nil
	case '"':
		return tok.String(), nil
	case '0':
		return d.number(tok.String())
	case '{':
		if depth++; depth > d.depth {
			return nil, d.fail(ReasonDepth)
		}
		return d.object(depth)
	case '[':
		if depth++; depth > d.depth {
			return nil, d.fail(ReasonDepth)
		}
		return d.list(depth)
	}
	return nil, d.fail(ReasonSyntax)
}

func (d *decoder) number(text string) (any, error) {
	if text != "-0" && !strings.ContainsAny(text, ".eE") {
		if n, err := strconv.ParseInt(text, 10, 64); err == nil {
			return n, nil
		}
	}
	switch {
	case !d.answer:
		return nil, d.fail(ReasonNumber)
	case !within(text):
		return Overlong{text}, nil
	}
	return Number(text), nil
}

func (d *decoder) object(depth int) (any, error) {
	m := map[string]any{}
	seen := map[string]string{}
	for d.PeekKind() != '}' {
		tok, err := d.ReadToken()
		if err != nil || tok.Kind() != '"' {
			return nil, d.fail(ReasonSyntax)
		}
		key := tok.String()
		folded := fold(key)
		if first, ok := seen[folded]; ok {
			if first == key {
				return nil, d.fail(ReasonDuplicateKey)
			}
			return nil, d.fail(ReasonCaseVariantKey)
		}
		seen[folded] = key
		if m[key], err = d.value(depth); err != nil {
			return nil, err
		}
	}
	if _, err := d.ReadToken(); err != nil {
		return nil, d.fail(ReasonSyntax)
	}
	return m, nil
}

func (d *decoder) list(depth int) (any, error) {
	l := []any{}
	for d.PeekKind() != ']' {
		v, err := d.value(depth)
		if err != nil {
			return nil, err
		}
		l = append(l, v)
	}
	if _, err := d.ReadToken(); err != nil {
		return nil, d.fail(ReasonSyntax)
	}
	return l, nil
}

// fold maps keys that strings.EqualFold calls equal to the same string.
func fold(s string) string {
	return strings.Map(func(r rune) rune {
		least := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			least = min(least, f)
		}
		return least
	}, s)
}

// Canonical writes a tree as encoding/json does, which is the form AgentShield
// hashes. It refuses anything Decode would not give back unchanged, so floats
// and other Go types cannot slip into a hashed or approved value.
func Canonical(v any) ([]byte, error) {
	return write(v, false, MaxDepth)
}

// CanonicalAnswer is Canonical for a result that is shown and never hashed: it
// also writes a Number.
func CanonicalAnswer(v any) ([]byte, error) {
	return write(v, true, MaxDepth)
}

// CanonicalAnswerDeep is CanonicalAnswer for a tree that DecodeAnswerDeep read.
func CanonicalAnswerDeep(v any, depth int) ([]byte, error) {
	return write(v, true, depth)
}

func write(v any, answer bool, limit int) ([]byte, error) {
	if err := check(v, 0, limit, answer); err != nil {
		return nil, err
	}
	return json.Marshal(v)
}

func check(v any, depth, limit int, answer bool) error {
	switch t := v.(type) {
	case nil, bool, int64:
		return nil
	case Number:
		if _, err := t.MarshalJSON(); answer && err == nil {
			return nil
		}
		return &Error{Reason: ReasonNumber}
	case string:
		if !utf8.ValidString(t) {
			return &Error{Reason: ReasonUTF8}
		}
		return nil
	case []any:
		if t == nil {
			return &Error{Reason: ReasonNull, detail: "a nil list"}
		}
		if depth++; depth > limit {
			return &Error{Reason: ReasonDepth, Limit: limit}
		}
		for _, x := range t {
			if err := check(x, depth, limit, answer); err != nil {
				return err
			}
		}
		return nil
	case map[string]any:
		if t == nil {
			return &Error{Reason: ReasonNull, detail: "a nil object"}
		}
		if depth++; depth > limit {
			return &Error{Reason: ReasonDepth, Limit: limit}
		}
		seen := make(map[string]bool, len(t))
		for k, x := range t {
			if !utf8.ValidString(k) {
				return &Error{Reason: ReasonUTF8}
			}
			folded := fold(k)
			if seen[folded] {
				return &Error{Reason: ReasonCaseVariantKey}
			}
			seen[folded] = true
			if err := check(x, depth, limit, answer); err != nil {
				return err
			}
		}
		return nil
	}
	return &Error{Reason: ReasonType, detail: fmt.Sprintf("%T has no canonical form", v)}
}

// Hash is the lowercase hex SHA-256 of canonical bytes.
func Hash(canonical []byte) string {
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:])
}

// Unmarshal decodes into a struct with the rules of Decode, and also refuses
// null and keys the struct does not name exactly.
func Unmarshal(data []byte, maxBytes int, into any) error {
	tree, err := Decode(data, maxBytes)
	if err != nil {
		return err
	}
	if hasNull(tree) {
		return &Error{Reason: ReasonNull}
	}
	err = jsonv2.Unmarshal(data, into, jsonv2.RejectUnknownMembers(true))
	switch {
	case err == nil:
		return nil
	case errors.Is(err, jsonv2.ErrUnknownName):
		return &Error{Reason: ReasonUnknownKey}
	}
	return &Error{Reason: ReasonType}
}

func hasNull(v any) bool {
	switch t := v.(type) {
	case nil:
		return true
	case []any:
		for _, x := range t {
			if hasNull(x) {
				return true
			}
		}
	case map[string]any:
		for _, x := range t {
			if hasNull(x) {
				return true
			}
		}
	}
	return false
}
