package strictjson

import (
	"errors"
	"regexp"
	"strconv"
	"strings"
)

// The most a number of a provider's answer may have to be kept.
const (
	MaxNumber   = 64  // characters
	MaxExponent = 400 // either way
)

// Number is a number of a provider's answer that is not a plain 64-bit integer,
// as it was written. Nothing that is hashed or approved takes one.
type Number string

// Overlong is a number over the limits. It has no written form; Text is for the
// search of secrets.
type Overlong struct{ Text string }

var numberText = regexp.MustCompile(`\A-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?\z`)

func within(text string) bool {
	if len(text) > MaxNumber {
		return false
	}
	i := strings.IndexAny(text, "eE")
	if i < 0 {
		return true
	}
	n, err := strconv.Atoi(text[i+1:])
	return err == nil && n >= -MaxExponent && n <= MaxExponent
}

var errNumber = errors.New("json: this number has no written form")

// MarshalJSON writes the number as it was read, and nothing that is not one.
func (n Number) MarshalJSON() ([]byte, error) {
	if !within(string(n)) || !numberText.MatchString(string(n)) {
		return nil, errNumber
	}
	return []byte(n), nil
}

func (Overlong) MarshalJSON() ([]byte, error) { return nil, errNumber }
