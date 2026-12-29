package strictjson

import (
	"strings"
	"testing"
)

// Each value costs far more memory than its bytes, and an answer of millions
// of them would take the reader's.
func TestAnAnswerOfMillionsOfValuesIsNotRead(t *testing.T) {
	list := func(item string, n int) []byte {
		return []byte("[" + strings.TrimSuffix(strings.Repeat(item+",", n), ",") + "]")
	}
	for _, item := range []string{`1`, `""`, `{}`, `[]`, `{"a":1}`} {
		data := list(item, MaxAnswerValues)
		if _, err := DecodeAnswer(data, len(data)); err == nil {
			t.Errorf("%s: read", item)
		}
	}
	// The list and its items.
	if data := list(`1`, MaxAnswerValues-1); true {
		if _, err := DecodeAnswer(data, len(data)); err != nil {
			t.Errorf("at the limit: %v", err)
		}
	}
	// Requests are held by their size alone.
	data := list(`1`, MaxAnswerValues)
	if _, err := Decode(data, len(data)); err != nil {
		t.Errorf("a request: %v", err)
	}
}
