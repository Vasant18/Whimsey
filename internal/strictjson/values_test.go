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

// An answer that holds a tree of its own is read to the depth its reader was
// given, and over it says what the depth was.
func TestAnAnswerIsReadToTheDepthItWasGiven(t *testing.T) {
	const depth = 100
	lists := func(n int) []byte { return []byte(strings.Repeat("[", n) + strings.Repeat("]", n)) }
	for _, n := range []int{MaxDepth + 1, depth} {
		data := lists(n)
		if _, err := DecodeAnswerDeep(data, len(data), depth); err != nil {
			t.Errorf("%d levels of %d: %v", n, depth, err)
		}
		tree, _ := DecodeAnswerDeep(data, len(data), depth)
		if _, err := CanonicalAnswerDeep(tree, depth); err != nil {
			t.Errorf("%d levels written to %d: %v", n, depth, err)
		}
		if _, err := DecodeAnswer(data, len(data)); n > MaxDepth && reasonOf(err) != ReasonDepth {
			t.Errorf("%d levels by the usual depth: %v", n, err)
		}
	}
	data := lists(depth + 1)
	_, err := DecodeAnswerDeep(data, len(data), depth)
	if reasonOf(err) != ReasonDepth || !strings.Contains(err.Error(), "nested more than 100 levels") {
		t.Errorf("one over: %v", err)
	}
	over := any([]any{})
	for range depth {
		over = []any{over}
	}
	if _, err := CanonicalAnswerDeep(over, depth); reasonOf(err) != ReasonDepth || !strings.Contains(err.Error(), "nested more than 100 levels") {
		t.Errorf("a tree one over, written: %v", err)
	}
	if _, err := CanonicalAnswer(over); reasonOf(err) != ReasonDepth || !strings.Contains(err.Error(), "nested more than 64 levels") {
		t.Errorf("a tree over the usual depth, written: %v", err)
	}
}
