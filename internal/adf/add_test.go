package adf

import (
	"strings"
	"testing"
)

// The counts of several documents add up, and the types they did not know are
// listed once.
func TestReadingsAddUp(t *testing.T) {
	a := read(t, `{"type":"doc","content":[{"type":"futureWidget","content":[{"type":"text","text":"one"}]},{"type":"media","attrs":{"id":"m1"}}]}`)
	b := read(t, `{"type":"doc","content":[{"type":"futureWidget","content":[{"type":"text","text":"two"}]},{"type":"otherWidget"}]}`)
	var all Reading
	all.Add(a)
	all.Add(b)
	if all.UnknownNodes != 3 || all.UnknownTypes != 2 || all.Media != 1 {
		t.Errorf("counts: %+v", all)
	}
	notes := strings.Join(all.Notes(), "\n")
	if !strings.Contains(notes, "3 nodes of a type this reader does not know were read through: futureWidget, otherWidget") {
		t.Errorf("notes: %q", notes)
	}
}
