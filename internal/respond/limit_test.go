package respond

import (
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/model"
)

func listOf(item string, n int) string {
	return `{"list":[` + strings.TrimSuffix(strings.Repeat(item+",", n), ",") + `]}`
}

// An answer of the largest size holds millions of small values, and each one is
// copied through the searches and the cut.
func TestAnAnswerOfTooManyValuesIsRefused(t *testing.T) {
	for _, item := range []string{`1`, `"a"`, `true`, `null`, `{}`, `[]`} {
		n := (8<<20 - 16) / (len(item) + 1)
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		r, err := Process(reads("list"), answer(200, listOf(item, n)), known(t))
		runtime.ReadMemStats(&after)
		if code(err) != model.CodeUpstreamError || r.Data != nil {
			t.Errorf("%s: %v", item, err)
		}
		if spent := (after.TotalAlloc - before.TotalAlloc) >> 20; spent > 2500 {
			t.Errorf("%s: %d MB allocated", item, spent)
		}
	}
	_, err := Process(reads("list"), answer(200, listOf(`1`, 2*maxValues)), known(t))
	if err == nil || !strings.Contains(err.Error(), strconv.Itoa(maxValues)) {
		t.Errorf("the count is not reported: %v", err)
	}
	// The object, the list and the items are counted.
	if _, err = Process(reads("list"), answer(200, listOf(`1`, maxValues-2)), known(t)); err != nil {
		t.Errorf("at the limit: %v", err)
	}
	if _, err := Process(reads("list"), answer(200, listOf(`1`, maxValues-1)), known(t)); err == nil {
		t.Error("one over the limit is taken")
	}
	r := process(t, writes("list"), answer(200, listOf(`1`, maxValues)))
	if r.Data != nil || !noted(r, "accepted the call") {
		t.Errorf("a write: %v", r.Notes)
	}
}
