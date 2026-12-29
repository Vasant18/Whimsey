package scan

import (
	"slices"
	"strings"
)

// wall is where two parts of a joined text meet, as it lies in one view of it:
// the bytes before lo come only from before it, those from hi on only from
// after it. A byte between them was made from both.
type wall struct{ lo, hi int }

// trace carries walls through one decoding. The decoder says for each byte it
// writes which bytes it read. A nil trace, with no walls to carry, does nothing.
type trace struct {
	in, out   []wall
	lo, hi, n int
}

func follow(walls []wall) *trace {
	if len(walls) == 0 {
		return nil
	}
	return &trace{in: walls, out: make([]wall, len(walls))}
}

// wrote notes the next byte written, made of the input from..to.
func (t *trace) wrote(from, to int) {
	if t == nil {
		return
	}
	for t.lo < len(t.in) && t.in[t.lo].lo < to {
		t.out[t.lo].lo = t.n
		t.lo++
	}
	for t.hi < len(t.in) && t.in[t.hi].hi <= from {
		t.out[t.hi].hi = t.n
		t.hi++
	}
	t.n++
}

// walls are where they lie in what was written.
func (t *trace) walls() []wall {
	if t == nil {
		return nil
	}
	for ; t.lo < len(t.in); t.lo++ {
		t.out[t.lo].lo = t.n
	}
	for ; t.hi < len(t.in); t.hi++ {
		t.out[t.hi].hi = t.n
	}
	return t.out
}

// crosses reports that start..end takes from both sides of a wall.
func crosses(walls []wall, start, end int) bool {
	at, _ := slices.BinarySearchFunc(walls, start, func(w wall, start int) int {
		if w.hi > start {
			return 1
		}
		return -1
	})
	return at < len(walls) && walls[at].lo < end
}

// Crossing searches the parts put end to end, through every decoding, for held
// secrets and token shapes. It reports whether anything found takes from more
// than one part, and each held secret seen.
func (s *Set) Crossing(parts []string) (hits []Hit, crossed bool, err error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if !s.open {
		return nil, false, ErrClosed
	}
	var walls []wall
	at := 0
	for i, part := range parts {
		if i > 0 {
			walls = append(walls, wall{at, at})
		}
		at += len(part)
	}
	text := strings.Join(parts, "")
	err = newWork(len(text)).walk([]byte(text), walls, "plain", 0, func(view []byte, walls []wall, encoding string) {
		t := follow(walls)
		searched := compact(view, t)
		within := t.walls()
		s.search(searched, func(label string, start, end int) {
			crossed = crossed || crosses(within, start, end)
			if h := (Hit{label, encoding}); !slices.Contains(hits, h) {
				hits = append(hits, h)
			}
		})
		t = follow(walls)
		shown := seen(view, nil, t)
		within = t.walls()
		for _, r := range every(shown) {
			crossed = crossed || crosses(within, r[0], r[1])
		}
	})
	return hits, crossed, err
}
