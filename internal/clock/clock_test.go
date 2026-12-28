package clock

import (
	"sync"
	"testing"
	"time"
)

func TestSystemIsUTC(t *testing.T) {
	if (System{}).Now().Location() != time.UTC {
		t.Fatal("System must answer in UTC")
	}
}

func TestManual(t *testing.T) {
	start := time.Date(2027, 1, 8, 10, 0, 0, 0, time.FixedZone("x", 5*3600))
	m := NewManual(start)
	if got := m.Now(); got.Location() != time.UTC || !got.Equal(start) {
		t.Fatalf("got %v", got)
	}
	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() {
			m.Advance(time.Second)
			m.Now()
		})
	}
	wg.Wait()
	if got := m.Now().Sub(start); got != 50*time.Second {
		t.Fatalf("advanced by %v", got)
	}
	m.Advance(-time.Hour)
	if !m.Now().Before(start) {
		t.Fatal("cannot move back")
	}
}
