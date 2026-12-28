// Package clock is the only place Whimsey reads the time, so expiry, taint and
// daily limits can be tested.
package clock

import (
	"sync"
	"time"
)

// Clock tells the time, in UTC.
type Clock interface {
	Now() time.Time
}

// System reads the operating system's clock.
type System struct{}

func (System) Now() time.Time { return time.Now().UTC() }

// Manual is a clock a test moves by hand. It is safe for concurrent use.
type Manual struct {
	mu  sync.Mutex
	now time.Time
}

// NewManual starts a Manual clock at t.
func NewManual(t time.Time) *Manual { return &Manual{now: t} }

func (m *Manual) Now() time.Time {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.now.UTC()
}

// Advance moves the clock by d, which may be negative: real clocks jump back.
func (m *Manual) Advance(d time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.now = m.now.Add(d)
}
