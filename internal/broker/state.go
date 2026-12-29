//go:build unix

package broker

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/Vasant18/whimsey/internal/clock"
	"github.com/Vasant18/whimsey/internal/statefs"
	"github.com/Vasant18/whimsey/internal/strictjson"
)

const (
	taintSchema  = "whimsey.taint/1"
	limitsSchema = "whimsey.limits/1"
	taintName    = "taint.json"
	limitsName   = "limits.json"
	maxState     = 4 << 20
)

// load reads a small state file. A missing one is empty; a damaged one is an
// error, so that taint and counts are never lost quietly.
func load(dir *statefs.Dir, name string, into any) (bool, error) {
	data, err := dir.ReadFile(name, maxState)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err == nil {
		err = strictjson.Unmarshal(data, maxState, into)
	}
	if err != nil {
		return false, fmt.Errorf("broker: %s: %w", name, err)
	}
	return true, nil
}

func save(dir *statefs.Dir, name string, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return dir.WriteFile(name, data)
}

type taintFile struct {
	Schema string           `json:"schema"`
	Agents map[string]int64 `json:"agents"`
}

// taint is which agents have been shown text someone else wrote, and until when.
type taint struct {
	mu     sync.Mutex
	dir    *statefs.Dir
	clock  clock.Clock
	window time.Duration
	agents map[string]int64
}

func openTaint(dir *statefs.Dir, clk clock.Clock, window time.Duration) (*taint, error) {
	f := taintFile{}
	found, err := load(dir, taintName, &f)
	if err != nil {
		return nil, err
	}
	if found && (f.Schema != taintSchema || f.Agents == nil) {
		return nil, fmt.Errorf("broker: %s is not %s", taintName, taintSchema)
	}
	if f.Agents == nil {
		f.Agents = map[string]int64{}
	}
	return &taint{dir: dir, clock: clk, window: window, agents: f.Agents}, nil
}

func (t *taint) has(agent string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.agents[agent] > t.clock.Now().UnixMilli()
}

// write stores a changed copy, and takes it only once it is on disk.
func (t *taint) write(change func(map[string]int64)) error {
	next := maps.Clone(t.agents)
	now := t.clock.Now().UnixMilli()
	maps.DeleteFunc(next, func(_ string, until int64) bool { return until <= now })
	change(next)
	if err := save(t.dir, taintName, taintFile{taintSchema, next}); err != nil {
		return err
	}
	t.agents = next
	return nil
}

func (t *taint) mark(agent string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	until := t.clock.Now().Add(t.window).UnixMilli()
	return t.write(func(agents map[string]int64) { agents[agent] = max(agents[agent], until) })
}

func (t *taint) clear(agent string) (bool, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.agents[agent] <= t.clock.Now().UnixMilli() {
		return false, nil
	}
	return true, t.write(func(agents map[string]int64) { delete(agents, agent) })
}

// Taint is one tainted agent.
type Taint struct {
	Agent   string `json:"agent"`
	UntilMs int64  `json:"until_ms"`
}

func (t *taint) list() []Taint {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.clock.Now().UnixMilli()
	out := []Taint{}
	for _, agent := range slices.Sorted(maps.Keys(t.agents)) {
		if until := t.agents[agent]; until > now {
			out = append(out, Taint{agent, until})
		}
	}
	return out
}

// Limits are Whimsey's own, which only ever refuse.
type Limits struct {
	CallsPerMinute, ExternalWritesPerDay, HeldPerAgent, HeldTotal int
}

// DefaultLimits are the limits of a configuration that names none.
var DefaultLimits = Limits{CallsPerMinute: 60, ExternalWritesPerDay: 20, HeldPerAgent: 20, HeldTotal: 200}

type limitsFile struct {
	Schema         string           `json:"schema"`
	Day            string           `json:"day"`
	ExternalWrites map[string]int64 `json:"external_writes"`
}

type rateKey struct{ agent, connection string }

// limits counts calls a minute in memory and external writes a day on disk.
type limits struct {
	mu     sync.Mutex
	dir    *statefs.Dir
	clock  clock.Clock
	most   Limits
	recent map[rateKey][]time.Time
	day    string
	writes map[string]int64
}

func openLimits(dir *statefs.Dir, clk clock.Clock, most Limits) (*limits, error) {
	f := limitsFile{}
	found, err := load(dir, limitsName, &f)
	if err != nil {
		return nil, err
	}
	if found && (f.Schema != limitsSchema || f.ExternalWrites == nil || len(f.Day) != len(time.DateOnly)) {
		return nil, fmt.Errorf("broker: %s is not %s", limitsName, limitsSchema)
	}
	if f.ExternalWrites == nil {
		f.ExternalWrites = map[string]int64{}
	}
	return &limits{dir: dir, clock: clk, most: most, recent: map[rateKey][]time.Time{}, day: f.Day, writes: f.ExternalWrites}, nil
}

// call counts one call, or says how long until one may be made.
func (l *limits) call(agent, connection string) (retryAfterS int64, ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.clock.Now()
	key := rateKey{agent, connection}
	// A call stamped after now means the clock went back; it still counts.
	recent := slices.DeleteFunc(l.recent[key], func(at time.Time) bool { return now.Sub(at) >= time.Minute })
	l.recent[key] = recent
	if len(recent) >= l.most.CallsPerMinute {
		return max(1, min(60, int64((time.Minute-now.Sub(recent[0]))/time.Second)+1)), false
	}
	l.recent[key] = append(recent, now)
	return 0, true
}

// today is the day being counted, which never goes back with the clock.
func (l *limits) today() string {
	return max(l.day, l.clock.Now().UTC().Format(time.DateOnly))
}

func (l *limits) written(agent string) int64 {
	if l.today() != l.day {
		return 0
	}
	return l.writes[agent]
}

func (l *limits) writeLeft(agent string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.written(agent) < int64(l.most.ExternalWritesPerDay)
}

var errDailyLimit = errors.New("broker: the daily limit of external writes is reached")

// takeWrite counts one external write and returns once the count is on disk.
func (l *limits) takeWrite(agent string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.written(agent) >= int64(l.most.ExternalWritesPerDay) {
		return errDailyLimit
	}
	day := l.today()
	next := map[string]int64{}
	if day == l.day {
		next = maps.Clone(l.writes)
	}
	next[agent]++
	if err := save(l.dir, limitsName, limitsFile{limitsSchema, day, next}); err != nil {
		return err
	}
	l.day, l.writes = day, next
	return nil
}
