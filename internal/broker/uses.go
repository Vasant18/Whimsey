//go:build unix

package broker

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/Vasant18/whimsey/internal/clock"
	"github.com/Vasant18/whimsey/internal/statefs"
)

const (
	usesSchema = "whimsey.entries/1"
	usesName   = "entries.json"
	// A use is written when the last one on disk is at least this old.
	useEvery = time.Minute
)

type usesFile struct {
	Schema string           `json:"schema"`
	Used   map[string]int64 `json:"used"`
}

// uses is when each credential was last used.
type uses struct {
	mu    sync.Mutex
	dir   *statefs.Dir
	clock clock.Clock
	used  map[string]int64
}

func readUses(dir *statefs.Dir) (map[string]int64, error) {
	f := usesFile{}
	found, err := load(dir, usesName, &f)
	if err != nil {
		return nil, err
	}
	if found && (f.Schema != usesSchema || f.Used == nil) {
		return nil, fmt.Errorf("broker: %s is not %s", usesName, usesSchema)
	}
	if f.Used == nil {
		f.Used = map[string]int64{}
	}
	return f.Used, nil
}

func openUses(dir *statefs.Dir, clk clock.Clock) (*uses, error) {
	used, err := readUses(dir)
	if err != nil {
		return nil, err
	}
	return &uses{dir: dir, clock: clk, used: used}, nil
}

// mark keeps only the credentials in use now, so removed names do not pile up.
func (u *uses) mark(name string, known []string) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	now := u.clock.Now().UnixMilli()
	if last, ok := u.used[name]; ok && now >= last && now-last < useEvery.Milliseconds() {
		return nil
	}
	next := maps.Clone(u.used)
	maps.DeleteFunc(next, func(n string, _ int64) bool { return !slices.Contains(known, n) })
	next[name] = now
	if err := save(u.dir, usesName, usesFile{usesSchema, next}); err != nil {
		return err
	}
	u.used = next
	return nil
}

// LastUsed reads, without the lock, when each credential of a data directory was
// last used, to about a minute.
func LastUsed(dataDir string) (map[string]int64, error) {
	data, err := statefs.Open(dataDir)
	if err != nil {
		return nil, fmt.Errorf("broker: the data directory: %w", err)
	}
	defer data.Close()
	names, err := data.Names()
	if err != nil {
		return nil, err
	}
	if !slices.Contains(names, stateDir) {
		return map[string]int64{}, nil
	}
	dir, err := data.Sub(stateDir)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	used, err := readUses(dir)
	if err != nil {
		return nil, errors.New("broker: the record of last use cannot be read")
	}
	return used, nil
}
