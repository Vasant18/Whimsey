//go:build unix

package login

import (
	"encoding/json"
	"sync"

	"github.com/Vasant18/whimsey/internal/clock"
	"github.com/Vasant18/whimsey/internal/statefs"
)

const journalName = "journal.jsonl"

type counted struct {
	n     int
	since int64
}

// journal is state_dir/journal.jsonl: what the helper did, in fixed words and
// numbers. Nothing from a request, an answer or AgentShield's error goes in it.
// Requests are summarised, so that a flood cannot fill the disk.
type journal struct {
	clk clock.Clock
	log *statefs.Log
	dir *statefs.Dir

	mu      sync.Mutex
	seq     int
	refused map[string]*counted
	sent    struct {
		counted
		in, out, retried int
	}
}

func openJournal(dir string, clk clock.Clock) (*journal, error) {
	d, err := statefs.Create(dir)
	if err != nil {
		return nil, err
	}
	log, err := d.Append(journalName)
	if err != nil {
		d.Close()
		return nil, err
	}
	return &journal{clk: clk, log: log, dir: d, refused: map[string]*counted{}}, nil
}

func (j *journal) close() {
	j.log.Close()
	j.dir.Close()
}

// write appends one record. A journal that cannot be written does not stop the
// helper: it is an account, and not evidence.
func (j *journal) write(kind string, body map[string]any) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.writeLocked(kind, body)
}

func (j *journal) writeLocked(kind string, body map[string]any) error {
	j.seq++
	line, err := json.Marshal(struct {
		Seq    int            `json:"seq"`
		TimeMs int64          `json:"time_ms"`
		Kind   string         `json:"kind"`
		Body   map[string]any `json:"body"`
	}{j.seq, j.clk.Now().UnixMilli(), kind, body})
	if err != nil {
		return err
	}
	return j.log.Append(append(line, '\n'))
}

// refuse counts a request that was refused, by a fixed reason.
func (j *journal) refuse(reason string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	c := j.refused[reason]
	if c == nil {
		c = &counted{since: j.clk.Now().UnixMilli()}
		j.refused[reason] = c
	}
	c.n++
}

// forwarded counts a request that was sent to Whimsey and answered.
func (j *journal) forwarded(in, out int, retried bool) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.sent.n == 0 {
		j.sent.since = j.clk.Now().UnixMilli()
	}
	j.sent.n++
	j.sent.in += in
	j.sent.out += out
	if retried {
		j.sent.retried++
	}
}

// flush writes the counts of the window that ends now, and starts a new one.
func (j *journal) flush() {
	j.mu.Lock()
	defer j.mu.Unlock()
	for _, reason := range sortedKeys(j.refused) {
		c := j.refused[reason]
		j.writeLocked("request.refused.summary", map[string]any{"reason": reason, "count": c.n, "since_ms": c.since})
	}
	j.refused = map[string]*counted{}
	if s := j.sent; s.n > 0 {
		j.writeLocked("request.forwarded.summary", map[string]any{
			"count": s.n, "since_ms": s.since, "bytes_in": s.in, "bytes_out": s.out, "retried_after_401": s.retried,
		})
	}
	j.sent = struct {
		counted
		in, out, retried int
	}{}
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	for i := 1; i < len(keys); i++ {
		for k := i; k > 0 && keys[k] < keys[k-1]; k-- {
			keys[k], keys[k-1] = keys[k-1], keys[k]
		}
	}
	return keys
}
