//go:build unix

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/decisions"
)

type row struct {
	Seq    int64  `json:"seq"`
	Prev   string `json:"prev"`
	TimeMs int64  `json:"time_ms"`
	Kind   string `json:"kind"`
	Body   string `json:"body"`
	Hash   string `json:"hash"`
}

// sealed is one record with the hash its own content has.
func sealed(seq int64, prev, body string) row {
	r := row{Seq: seq, Prev: prev, TimeMs: 1000, Kind: "decision", Body: body}
	sum := sha256.Sum256(fmt.Appendf(nil, "veil decision record v1\x00%d\n%s\n%d\n%s\n%s", r.Seq, r.Prev, r.TimeMs, r.Kind, r.Body))
	r.Hash = hex.EncodeToString(sum[:])
	return r
}

// chained builds records as AgentShield chains them.
func chained(bodies ...string) []row {
	prev := strings.Repeat("0", 64)
	var out []row
	for i, body := range bodies {
		out = append(out, sealed(int64(i+1), prev, body))
		prev = out[i].Hash
	}
	return out
}

func page(t *testing.T, rows ...row) string {
	t.Helper()
	data, err := json.Marshal(map[string]any{"records": rows, "head": nil})
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func allowed(plane, decision, tool string) string {
	data, _ := json.Marshal(map[string]string{"plane": plane, "agent": "a", "jti": "j", "server": "github", "tool": tool,
		"args_sha256": "h", "decision": decision, "step": "role"})
	return string(data)
}

// Each allow counts once, however often the export holds its record.
func TestAnExportIsCountedOnceAndCheckedWhole(t *testing.T) {
	rows := chained(allowed("whimsey", "allow", "get_issue"), allowed("whimsey", "deny", "get_issue"),
		allowed("laptop", "allow", "get_issue"), allowed("whimsey", "allow", "get_issue"))
	count := func(export string) (map[decisions.Key]int, error) {
		return decisions.Allows([]byte(export), "whimsey")
	}
	key := decisions.Key{Agent: "a", JTI: "j", Connection: "github", Tool: "get_issue", ArgsSHA256: "h", Step: "role"}
	for name, export := range map[string]string{
		"once":              page(t, rows...),
		"the page twice":    page(t, rows...) + "\n" + page(t, rows...),
		"overlapping pages": page(t, rows[:3]...) + page(t, rows[1:]...),
		"out of order":      page(t, rows[2:]...) + page(t, rows[:2]...),
		"a record repeated": page(t, rows[0], rows[0], rows[1], rows[2], rows[3], rows[3]),
	} {
		got, err := count(export)
		if err != nil || len(got) != 1 || got[key] != 2 {
			t.Errorf("%s: %v %v", name, got, err)
		}
	}
	// A stretch from the middle of the log is one too.
	if got, err := count(page(t, rows[1:]...)); err != nil || got[key] != 1 {
		t.Error("a stretch: ", got, err)
	}
	other := chained(allowed("whimsey", "allow", "comment_issue"))[0]
	changed := rows[1]
	changed.Body = allowed("whimsey", "allow", "get_issue")
	relinked := rows[3]
	relinked.Prev = rows[1].Hash
	renumbered := rows[3]
	renumbered.Seq = 9
	for name, export := range map[string]string{
		"two records of one number": page(t, rows...) + page(t, other),
		"a body that was changed":   page(t, rows[0], changed, rows[2], rows[3]),
		"a record missing":          page(t, rows[0], rows[2], rows[3]),
		"a link that was changed":   page(t, rows[0], rows[1], rows[2], relinked),
		"a number that was changed": page(t, rows[0], rows[1], rows[2], renumbered),
		"a first record not first":  page(t, row{Seq: 1, Prev: rows[0].Hash, Kind: "decision", Body: "{}", Hash: rows[1].Hash}),
		// Each of these has a right hash, so only one rule can refuse it.
		"another last record beside the first": page(t, rows...) + page(t, sealed(4, rows[2].Hash, allowed("whimsey", "allow", "comment_issue"))),
		"a number skipped":                     page(t, append(append([]row(nil), rows...), sealed(6, rows[3].Hash, "{}"))...),
		"a link to the wrong record":           page(t, rows[0], rows[1], rows[2], sealed(4, rows[1].Hash, "{}")),
		"a first record that follows one":      page(t, sealed(1, rows[0].Hash, "{}")),
	} {
		if _, err := count(export); err == nil || !errors.Is(err, decisions.ErrBroken) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, bad := range []string{"x", `{"records":1}`, `{"records":[{"seq":"1"}]}`, page(t, chained("x")...)} {
		if _, err := count(bad); err == nil || errors.Is(err, decisions.ErrBroken) {
			t.Errorf("%.40s: %v", bad, err)
		}
	}
}

// The command says which way an export is no good.
func TestVerifyRefusesAnExportThatDoesNotChain(t *testing.T) {
	e := setup(t)
	e.ok("", "init", "--key", "keyfile")
	rows := chained(allowed("whimsey", "allow", "get_issue"), allowed("whimsey", "deny", "get_issue"))
	file := filepath.Join(e.dir, "decisions.json")
	for export, want := range map[string]int{page(t, rows...): 0, page(t, rows...) + page(t, rows...): 0,
		page(t, rows[1], row{Seq: 2, Kind: "decision", Body: "{}"}): 3, "junk": 2} {
		if err := os.WriteFile(file, []byte(export), 0o600); err != nil {
			t.Fatal(err)
		}
		e.exit(want, "", "log", "verify", "--decisions", file)
	}
}
