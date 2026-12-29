// Package decisions reads an export of AgentShield's decision log, so that
// each call Whimsey recorded can be matched to the decision that allowed it.
package decisions

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
)

// The domain of a record's hash, and the hash before the first record.
const recordDomain = "veil decision record v1\x00"

var genesis = strings.Repeat("0", 64)

// ErrBroken is an export whose records are not one unbroken chain.
var ErrBroken = errors.New("decisions: the export's records are not one unbroken chain")

// ErrFormat is a file that is not an export.
var ErrFormat = errors.New("decisions: not a decision export: the JSON answers of GET /v1/decisions")

// Key is what joins a recorded call to a decision.
type Key struct{ Agent, JTI, Connection, Tool, ArgsSHA256, Step string }

type record struct {
	Seq    int64  `json:"seq"`
	Prev   string `json:"prev"`
	TimeMs int64  `json:"time_ms"`
	Kind   string `json:"kind"`
	Body   string `json:"body"`
	Hash   string `json:"hash"`
}

func (r record) sum() string {
	h := sha256.New()
	h.Write([]byte(recordDomain))
	fmt.Fprintf(h, "%d\n%s\n%d\n%s\n", r.Seq, r.Prev, r.TimeMs, r.Kind)
	h.Write([]byte(r.Body))
	return hex.EncodeToString(h.Sum(nil))
}

// records reads the pages and returns each record once, in order, having
// checked that they chain. It does not check the control plane's signatures:
// veilctl decisions verify does.
func records(export []byte) ([]record, error) {
	found := map[int64]record{}
	d := json.NewDecoder(bytes.NewReader(export))
	for {
		var page struct {
			Records []record `json:"records"`
		}
		err := d.Decode(&page)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, ErrFormat
		}
		for _, r := range page.Records {
			if seen, ok := found[r.Seq]; ok && seen != r {
				return nil, fmt.Errorf("%w: two different records are numbered %d", ErrBroken, r.Seq)
			}
			found[r.Seq] = r
		}
	}
	all := make([]record, 0, len(found))
	for _, r := range found {
		all = append(all, r)
	}
	slices.SortFunc(all, func(a, b record) int { return cmp.Compare(a.Seq, b.Seq) })
	for i, r := range all {
		switch {
		case r.Seq < 1 || r.Hash != r.sum():
			return nil, fmt.Errorf("%w: record %d does not match its hash", ErrBroken, r.Seq)
		case r.Seq == 1 && r.Prev != genesis:
			return nil, fmt.Errorf("%w: the first record follows another", ErrBroken)
		case i > 0 && r.Seq != all[i-1].Seq+1:
			return nil, fmt.Errorf("%w: records after %d are missing", ErrBroken, all[i-1].Seq)
		case i > 0 && r.Prev != all[i-1].Hash:
			return nil, fmt.Errorf("%w: record %d does not follow the one before", ErrBroken, r.Seq)
		}
	}
	return all, nil
}

// Allows counts the calls an export shows as allowed for one data plane.
func Allows(export []byte, plane string) (map[Key]int, error) {
	all, err := records(export)
	if err != nil {
		return nil, err
	}
	allows := map[Key]int{}
	for _, r := range all {
		if r.Kind != "decision" {
			continue
		}
		var b struct {
			Plane    string `json:"plane"`
			Agent    string `json:"agent"`
			Server   string `json:"server"`
			Tool     string `json:"tool"`
			Args     string `json:"args_sha256"`
			Decision string `json:"decision"`
			Step     string `json:"step"`
			JTI      string `json:"jti"`
		}
		if json.Unmarshal([]byte(r.Body), &b) != nil {
			return nil, ErrFormat
		}
		if b.Plane == plane && b.Decision == "allow" {
			allows[Key{b.Agent, b.JTI, b.Server, b.Tool, b.Args, b.Step}]++
		}
	}
	return allows, nil
}
