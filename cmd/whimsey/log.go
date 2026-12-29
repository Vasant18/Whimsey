//go:build unix

package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Vasant18/whimsey/internal/chain"
	"github.com/Vasant18/whimsey/internal/config"
	"github.com/Vasant18/whimsey/internal/decisions"
	"github.com/Vasant18/whimsey/internal/safeout"
	"github.com/Vasant18/whimsey/internal/strictjson"
)

const maxDecisions = 64 << 20

func formatKey(k ed25519.PublicKey) string { return chain.FormatPublicKey(k) }

func (c *cli) logVerify(args []string) error {
	fs := set("log verify")
	keyFile := fs.String("key", "", "")
	decisionFile := fs.String("decisions", "", "")
	savedFile := fs.String("checkpoint", "", "")
	var accepted spans
	fs.Var(&accepted, "accept-unproven", "")
	if _, err := exactly(fs, args, 0, "log verify [--key FILE] [--checkpoint FILE] [--decisions FILE] [--accept-unproven FROM-TO:HASH]..."); err != nil {
		return err
	}
	// An empty name would leave a check out and still pass.
	var empty string
	fs.Visit(func(f *flag.Flag) {
		if f.Name != "accept-unproven" && f.Value.String() == "" {
			empty = f.Name
		}
	})
	if empty != "" {
		return wrongUse("--%s needs a file", empty)
	}
	cfg, err := c.load()
	if err != nil {
		return err
	}
	options := chain.Options{}
	if *keyFile != "" {
		data, err := config.ReadFile(*keyFile, 4<<10)
		if err != nil {
			return fail(exitUsage, "log verify", err)
		}
		if options.Pinned, err = chain.ParsePublicKey(strings.TrimSpace(string(data))); err != nil {
			return fail(exitUsage, "log verify: the key file", err)
		}
	}
	if *savedFile != "" {
		data, err := config.ReadFile(*savedFile, 4<<10)
		if err != nil {
			return fail(exitUsage, "log verify", err)
		}
		// Never nil, which would be no checkpoint at all.
		options.Anchor = append([]byte{}, bytes.TrimSpace(data)...)
	}
	var allows map[decisions.Key]int
	if *decisionFile != "" {
		data, err := config.ReadFile(*decisionFile, maxDecisions)
		if err != nil {
			return fail(exitUsage, "log verify", err)
		}
		if allows, err = decisions.Allows(data, cfg.Plane); errors.Is(err, decisions.ErrBroken) {
			return fail(exitVerify, "log verify", err)
		} else if err != nil {
			return fail(exitUsage, "log verify", err)
		}
	}
	matched, unmatched := 0, []string{}
	hashes := map[int64]string{}
	options.Each = func(r chain.Record) error {
		hashes[r.Seq] = r.Hash
		// An export is let through by a decision, as a call is.
		if allows == nil || r.Kind != chain.KindCallIntent && r.Kind != chain.KindVaultExport {
			return nil
		}
		tree, err := strictjson.Decode([]byte(r.Body), len(r.Body))
		body, ok := tree.(map[string]any)
		if err != nil || !ok {
			return fmt.Errorf("record %d cannot be read", r.Seq)
		}
		text := func(key string) string { s, _ := body[key].(string); return s }
		key := decisions.Key{Agent: text("agent"), JTI: text("jti"), Connection: text("connection"), Tool: text("tool"),
			ArgsSHA256: text("effect_sha256"), Step: text("step")}
		if allows[key] == 0 {
			unmatched = append(unmatched, text("call_id"))
			return nil
		}
		allows[key]--
		matched++
		return nil
	}
	report, err := chain.Verify(cfg.DataDir, options)
	if err != nil {
		return fail(exitVerify, "log verify", err)
	}
	c.printf("verified %d records and %d checkpoints\nhead %s\n", report.Records, report.Checkpoints, report.Head)
	if len(report.LastCheckpoint) > 0 {
		c.printf("last checkpoint (keep it outside this host): %s\n", string(report.LastCheckpoint))
	}
	if report.Unsigned > 0 {
		c.printf("%d records after the last checkpoint can be cut without a trace\n", report.Unsigned)
	}
	if report.Torn {
		c.printf("the last line is cut short and was left out\n")
	}
	unaccepted := 0
	for _, s := range report.Unproven {
		this, note := span{s.From, s.To, hashes[s.To]}, ""
		if slices.Contains(accepted, this) {
			note = ", accepted"
		} else {
			unaccepted++
		}
		c.printf("UNPROVEN: records %d to %d (%d-%d:%s%s) may have been written by someone else\n",
			this.from, this.to, this.from, this.to, this.hash, note)
	}
	if options.Pinned == nil {
		c.note("checked against the keys in the data directory, which proves nothing against someone who can write there")
	}
	if allows != nil {
		c.printf("%d calls match an AgentShield decision\n", matched)
		for _, id := range unmatched {
			c.printf("NO DECISION: %s\n", id)
		}
		if len(unmatched) > 0 {
			return fail(exitVerify, "log verify", errors.New(strconv.Itoa(len(unmatched))+" calls have no decision that allowed them"))
		}
	}
	if unaccepted > 0 {
		return fail(exitVerify, "log verify", fmt.Errorf("%d ranges of records are unproven; once they are understood, name each with --accept-unproven", unaccepted))
	}
	return nil
}

// span is a range of records an operator has looked at, with the hash of the
// last one. That hash covers the ones before it, so the range accepts those
// records and no others under the same numbers.
type span struct {
	from, to int64
	hash     string
}

type spans []span

func (s *spans) String() string { return "" }

var spanForm = regexp.MustCompile(`^([1-9][0-9]{0,17})-([1-9][0-9]{0,17}):([0-9a-f]{64})$`)

func (s *spans) Set(v string) error {
	m := spanForm.FindStringSubmatch(v)
	if m == nil {
		return errors.New("an accepted range is FROM-TO:HASH, as log verify prints it")
	}
	from, _ := strconv.ParseInt(m[1], 10, 64)
	to, _ := strconv.ParseInt(m[2], 10, 64)
	if to < from {
		return errors.New("a range ends where it starts or later")
	}
	*s = append(*s, span{from, to, m[3]})
	return nil
}

// records runs each record of a chain that verifies past f, saying whether it
// is unproven. Nothing is shown from one that does not verify.
func (c *cli) records(f func(r chain.Record, unproven bool)) error {
	cfg, err := c.load()
	if err != nil {
		return err
	}
	var all []chain.Record
	report, err := chain.Verify(cfg.DataDir, chain.Options{Each: func(r chain.Record) error {
		all = append(all, r)
		return nil
	}})
	if err != nil {
		return fail(exitVerify, "the chain", err)
	}
	for _, s := range report.Unproven {
		c.note("warning: records %d to %d are unproven: they may have been written by someone else", s.From, s.To)
	}
	for _, r := range all {
		f(r, slices.ContainsFunc(report.Unproven, func(s chain.Span) bool { return r.Seq >= s.From && r.Seq <= s.To }))
	}
	return nil
}

func (c *cli) logShow(args []string) error {
	fs := set("log show")
	since := fs.String("since", "", "")
	call := fs.String("call", "", "")
	if _, err := exactly(fs, args, 0, "log show [--since T] [--call ID]"); err != nil {
		return err
	}
	var from int64
	if *since != "" {
		t, err := time.Parse(time.RFC3339, *since)
		if err != nil {
			return wrongUse("--since is a time such as 2026-12-29T10:00:00Z")
		}
		from = t.UnixMilli()
	}
	return c.records(func(r chain.Record, unproven bool) {
		if r.TimeMs < from || *call != "" && !strings.Contains(r.Body, `"call_id":"`+*call+`"`) {
			return
		}
		if unproven {
			c.printf("UNPROVEN ")
		}
		c.printf("%d  %s  %s  ", r.Seq, when(r.TimeMs), string(r.Kind))
		// The body is JSON, so it is made safe as JSON.
		fmt.Fprintf(c.out, "%s\n", safeout.JSON([]byte(r.Body)))
	})
}

func (c *cli) logExport(args []string) error {
	if _, err := exactly(set("log export"), args, 0, "log export"); err != nil {
		return err
	}
	var failed error
	err := c.records(func(r chain.Record, unproven bool) {
		data, err := json.Marshal(struct {
			chain.Record
			Unproven bool `json:"unproven,omitempty"`
		}{r, unproven})
		if err == nil {
			_, err = c.out.Write(append(safeout.JSON(data), '\n'))
		}
		failed = errors.Join(failed, err)
	})
	return errors.Join(err, failed)
}

func (c *cli) logRotateKey(args []string) error {
	if _, err := exactly(set("log rotate-key"), args, 0, "log rotate-key"); err != nil {
		return err
	}
	_, client, err := c.client()
	if err != nil {
		return err
	}
	var answer map[string]string
	if err := client.Post("/admin/log/rotate-key", nil, nil, &answer); err != nil {
		return err
	}
	c.printf("new public checkpoint key, to keep outside this host:\n%s\n", answer["public_key"])
	return nil
}
