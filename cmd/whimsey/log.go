//go:build unix

package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/Vasant18/whimsey/internal/chain"
	"github.com/Vasant18/whimsey/internal/config"
	"github.com/Vasant18/whimsey/internal/safeout"
	"github.com/Vasant18/whimsey/internal/strictjson"
)

const maxDecisions = 64 << 20

func formatKey(k ed25519.PublicKey) string { return chain.FormatPublicKey(k) }

// decisionKey is what joins a recorded call to AgentShield's decision.
type decisionKey struct{ agent, jti, connection, tool, args, step string }

// decisions reads AgentShield's export, the answers of GET /v1/decisions one
// after another, and counts each allow made for this plane.
func decisions(data []byte, plane string) (map[decisionKey]int, error) {
	bad := errors.New("not a decision export: the JSON answers of GET /v1/decisions")
	allows := map[decisionKey]int{}
	d := json.NewDecoder(bytes.NewReader(data))
	for {
		var page struct {
			Records []struct {
				Kind string `json:"kind"`
				Body string `json:"body"`
			} `json:"records"`
		}
		err := d.Decode(&page)
		if errors.Is(err, io.EOF) {
			return allows, nil
		}
		if err != nil {
			return nil, bad
		}
		for _, r := range page.Records {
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
				return nil, bad
			}
			if b.Plane == plane && b.Decision == "allow" {
				allows[decisionKey{b.Agent, b.JTI, b.Server, b.Tool, b.Args, b.Step}]++
			}
		}
	}
}

func (c *cli) logVerify(args []string) error {
	fs := set("log verify")
	keyFile := fs.String("key", "", "")
	decisionFile := fs.String("decisions", "", "")
	if _, err := exactly(fs, args, 0, "log verify [--key FILE] [--decisions FILE]"); err != nil {
		return err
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
	var allows map[decisionKey]int
	if *decisionFile != "" {
		data, err := config.ReadFile(*decisionFile, maxDecisions)
		if err != nil {
			return fail(exitUsage, "log verify", err)
		}
		if allows, err = decisions(data, cfg.Plane); err != nil {
			return fail(exitUsage, "log verify", err)
		}
	}
	matched, unmatched := 0, []string{}
	if allows != nil {
		options.Each = func(r chain.Record) error {
			if r.Kind != chain.KindCallIntent {
				return nil
			}
			tree, err := strictjson.Decode([]byte(r.Body), len(r.Body))
			body, ok := tree.(map[string]any)
			if err != nil || !ok {
				return fmt.Errorf("record %d cannot be read", r.Seq)
			}
			text := func(key string) string { s, _ := body[key].(string); return s }
			key := decisionKey{text("agent"), text("jti"), text("connection"), text("tool"), text("effect_sha256"), text("step")}
			if allows[key] == 0 {
				unmatched = append(unmatched, text("call_id"))
				return nil
			}
			allows[key]--
			matched++
			return nil
		}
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
	for _, s := range report.Unproven {
		c.printf("UNPROVEN: records %d to %d may have been written by someone else\n", s.From, s.To)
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
	return nil
}

// records runs each record of a chain that verifies past f. Nothing is shown
// from one that does not.
func (c *cli) records(f func(chain.Record)) error {
	cfg, err := c.load()
	if err != nil {
		return err
	}
	var all []chain.Record
	if _, err := chain.Verify(cfg.DataDir, chain.Options{Each: func(r chain.Record) error {
		all = append(all, r)
		return nil
	}}); err != nil {
		return fail(exitVerify, "the chain", err)
	}
	for _, r := range all {
		f(r)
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
	return c.records(func(r chain.Record) {
		if r.TimeMs < from || *call != "" && !strings.Contains(r.Body, `"call_id":"`+*call+`"`) {
			return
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
	err := c.records(func(r chain.Record) {
		data, err := json.Marshal(r)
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
