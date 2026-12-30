//go:build unix

package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Vasant18/whimsey/internal/backup"
	"github.com/Vasant18/whimsey/internal/chain"
	"github.com/Vasant18/whimsey/internal/clock"
	"github.com/Vasant18/whimsey/internal/config"
	"github.com/Vasant18/whimsey/internal/safeout"
)

const (
	maxConnectionFile = 64 << 10
	maxNamedFile      = 16 << 20
)

// maxConfigTotal bounds what a backup holds in memory of the configuration; a variable so a test can lower it.
var maxConfigTotal = 256 << 20

// within is the path of target relative to base, in slash form, or false if it
// lies elsewhere.
func within(base, target string) (string, bool) {
	rel, err := filepath.Rel(base, target)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", false
	}
	return filepath.ToSlash(rel), true
}

// readBelow reads a regular file under base, through no link.
func readBelow(base, rel string, limit int) ([]byte, error) {
	at := base
	for _, part := range strings.Split(rel, "/") {
		at = filepath.Join(at, part)
		info, err := os.Lstat(at)
		if err != nil {
			return nil, err
		}
		if info.Mode()&fs.ModeSymlink != 0 {
			return nil, errors.New("it is, or lies behind, a link")
		}
	}
	return config.ReadFile(at, limit)
}

// hostFiles are the files of the configuration that a backup never takes, and
// that no connection may name.
func hostFiles(c *cli, cfg *config.Config) []string {
	return slices.DeleteFunc([]string{c.config, cfg.KeyFile, cfg.PlaneTokenFile, cfg.TLSKey, cfg.ExportFile}, func(s string) bool { return s == "" })
}

// configSet reads the connection files and what they name. Each must lie in the
// connections folder or the folder that holds it.
func (c *cli) configSet(cfg *config.Config) (backup.ConfigSet, error) {
	none := backup.ConfigSet{}
	connectors, err := registry()
	if err != nil {
		return none, err
	}
	links, err := cfg.Connections(connectors)
	if err != nil {
		return none, fail(exitUsage, "backup", err)
	}
	connections, err := filepath.Abs(cfg.ConnectionsDir)
	if err != nil {
		return none, err
	}
	base := filepath.Dir(connections)
	data, err := filepath.Abs(cfg.DataDir)
	if err != nil {
		return none, err
	}
	set := backup.ConfigSet{Dir: filepath.Base(connections), Connections: []backup.Connection{}}
	seen := map[string]bool{}
	total := 0
	take := func(rel, what string) error {
		if seen[rel] {
			return nil
		}
		seen[rel] = true
		limit := maxNamedFile
		if what == "connection" {
			limit = maxConnectionFile
		}
		content, err := readBelow(base, rel, limit)
		if err != nil {
			return fmt.Errorf("%s %s: %w", what, safeout.Line(rel), err)
		}
		if total += len(content); total > maxConfigTotal {
			return fmt.Errorf("the configuration files together are over the limit of %d bytes", maxConfigTotal)
		}
		set.Files = append(set.Files, backup.ConfigFile{Path: rel, Data: content})
		return nil
	}
	for _, link := range links {
		conn := link.Connection
		set.Connections = append(set.Connections, backup.Connection{Name: conn.Name, Version: conn.Version})
		if err := take(set.Dir+"/"+conn.Name+".toml", "connection"); err != nil {
			return none, fail(exitUsage, "backup", err)
		}
		for _, named := range []struct{ key, path string }{{"ca_file", conn.CAFile}, {"document", conn.Document}} {
			if named.path == "" {
				continue
			}
			at := named.path
			if !filepath.IsAbs(at) {
				at = filepath.Join(connections, at)
			}
			at = filepath.Clean(at)
			rel, ok := within(base, at)
			if _, inData := within(data, at); !ok || inData {
				return none, fail(exitUsage, "backup", fmt.Errorf("connection %s: %s is %s, which is not in the connections folder or the folder that holds it; move the file there and name it by a relative path",
					safeout.Line(conn.Name), named.key, safeout.Line(named.path)))
			}
			for _, host := range hostFiles(c, cfg) {
				if a, err := os.Stat(at); err == nil {
					if b, err := os.Stat(host); err == nil && os.SameFile(a, b) {
						return none, fail(exitUsage, "backup", fmt.Errorf("connection %s: %s names a file of the host's own configuration, which a backup never holds",
							safeout.Line(conn.Name), named.key))
					}
				}
			}
			if err := take(rel, named.key); err != nil {
				return none, fail(exitUsage, "backup", err)
			}
		}
	}
	return set, nil
}

func (c *cli) backup(args []string) error {
	const form = "backup --out FILE"
	fs := set("backup")
	out := fs.String("out", "", "")
	if _, err := exactly(fs, args, 0, form); err != nil {
		return err
	}
	if *out == "" {
		return wrongUse("usage: whimsey %s", form)
	}
	cfg, err := c.load()
	if err != nil {
		return err
	}
	target, err := filepath.Abs(*out)
	if err != nil {
		return err
	}
	data, err := filepath.Abs(cfg.DataDir)
	if err != nil {
		return err
	}
	if _, inside := within(data, target); inside {
		return wrongUse("--out is inside the data directory; name a place outside it")
	}
	set, err := c.configSet(cfg)
	if err != nil {
		return err
	}
	// Made before anything is read, and never over a file that is there.
	file, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fail(exitUsage, "backup", err)
	}
	written := false
	defer func() {
		file.Close()
		if !written {
			os.Remove(target)
		}
	}()
	res, err := backup.Create(file, cfg.DataDir, set, clock.System{})
	if err == nil {
		err = errors.Join(file.Sync(), file.Close())
	}
	switch {
	case errors.Is(err, backup.ErrChain):
		return fail(exitVerify, "backup", err)
	case errors.Is(err, backup.ErrArchive), errors.Is(err, backup.ErrSecret):
		return fail(exitUsage, "backup", err)
	case err != nil:
		return fail(exitFailed, "backup", err)
	}
	written = true
	c.printf("wrote %s: %d files, %d bytes\nsha256 %s\n", *out, len(res.Files), res.Bytes, res.SHA256)
	c.printf("vault %s, opened by its %s\n", res.VaultID, res.KeySource)
	c.printf("chain: %d records, head %s\n", res.Chain.Records, res.Chain.Head)
	c.printf("last checkpoint (keep it and the sha256 outside this host):\n%s\n", res.Chain.LastCheckpoint)
	c.printf("connections: %d\n", len(res.Connections))
	for _, s := range res.Unproven {
		c.note("warning: records %d to %d are unproven: they were written while the vault was sealed", s.From, s.To)
	}
	if res.Torn {
		c.note("warning: the last line of the chain is cut short and was left out of the count")
	}
	if res.OtherGenerations > 0 {
		c.note("warning: %d other vault generations were left out, the leftover of a rekey that was cut short; unseal and stop the server once, then back up again", res.OtherGenerations)
	}
	c.printf("A backup holds no key. Keep what opens the vault (%s) apart from it.\n", res.KeySource)
	return nil
}

func (c *cli) restore(args []string) error {
	const form = "restore FILE --home DIR [--key FILE] [--checkpoint FILE] [--sha256 HEX]"
	fs := set("restore")
	home := fs.String("home", "", "")
	keyFile := fs.String("key", "", "")
	savedFile := fs.String("checkpoint", "", "")
	sum := fs.String("sha256", "", "")
	rest, err := exactly(fs, args, 1, form)
	if err != nil {
		return err
	}
	// An empty value would leave a check out and still pass.
	var empty string
	fs.Visit(func(f *flag.Flag) {
		if f.Value.String() == "" {
			empty = f.Name
		}
	})
	if *home == "" || empty != "" {
		return wrongUse("usage: whimsey %s", form)
	}
	options := backup.Options{Home: *home, SHA256: *sum}
	if *keyFile != "" {
		data, err := config.ReadFile(*keyFile, 4<<10)
		if err != nil {
			return fail(exitUsage, "restore", err)
		}
		if options.Pinned, err = chain.ParsePublicKey(strings.TrimSpace(string(data))); err != nil {
			return fail(exitUsage, "restore: the key file", err)
		}
	}
	if *savedFile != "" {
		data, err := config.ReadFile(*savedFile, 4<<10)
		if err != nil {
			return fail(exitUsage, "restore", err)
		}
		options.Anchor = append([]byte{}, bytes.TrimSpace(data)...)
	}
	connectors, err := registry()
	if err != nil {
		return err
	}
	options.Check = func(m *backup.Manifest, dir string) error {
		for _, want := range m.Connections {
			data, err := os.ReadFile(filepath.Join(dir, want.Name+".toml"))
			if err != nil {
				return err
			}
			link, err := config.ParseConnectionWithin(want.Name, data, dir, filepath.Dir(dir), connectors)
			if err != nil {
				return fmt.Errorf("connection %s is refused by this release: %w", safeout.Line(want.Name), err)
			}
			if link.Connection.Version != want.Version {
				return fmt.Errorf("connection %s has version %s here and %s when it was backed up", safeout.Line(want.Name), link.Connection.Version, want.Version)
			}
		}
		return nil
	}
	archive, err := os.Open(rest[0])
	if err != nil {
		return fail(exitUsage, "restore", err)
	}
	defer archive.Close()
	if info, err := archive.Stat(); err != nil || !info.Mode().IsRegular() {
		return fail(exitUsage, "restore", errors.New("not a regular file"))
	}
	res, err := backup.Restore(archive, options)
	switch {
	case errors.Is(err, backup.ErrChain):
		return fail(exitVerify, "restore", err)
	case errors.Is(err, backup.ErrArchive), errors.Is(err, backup.ErrHome):
		return fail(exitUsage, "restore", err)
	case err != nil:
		return fail(exitFailed, "restore", err)
	}
	c.printf("restored %d files into %s\nsha256 %s\n", len(res.Files), *home, res.SHA256)
	c.printf("set in whimsey.toml:\n  data_dir = %q\n  connections_dir = %q\n", res.DataDir, res.ConnectionsDir)
	c.printf("chain: %d records verified, head %s\nconnections: %d, each with the version it had\n", res.Chain.Records, res.Chain.Head, len(res.Connections))
	for _, s := range res.Unproven {
		c.note("warning: records %d to %d are unproven: they were written while the vault was sealed", s.From, s.To)
	}
	if options.Pinned == nil {
		c.note("checked against the keys in the archive, which proves nothing against someone who could write it; give --key to pin the checkpoint key")
	}
	c.printf("Nothing is unsealed. To open the vault on this host:\n")
	switch res.KeySource {
	case "passphrase":
		c.printf("  start the server and run whimsey unseal with the passphrase of this vault\n")
	case "shamir":
		c.printf("  start the server and run whimsey unseal --share with the shares of the current set\n")
	default:
		c.printf("  put the key file where [key] file names it, mode 0600, outside the data directory, then start the server\n")
	}
	return nil
}
