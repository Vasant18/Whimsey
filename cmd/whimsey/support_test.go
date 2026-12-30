//go:build unix

package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/config"
)

func repoFile(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("../..", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// supportedFormats reads the format table of the support page: every backticked
// name of a row's first cell, and the version in its second.
func supportedFormats(t *testing.T) map[string]string {
	t.Helper()
	row := regexp.MustCompile("^\\| (`whimsey[^|]*) \\| ([0-9]+) \\|")
	name := regexp.MustCompile("`([^`]+)`")
	formats := map[string]string{}
	for _, line := range strings.Split(repoFile(t, "docs/support.md"), "\n") {
		cells := row.FindStringSubmatch(line)
		if cells == nil {
			continue
		}
		for _, m := range name.FindAllStringSubmatch(cells[1], -1) {
			if _, ok := formats[m[1]]; ok {
				t.Errorf("the support page lists %s twice", m[1])
			}
			formats[m[1]] = cells[2]
		}
	}
	return formats
}

// codeFormats collects the versioned names that the programs write and read.
func codeFormats(t *testing.T) map[string]string {
	t.Helper()
	literal := regexp.MustCompile(`"(?:schema = \\")?(whimsey(?:\.[a-z][a-z.]*|-[a-z]+))[/-]([0-9]+)(?:\\n|\\"|")`)
	// A line of the chain names no format: its number is in what is hashed.
	record := regexp.MustCompile(`"whimsey record v([0-9]+)\\x00"`)
	formats := map[string]string{}
	for _, root := range []string{"../../cmd", "../../internal"} {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				// The attack suite and the fakes write formats that must be refused.
				if d.Name() == "testdata" || d.Name() == "testkit" || d.Name() == "whimsey-attack" || strings.HasPrefix(d.Name(), "fake") {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			for _, m := range literal.FindAllStringSubmatch(string(data), -1) {
				if v, ok := formats[m[1]]; ok && v != m[2] {
					t.Errorf("%s: the code has %s at %s and at %s", path, m[1], v, m[2])
				}
				formats[m[1]] = m[2]
			}
			if m := record.FindStringSubmatch(string(data)); m != nil {
				formats["whimsey.record"] = m[1]
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	// The helper's journal is named by its schema alone.
	title := regexp.MustCompile(`"title": "(whimsey\.[a-z.]+)/([0-9]+)"`)
	schemas, err := filepath.Glob("../../docs/architecture/formats/*.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range schemas {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range title.FindAllStringSubmatch(string(data), -1) {
			if v, ok := formats[m[1]]; ok && v != m[2] {
				t.Errorf("%s: the schema has %s at %s and the code at %s", path, m[1], m[2], v)
			}
			formats[m[1]] = m[2]
		}
	}
	return formats
}

func TestSupportPageListsEveryFormat(t *testing.T) {
	page, code := supportedFormats(t), codeFormats(t)
	for _, name := range []string{"whimsey.vault", "whimsey.record", "whimsey-share", "whimsey-export", "whimsey-backup", "whimsey.login.journal"} {
		if code[name] == "" {
			t.Fatalf("the search of the code no longer finds %s", name)
		}
	}
	for name, version := range code {
		if page[name] != version {
			t.Errorf("%s: the code writes %s, the support page says %q", name, version, page[name])
		}
	}
	for name := range page {
		if code[name] == "" {
			t.Errorf("the support page lists %s, which the code does not have", name)
		}
	}
}

func TestSupportPageNamesTheLatestRelease(t *testing.T) {
	m := regexp.MustCompile(`(?m)^## v([0-9]+)\.([0-9]+)\.([0-9]+) `).FindStringSubmatch(repoFile(t, "CHANGELOG.md"))
	if m == nil {
		t.Fatal("the change log names no release")
	}
	page := repoFile(t, "docs/support.md")
	if want := "The latest release is `v" + m[1] + "." + m[2] + "." + m[3] + "`"; !strings.Contains(page, want) {
		t.Errorf("the support page does not say %q", want)
	}
	line := m[1] + "." + m[2] + ".x"
	if !strings.Contains(page, "| `"+line+"` | yes |") {
		t.Errorf("the support page does not list %s as supported", line)
	}
	if !strings.Contains(repoFile(t, "SECURITY.md"), "| "+line+" | yes |") {
		t.Errorf("SECURITY.md does not list %s as supported", line)
	}
}

// The files are the company example as the first release shipped it.
func TestTheFirstReleaseConfigurationStillLoads(t *testing.T) {
	if _, err := config.Load("testdata/v010/whimsey.toml"); err != nil {
		t.Fatal(err)
	}
	connectors, err := registry()
	if err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob("testdata/v010/connections/*.toml")
	if err != nil || len(files) != 4 {
		t.Fatalf("%v %v", files, err)
	}
	for _, path := range files {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		name := strings.TrimSuffix(filepath.Base(path), ".toml")
		if _, err := config.ParseConnection(name, data, filepath.Dir(path), connectors); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestAFormatOfANewerReleaseIsRefused(t *testing.T) {
	for _, c := range []struct {
		file, name string
		args       []string
	}{
		{"whimsey.toml", "whimsey.config", []string{"cred", "list"}},
		{"data/vault/vault.json", "whimsey.vault", []string{"cred", "list"}},
		{"data/chain/checkpoints.jsonl", "whimsey.checkpoint", []string{"log", "verify"}},
		{"data/chain/keys.json", "whimsey.keys", []string{"log", "verify"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := setup(t)
			e.ok("", "init", "--key", "keyfile", "--key-file", filepath.Join(e.dir, "kek"))
			e.ok("", c.args...)
			data, err := os.ReadFile(filepath.Join(e.dir, c.file))
			if err != nil {
				t.Fatal(err)
			}
			newer := strings.ReplaceAll(string(data), c.name+"/1", c.name+"/2")
			if newer == string(data) {
				t.Fatalf("%s does not name %s/1", c.file, c.name)
			}
			e.write(c.file, newer)
			if code, out, errs := e.run("", c.args...); code == 0 {
				t.Errorf("%v accepted %s/2: %s%s", c.args, c.name, out, errs)
			}
		})
	}
	connectors, err := registry()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile("testdata/v010/connections/github.toml")
	if err != nil {
		t.Fatal(err)
	}
	newer := []byte(strings.Replace(string(data), "whimsey.connection/1", "whimsey.connection/2", 1))
	if slices.Equal(newer, data) {
		t.Fatal("the fixture does not name whimsey.connection/1")
	}
	if _, err := config.ParseConnection("github", newer, "testdata/v010/connections", connectors); err == nil {
		t.Error("a connection of a newer format loaded")
	}
}
