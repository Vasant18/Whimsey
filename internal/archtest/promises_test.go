package archtest

import (
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

var (
	testCell  = regexp.MustCompile("^`(Test[A-Za-z0-9_]+)`")
	whereCell = regexp.MustCompile("^(?:`([a-z][a-z0-9]*)`|(each connector))$")
)

// owners maps the Where column of security.md to the folder whose tests keep
// the promise. The promise is due once that folder exists.
var owners = map[string]string{
	"adf": "internal/adf", "archtest": "internal/archtest", "broker": "internal/broker", "chain": "internal/chain",
	"connector": "internal/connector", "contracttest": "contracttest", "egress": "internal/egress",
	"export": "internal/broker", "fakeslack": "internal/fakeslack", "slack": "internal/connector/slack",
	"github": "internal/connector/github", "gmail": "internal/connector/gmail", "gcalendar": "internal/connector/gcalendar",
	"fakegoogle": "internal/fakegoogle", "outlook": "internal/connector/outlook", "outlookcalendar": "internal/connector/outlookcalendar",
	"fakemicrosoft": "internal/fakemicrosoft", "jira": "internal/connector/jira", "confluence": "internal/connector/confluence",
	"fakeatlassian": "internal/fakeatlassian", "signin": "internal/signin", "mint": "internal/mint",
	"config": "internal/config", "openapi": "internal/connector/openapi", "model": "internal/model",
	"respond": "internal/respond", "scan": "internal/scan", "safeout": "internal/safeout", "schema": "internal/schema",
	"server": "internal/server", "shield": "internal/shield", "statefs": "internal/statefs",
	"token": "internal/token", "vault": "internal/vault", "backup": "internal/backup", "whimsey": "cmd/whimsey",
	"sigv4": "internal/sigv4", "awsxml": "internal/awsxml", "awss3": "internal/connector/awss3", "awslogs": "internal/connector/awslogs",
	"cloudflare": "internal/connector/cloudflare",
	"lease":      "internal/lease", "login": "internal/login", "agentkey": "internal/agentkey", "agentlogin": "internal/agentlogin",
}

// notYet names a module for a part that comes later than the folder its tests
// go in. Its promises are due once go.mod requires the module.
var notYet = map[string]string{"export": "github.com/Vasant18/krypt"}

// testsIn lists the test functions of a folder, or nil if there is no folder.
func testsIn(dir string) (map[string]bool, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	tests := map[string]bool{}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), filepath.Join(dir, e.Name()), nil, 0)
		if err != nil {
			return nil, err
		}
		for _, d := range file.Decls {
			if f, ok := d.(*ast.FuncDecl); ok && f.Recv == nil && f.Type.Params.NumFields() == 1 {
				tests[f.Name.Name] = true
			}
		}
	}
	return tests, nil
}

// checkPromises reads the tables of security.md. It returns the promises that
// are due and have no test, rows it cannot read, and how many rows it read.
func checkPromises(root string) (found []string, rows int, err error) {
	data, err := os.ReadFile(filepath.Join(root, "docs", "architecture", "security.md"))
	if err != nil {
		return nil, 0, err
	}
	report := func(format string, args ...any) { found = append(found, fmt.Sprintf(format, args...)) }
	need := func(test, dir string) error {
		tests, err := testsIn(filepath.Join(root, dir))
		if err == nil && tests != nil && !tests[test] {
			report("%s is promised and not in %s", test, dir)
		}
		return err
	}
	inTable := false
	for line := range strings.Lines(string(data)) {
		line = strings.TrimSpace(line)
		switch {
		case line == "| Invariant | Test | Where |":
			inTable = true
			continue
		case !strings.HasPrefix(line, "|"):
			inTable = false
			// A promise outside a table this reads would never be checked.
			if strings.Contains(line, "`Test") {
				report("a test is named outside the tables: %s", line)
			}
			continue
		case !inTable:
			if strings.Contains(line, "`Test") {
				report("a test is named outside the tables: %s", line)
			}
			continue
		case strings.HasPrefix(line, "|---"):
			continue
		}
		cells := strings.Split(strings.Trim(line, "|"), "|")
		var test, where []string
		if len(cells) == 3 {
			test = testCell.FindStringSubmatch(strings.TrimSpace(cells[1]))
			where = whereCell.FindStringSubmatch(strings.TrimSpace(cells[2]))
		}
		if test == nil || where == nil {
			report("cannot read the row: %s", line)
			continue
		}
		rows++
		if where[2] != "" {
			connectors, err := os.ReadDir(filepath.Join(root, "internal", "connector"))
			if err != nil && !errors.Is(err, fs.ErrNotExist) {
				return nil, 0, err
			}
			for _, c := range connectors {
				if c.IsDir() && c.Name() != "testdata" {
					if err := need(test[1], filepath.Join("internal", "connector", c.Name())); err != nil {
						return nil, 0, err
					}
				}
			}
			continue
		}
		dir, ok := owners[where[1]]
		if !ok {
			report("%s: nothing is called %s", test[1], where[1])
			continue
		}
		if module := notYet[where[1]]; module != "" {
			mod, err := os.ReadFile(filepath.Join(root, "go.mod"))
			if err != nil && !errors.Is(err, fs.ErrNotExist) {
				return nil, 0, err
			}
			if !strings.Contains(string(mod), module+" ") {
				continue
			}
		}
		if strings.Contains(cells[1], "contracttest/") {
			dir = owners["contracttest"]
		}
		if err := need(test[1], dir); err != nil {
			return nil, 0, err
		}
	}
	return found, rows, nil
}

var pinned = regexp.MustCompile(`^(- )?uses: [A-Za-z0-9._/-]+@[0-9a-f]{40}( #.*)?$`)

// The release workflow signs with the workflow's own identity, so it may ask
// for these scopes, in a job and not at the top, and only on a pushed tag.
var releaseScopes = []string{"id-token: write", "attestations: write", "packages: write", "contents: write"}

const releaseTrigger = "\non:\n  push:\n    tags: [\"v*\"]\n"

// checkWorkflow holds a CI file to read-only permissions and pinned actions.
// name is the file's name: release.yml has the allowance above.
func checkWorkflow(name, content string) []string {
	var found []string
	release := name == "release.yml"
	if !strings.Contains("\n"+content, "\npermissions:\n  contents: read\n\n") {
		found = append(found, "no top-level read-only permissions")
	}
	if release && !strings.Contains("\n"+content, releaseTrigger) {
		found = append(found, "the release workflow must run only on a pushed tag")
	}
	blocks := 0
	for line := range strings.Lines(content) {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "permissions:"):
			blocks++
		case strings.Contains(line, "uses:") && !pinned.MatchString(line):
			found = append(found, "an action is not pinned to a commit: "+line)
		case strings.Contains(line, "pull_request_target") || strings.Contains(line, "secrets."):
			found = append(found, "not allowed: "+line)
		case release && slices.Contains(releaseScopes, line):
		case strings.HasSuffix(line, ": write") || strings.Contains(line, "write-all"):
			found = append(found, "asks to write: "+line)
		}
	}
	if blocks > 1 && !release {
		found = append(found, "a job sets its own permissions")
	}
	return found
}
