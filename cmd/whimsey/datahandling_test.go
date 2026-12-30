//go:build unix

package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

const dataHandlingPage = "../../docs/data-handling.md"

var (
	codeSpan   = regexp.MustCompile("`([^`\n]+)`")
	pathSpan   = regexp.MustCompile(`^((?:cmd|internal|scripts|docs|policy|examples|contracttest)/[A-Za-z0-9_./-]+)(?:#([A-Za-z_][A-Za-z0-9_]*))?$`)
	testSpan   = regexp.MustCompile(`^(?:Test|Fuzz)[A-Za-z0-9_]+$`)
	mdLink     = regexp.MustCompile(`\]\(([^)\s]+)\)`)
	headingRow = regexp.MustCompile(`(?m)^#{1,6} +(.+?) *$`)
)

// outsideFences returns the page without its fenced code blocks.
func outsideFences(page string) string {
	var b strings.Builder
	fenced := false
	for _, line := range strings.Split(page, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "```") {
			fenced = !fenced
			continue
		}
		if !fenced {
			b.WriteString(line + "\n")
		}
	}
	return b.String()
}

// slug is the anchor GitHub gives a heading.
func slug(heading string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(heading) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '_':
			b.WriteRune(r)
		case r == ' ':
			b.WriteByte('-')
		}
	}
	return b.String()
}

func anchorsOf(markdown string) map[string]bool {
	out := map[string]bool{}
	for _, m := range headingRow.FindAllStringSubmatch(outsideFences(markdown), -1) {
		out[slug(m[1])] = true
	}
	return out
}

// moduleIndex is what the page may refer to: the Go declarations of each file
// and the test functions of the module.
type moduleIndex struct {
	root  string
	decls map[string]map[string]bool
	tests map[string]bool
}

func newModuleIndex(t testing.TB, root string) *moduleIndex {
	t.Helper()
	ix := &moduleIndex{root: root, decls: map[string]map[string]bool{}, tests: map[string]bool{}}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == "testdata" || d.Name() == ".git") {
			return fs.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(p, ".go") {
			return nil
		}
		f, err := parser.ParseFile(token.NewFileSet(), p, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		names := map[string]bool{}
		for _, decl := range f.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				names[d.Name.Name] = true
				if strings.HasSuffix(p, "_test.go") && d.Recv == nil && testSpan.MatchString(d.Name.Name) {
					ix.tests[d.Name.Name] = true
				}
			case *ast.GenDecl:
				for _, s := range d.Specs {
					switch s := s.(type) {
					case *ast.TypeSpec:
						names[s.Name.Name] = true
					case *ast.ValueSpec:
						for _, n := range s.Names {
							names[n.Name] = true
						}
					}
				}
			}
		}
		ix.decls[filepath.ToSlash(rel)] = names
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return ix
}

// referenceProblems checks every file, name, test and link that a page names.
// dir is the folder of the page, relative to the module root.
func (ix *moduleIndex) referenceProblems(dir, page string) []string {
	var out []string
	text := outsideFences(page)
	own := anchorsOf(page)
	for _, m := range codeSpan.FindAllStringSubmatch(text, -1) {
		span := m[1]
		if testSpan.MatchString(span) {
			if !ix.tests[span] {
				out = append(out, "no test named "+span)
			}
			continue
		}
		p := pathSpan.FindStringSubmatch(span)
		if p == nil {
			continue
		}
		if _, err := os.Stat(filepath.Join(ix.root, filepath.FromSlash(p[1]))); err != nil {
			out = append(out, "no file "+p[1])
			continue
		}
		if p[2] == "" {
			continue
		}
		names, ok := ix.decls[p[1]]
		switch {
		case !ok:
			out = append(out, p[1]+" is not a Go file, so it has no name "+p[2])
		case !names[p[2]]:
			out = append(out, p[1]+" declares no "+p[2])
		}
	}
	for _, m := range mdLink.FindAllStringSubmatch(text, -1) {
		target, anchor, _ := strings.Cut(m[1], "#")
		if strings.Contains(target, "://") || strings.HasPrefix(target, "mailto:") {
			continue
		}
		if target == "" {
			if !own[anchor] {
				out = append(out, "no heading #"+anchor+" on this page")
			}
			continue
		}
		file := filepath.Join(ix.root, filepath.FromSlash(dir), filepath.FromSlash(target))
		data, err := os.ReadFile(file)
		if err != nil {
			out = append(out, "no file for the link "+m[1])
			continue
		}
		if anchor != "" && (!strings.HasSuffix(target, ".md") || !anchorsOf(string(data))[anchor]) {
			out = append(out, "no heading #"+anchor+" in "+target)
		}
	}
	return out
}

var (
	writeCalls  = []string{"MkdirAll", "Mkdir", "MkdirTemp", "CreateTemp", "WriteFile", "WritePrivateNew", "Rename", "Link", "Symlink", "Chmod", "Chtimes", "Truncate", "Append", "Lock"}
	removeCalls = []string{"Remove", "RemoveAll", "RemoveTemporary"}
	// What stands in for a provider or attacks a test server is not shipped to
	// hold anyone's data.
	notShipped = []string{"internal/testkit/", "internal/fake", "cmd/fakesaas/", "cmd/whimsey-attack/"}
)

// fileCalls lists, per Go file of cmd and internal, the calls that create,
// change or remove a file.
func fileCalls(t testing.TB, root string) (writers, removers []string) {
	t.Helper()
	for _, top := range []string{"cmd", "internal"} {
		err := filepath.WalkDir(filepath.Join(root, top), func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(root, p)
			rel = filepath.ToSlash(rel)
			if d.IsDir() && d.Name() == "testdata" {
				return fs.SkipDir
			}
			if d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") ||
				slices.ContainsFunc(notShipped, func(prefix string) bool { return strings.HasPrefix(rel, prefix) }) {
				return nil
			}
			src, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			writes, removes, err := changesFiles(src)
			if writes {
				writers = append(writers, rel)
			}
			if removes {
				removers = append(removers, rel)
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return writers, removers
}

func changesFiles(src []byte) (writes, removes bool, err error) {
	f, err := parser.ParseFile(token.NewFileSet(), "", src, parser.SkipObjectResolution)
	if err != nil {
		return false, false, err
	}
	ast.Inspect(f, func(n ast.Node) bool {
		c, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := c.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		name := sel.Sel.Name
		from, _ := sel.X.(*ast.Ident)
		switch {
		case name == "Lock" && len(c.Args) == 0 && from != nil && from.Name == "dir":
			writes = true
		case name == "Lock":
		case slices.Contains(writeCalls, name):
			writes = true
		case slices.Contains(removeCalls, name):
			removes = true
		case name == "Create" && from != nil && (from.Name == "os" || from.Name == "statefs" || from.Name == "chain"):
			writes = true
		case name == "OpenFile":
			call := string(src[c.Pos()-1 : c.End()-1])
			writes = writes || strings.Contains(call, "O_WRONLY") || strings.Contains(call, "O_RDWR") || strings.Contains(call, "O_CREATE")
		}
		return true
	})
	return writes, removes, nil
}

// section returns the text of a second-level section of the page.
func section(page, heading string) string {
	_, rest, ok := strings.Cut(page, "\n## "+heading+"\n")
	if !ok {
		return ""
	}
	body, _, _ := strings.Cut(rest, "\n## ")
	return body
}

// siteProblems requires the page to name every file that writes or removes a
// file, so a new place that does so cannot go unreviewed.
func siteProblems(t testing.TB, root, page string) []string {
	t.Helper()
	var out []string
	writers, removers := fileCalls(t, root)
	stored, kept := section(page, "Where data is stored"), section(page, "How long data is kept")
	for _, f := range writers {
		if !strings.Contains(stored, "`"+f+"#") && !strings.Contains(stored, "`"+f+"`") {
			out = append(out, f+" creates or changes files and is not named in \"Where data is stored\"")
		}
	}
	for _, f := range removers {
		if !strings.Contains(kept, "`"+f+"#") && !strings.Contains(kept, "`"+f+"`") {
			out = append(out, f+" removes files and is not named in \"How long data is kept\"")
		}
	}
	if len(writers) == 0 || len(removers) == 0 {
		out = append(out, "found no file writers or removers: the scan is broken")
	}
	return out
}

var (
	wordingBans = regexp.MustCompile(`\b20[0-9]{2}-[0-9]{2}-[0-9]{2}\b|\bM[0-9]+\b|(?i)\bphase\b|\bmilestone\b|\bstep [0-9]`)
	pageHeads   = []string{"Short answers", "What Whimsey reads", "What Whimsey stores", "What Whimsey never stores or logs",
		"What leaves the machine", "Where keys live", "Where data is stored", "How long data is kept",
		"How to delete a connection and its history", "Personal data", "Sub-processors", "Known limits"}
)

func wordingProblems(page string) []string {
	var out []string
	if m := wordingBans.FindString(outsideFences(page)); m != "" {
		out = append(out, "the page holds a date or build shorthand: "+m)
	}
	for _, h := range pageHeads {
		if section(page, h) == "" {
			out = append(out, "no section "+h)
		}
	}
	return out
}

func pageText(t testing.TB) string {
	t.Helper()
	data, err := os.ReadFile(dataHandlingPage)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestDataHandlingReferencesExist(t *testing.T) {
	page := pageText(t)
	root := "../.."
	ix := newModuleIndex(t, root)
	problems := ix.referenceProblems("docs", page)
	problems = append(problems, siteProblems(t, root, page)...)
	problems = append(problems, wordingProblems(page)...)
	for _, p := range problems {
		t.Error(p)
	}
	if n := len(codeSpan.FindAllString(page, -1)); n < 80 {
		t.Errorf("only %d code spans: the page lost its references", n)
	}
}

// The check must fail for each kind of wrong reference, or it proves nothing.
func TestDataHandlingCheckCatchesWrongReferences(t *testing.T) {
	ix := newModuleIndex(t, "../..")
	good := "See `internal/held/held.go#Store`, `TestNoSecretLeaves`, [vault](architecture/vault.md#what-is-stored) and `cmd/whimsey/main.go`.\n"
	if p := ix.referenceProblems("docs", good); len(p) != 0 {
		t.Fatalf("a correct page has problems: %v", p)
	}
	for name, bad := range map[string]string{
		"a file that does not exist":       "`internal/held/nothing.go`",
		"a name the file does not have":    "`internal/held/held.go#NoSuchName`",
		"a name in a file that is not Go":  "`docs/operate.md#Store`",
		"a test that does not exist":       "`TestNoSuchThingAtAll`",
		"a fuzz target that does not":      "`FuzzNoSuchThingAtAll`",
		"a link to a missing page":         "[x](architecture/nothing.md)",
		"a link to a missing heading":      "[x](architecture/vault.md#no-such-heading)",
		"a link to a missing heading here": "[x](#no-such-heading)",
	} {
		if p := ix.referenceProblems("docs", good+bad+"\n"); len(p) != 1 {
			t.Errorf("%s: problems %v", name, p)
		}
	}
	fenced := good + "```\n`internal/held/nothing.go` `TestNoSuchThingAtAll`\n```\n"
	if p := ix.referenceProblems("docs", fenced); len(p) != 0 {
		t.Errorf("a fenced block is checked: %v", p)
	}
}

func TestDataHandlingCheckSeesEveryWayOfChangingAFile(t *testing.T) {
	for call, want := range map[string]struct{ writes, removes bool }{
		`os.Create("f")`:                          {writes: true},
		`os.WriteFile("f", nil, 0o600)`:           {writes: true},
		`os.OpenFile("f", os.O_WRONLY, 0)`:        {writes: true},
		`os.OpenFile("f", os.O_RDONLY, 0)`:        {},
		`statefs.Create("d")`:                     {writes: true},
		`statefs.WritePrivateNew("f", nil)`:       {writes: true},
		`dir.Append("f")`:                         {writes: true},
		`log.Truncate(0)`:                         {writes: true},
		`dir.Lock()`:                              {writes: true},
		`b.mu.Lock()`:                             {},
		`os.Remove("f")`:                          {removes: true},
		`dir.RemoveTemporary("f")`:                {removes: true},
		`os.ReadFile("f")`:                        {},
		`slices.Sorted(maps.Keys(map[int]int{}))`: {},
	} {
		writes, removes, err := changesFiles([]byte("package p\nfunc f() { " + call + " }"))
		if err != nil || writes != want.writes || removes != want.removes {
			t.Errorf("%s: writes %v removes %v %v", call, writes, removes, err)
		}
	}
}

func TestDataHandlingCheckCatchesAnUnlistedWriter(t *testing.T) {
	page := pageText(t)
	if p := siteProblems(t, "../..", page); len(p) != 0 {
		t.Fatalf("the page has problems: %v", p)
	}
	kept := strings.Index(page, "\n## How long data is kept\n")
	for name, doctored := range map[string]string{
		"a writer that is not named":  strings.ReplaceAll(page, "internal/login/journal.go", "internal/login/elsewhere.go"),
		"a remover that is not named": page[:kept] + strings.ReplaceAll(page[kept:], "internal/held/held.go", "internal/held/elsewhere.go"),
	} {
		if p := siteProblems(t, "../..", doctored); len(p) != 1 {
			t.Errorf("%s: problems %v", name, p)
		}
	}
}

func TestDataHandlingWordingCheck(t *testing.T) {
	page := pageText(t)
	if p := wordingProblems(page); len(p) != 0 {
		t.Fatalf("the page has problems: %v", p)
	}
	for name, bad := range map[string]string{"a date": "Made on 2027-01-08.", "build shorthand": "Done in M3.", "a phase": "In the first phase."} {
		if len(wordingProblems(page+"\n"+bad+"\n")) == 0 {
			t.Errorf("%s is not caught", name)
		}
	}
	if len(wordingProblems(strings.Replace(page, "\n## Known limits\n", "\n## Other\n", 1))) == 0 {
		t.Error("a missing section is not caught")
	}
}
