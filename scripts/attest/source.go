package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

type dataFile struct{ path, sha string }

func sha(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// parseGoSum maps "module version" (version may end in /go.mod) to its sum.
func parseGoSum(b []byte) (map[string]string, error) {
	out := map[string]string{}
	for i, line := range strings.Split(string(b), "\n") {
		if line == "" {
			continue
		}
		f := strings.Fields(line)
		if len(f) != 3 {
			return nil, fmt.Errorf("go.sum line %d does not have three fields", i+1)
		}
		for _, s := range f {
			if err := clean("go.sum", s); err != nil {
				return nil, fmt.Errorf("line %d: %v", i+1, err)
			}
		}
		out[f[0]+" "+f[1]] = f[2]
	}
	return out, nil
}

// moduleOf returns the module path of a go.mod.
func moduleOf(goMod []byte) (string, error) {
	for _, line := range strings.Split(string(goMod), "\n") {
		f := strings.Fields(line)
		if len(f) == 2 && f[0] == "module" {
			m := strings.Trim(f[1], `"`+"`")
			if !moduleRE.MatchString(m) {
				return "", fmt.Errorf("module path %s in go.mod is not valid", show(m))
			}
			return m, nil
		}
	}
	return "", fmt.Errorf("go.mod has no module line")
}

// programPackages lists the packages of the module that the program in
// cmd/<program> imports, from that command down, by reading the import lines of every source file that
// is not a test. Build constraints are not read, so a file for another system
// counts: the list can be too long, not too short.
func programPackages(root, module, program string) ([]string, error) {
	start := "cmd/" + program
	if fi, err := os.Stat(filepath.Join(root, "cmd", program)); err != nil || !fi.IsDir() {
		return nil, fmt.Errorf("%s has no %s", show(root), start)
	}
	seen := map[string]bool{start: true}
	queue := []string{start}
	for len(queue) > 0 {
		pkg := queue[0]
		queue = queue[1:]
		dir := filepath.Join(root, filepath.FromSlash(pkg))
		list, err := os.ReadDir(dir)
		if err != nil {
			return nil, fmt.Errorf("package %s: %v", show(pkg), err)
		}
		for _, e := range list {
			n := e.Name()
			if e.IsDir() || !strings.HasSuffix(n, ".go") || strings.HasSuffix(n, "_test.go") {
				continue
			}
			if !e.Type().IsRegular() {
				return nil, fmt.Errorf("%s is not a regular file", show(filepath.Join(dir, n)))
			}
			f, err := parser.ParseFile(token.NewFileSet(), filepath.Join(dir, n), nil, parser.ImportsOnly)
			if err != nil {
				return nil, fmt.Errorf("%s: %v", show(filepath.Join(dir, n)), err)
			}
			for _, imp := range f.Imports {
				p, err := strconv.Unquote(imp.Path.Value)
				if err != nil {
					return nil, err
				}
				rel, ok := strings.CutPrefix(p, module+"/")
				if !ok || seen[rel] {
					continue
				}
				if len(seen) >= maxDataFiles {
					return nil, fmt.Errorf("more than %d packages", maxDataFiles)
				}
				seen[rel] = true
				queue = append(queue, rel)
			}
		}
	}
	out := make([]string, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Strings(out)
	return out, nil
}

// embeddedFiles lists the files that go:embed lines in the broker's own
// packages pull in, with their digests, in path order. Packages the program
// does not import, such as the fake providers, are not read.
func embeddedFiles(root, module string) ([]dataFile, error) {
	return embeddedFilesOf(root, module, brokerName)
}

// embeddedFilesOf is embeddedFiles for the program in cmd/<program>.
func embeddedFilesOf(root, module, program string) ([]dataFile, error) {
	pkgs, err := programPackages(root, module, program)
	if err != nil {
		return nil, err
	}
	found := map[string]string{}
	for _, pkg := range pkgs {
		dir := filepath.Join(root, filepath.FromSlash(pkg))
		list, err := os.ReadDir(dir)
		if err != nil {
			return nil, err
		}
		for _, e := range list {
			n := e.Name()
			if e.IsDir() || !strings.HasSuffix(n, ".go") || strings.HasSuffix(n, "_test.go") {
				continue
			}
			if err := embedsOf(root, filepath.Join(dir, n), found); err != nil {
				return nil, err
			}
		}
	}
	out := make([]dataFile, 0, len(found))
	for p, s := range found {
		out = append(out, dataFile{p, s})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].path < out[j].path })
	return out, nil
}

func embedsOf(root, file string, found map[string]string) error {
	f, err := parser.ParseFile(token.NewFileSet(), file, nil, parser.ParseComments)
	if err != nil {
		return fmt.Errorf("%s: %v", show(file), err)
	}
	for _, g := range f.Comments {
		for _, c := range g.List {
			rest, ok := strings.CutPrefix(c.Text, "//go:embed ")
			if !ok {
				continue
			}
			pats, err := splitPatterns(rest)
			if err != nil {
				return fmt.Errorf("%s: %v", show(file), err)
			}
			for _, pat := range pats {
				if err := embedPattern(root, filepath.Dir(file), pat, found); err != nil {
					return fmt.Errorf("%s: %v", show(file), err)
				}
			}
		}
	}
	return nil
}

// splitPatterns reads space-separated patterns, quoted with " or `.
func splitPatterns(s string) ([]string, error) {
	var out []string
	s = strings.TrimSpace(s)
	for s != "" {
		if s[0] == '"' || s[0] == '`' {
			q, err := strconv.QuotedPrefix(s)
			if err != nil {
				return nil, fmt.Errorf("a go:embed pattern is not closed")
			}
			u, err := strconv.Unquote(q)
			if err != nil {
				return nil, err
			}
			out = append(out, u)
			s = strings.TrimSpace(s[len(q):])
			continue
		}
		i := strings.IndexAny(s, " \t")
		if i < 0 {
			i = len(s)
		}
		out = append(out, s[:i])
		s = strings.TrimSpace(s[i:])
	}
	return out, nil
}

func embedPattern(root, dir, pat string, found map[string]string) error {
	all := strings.HasPrefix(pat, "all:")
	pat = strings.TrimPrefix(pat, "all:")
	if !fs.ValidPath(pat) || pat == "." || strings.ContainsAny(pat, `\`) {
		return fmt.Errorf("go:embed pattern %s is not a path inside the package", show(pat))
	}
	matches, err := fs.Glob(os.DirFS(dir), pat)
	if err != nil {
		return err
	}
	if len(matches) == 0 {
		return fmt.Errorf("go:embed pattern %s matches nothing", show(pat))
	}
	for _, m := range matches {
		full := filepath.Join(dir, filepath.FromSlash(m))
		if err := noLinks(dir, m); err != nil {
			return err
		}
		fi, err := os.Lstat(full)
		if err != nil {
			return err
		}
		switch {
		case fi.Mode().IsRegular():
			if err := addData(root, full, found); err != nil {
				return err
			}
		case fi.IsDir():
			err := filepath.WalkDir(full, func(p string, d fs.DirEntry, err error) error {
				if err != nil {
					return err
				}
				if p != full && !all && (strings.HasPrefix(d.Name(), ".") || strings.HasPrefix(d.Name(), "_")) {
					if d.IsDir() {
						return filepath.SkipDir
					}
					return nil
				}
				if d.IsDir() {
					return nil
				}
				if !d.Type().IsRegular() {
					return fmt.Errorf("%s is not a regular file", show(p))
				}
				return addData(root, p, found)
			})
			if err != nil {
				return err
			}
		default:
			return fmt.Errorf("%s is not a regular file", show(full))
		}
	}
	return nil
}

func addData(root, file string, found map[string]string) error {
	rel, err := filepath.Rel(root, file)
	if err != nil {
		return err
	}
	rel = path.Clean(filepath.ToSlash(rel))
	if !dataPathRE.MatchString(rel) || strings.HasPrefix(rel, "../") {
		return fmt.Errorf("embedded file %s has a name this tool will not list", show(rel))
	}
	if len(found) >= maxDataFiles {
		return fmt.Errorf("more than %d embedded files", maxDataFiles)
	}
	b, err := readLimited(file, maxDataFile)
	if err != nil {
		return err
	}
	found[rel] = sha(b)
	return nil
}

// noLinks refuses a path that goes through a link inside dir.
func noLinks(dir, rel string) error {
	p := dir
	for _, part := range strings.Split(rel, "/") {
		p = filepath.Join(p, part)
		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}
		if fi.Mode()&fs.ModeSymlink != 0 {
			return fmt.Errorf("%s is a link", show(p))
		}
	}
	return nil
}
