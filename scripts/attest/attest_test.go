package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite the golden files")

func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *update {
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if want := readFile(t, path); !bytes.Equal(got, want) {
		t.Errorf("%s differs from the golden file; run go test -update if the change is wanted\n%s", name, got)
	}
}

func TestSBOMGolden(t *testing.T) {
	got, err := buildSBOM(testInput())
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "sbom.cdx.json", got)
}

func TestProvenanceGolden(t *testing.T) {
	got, err := buildProvenance(provenanceInput{
		p: testParams, goSumSHA: strings.Repeat("e5", 32), goModSHA: strings.Repeat("f6", 32), goVersion: "go1.27.4",
		build:     map[string]string{"-buildmode": "exe", "-compiler": "gc", "-trimpath": "true", "CGO_ENABLED": "0"},
		platforms: []string{"darwin-amd64", "linux-arm64"}, programs: []string{"whimsey", "whimsey-login"},
		subjects: map[string]string{"whimsey-v0.1.0-linux-arm64.tar.gz": strings.Repeat("a1", 32), "whimsey-v0.1.0-linux-arm64.cdx.json": strings.Repeat("0b", 32)},
		spec:     testSpec(),
	})
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "provenance.intoto.json", got)
}

func TestSBOMNamesEveryPart(t *testing.T) {
	raw, err := buildSBOM(testInput())
	if err != nil {
		t.Fatal(err)
	}
	var b struct {
		SerialNumber string `json:"serialNumber"`
		Metadata     struct {
			Timestamp string `json:"timestamp"`
			Component struct {
				Name   string `json:"name"`
				Hashes []struct{ Alg, Content string }
			}
		}
		Components []struct {
			Type, Name, Version string
			PURL                string `json:"purl"`
			Hashes              []struct{ Alg, Content string }
			Properties          []struct{ Name, Value string }
		}
		Dependencies []struct {
			Ref       string
			DependsOn []string
		}
	}
	if err := json.Unmarshal(raw, &b); err != nil {
		t.Fatal(err)
	}
	if b.Metadata.Timestamp != "2023-11-14T22:13:20Z" {
		t.Errorf("timestamp %q is not the commit time", b.Metadata.Timestamp)
	}
	if b.Metadata.Component.Name != "whimsey-v0.1.0-linux-arm64.tar.gz" || b.Metadata.Component.Hashes[0].Content != strings.Repeat("a1", 32) {
		t.Errorf("metadata component: %+v", b.Metadata.Component)
	}
	if !regexp.MustCompile(`^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-8[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`).MatchString(b.SerialNumber) {
		t.Errorf("serial number %q", b.SerialNumber)
	}
	var names []string
	for _, c := range b.Components {
		names = append(names, c.Type+" "+c.Name)
	}
	for _, want := range []string{
		"application github.com/Vasant18/whimsey/cmd/whimsey", "library stdlib",
		"library github.com/pelletier/go-toml/v2", "library github.com/Vasant18/krypt",
		"data internal/rules/data/rules.json", "data policy/whimsey.toml",
	} {
		if !contains(names, want) {
			t.Errorf("no component %q in %v", want, names)
		}
	}
	if len(b.Components) != 6 {
		t.Errorf("want 6 components, got %v", names)
	}
	// Dependencies and data are in a fixed order, whatever order the input has.
	if names[2] != "library github.com/Vasant18/krypt" || names[4] != "data internal/rules/data/rules.json" {
		t.Errorf("order: %v", names)
	}
	main := b.Components[0]
	if main.PURL != "pkg:golang/github.com/Vasant18/whimsey@v0.1.0" || main.Hashes[0].Alg != "SHA-256" || main.Hashes[0].Content != strings.Repeat("b2", 32) {
		t.Errorf("main component: %+v", main)
	}
	if b.Components[3].PURL != "pkg:golang/github.com/pelletier/go-toml/v2@v2.4.3" || b.Components[1].PURL != "pkg:golang/stdlib@1.27.4" {
		t.Errorf("purls: %+v %+v", b.Components[1], b.Components[3])
	}
	if len(b.Dependencies) != 1 || len(b.Dependencies[0].DependsOn) != 3 {
		t.Errorf("dependencies: %+v", b.Dependencies)
	}
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func TestSBOMIsTheSameForAnyInputOrder(t *testing.T) {
	a, err := buildSBOM(testInput())
	if err != nil {
		t.Fatal(err)
	}
	in := testInput()
	in.info.Deps[0], in.info.Deps[1] = in.info.Deps[1], in.info.Deps[0]
	in.data[0], in.data[1] = in.data[1], in.data[0]
	b, err := buildSBOM(in)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a, b) {
		t.Errorf("the order of the input changed the output:\n%s\n%s", a, b)
	}
}

func TestSBOMRefusals(t *testing.T) {
	cases := map[string]func(*sbomInput){
		"a sum that go.sum does not hold": func(in *sbomInput) {
			in.goSum["github.com/Vasant18/krypt v0.1.1"] = "h1:" + strings.Repeat("Z", 43) + "="
		},
		"a module that go.sum lacks": func(in *sbomInput) { delete(in.goSum, "github.com/Vasant18/krypt v0.1.1") },
		"a local replacement": func(in *sbomInput) {
			in.info.Deps[0].Replace = &debug.Module{Path: "../yaml"}
		},
		"a local replacement by a plain name": func(in *sbomInput) {
			in.info.Deps[0].Replace = &debug.Module{Path: "localdir"}
		},
		"a module with no sum":       func(in *sbomInput) { in.info.Deps[0].Sum = "" },
		"a module path with a quote": func(in *sbomInput) { in.info.Deps[0].Path = `github.com/Vasant18/"krypt` },
		"a version with a newline":   func(in *sbomInput) { in.info.Deps[0].Version = "v3.0.4\nx" },
		"a binary built without -trimpath": func(in *sbomInput) {
			in.info.Settings = setting(in.info.Settings, "-trimpath", "false")
		},
		"a binary built with cgo": func(in *sbomInput) {
			in.info.Settings = setting(in.info.Settings, "CGO_ENABLED", "1")
		},
		"a version control stamp": func(in *sbomInput) {
			in.info.Settings = append(in.info.Settings, debug.BuildSetting{Key: "vcs.revision", Value: testCommit})
		},
		"a binary for another system": func(in *sbomInput) {
			in.info.Settings = setting(in.info.Settings, "GOOS", "darwin")
		},
		"a binary for another architecture": func(in *sbomInput) {
			in.info.Settings = setting(in.info.Settings, "GOARCH", "amd64")
		},
		"another main module":     func(in *sbomInput) { in.info.Main.Path = "example.com/other" },
		"a development toolchain": func(in *sbomInput) { in.info.GoVersion = "devel go1.28-abc" },
		"a setting with a control character": func(in *sbomInput) {
			in.info.Settings = setting(in.info.Settings, "-ldflags", "-s\x1b[2J")
		},
		"a setting with an invisible character": func(in *sbomInput) {
			in.info.Settings = setting(in.info.Settings, "-ldflags", "-s\u2800")
		},
		"a setting that is too long": func(in *sbomInput) {
			in.info.Settings = setting(in.info.Settings, "-ldflags", strings.Repeat("x", maxString+1))
		},
		"an invisible character in a module path": func(in *sbomInput) { in.info.Deps[0].Path = "github.com/Vasant18/krypt\u2800" },
		"a data file outside the tree":            func(in *sbomInput) { in.data[0].path = "../x" },
	}
	for name, f := range cases {
		t.Run(name, func(t *testing.T) {
			in := testInput()
			f(&in)
			if out, err := buildSBOM(in); err == nil {
				t.Errorf("accepted %s:\n%s", name, out)
			}
		})
	}
}

func TestALocalReplacementIsNamedAsOne(t *testing.T) {
	sum := "h1:" + strings.Repeat("B", 43) + "="
	for _, r := range []debug.Module{{Path: "../krypt"}, {Path: "localdir"}, {Path: "bad name", Version: "v0.1.1", Sum: sum}} {
		path := r.Path
		in := testInput()
		in.info.Deps[0].Replace = &r
		_, err := buildSBOM(in)
		if err == nil || !strings.Contains(err.Error(), "replaced by a local path") {
			t.Errorf("%s: %v", path, err)
		}
	}
}

func setting(l []debug.BuildSetting, k, v string) []debug.BuildSetting {
	for i := range l {
		if l[i].Key == k {
			l[i].Value = v
		}
	}
	return l
}

func TestParamsRefusals(t *testing.T) {
	cases := map[string]func(*params){
		"a tag that is not the version": func(p *params) { p.tag = "v9.9.9" },
		"a short commit":                func(p *params) { p.commit = "0123456" },
		"an upper case commit":          func(p *params) { p.commit = strings.ToUpper(testCommit) },
		"a dirty commit":                func(p *params) { p.commit = testCommit + "-dirty" },
		"a version with a space":        func(p *params) { p.version, p.tag = "v0.1.0 x", "" },
		"a version with no v":           func(p *params) { p.version, p.tag = "0.1.0", "" },
		"an epoch of zero":              func(p *params) { p.epoch = 0 },
	}
	for name, f := range cases {
		t.Run(name, func(t *testing.T) {
			p := testParams
			f(&p)
			if err := p.check(); err == nil {
				t.Errorf("accepted %s", name)
			}
		})
	}
	if err := (params{version: "v1.0.0", commit: testCommit, epoch: 1}).check(); err != nil {
		t.Errorf("a build with no tag: %v", err)
	}
}

func TestGoSum(t *testing.T) {
	m, err := parseGoSum([]byte("a.example/x v1.0.0 h1:AAAA=\na.example/x v1.0.0/go.mod h1:BBBB=\n\n"))
	if err != nil || m["a.example/x v1.0.0"] != "h1:AAAA=" || m["a.example/x v1.0.0/go.mod"] != "h1:BBBB=" {
		t.Errorf("%v %v", m, err)
	}
	for _, bad := range []string{"only two\n", "a b c d\n", "a v1 h1:x\x00\n"} {
		if _, err := parseGoSum([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestEmbeddedFiles(t *testing.T) {
	root := t.TempDir()
	put(t, filepath.Join(root, "go.mod"), "module m\n")
	put(t, filepath.Join(root, "cmd/whimsey/a.go"), "package main\n\nimport (\n\t\"embed\"\n\t\"m/internal/c\"\n\t\"m/policy\"\n\t\"os\"\n)\n\n//go:embed kit/one.sh \"kit/two words.txt\"\nvar a embed.FS\n")
	put(t, filepath.Join(root, "cmd/whimsey/kit/one.sh"), "1")
	put(t, filepath.Join(root, "cmd/whimsey/kit/two words.txt"), "2")
	put(t, filepath.Join(root, "internal/c/c.go"), "package c\n\nimport \"m/internal/d\"\n\n//go:embed data\nvar d string\n")
	put(t, filepath.Join(root, "internal/c/data/x.json"), "x")
	put(t, filepath.Join(root, "internal/c/data/sub/y.json"), "y")
	put(t, filepath.Join(root, "internal/c/data/.hidden"), "h")
	put(t, filepath.Join(root, "internal/c/data/_skipped"), "s")
	put(t, filepath.Join(root, "internal/c/c_test.go"), "package c\n\n//go:embed nothing.txt\nvar e string\n")
	put(t, filepath.Join(root, "internal/d/d.go"), "package d\n\n//go:embed deep.txt\nvar e string\n")
	put(t, filepath.Join(root, "internal/d/deep.txt"), "d")
	put(t, filepath.Join(root, "policy/p.go"), "package policy\n\n//go:embed whimsey.toml\nvar e string\n")
	put(t, filepath.Join(root, "policy/whimsey.toml"), "p")
	// A package the program does not import is not part of the program.
	put(t, filepath.Join(root, "internal/fake/f.go"), "package fake\n\n//go:embed billing.json\nvar e string\n")
	put(t, filepath.Join(root, "internal/fake/billing.json"), "f")
	put(t, filepath.Join(root, "internal/testkit/k.go"), "package k\n\n//go:embed t.txt\nvar e string\n")
	put(t, filepath.Join(root, "internal/testkit/t.txt"), "t")
	got, err := embeddedFiles(root, "m")
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, f := range got {
		paths = append(paths, f.path)
		if len(f.sha) != 64 {
			t.Errorf("%s: digest %q", f.path, f.sha)
		}
	}
	want := "cmd/whimsey/kit/one.sh cmd/whimsey/kit/two words.txt internal/c/data/sub/y.json internal/c/data/x.json internal/d/deep.txt policy/whimsey.toml"
	if strings.Join(paths, " ") != want {
		t.Errorf("got %v, want %s", paths, want)
	}
}

func TestEmbeddedFilesRefusals(t *testing.T) {
	cases := map[string]func(root string){
		"a pattern that leaves the folder": func(root string) {
			put(t, filepath.Join(root, "cmd/whimsey/a.go"), "package main\n\n//go:embed ../../secret\nvar a string\n")
		},
		"an absolute pattern": func(root string) {
			put(t, filepath.Join(root, "cmd/whimsey/a.go"), "package main\n\n//go:embed /etc/hosts\nvar a string\n")
		},
		"a link": func(root string) {
			put(t, filepath.Join(root, "cmd/whimsey/a.go"), "package main\n\n//go:embed link\nvar a string\n")
			if err := os.Symlink(filepath.Join(root, "go.mod"), filepath.Join(root, "cmd/whimsey/link")); err != nil {
				t.Skip(err)
			}
		},
		"a link in the middle of a path": func(root string) {
			put(t, filepath.Join(root, "cmd/whimsey/a.go"), "package main\n\n//go:embed linked/*\nvar a string\n")
			put(t, filepath.Join(root, "elsewhere/x.txt"), "x")
			if err := os.Symlink(filepath.Join(root, "elsewhere"), filepath.Join(root, "cmd/whimsey/linked")); err != nil {
				t.Skip(err)
			}
		},
		"a pattern that matches nothing": func(root string) {
			put(t, filepath.Join(root, "cmd/whimsey/a.go"), "package main\n\n//go:embed none.txt\nvar a string\n")
		},
		"a source file that does not parse": func(root string) {
			put(t, filepath.Join(root, "cmd/whimsey/a.go"), "package main\n\nfunc (\n")
		},
		"an import of a package that is not there": func(root string) {
			put(t, filepath.Join(root, "cmd/whimsey/a.go"), "package main\n\nimport _ \"m/internal/gone\"\n")
		},
		"a source file that is a link": func(root string) {
			put(t, filepath.Join(root, "cmd/whimsey/a.go"), "package main\n")
			if err := os.Symlink(filepath.Join(root, "go.mod"), filepath.Join(root, "cmd/whimsey/b.go")); err != nil {
				t.Skip(err)
			}
		},
	}
	for name, f := range cases {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			put(t, filepath.Join(root, "go.mod"), "module m\n")
			f(root)
			if got, err := embeddedFiles(root, "m"); err == nil {
				t.Errorf("accepted %s: %v", name, got)
			}
		})
	}
}

func TestEmbeddedFilesOfTheRealTree(t *testing.T) {
	got, err := embeddedFiles("../..", "github.com/Vasant18/whimsey")
	if err != nil {
		t.Fatal(err)
	}
	have := map[string]bool{}
	for _, f := range got {
		have[f.path] = true
	}
	if !have["policy/whimsey.toml"] {
		t.Errorf("the shipped policy is embedded but not listed: %v", have)
	}
	if have["internal/fakeapi/billing.openapi.json"] {
		t.Error("a file of the fake provider, which the program does not import, is listed")
	}
}
