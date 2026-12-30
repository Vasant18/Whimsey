package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"
)

const arm64Archive = "whimsey-v0.1.0-linux-arm64.tar.gz"

func TestSBOMWithTheHelperGolden(t *testing.T) {
	got, err := buildSBOM(testInputWithHelper())
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "sbom-helper.cdx.json", got)
}

type helperBOM struct {
	Components []struct {
		Type, Name, Version string
		BOMRef              string `json:"bom-ref"`
		PURL                string `json:"purl"`
		Hashes              []struct{ Alg, Content string }
		Properties          []struct{ Name, Value string }
	}
	Dependencies []struct {
		Ref       string
		DependsOn []string
	}
}

func parseBOM(t *testing.T, raw []byte) helperBOM {
	t.Helper()
	var b helperBOM
	if err := json.Unmarshal(raw, &b); err != nil {
		t.Fatal(err)
	}
	return b
}

func TestTheSBOMListsTheHelperWithItsOwnDigest(t *testing.T) {
	raw, err := buildSBOM(testInputWithHelper())
	if err != nil {
		t.Fatal(err)
	}
	b := parseBOM(t, raw)
	refs := map[string]int{}
	for _, c := range b.Components {
		refs[c.BOMRef]++
	}
	for ref, n := range refs {
		if n != 1 {
			t.Errorf("%s is listed %d times", ref, n)
		}
	}
	var helper int = -1
	for i, c := range b.Components {
		if c.BOMRef == "program:whimsey-login" {
			helper = i
		}
	}
	if helper < 0 {
		t.Fatalf("no helper in %+v", b.Components)
	}
	c := b.Components[helper]
	if c.Type != "application" || c.Name != "github.com/Vasant18/whimsey/cmd/whimsey-login" || c.Version != "v0.1.0" ||
		c.Hashes[0].Content != strings.Repeat("e7", 32) || c.PURL != "pkg:golang/github.com/Vasant18/whimsey/cmd/whimsey-login@v0.1.0" {
		t.Errorf("helper component: %+v", c)
	}
	// Its digest is its own, not the broker's.
	if c.Hashes[0].Content == b.Components[0].Hashes[0].Content {
		t.Error("the helper has the digest of the broker")
	}
	props := map[string]string{}
	for _, p := range c.Properties {
		props[p.Name] = p.Value
	}
	if props["whimsey:file"] != "whimsey-login" || props["go:build:-trimpath"] != "true" || props["go:build:CGO_ENABLED"] != "0" {
		t.Errorf("helper properties: %v", props)
	}
	// The file it embeds is listed once, with its own digest.
	found := false
	for _, c := range b.Components {
		if c.BOMRef == "file:internal/login/help.txt" && c.Hashes[0].Content == strings.Repeat("f8", 32) {
			found = true
		}
	}
	if !found {
		t.Error("the helper's embedded file is not listed")
	}
	if len(b.Dependencies) != 2 || b.Dependencies[1].Ref != "program:whimsey-login" {
		t.Fatalf("dependencies: %+v", b.Dependencies)
	}
	// It lists the Go release and the one module the helper was built with, and not the broker's other module.
	if got := strings.Join(b.Dependencies[1].DependsOn, " "); got != "stdlib module:github.com/Vasant18/krypt@v0.1.1" {
		t.Errorf("the helper depends on %q", got)
	}
}

func TestAModuleOnlyTheHelperUsesIsListed(t *testing.T) {
	in := testInputWithHelper()
	in.extra[0].info.Deps = append(in.extra[0].info.Deps, &debug.Module{Path: "example.com/onlyhelper", Version: "v1.2.3", Sum: "h1:" + strings.Repeat("D", 43) + "="})
	in.goSum["example.com/onlyhelper v1.2.3"] = "h1:" + strings.Repeat("D", 43) + "="
	raw, err := buildSBOM(in)
	if err != nil {
		t.Fatal(err)
	}
	b := parseBOM(t, raw)
	found := false
	for _, c := range b.Components {
		found = found || c.BOMRef == "module:example.com/onlyhelper@v1.2.3"
	}
	if !found {
		t.Error("a module of the helper alone is missing")
	}
	// The broker does not depend on it.
	for _, d := range b.Dependencies[0].DependsOn {
		if strings.Contains(d, "onlyhelper") {
			t.Error("the broker depends on the helper's module")
		}
	}
	// It must be in go.sum like every other.
	delete(in.goSum, "example.com/onlyhelper v1.2.3")
	if out, err := buildSBOM(in); err == nil {
		t.Errorf("a module of the helper with no go.sum line: %s", out)
	}
}

func TestTheHelperIsHeldToTheBuildRulesOfTheBroker(t *testing.T) {
	cases := map[string]func(in *sbomInput){
		"built without -trimpath": func(in *sbomInput) {
			in.extra[0].info.Settings = setting(in.extra[0].info.Settings, "-trimpath", "false")
		},
		"built with cgo": func(in *sbomInput) {
			in.extra[0].info.Settings = setting(in.extra[0].info.Settings, "CGO_ENABLED", "1")
		},
		"carrying version control data": func(in *sbomInput) {
			in.extra[0].info.Settings = append(in.extra[0].info.Settings, debug.BuildSetting{Key: "vcs.revision", Value: testCommit})
		},
		"for another system": func(in *sbomInput) {
			in.extra[0].info.Settings = setting(in.extra[0].info.Settings, "GOOS", "darwin")
		},
		"for another architecture": func(in *sbomInput) {
			in.extra[0].info.Settings = setting(in.extra[0].info.Settings, "GOARCH", "amd64")
		},
		"by another Go release than the broker": func(in *sbomInput) { in.extra[0].info.GoVersion = "go1.27.5" },
		"from another module": func(in *sbomInput) {
			in.extra[0].info.Main.Path = "example.com/other"
			in.extra[0].info.Path = "example.com/other/cmd/whimsey-login"
		},
		"a module replaced by a local path": func(in *sbomInput) {
			in.extra[0].info.Deps[0].Replace = &debug.Module{Path: "../krypt"}
		},
		"a module with no sum":               func(in *sbomInput) { in.extra[0].info.Deps[0].Sum = "" },
		"a digest that is not SHA-256":       func(in *sbomInput) { in.extra[0].sha = "abc" },
		"a data file outside the repository": func(in *sbomInput) { in.extra[0].data[0].path = "../help.txt" },
		"a data file with no digest":         func(in *sbomInput) { in.extra[0].data[0].sha = "" },
		"a build setting with an escape": func(in *sbomInput) {
			in.extra[0].info.Settings = setting(in.extra[0].info.Settings, "-ldflags", "-s\x1b[2J")
		},
		"another program under the helper's name": func(in *sbomInput) {
			in.extra[0].info.Path = "github.com/Vasant18/whimsey/cmd/whimsey"
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			in := testInputWithHelper()
			mutate(&in)
			if out, err := buildSBOM(in); err == nil {
				t.Errorf("accepted a helper %s: %s", name, out)
			}
		})
	}
}

func TestTheImageSBOMDoesNotListTheHelper(t *testing.T) {
	with := linuxInput()
	with.extra = []extraProgram{testHelper()}
	a, err := buildImageSBOM(with, testSpec())
	if err != nil {
		t.Fatal(err)
	}
	b, err := buildImageSBOM(linuxInput(), testSpec())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a, b) || strings.Contains(string(a), "whimsey-login") {
		t.Errorf("the image holds the broker only, but its SBOM names the helper:\n%s", a)
	}
}

func TestProvenanceNamesThePrograms(t *testing.T) {
	root, out := fixture(t)
	files, err := generate(root, out, testParams)
	if err != nil {
		t.Fatal(err)
	}
	var st statement
	if err := json.Unmarshal(files["whimsey-v0.1.0.intoto.json"], &st); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(st.Predicate.BuildDefinition.InternalParameters.Programs, " "); got != "whimsey whimsey-login" {
		t.Errorf("programs: %q", got)
	}
}

func TestEveryArchiveSBOMNamesTheHelperOfItsOwnArchive(t *testing.T) {
	root, out := fixture(t)
	files, err := generate(root, out, testParams)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range allPlatforms {
		name := "whimsey-v0.1.0-" + p[0] + "-" + p[1] + ".tar.gz"
		a, err := readArchive(out, name)
		if err != nil {
			t.Fatal(err)
		}
		if len(a.extra) != 1 || a.extra[0].name != "whimsey-login" || a.extra[0].sha == a.binSHA {
			t.Fatalf("%s: %+v", name, a.extra)
		}
		b := parseBOM(t, files[sbomName(name)])
		ok := false
		for _, c := range b.Components {
			if c.BOMRef == "program:whimsey-login" {
				ok = c.Hashes[0].Content == a.extra[0].sha
			}
		}
		if !ok {
			t.Errorf("%s: the SBOM does not hold the digest of the helper in the archive", name)
		}
		for _, c := range b.Components {
			if c.BOMRef == "main" && c.Hashes[0].Content != a.binSHA {
				t.Errorf("%s: the broker's digest is not the broker's", name)
			}
		}
	}
}

// dropEntry rewrites an archive without one file.
func dropEntry(t *testing.T, data []byte, name string) []byte {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	dropped := false
	for tr := tar.NewReader(zr); ; {
		h, err := tr.Next()
		if err != nil {
			break
		}
		b, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		if h.Name == name {
			dropped = true
			continue
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		tw.Write(b)
	}
	if !dropped {
		t.Fatalf("%s is not in the archive", name)
	}
	tw.Close()
	zw.Close()
	return buf.Bytes()
}

// changeArchive writes a changed archive and the checksum line that goes with it.
func changeArchive(t *testing.T, out, name string, f func([]byte) []byte) {
	t.Helper()
	path := filepath.Join(out, name)
	data := f(readFile(t, path))
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	edit(t, filepath.Join(out, "SHA256SUMS"), func(b []byte) []byte { return replaceLine(b, name, sum(data)) })
}

func TestAReleaseWithoutTheHelperIsStillRead(t *testing.T) {
	root, out := fixture(t)
	for _, p := range allPlatforms {
		name := "whimsey-v0.1.0-" + p[0] + "-" + p[1] + ".tar.gz"
		changeArchive(t, out, name, func(b []byte) []byte {
			return dropEntry(t, b, strings.TrimSuffix(name, ".tar.gz")+"/whimsey-login")
		})
	}
	files, err := generate(root, out, testParams)
	if err != nil {
		t.Fatal(err)
	}
	for n, data := range files {
		if strings.Contains(string(data), "whimsey-login") {
			t.Errorf("%s names a helper that no archive holds", n)
		}
	}
}

func TestGenerateRefusesWhatIsWrongWithTheHelper(t *testing.T) {
	cases := map[string]func(t *testing.T, root, out string){
		"one archive without the helper": func(t *testing.T, root, out string) {
			changeArchive(t, out, arm64Archive, func(b []byte) []byte {
				return dropEntry(t, b, "whimsey-v0.1.0-linux-arm64/whimsey-login")
			})
		},
		"a helper that is not a Go program": func(t *testing.T, root, out string) {
			changeArchive(t, out, arm64Archive, func(b []byte) []byte {
				return replaceInArchive(t, b, "whimsey-v0.1.0-linux-arm64/whimsey-login", "#!/bin/sh\n")
			})
		},
		"an empty helper": func(t *testing.T, root, out string) {
			changeArchive(t, out, arm64Archive, func(b []byte) []byte {
				return replaceInArchive(t, b, "whimsey-v0.1.0-linux-arm64/whimsey-login", "")
			})
		},
		"the helper twice": func(t *testing.T, root, out string) {
			a, err := readArchive(out, arm64Archive)
			if err != nil {
				t.Fatal(err)
			}
			changeArchive(t, out, arm64Archive, func(b []byte) []byte {
				return appendEntry(t, b, "whimsey-v0.1.0-linux-arm64/whimsey-login", string(a.extra[0].bin))
			})
		},
		"the broker under the helper's name": func(t *testing.T, root, out string) {
			a, err := readArchive(out, arm64Archive)
			if err != nil {
				t.Fatal(err)
			}
			changeArchive(t, out, arm64Archive, func(b []byte) []byte {
				return replaceInArchive(t, b, "whimsey-v0.1.0-linux-arm64/whimsey-login", string(a.bin))
			})
		},
		"a helper of another commit": func(t *testing.T, root, out string) {
			bin := filepath.Join(t.TempDir(), "whimsey-login")
			// root is the shared fixture: it is only read.
			if err := buildProgram(fixtureRoot(t), bin, "linux", "arm64", "999999999999", "whimsey-login"); err != nil {
				t.Fatal(err)
			}
			changeArchive(t, out, arm64Archive, func(b []byte) []byte {
				return replaceInArchive(t, b, "whimsey-v0.1.0-linux-arm64/whimsey-login", string(readFile(t, bin)))
			})
		},
		"a helper in an archive of a source that does not build one": func(t *testing.T, root, out string) {
			if err := os.RemoveAll(filepath.Join(root, "cmd", "whimsey-login")); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, f := range cases {
		t.Run(name, func(t *testing.T) {
			root, out := fixture(t)
			root = copyTree(t, root)
			f(t, root, out)
			if files, err := generate(root, out, testParams); err == nil {
				t.Errorf("accepted %s: %d files", name, len(files))
			}
		})
	}
}

func fixtureRoot(t *testing.T) string {
	t.Helper()
	root, _ := fixture(t)
	return root
}

// A helper that was changed after the SBOMs were made is found by verify, because
// the SBOM holds the helper's digest.
func TestVerifyFindsAChangedHelper(t *testing.T) {
	root, out := fixture(t)
	if err := verify(root, out); err != nil {
		t.Fatal(err)
	}
	changeArchive(t, out, arm64Archive, func(b []byte) []byte {
		a, err := readArchive(out, arm64Archive)
		if err != nil {
			t.Fatal(err)
		}
		// The same program with one byte more at the end still reads as the same Go program.
		return replaceInArchive(t, b, "whimsey-v0.1.0-linux-arm64/whimsey-login", string(a.extra[0].bin)+" ")
	})
	if err := verify(root, out); err == nil {
		t.Error("verify accepted a helper that is not the one the SBOM names")
	}
}

func TestAnArchiveWithTheHelperAndNoBrokerIsRefused(t *testing.T) {
	_, out := fixture(t)
	a, err := readArchive(out, arm64Archive)
	if err != nil {
		t.Fatal(err)
	}
	only := filepath.Join(t.TempDir(), arm64Archive)
	writeArchive(t, only, "whimsey-v0.1.0-linux-arm64", map[string]string{"whimsey-login": string(a.extra[0].bin)})
	if _, err := readArchive(filepath.Dir(only), arm64Archive); err == nil || !strings.Contains(err.Error(), "holds no whimsey") {
		t.Errorf("read an archive with no broker: %v", err)
	}
}

func TestAHelperBuiltAnotherWayThanTheBrokerIsRefused(t *testing.T) {
	root, out := fixture(t)
	bin := filepath.Join(t.TempDir(), "whimsey-login")
	err := sh(root, []string{"CGO_ENABLED=0", "GOOS=linux", "GOARCH=arm64", "GOFLAGS=-mod=readonly"},
		"go", "build", "-trimpath", "-buildvcs=false", "-buildmode=pie", "-ldflags", "-s -w -buildid= -X main.commit="+testCommit[:12],
		"-o", bin, "./cmd/whimsey-login")
	if err != nil {
		t.Skip("this Go cannot build a position independent program:", err)
	}
	changeArchive(t, out, arm64Archive, func(b []byte) []byte {
		return replaceInArchive(t, b, "whimsey-v0.1.0-linux-arm64/whimsey-login", string(readFile(t, bin)))
	})
	if files, err := generate(root, out, testParams); err == nil {
		t.Errorf("accepted a helper with another build mode: %d files", len(files))
	}
}

func TestAFileBothProgramsEmbedIsListedOnce(t *testing.T) {
	in := testInputWithHelper()
	in.extra[0].data = append(in.extra[0].data, in.data[0])
	raw, err := buildSBOM(in)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, c := range parseBOM(t, raw).Components {
		if c.BOMRef == "file:"+in.data[0].path {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%s is listed %d times", in.data[0].path, n)
	}
}

func TestAProgramNotInTheSourceIsNamed(t *testing.T) {
	root, _ := fixture(t)
	if _, err := programPackages(root, "github.com/Vasant18/whimsey", "no-such-program"); err == nil || !strings.Contains(err.Error(), "cmd/no-such-program") {
		t.Errorf("error: %v", err)
	}
}
