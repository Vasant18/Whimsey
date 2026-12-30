package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	testCommit = "7a3f9c1e5d2b8046a1f3c9e7d5b208467a3f9c1e"
	testEpoch  = 1_700_000_000
)

var testParams = params{version: "v0.1.0", tag: "v0.1.0", commit: testCommit, epoch: testEpoch}

var allPlatforms = [][2]string{
	{"darwin", "amd64"}, {"darwin", "arm64"}, {"linux", "amd64"}, {"linux", "arm64"},
}

const (
	testImageName = "registry.example/whimsey/whimsey"
	baseDigest    = "11"
	builderDigest = "22"
)

// A fixture is a small module named like Whimsey, built for every platform and
// packed with the real dist tool, so the tests read real build information.
var fix struct {
	once      sync.Once
	root, out string
	err       error
}

func TestMain(m *testing.M) {
	code := m.Run()
	if fix.root != "" {
		os.RemoveAll(filepath.Dir(fix.root))
	}
	os.Exit(code)
}

func put(t testing.TB, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func sh(dir string, env []string, name string, args ...string) error {
	c := exec.Command(name, args...)
	c.Dir = dir
	c.Env = append(os.Environ(), env...)
	if out, err := c.CombinedOutput(); err != nil {
		return fmt.Errorf("%s %v: %v\n%s", name, args, err, out)
	}
	return nil
}

func write(path, content string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(content), 0o644)
}

func fixture(t testing.TB) (root, out string) {
	t.Helper()
	fix.once.Do(func() {
		base, err := os.MkdirTemp("", "attest-fixture-")
		if err != nil {
			fix.err = err
			return
		}
		fix.root, fix.out = filepath.Join(base, "src"), filepath.Join(base, "out")
		fix.err = buildFixture(base)
	})
	if fix.err != nil {
		t.Fatal(fix.err)
	}
	return fix.root, copyDir(t, fix.out)
}

// testDockerfile is the shape of the real one: a build stage, a base image
// and a final stage, each image named by digest.
var testDockerfile = "ARG GO_VERSION=1.27.4\nARG ALPINE_VERSION=3.22\n" +
	"ARG GO_DIGEST=sha256:" + strings.Repeat(builderDigest, 32) + "\nARG ALPINE_DIGEST=sha256:" + strings.Repeat(baseDigest, 32) + "\n" +
	`FROM golang:${GO_VERSION}-alpine@${GO_DIGEST} AS build
ARG VERSION=v0.1.0
WORKDIR /src
RUN go build -trimpath -o /out/whimsey ./cmd/whimsey

FROM build AS fakes
RUN go build -o /out/fakesaas ./cmd/fakesaas

FROM alpine:${ALPINE_VERSION}@${ALPINE_DIGEST} AS demo
RUN apk add --no-cache curl

FROM alpine:${ALPINE_VERSION}@${ALPINE_DIGEST} AS whimsey
COPY --from=build /out/whimsey /usr/local/bin/whimsey
COPY policy/whimsey.toml /usr/share/whimsey/policy.toml
RUN install -d -o 65532 -g 65532 -m 700 \
	/var/lib/whimsey /etc/whimsey
USER 65532:65532
ENTRYPOINT ["whimsey"]
`

// tinyFiles is the source of the fixture: a module named like Whimsey whose
// program embeds one data file and carries the version and commit stamps. A
// fake provider embeds a file too, but the program does not import it.
func tinyFiles() map[string]string {
	files := map[string]string{
		"go.mod":              "module github.com/Vasant18/whimsey\n\ngo " + strings.TrimPrefix(runtime.Version(), "go") + "\n",
		"go.sum":              "",
		"Dockerfile":          testDockerfile,
		"policy/whimsey.toml": "[policy]\nname = \"fixture\"\n",
		"policy/policy.go": `package policy

import _ "embed"

//go:embed whimsey.toml
var Shipped string
`,
		"cmd/whimsey/main.go": `package main

import "github.com/Vasant18/whimsey/policy"

var version, commit, date string

func main() { println(version, commit, date, len(policy.Shipped)) }
`,
		"cmd/whimsey-login/main.go": `package main

import "github.com/Vasant18/whimsey/internal/login"

var version, commit, date string

func main() { println(version, commit, date, len(login.Help)) }
`,
		"internal/login/login.go": `package login

import _ "embed"

//go:embed help.txt
var Help string
`,
		"internal/login/help.txt": "how to run the helper",
		"internal/fakeapi/server.go": `package fakeapi

import _ "embed"

//go:embed billing.json
var Spec string
`,
		"internal/fakeapi/billing.json": `{"openapi":"3"}`,
	}
	for _, n := range []string{"LICENSE", "README.md", "DESIGN.md", "CHANGELOG.md", "SECURITY.md", "CONTRIBUTING.md", "RUNNING.md", "docs/page.md", "examples/e.json"} {
		files[n] = "content of " + n
	}
	return files
}

func buildFixture(base string) error {
	root := fix.root
	files := tinyFiles()
	for n, c := range files {
		if err := write(filepath.Join(root, n), c); err != nil {
			return err
		}
	}
	for _, p := range allPlatforms {
		for _, name := range []string{"whimsey", "whimsey-login"} {
			if err := buildProgram(root, filepath.Join(base, "bin", p[0]+"-"+p[1], name), p[0], p[1], testCommit[:12], name); err != nil {
				return err
			}
		}
	}
	dist := filepath.Join(base, "dist-tool")
	if err := sh("../dist", nil, "go", "build", "-o", dist, "."); err != nil {
		return err
	}
	if err := sh(root, nil, dist, "-version", "v0.1.0", "-epoch", "1700000000", "-root", root, "-bin", filepath.Join(base, "bin"), "-out", fix.out); err != nil {
		return err
	}
	out, err := generate(root, fix.out, testParams)
	if err != nil {
		return err
	}
	if err := writeAll(fix.out, out); err != nil {
		return err
	}
	for _, arch := range []string{"amd64", "arm64"} {
		if err := fixtureImage(base, arch); err != nil {
			return err
		}
	}
	return nil
}

// buildProgram builds cmd/<name> of the fixture the way make dist does, with the
// commit stamp given.
func buildProgram(root, out, goos, goarch, commit, name string) error {
	return sh(root, []string{"CGO_ENABLED=0", "GOOS=" + goos, "GOARCH=" + goarch, "GOFLAGS=-mod=readonly"},
		"go", "build", "-trimpath", "-buildvcs=false", "-ldflags", "-s -w -buildid= -X main.version=0.1.0 -X main.commit="+commit+" -X main.date=2023-11-14T22:13:20Z",
		"-o", out, "./cmd/"+name)
}

// fixtureImage makes the image of one architecture the way buildx would: the
// archive's program and the policy file over a base layer.
func fixtureImage(base, arch string) error {
	program, err := os.ReadFile(filepath.Join(base, "bin", "linux-"+arch, "whimsey"))
	if err != nil {
		return err
	}
	file := filepath.Join(base, "image-"+arch+".tar")
	tarball, err := ociTar(arch, [][]layerFile{
		{{"etc/os-release", []byte("base"), 0o644}},
		{{"usr/local/bin/whimsey", program, 0o755}},
		{{"usr/share/whimsey/policy.toml", []byte(tinyFiles()["policy/whimsey.toml"]), 0o644}},
	})
	if err != nil {
		return err
	}
	if err := os.WriteFile(file, tarball, 0o644); err != nil {
		return err
	}
	name, data, err := imageOf(fix.root, fix.out, file, testImageName)
	if err != nil {
		return err
	}
	return writeAll(fix.out, map[string][]byte{name: data})
}

func copyDir(t testing.TB, from string) string {
	t.Helper()
	to := t.TempDir()
	entries, err := os.ReadDir(from)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		b, err := os.ReadFile(filepath.Join(from, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(to, e.Name()), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return to
}

func readFile(t testing.TB, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func firstMatch(t testing.TB, dir, suffix string) string {
	t.Helper()
	m, err := filepath.Glob(filepath.Join(dir, "*"+suffix))
	if err != nil || len(m) == 0 {
		t.Fatalf("no %s in %s", suffix, dir)
	}
	return m[0]
}

func edit(t testing.TB, path string, f func([]byte) []byte) {
	t.Helper()
	b := readFile(t, path)
	n := f(append([]byte(nil), b...))
	if bytes.Equal(b, n) {
		t.Fatalf("edit of %s changed nothing", path)
	}
	if err := os.WriteFile(path, n, 0o644); err != nil {
		t.Fatal(err)
	}
}

// testInfo is the build information of a binary with two dependencies.
func testInfo() *debug.BuildInfo {
	return &debug.BuildInfo{
		GoVersion: "go1.27.4",
		Path:      "github.com/Vasant18/whimsey/cmd/whimsey",
		Main:      debug.Module{Path: "github.com/Vasant18/whimsey", Version: "(devel)"},
		Deps: []*debug.Module{
			{Path: "github.com/Vasant18/krypt", Version: "v0.1.1", Sum: "h1:" + strings.Repeat("B", 43) + "="},
			{Path: "github.com/pelletier/go-toml/v2", Version: "v2.4.3", Sum: "h1:" + strings.Repeat("A", 43) + "="},
		},
		Settings: []debug.BuildSetting{
			{Key: "-buildmode", Value: "exe"},
			{Key: "-compiler", Value: "gc"},
			{Key: "-ldflags", Value: "-s -w -buildid= -X main.version=v0.1.0"},
			{Key: "-trimpath", Value: "true"},
			{Key: "CGO_ENABLED", Value: "0"},
			{Key: "GOARCH", Value: "arm64"},
			{Key: "GOOS", Value: "linux"},
		},
	}
}

func testGoSum() map[string]string {
	return map[string]string{
		"github.com/Vasant18/krypt v0.1.1":        "h1:" + strings.Repeat("B", 43) + "=",
		"github.com/Vasant18/krypt v0.1.1/go.mod": "h1:" + strings.Repeat("C", 43) + "=",
		"github.com/pelletier/go-toml/v2 v2.4.3":  "h1:" + strings.Repeat("A", 43) + "=",
	}
}

func testInput() sbomInput {
	return sbomInput{
		archive: "whimsey-v0.1.0-linux-arm64.tar.gz", archiveSHA: strings.Repeat("a1", 32),
		binary: "whimsey", binarySHA: strings.Repeat("b2", 32),
		info: testInfo(), goSum: testGoSum(), module: "github.com/Vasant18/whimsey",
		data: []dataFile{
			{path: "policy/whimsey.toml", sha: strings.Repeat("d4", 32)},
			{path: "internal/rules/data/rules.json", sha: strings.Repeat("c3", 32)},
		},
		p: testParams,
	}
}

// testHelper is the login helper of testInput's archive: it adds no module and
// embeds one file.
func testHelper() extraProgram {
	info := testInfo()
	info.Path = "github.com/Vasant18/whimsey/cmd/whimsey-login"
	info.Deps = info.Deps[:1]
	return extraProgram{name: "whimsey-login", sha: strings.Repeat("e7", 32), info: info,
		data: []dataFile{{path: "internal/login/help.txt", sha: strings.Repeat("f8", 32)}}}
}

func testInputWithHelper() sbomInput {
	in := testInput()
	in.extra = []extraProgram{testHelper()}
	return in
}

func timeOf(sec int64) time.Time { return time.Unix(sec, 0) }

func globAll(t testing.TB, dir, pat string) []string {
	t.Helper()
	m, err := filepath.Glob(filepath.Join(dir, pat))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func copyTree(t testing.TB, from string) string {
	t.Helper()
	to := t.TempDir()
	err := filepath.WalkDir(from, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(from, p)
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return write(filepath.Join(to, rel), string(b))
	})
	if err != nil {
		t.Fatal(err)
	}
	return to
}
