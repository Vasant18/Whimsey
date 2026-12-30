package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

const stamp = 1_700_000_000

func put(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func tree(t *testing.T) (root, bin string) {
	t.Helper()
	root, bin = t.TempDir(), t.TempDir()
	for _, name := range files {
		put(t, filepath.Join(root, name), "content of "+name)
	}
	for _, dir := range folders {
		put(t, filepath.Join(root, dir, "page"), "a page in "+dir)
	}
	put(t, filepath.Join(root, "docs", ".DS_Store"), "left by a file browser")
	for _, p := range platforms {
		put(t, filepath.Join(bin, p, "whimsey"), "program for "+p)
		put(t, filepath.Join(bin, p, "whimsey-login"), "helper for "+p)
	}
	return root, bin
}

func packed(t *testing.T, root, bin string) string {
	t.Helper()
	out := t.TempDir()
	if err := pack(options{version: "v0.1.0", epoch: stamp, root: root, bin: bin, out: out}); err != nil {
		t.Fatal(err)
	}
	return out
}

// entries reads an archive's names and modes, and holds each header to carry
// nothing of the machine that made it.
func entries(t *testing.T, file string) map[string]int64 {
	t.Helper()
	z, err := gzip.NewReader(bytes.NewReader(read(t, file)))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int64{}
	for r := tar.NewReader(z); ; {
		h, err := r.Next()
		if err == io.EOF {
			return got
		}
		if err != nil {
			t.Fatal(err)
		}
		if h.ModTime.Unix() != stamp || h.Uid != 0 || h.Gid != 0 || h.Uname != "" || h.Gname != "" {
			t.Errorf("%s: header %+v", h.Name, h)
		}
		got[h.Name] = h.Mode
	}
}

func TestPackIsTheSameTwice(t *testing.T) {
	root, bin := tree(t)
	a := packed(t, root, bin)
	later := time.Now().Add(time.Hour)
	if err := os.Chtimes(filepath.Join(root, "LICENSE"), later, later); err != nil {
		t.Fatal(err)
	}
	b := packed(t, root, bin)
	made, err := os.ReadDir(a)
	if err != nil {
		t.Fatal(err)
	}
	if len(made) != 5 {
		t.Fatalf("want four archives and SHA256SUMS, got %d files", len(made))
	}
	for _, e := range made {
		if !bytes.Equal(read(t, filepath.Join(a, e.Name())), read(t, filepath.Join(b, e.Name()))) {
			t.Errorf("%s differs", e.Name())
		}
	}
}

func TestPackContentsAndSums(t *testing.T) {
	root, bin := tree(t)
	out := packed(t, root, bin)
	sums := string(read(t, filepath.Join(out, "SHA256SUMS")))
	for _, p := range []string{"darwin-amd64", "darwin-arm64", "linux-amd64", "linux-arm64"} {
		file := "whimsey-v0.1.0-" + p + ".tar.gz"
		h := sha256.Sum256(read(t, filepath.Join(out, file)))
		if !strings.Contains(sums, hex.EncodeToString(h[:])+"  "+file+"\n") {
			t.Errorf("SHA256SUMS has no line for %s:\n%s", file, sums)
		}
		dir := "whimsey-v0.1.0-" + p + "/"
		got := entries(t, filepath.Join(out, file))
		if got[dir+"whimsey"] != 0o755 || got[dir+"whimsey-login"] != 0o755 || got[dir+"LICENSE"] != 0o644 || got[dir+"examples/page"] != 0o644 ||
			len(got) != len(programs)+len(files)+len(folders) {
			t.Errorf("%s holds %v", p, got)
		}
	}
}

// Each archive holds the broker and the helper of its own platform, not another's.
func TestPackPutsTheProgramsOfEachPlatformInItsArchive(t *testing.T) {
	root, bin := tree(t)
	out := packed(t, root, bin)
	for _, p := range platforms {
		file := "whimsey-v0.1.0-" + p + ".tar.gz"
		z, err := gzip.NewReader(bytes.NewReader(read(t, filepath.Join(out, file))))
		if err != nil {
			t.Fatal(err)
		}
		held := map[string]string{}
		for r := tar.NewReader(z); ; {
			h, err := r.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(r)
			held[h.Name] = string(b)
		}
		dir := "whimsey-v0.1.0-" + p + "/"
		if held[dir+"whimsey"] != "program for "+p || held[dir+"whimsey-login"] != "helper for "+p {
			t.Errorf("%s holds %q and %q", p, held[dir+"whimsey"], held[dir+"whimsey-login"])
		}
	}
}

func TestPackRefusesAMissingHelper(t *testing.T) {
	root, bin := tree(t)
	if err := os.Remove(filepath.Join(bin, "darwin-arm64", "whimsey-login")); err != nil {
		t.Fatal(err)
	}
	if err := pack(options{version: "v0.1.0", epoch: 1, root: root, bin: bin, out: t.TempDir()}); err == nil {
		t.Error("packed without the darwin-arm64 helper")
	}
}

func TestPackRefusesAMissingBinary(t *testing.T) {
	root, bin := tree(t)
	if err := os.Remove(filepath.Join(bin, "linux-arm64", "whimsey")); err != nil {
		t.Fatal(err)
	}
	if err := pack(options{version: "v0.1.0", epoch: 1, root: root, bin: bin, out: t.TempDir()}); err == nil {
		t.Error("packed without the linux-arm64 binary")
	}
}

func TestPackRefusesALinkInAFolder(t *testing.T) {
	root, bin := tree(t)
	if err := os.Symlink(filepath.Join(root, "LICENSE"), filepath.Join(root, "examples", "link")); err != nil {
		t.Skip(err)
	}
	if err := pack(options{version: "v0.1.0", epoch: 1, root: root, bin: bin, out: t.TempDir()}); err == nil {
		t.Error("packed a link")
	}
}

var (
	link = regexp.MustCompile(`\]\(([^)#]+)(#[^)]*)?\)`)
	// What is shown as code is not a link.
	code = regexp.MustCompile("(?s)```.*?```|``.*?``|`[^`]*`")
)

// A page in an archive links only to what the archive holds.
func TestArchivedPagesLinkOnlyToArchivedFiles(t *testing.T) {
	root := filepath.Join("..", "..")
	_, bin := tree(t)
	// The repository itself, with stand-in programs.
	out := packed(t, root, bin)
	held := entries(t, filepath.Join(out, "whimsey-v0.1.0-linux-amd64.tar.gz"))
	const top = "whimsey-v0.1.0-linux-amd64/"
	isHeld := func(name string) bool {
		if _, ok := held[top+name]; ok {
			return true
		}
		for h := range held {
			if strings.HasPrefix(h, top+name+"/") {
				return true
			}
		}
		return false
	}
	pages := 0
	for name := range held {
		rel := strings.TrimPrefix(name, top)
		if !strings.HasSuffix(rel, ".md") {
			continue
		}
		pages++
		text := code.ReplaceAllString(string(read(t, filepath.Join(root, rel))), "")
		for _, m := range link.FindAllStringSubmatch(text, -1) {
			target := m[1]
			if strings.Contains(target, "://") || strings.HasPrefix(target, "mailto:") {
				continue
			}
			if joined := path.Join(path.Dir(rel), target); !isHeld(joined) {
				t.Errorf("%s links to %s, which is not in the archive", rel, target)
			}
		}
	}
	if pages < 10 {
		t.Fatalf("read only %d pages", pages)
	}
}
