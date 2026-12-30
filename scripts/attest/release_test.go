package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func sum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func TestGenerateWritesAnSBOMPerArchiveAndOneProvenance(t *testing.T) {
	root, out := fixture(t)
	files, err := generate(root, out, testParams)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for n := range files {
		names = append(names, n)
	}
	if len(names) != len(allPlatforms)+2+1 {
		t.Fatalf("files: %v", names)
	}
	for _, p := range allPlatforms {
		if _, ok := files["whimsey-v0.1.0-"+p[0]+"-"+p[1]+".cdx.json"]; !ok {
			t.Errorf("no SBOM for %v: %v", p, names)
		}
		_, image := files["whimsey-v0.1.0-"+p[0]+"-"+p[1]+".image.cdx.json"]
		if image != (p[0] == "linux") {
			t.Errorf("image SBOM for %v: %v", p, image)
		}
	}
	var st struct {
		Type          string `json:"_type"`
		PredicateType string `json:"predicateType"`
		Subject       []struct {
			Name   string
			Digest map[string]string
		}
	}
	if err := json.Unmarshal(files["whimsey-v0.1.0.intoto.json"], &st); err != nil {
		t.Fatal(err)
	}
	if st.Type != "https://in-toto.io/Statement/v1" || st.PredicateType != "https://slsa.dev/provenance/v1" {
		t.Errorf("statement: %+v", st)
	}
	// Four archives, four SBOMs and two image SBOMs, each named by its own SHA-256.
	if len(st.Subject) != 2*len(allPlatforms)+2 {
		t.Fatalf("subjects: %+v", st.Subject)
	}
	for _, s := range st.Subject {
		var data []byte
		if strings.HasSuffix(s.Name, ".cdx.json") {
			if _, ok := files[s.Name]; !ok {
				t.Errorf("subject %s is not a file of the release", s.Name)
			}
			data = files[s.Name]
		} else {
			data = readFile(t, filepath.Join(out, s.Name))
		}
		if s.Digest["sha256"] != sum(data) || len(s.Digest) != 1 {
			t.Errorf("%s: digest %v", s.Name, s.Digest)
		}
	}
	text := string(files["whimsey-v0.1.0.intoto.json"])
	for _, want := range []string{testCommit, `"refs/tags/v0.1.0"`, "go1.27", `"sourceDateEpoch": "1700000000"`, "CGO_ENABLED", "-trimpath", "Dockerfile", "image base", "image builder"} {
		if want == "go1.27" {
			want = "go1."
		}
		if !strings.Contains(text, want) {
			t.Errorf("provenance lacks %s:\n%s", want, text)
		}
	}
}

func TestGenerateIsTheSameTwice(t *testing.T) {
	root, out := fixture(t)
	a, err := generate(root, out, testParams)
	if err != nil {
		t.Fatal(err)
	}
	later := int64(testEpoch + 99999)
	for _, n := range []string{"LICENSE", "go.sum", "cmd/whimsey/main.go"} {
		if err := os.Chtimes(filepath.Join(root, n), timeOf(later), timeOf(later)); err != nil {
			t.Fatal(err)
		}
	}
	t.Chdir(t.TempDir())
	b, err := generate(root, out, testParams)
	if err != nil {
		t.Fatal(err)
	}
	if len(a) != len(b) {
		t.Fatalf("%d files, then %d", len(a), len(b))
	}
	for n, data := range a {
		if !bytes.Equal(data, b[n]) {
			t.Errorf("%s differs between two runs", n)
		}
	}
}

func TestGenerateUsesTheGivenTimeNotTheClock(t *testing.T) {
	root, out := fixture(t)
	p := testParams
	p.epoch = 86_400
	files, err := generate(root, out, p)
	if err != nil {
		t.Fatal(err)
	}
	for n, data := range files {
		if strings.HasSuffix(n, ".cdx.json") && !strings.Contains(string(data), `"timestamp": "1970-01-02T00:00:00Z"`) {
			t.Errorf("%s: %s", n, data)
		}
	}
}

func TestGenerateRefusals(t *testing.T) {
	cases := map[string]func(t *testing.T, root, out string){
		"an archive with another platform's binary": func(t *testing.T, root, out string) {
			a := filepath.Join(out, "whimsey-v0.1.0-linux-arm64.tar.gz")
			b := filepath.Join(out, "whimsey-v0.1.0-linux-amd64.tar.gz")
			// The amd64 archive's binary under the arm64 name.
			data := readFile(t, b)
			if err := os.WriteFile(a, renameArchive(t, data, "whimsey-v0.1.0-linux-amd64", "whimsey-v0.1.0-linux-arm64"), 0o644); err != nil {
				t.Fatal(err)
			}
		},
		"an archive that holds no binary": func(t *testing.T, root, out string) {
			writeArchive(t, filepath.Join(out, "whimsey-v0.1.0-linux-arm64.tar.gz"), "whimsey-v0.1.0-linux-arm64", map[string]string{"LICENSE": "x"})
		},
		"an archive of a program that is not Go": func(t *testing.T, root, out string) {
			writeArchive(t, filepath.Join(out, "whimsey-v0.1.0-linux-arm64.tar.gz"), "whimsey-v0.1.0-linux-arm64", map[string]string{"whimsey": "#!/bin/sh\n"})
		},
		"an archive that holds the binary twice": func(t *testing.T, root, out string) {
			name := "whimsey-v0.1.0-linux-arm64"
			good := readFile(t, filepath.Join(out, name+".tar.gz"))
			a, err := readArchive(out, name+".tar.gz")
			if err != nil {
				t.Fatal(err)
			}
			// The same program again, so only the repeat itself is wrong.
			twice := appendEntry(t, good, name+"/whimsey", string(a.bin))
			if err := os.WriteFile(filepath.Join(out, name+".tar.gz"), twice, 0o644); err != nil {
				t.Fatal(err)
			}
			edit(t, filepath.Join(out, "SHA256SUMS"), func(b []byte) []byte { return replaceLine(b, name+".tar.gz", sum(twice)) })
		},
		"an archive that is not gzip": func(t *testing.T, root, out string) {
			put(t, filepath.Join(out, "whimsey-v0.1.0-linux-arm64.tar.gz"), "plain text")
		},
		"a missing archive checksum": func(t *testing.T, root, out string) {
			edit(t, filepath.Join(out, "SHA256SUMS"), func(b []byte) []byte { return b[bytes.IndexByte(b, '\n')+1:] })
		},
		"a checksum that is not the archive's": func(t *testing.T, root, out string) {
			edit(t, filepath.Join(out, "SHA256SUMS"), func(b []byte) []byte { b[0] ^= 1; return b })
		},
		"an archive for another version": func(t *testing.T, root, out string) {
			if err := os.Rename(filepath.Join(out, "whimsey-v0.1.0-linux-arm64.tar.gz"), filepath.Join(out, "whimsey-v0.2.0-linux-arm64.tar.gz")); err != nil {
				t.Fatal(err)
			}
		},
		"a go.mod of another module": func(t *testing.T, root, out string) {
			put(t, filepath.Join(root, "go.mod"), "module example.com/other\n\ngo 1.27.4\n")
		},
		"a link as the archive": func(t *testing.T, root, out string) {
			p := filepath.Join(out, "whimsey-v0.1.0-linux-arm64.tar.gz")
			if err := os.Rename(p, p+".real"); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(p+".real", p); err != nil {
				t.Skip(err)
			}
		},
		"no archives": func(t *testing.T, root, out string) {
			for _, m := range globAll(t, out, "*.tar.gz") {
				os.Remove(m)
			}
		},
	}
	for name, f := range cases {
		t.Run(name, func(t *testing.T) {
			root, out := fixture(t)
			// The fixture's root is shared: work on a copy of what the case changes.
			root = copyTree(t, root)
			f(t, root, out)
			if files, err := generate(root, out, testParams); err == nil {
				t.Errorf("accepted %s: %d files", name, len(files))
			}
		})
	}
}

func TestVerifyAcceptsAFreshRelease(t *testing.T) {
	root, out := fixture(t)
	if err := verify(root, out); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyRefusesWhatWasAltered(t *testing.T) {
	cases := map[string]func(t *testing.T, root, out string){
		"a byte of an archive": func(t *testing.T, root, out string) {
			edit(t, filepath.Join(out, "whimsey-v0.1.0-linux-arm64.tar.gz"), func(b []byte) []byte { b[len(b)/2] ^= 1; return b })
		},
		"an archive replaced by another build": func(t *testing.T, root, out string) {
			writeArchive(t, filepath.Join(out, "whimsey-v0.1.0-linux-arm64.tar.gz"), "whimsey-v0.1.0-linux-arm64", map[string]string{"whimsey": "not the program"})
		},
		"a component of an SBOM": func(t *testing.T, root, out string) {
			edit(t, firstMatch(t, out, ".cdx.json"), func(b []byte) []byte { return bytes.Replace(b, []byte(`"library"`), []byte(`"framework"`), 1) })
		},
		"an SBOM's hash": func(t *testing.T, root, out string) {
			edit(t, firstMatch(t, out, ".cdx.json"), func(b []byte) []byte { return bytes.Replace(b, []byte(`"content": "`), []byte(`"content": "0`), 1) })
		},
		"an SBOM removed": func(t *testing.T, root, out string) {
			if err := os.Remove(firstMatch(t, out, ".cdx.json")); err != nil {
				t.Fatal(err)
			}
		},
		"an SBOM that is empty": func(t *testing.T, root, out string) {
			if err := os.WriteFile(firstMatch(t, out, ".cdx.json"), nil, 0o644); err != nil {
				t.Fatal(err)
			}
		},
		"a subject digest of the provenance": func(t *testing.T, root, out string) {
			edit(t, filepath.Join(out, "whimsey-v0.1.0.intoto.json"), func(b []byte) []byte {
				i := bytes.Index(b, []byte(`"sha256": "`)) + len(`"sha256": "`)
				if b[i] == '0' {
					b[i] = '1'
				} else {
					b[i] = '0'
				}
				return b
			})
		},
		"the commit of the provenance": func(t *testing.T, root, out string) {
			edit(t, filepath.Join(out, "whimsey-v0.1.0.intoto.json"), func(b []byte) []byte {
				return bytes.ReplaceAll(b, []byte(testCommit), []byte(strings.Repeat("9", 40)))
			})
		},
		"the Go version of the provenance": func(t *testing.T, root, out string) {
			edit(t, filepath.Join(out, "whimsey-v0.1.0.intoto.json"), func(b []byte) []byte {
				return bytes.Replace(b, []byte(`"goVersion": "go`), []byte(`"goVersion": "go9`), 1)
			})
		},
		"the provenance removed": func(t *testing.T, root, out string) {
			if err := os.Remove(filepath.Join(out, "whimsey-v0.1.0.intoto.json")); err != nil {
				t.Fatal(err)
			}
		},
		"the provenance with an added field": func(t *testing.T, root, out string) {
			edit(t, filepath.Join(out, "whimsey-v0.1.0.intoto.json"), func(b []byte) []byte {
				return bytes.Replace(b, []byte(`"subject"`), []byte(`"extra": 1, "subject"`), 1)
			})
		},
		"the provenance that is not JSON": func(t *testing.T, root, out string) {
			if err := os.WriteFile(filepath.Join(out, "whimsey-v0.1.0.intoto.json"), []byte("{"), 0o644); err != nil {
				t.Fatal(err)
			}
		},
		"the provenance that is too large": func(t *testing.T, root, out string) {
			if err := os.WriteFile(filepath.Join(out, "whimsey-v0.1.0.intoto.json"), bytes.Repeat([]byte(" "), maxMetadata+1), 0o644); err != nil {
				t.Fatal(err)
			}
		},
		"a second provenance": func(t *testing.T, root, out string) {
			put(t, filepath.Join(out, "whimsey-v0.2.0.intoto.json"), string(readFile(t, filepath.Join(out, "whimsey-v0.1.0.intoto.json"))))
		},
		"an SBOM that no archive explains": func(t *testing.T, root, out string) {
			put(t, filepath.Join(out, "whimsey-v0.1.0-linux-riscv.cdx.json"), "{}")
		},
		"SHA256SUMS": func(t *testing.T, root, out string) {
			edit(t, filepath.Join(out, "SHA256SUMS"), func(b []byte) []byte { b[3] ^= 1; return b })
		},
		"an embedded data file in the source": func(t *testing.T, root, out string) {
			put(t, filepath.Join(root, "policy/whimsey.toml"), "changed policy")
		},
		"go.sum in the source": func(t *testing.T, root, out string) {
			put(t, filepath.Join(root, "go.sum"), "example.com/x v1.0.0 h1:AAAA=\n")
		},
	}
	for name, f := range cases {
		t.Run(name, func(t *testing.T) {
			root, out := fixture(t)
			root = copyTree(t, root)
			f(t, root, out)
			if err := verify(root, out); err == nil {
				t.Errorf("verify accepted %s", name)
			}
		})
	}
}

func TestCompareFindsEveryDifference(t *testing.T) {
	_, a := fixture(t)
	for _, suffix := range []string{".tar.gz", ".cdx.json", ".image.cdx.json", ".intoto.json", ".image.intoto.json", "SHA256SUMS"} {
		t.Run(suffix, func(t *testing.T) {
			_, b := fixture(t)
			if err := compare(a, b, false); err != nil {
				t.Fatalf("equal directories: %v", err)
			}
			edit(t, firstMatch(t, b, suffix), func(x []byte) []byte { x[len(x)/2] ^= 1; return x })
			if err := compare(a, b, false); err == nil {
				t.Error("a changed file passed")
			}
			if err := os.Remove(firstMatch(t, b, suffix)); err != nil {
				t.Fatal(err)
			}
			if err := compare(a, b, false); err == nil {
				t.Error("a missing file passed")
			}
		})
	}
	_, b := fixture(t)
	put(t, filepath.Join(b, "whimsey-v0.1.0-linux-amd64.cdx.json.extra"), "")
	put(t, filepath.Join(b, "whimsey-v0.1.0.sigstore.json"), "a signature file is not compared")
	if err := compare(a, b, false); err != nil {
		t.Errorf("unrelated files: %v", err)
	}
	put(t, filepath.Join(b, "whimsey-v9.9.9-linux-amd64.tar.gz"), "an archive that only one side has")
	if err := compare(a, b, false); err == nil {
		t.Error("an extra archive passed")
	}
}

func TestParamsOfAReleaseAreReadFromItsProvenance(t *testing.T) {
	_, out := fixture(t)
	p, err := paramsOf(out)
	if err != nil {
		t.Fatal(err)
	}
	if p != testParams {
		t.Errorf("got %+v, want %+v", p, testParams)
	}
}

func TestNoMachinePathOrSecretReachesTheOutput(t *testing.T) {
	_, out := fixture(t)
	for _, pat := range []string{"*.cdx.json", "*.intoto.json"} {
		for _, f := range globAll(t, out, pat) {
			if err := scan(filepath.Base(f), readFile(t, f)); err != nil {
				t.Errorf("%v", err)
			}
		}
	}
	home, _ := os.UserHomeDir()
	for _, f := range globAll(t, out, "*.json") {
		b := readFile(t, f)
		for _, bad := range []string{"/Users/", "/home/", "/var/folders", "/private/", `C:\`, home, os.TempDir()} {
			if bad != "" && bad != "/" && bytes.Contains(b, []byte(bad)) {
				t.Errorf("%s contains %q", filepath.Base(f), bad)
			}
		}
	}
}

func TestLeakScan(t *testing.T) {
	token := func(prefix string, n int) string { return prefix + strings.Repeat("a1B2", n)[:n] }
	home, _ := os.UserHomeDir()
	leaks := map[string]string{
		"a macOS home folder":    `{"x": "/Users/someone/go/src"}`,
		"a Linux home folder":    `{"x": "/home/someone/src"}`,
		"a temporary folder":     `{"x": "/tmp/build-1234/src"}`,
		"a macOS temporary path": `{"x": "/var/folders/zz/abc/T/x"}`,
		"a Windows user path":    `{"x": "C:\\Users\\someone\\src"}`,
		"a GitHub token":         `{"x": "` + token("gh"+"p_", 36) + `"}`,
		"a fine grained token":   `{"x": "` + token("github"+"_pat_", 40) + `"}`,
		"a cloud key id":         `{"x": "` + token("AK"+"IA", 20) + `"}`,
		"a chat token":           `{"x": "` + token("xo"+"xb-", 30) + `"}`,
		"a model API key":        `{"x": "` + token("sk"+"-", 40) + `"}`,
		"a private key":          `{"x": "-----BEGIN ` + `PRIVATE KEY-----"}`,
		"a password in a flag":   `{"x": "-X main.pass` + `word=hunter22hunter"}`,
		"a password in a URL":    `{"x": "https://user:` + `hunter22@example.com/x"}`,
		"a token in a flag":      `{"x": "-X main.api_` + `key=abcdef123456"}`,
	}
	if len(home) > 3 {
		leaks["the home folder of this machine"] = `{"x": "` + home + `/work"}`
	}
	for name, text := range leaks {
		if err := scan("x.json", []byte(text)); err == nil {
			t.Errorf("did not see %s", name)
		}
	}
	for _, ok := range []string{`{"purl": "pkg:golang/github.com/Vasant18/whimsey@v0.1.0"}`, `{"sha256": "` + strings.Repeat("ab", 32) + `"}`, `{"u": "https://github.com/Vasant18/Whimsey"}`} {
		if err := scan("x.json", []byte(ok)); err != nil {
			t.Errorf("refused %s: %v", ok, err)
		}
	}
}

func TestScanErrorDoesNotRepeatTheSecret(t *testing.T) {
	secret := "gh" + "p_" + strings.Repeat("Zq9", 12)
	err := scan("x.json", []byte(secret))
	if err == nil || strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), secret[:8]) {
		t.Errorf("error: %v", err)
	}
}

func TestGenerateRefusesABuildThatCarriesAMachinePath(t *testing.T) {
	in := testInput()
	in.info.Settings = setting(in.info.Settings, "-ldflags", "-X main.dir=/Users/someone/build")
	if out, err := buildSBOM(in); err == nil {
		t.Errorf("wrote %s", out)
	}
	in = testInput()
	in.data[0].path = "Users/x"
	in.info.Deps[0].Path = "example.com/" + "gh" + "p_" + strings.Repeat("a1B2", 9)
	in.goSum["example.com/ghp_"] = ""
	if out, err := buildSBOM(in); err == nil {
		t.Errorf("wrote a secret-shaped module path: %s", out)
	}
}

func renameArchive(t *testing.T, data []byte, from, to string) []byte {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for tr := tar.NewReader(zr); ; {
		h, err := tr.Next()
		if err != nil {
			break
		}
		b := new(bytes.Buffer)
		if _, err := b.ReadFrom(tr); err != nil {
			t.Fatal(err)
		}
		h.Name = strings.Replace(h.Name, from, to, 1)
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		tw.Write(b.Bytes())
	}
	tw.Close()
	zw.Close()
	return buf.Bytes()
}

func writeArchive(t *testing.T, path, dir string, files map[string]string) {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for n, c := range files {
		if err := tw.WriteHeader(&tar.Header{Name: dir + "/" + n, Mode: 0o755, Size: int64(len(c)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		tw.Write([]byte(c))
	}
	tw.Close()
	zw.Close()
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestTheBinaryMustCarryTheCommit(t *testing.T) {
	bin := []byte("some program text " + testCommit[:12] + " and more")
	if err := checkCommit(bin, testParams); err != nil {
		t.Fatal(err)
	}
	p := testParams
	p.commit = strings.Repeat("9", 40)
	if err := checkCommit(bin, p); err == nil {
		t.Error("accepted a binary of another commit")
	}
	if err := checkCommit(nil, testParams); err == nil {
		t.Error("accepted an empty binary")
	}
}

func TestGenerateRefusesABinaryOfAnotherCommit(t *testing.T) {
	root, out := fixture(t)
	p := testParams
	p.commit = strings.Repeat("9", 40)
	if files, err := generate(root, out, p); err == nil {
		t.Errorf("accepted: %d files", len(files))
	}
}

func TestAReleaseIsBuiltByOneToolchain(t *testing.T) {
	build := map[string]string{"-trimpath": "true", "CGO_ENABLED": "0"}
	if err := sameBuild("go1.27.4", build, "go1.27.4", map[string]string{"-trimpath": "true", "CGO_ENABLED": "0"}); err != nil {
		t.Fatal(err)
	}
	if err := sameBuild("go1.27.4", build, "go1.27.5", build); err == nil {
		t.Error("two Go releases in one release")
	}
	if err := sameBuild("go1.27.4", build, "go1.27.4", map[string]string{"-trimpath": "true", "CGO_ENABLED": "1"}); err == nil {
		t.Error("two sets of settings in one release")
	}
	if err := sameBuild("go1.27.4", build, "go1.27.4", map[string]string{"-trimpath": "true"}); err == nil {
		t.Error("a missing setting")
	}
}

func TestProvenanceRefusesAMachinePathInASubject(t *testing.T) {
	in := provenanceInput{
		p: testParams, goSumSHA: strings.Repeat("e5", 32), goModSHA: strings.Repeat("f6", 32), goVersion: "go1.27.4",
		build: map[string]string{"-trimpath": "true"}, platforms: []string{"linux-arm64"},
		subjects: map[string]string{"/Users/someone/whimsey.tar.gz": strings.Repeat("a1", 32)},
	}
	if out, err := buildProvenance(in); err == nil {
		t.Errorf("wrote %s", out)
	}
	in.subjects = map[string]string{"whimsey.tar.gz": "not a digest"}
	if out, err := buildProvenance(in); err == nil {
		t.Errorf("wrote %s", out)
	}
	in.subjects = map[string]string{"whimsey.tar.gz": strings.Repeat("a1", 32)}
	in.goVersion = "devel go1.28"
	if out, err := buildProvenance(in); err == nil {
		t.Errorf("wrote %s", out)
	}
}

func TestTheExpandedSizeOfAnArchiveIsLimited(t *testing.T) {
	l := &limited{r: strings.NewReader(strings.Repeat("x", 100)), left: 10}
	n, err := io.Copy(io.Discard, l)
	if err == nil || n != 10 {
		t.Errorf("read %d bytes, error %v", n, err)
	}
	l = &limited{r: strings.NewReader("short"), left: 10}
	if _, err := io.Copy(io.Discard, l); err != nil {
		t.Errorf("a short stream: %v", err)
	}
}

// appendEntry adds a file to the end of an archive.
func appendEntry(t *testing.T, data []byte, name, content string) []byte {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for tr := tar.NewReader(zr); ; {
		h, err := tr.Next()
		if err != nil {
			break
		}
		b, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		tw.Write(b)
	}
	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(content)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	tw.Write([]byte(content))
	tw.Close()
	zw.Close()
	return buf.Bytes()
}

func TestLeakScanSeesTheHomeFolderWhereverItIs(t *testing.T) {
	t.Setenv("HOME", "/srv/builder-account")
	t.Setenv("USERPROFILE", "/srv/builder-account")
	if err := scan("x.json", []byte(`{"x": "/srv/builder-account"}`)); err == nil {
		t.Error("did not see the home folder")
	}
	if err := scan("x.json", []byte(`{"x": "pkg:golang/example.com/x@v1.0.0"}`)); err != nil {
		t.Error(err)
	}
}

func TestParamsCommandRefusesAnOddGoVersion(t *testing.T) {
	_, out := fixture(t)
	if err := paramsCmd([]string{"-dir", out, "-field", "goversion"}); err != nil {
		t.Fatal(err)
	}
	edit(t, filepath.Join(out, "whimsey-v0.1.0.intoto.json"), func(b []byte) []byte {
		return bytes.Replace(b, []byte(`"goVersion": "go`), []byte(`"goVersion": "\u001b[2Jgo`), 1)
	})
	if err := paramsCmd([]string{"-dir", out, "-field", "goversion"}); err == nil {
		t.Error("printed a Go version with an escape sequence")
	}
	if err := paramsCmd([]string{"-dir", out, "-field", "nothing"}); err == nil {
		t.Error("accepted an unknown field")
	}
}
