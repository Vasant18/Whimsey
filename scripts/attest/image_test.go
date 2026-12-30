package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testSpec() imageSpec {
	return imageSpec{
		sha:      strings.Repeat("9a", 32),
		base:     imageRef{name: "alpine", tag: "3.22", digest: strings.Repeat(baseDigest, 32)},
		builders: []imageRef{{name: "golang", tag: "1.27.4-alpine", digest: strings.Repeat(builderDigest, 32)}},
		files: []imageFile{
			{dst: "/usr/local/bin/whimsey", src: "stage build", program: true},
			{dst: "/usr/share/whimsey/policy.toml", src: "policy/whimsey.toml", sha: strings.Repeat("d4", 32)},
		},
	}
}

func linuxInput() sbomInput {
	in := testInput()
	in.archive = "whimsey-v0.1.0-linux-arm64.tar.gz"
	return in
}

func TestImageSBOMGolden(t *testing.T) {
	got, err := buildImageSBOM(linuxInput(), testSpec())
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "image-sbom.cdx.json", got)
}

func TestImageProvenanceGolden(t *testing.T) {
	got, err := buildImageProvenance(testImageProvenance())
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "image-provenance.intoto.json", got)
}

func testImageProvenance() imageProvenanceInput {
	return imageProvenanceInput{
		p: testParams, platform: "linux/arm64", name: testImageName, digest: strings.Repeat("7c", 32), spec: testSpec(),
		archive: "whimsey-v0.1.0-linux-arm64.tar.gz", archiveSHA: strings.Repeat("a1", 32),
		sbom: "whimsey-v0.1.0-linux-arm64.image.cdx.json", sbomSHA: strings.Repeat("0b", 32),
		goSumSHA: strings.Repeat("e5", 32), goModSHA: strings.Repeat("f6", 32), goVersion: "go1.27.4",
		build: map[string]string{"-buildmode": "exe", "-compiler": "gc", "-trimpath": "true", "CGO_ENABLED": "0"},
	}
}

func TestImageSBOMNamesEveryPart(t *testing.T) {
	raw, err := buildImageSBOM(linuxInput(), testSpec())
	if err != nil {
		t.Fatal(err)
	}
	var b struct {
		Metadata struct {
			Component struct {
				Type, Name, Version string
				Properties          []struct{ Name, Value string }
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
	if c := b.Metadata.Component; c.Type != "container" || c.Name != "whimsey" || c.Version != "v0.1.0" {
		t.Errorf("image component: %+v", c)
	}
	byName := map[string]int{}
	for i, c := range b.Components {
		byName[c.Type+" "+c.Name] = i
	}
	base, ok := byName["container alpine"]
	if !ok {
		t.Fatalf("no base image in %v", byName)
	}
	c := b.Components[base]
	if c.Version != "3.22" || c.Hashes[0].Content != strings.Repeat(baseDigest, 32) ||
		!strings.HasPrefix(c.PURL, "pkg:oci/alpine@sha256%3A"+strings.Repeat(baseDigest, 32)) || !strings.Contains(c.PURL, "tag=3.22") {
		t.Errorf("base image: %+v", c)
	}
	if len(c.Properties) != 1 || c.Properties[0].Value != "not listed" {
		t.Errorf("the base image must say its packages are not listed: %+v", c.Properties)
	}
	policy, ok := byName["file /usr/share/whimsey/policy.toml"]
	if !ok || b.Components[policy].Hashes[0].Content != strings.Repeat("d4", 32) {
		t.Errorf("policy file: %v", byName)
	}
	main := b.Components[byName["application github.com/Vasant18/whimsey/cmd/whimsey"]]
	if main.Properties[0].Value != "/usr/local/bin/whimsey" {
		t.Errorf("the program must say where it is in the image: %+v", main.Properties)
	}
	var image []string
	for _, d := range b.Dependencies {
		if d.Ref == "image" {
			image = d.DependsOn
		}
	}
	if strings.Join(image, " ") != "base main file:/usr/share/whimsey/policy.toml" {
		t.Errorf("the image depends on %v", image)
	}
}

func TestImageSBOMIsTheSameTwice(t *testing.T) {
	a, err := buildImageSBOM(linuxInput(), testSpec())
	if err != nil {
		t.Fatal(err)
	}
	b, err := buildImageSBOM(linuxInput(), testSpec())
	if err != nil || !bytes.Equal(a, b) {
		t.Errorf("two runs differ: %v", err)
	}
	other := testSpec()
	other.sha = strings.Repeat("9b", 32)
	c, err := buildImageSBOM(linuxInput(), other)
	if err != nil || bytes.Equal(a, c) {
		t.Errorf("a changed Dockerfile gave the same SBOM: %v", err)
	}
	serial := func(b []byte) string {
		var d struct {
			SerialNumber string `json:"serialNumber"`
		}
		if err := json.Unmarshal(b, &d); err != nil {
			t.Fatal(err)
		}
		return d.SerialNumber
	}
	if serial(a) == serial(c) {
		t.Error("a changed Dockerfile gave the same serial number")
	}
}

func TestImageSBOMRefusals(t *testing.T) {
	cases := map[string]func(*sbomInput, *imageSpec){
		"an archive of another system":     func(in *sbomInput, _ *imageSpec) { in.archive = "whimsey-v0.1.0-darwin-arm64.tar.gz" },
		"an archive of another version":    func(in *sbomInput, _ *imageSpec) { in.archive = "whimsey-v0.2.0-linux-arm64.tar.gz" },
		"a program built without trimpath": func(in *sbomInput, _ *imageSpec) { in.info.Settings = setting(in.info.Settings, "-trimpath", "false") },
		"a digest that is not SHA-256":     func(in *sbomInput, _ *imageSpec) { in.binarySHA = "abc" },
		"a file with a machine path":       func(_ *sbomInput, s *imageSpec) { s.files[1].dst = "/home/someone/policy.toml" },
		"a file of the image with a secret": func(_ *sbomInput, s *imageSpec) {
			s.files[1].src = "gh" + "p_" + strings.Repeat("a1B2", 9)
		},
	}
	for name, f := range cases {
		t.Run(name, func(t *testing.T) {
			in, spec := linuxInput(), testSpec()
			f(&in, &spec)
			if out, err := buildImageSBOM(in, spec); err == nil {
				t.Errorf("accepted %s:\n%s", name, out)
			}
		})
	}
}

func TestImageProvenanceRefusals(t *testing.T) {
	cases := map[string]func(*imageProvenanceInput){
		"a name with a space":            func(in *imageProvenanceInput) { in.name = "registry.example/x y" },
		"a name with a shell character":  func(in *imageProvenanceInput) { in.name = "registry.example/x;id" },
		"a name in upper case":           func(in *imageProvenanceInput) { in.name = "Registry.example/X" },
		"a name with no repository":      func(in *imageProvenanceInput) { in.name = "whimsey" },
		"a machine path as the name":     func(in *imageProvenanceInput) { in.name = "tmp/Users/someone" },
		"a digest that is not SHA-256":   func(in *imageProvenanceInput) { in.digest = "sha256:" + strings.Repeat("7c", 32) },
		"a short digest":                 func(in *imageProvenanceInput) { in.digest = "7c" },
		"an SBOM digest that is not hex": func(in *imageProvenanceInput) { in.sbomSHA = strings.Repeat("zz", 32) },
		"an odd Go version":              func(in *imageProvenanceInput) { in.goVersion = "devel" },
		"a dirty commit":                 func(in *imageProvenanceInput) { in.p.commit += "-dirty" },
	}
	for name, f := range cases {
		t.Run(name, func(t *testing.T) {
			in := testImageProvenance()
			f(&in)
			if out, err := buildImageProvenance(in); err == nil {
				t.Errorf("accepted %s:\n%s", name, out)
			}
		})
	}
}

func TestImageProvenanceNamesTheImageByDigest(t *testing.T) {
	raw, err := buildImageProvenance(testImageProvenance())
	if err != nil {
		t.Fatal(err)
	}
	st, err := parseStatement(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Subject) != 1 || st.Subject[0].Name != testImageName || st.Subject[0].Digest["sha256"] != strings.Repeat("7c", 32) {
		t.Errorf("subject: %+v", st.Subject)
	}
	ext := st.Predicate.BuildDefinition.ExternalParameters
	if ext.Platform != "linux/arm64" || ext.Target != "whimsey" || ext.Ref != "refs/tags/v0.1.0" {
		t.Errorf("external parameters: %+v", ext)
	}
	have := map[string]bool{}
	for _, r := range st.Predicate.BuildDefinition.ResolvedDependencies {
		have[r.Name] = true
	}
	for _, want := range []string{"Dockerfile", "image base", "image builder", "go.mod", "go.sum", "whimsey-v0.1.0-linux-arm64.tar.gz", "whimsey-v0.1.0-linux-arm64.image.cdx.json"} {
		if !have[want] {
			t.Errorf("the image provenance does not name %s", want)
		}
	}
}

type layerFile struct {
	name string
	data []byte
	mode int64
}

type ociOptions struct {
	os            string
	mediaType     string
	extraManifest bool
	noIndex       bool
	corruptBlob   bool
	missingLayer  bool
	wrongSize     bool
	symlink       string
	whiteouts     bool
}

func gz(t []byte) []byte {
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	z.Write(t)
	z.Close()
	return b.Bytes()
}

func layerTar(files []layerFile, symlink string) []byte {
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for _, f := range files {
		h := &tar.Header{Name: f.name, Mode: f.mode, Size: int64(len(f.data)), Typeflag: tar.TypeReg}
		if f.name == symlink {
			h = &tar.Header{Name: f.name, Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"}
		}
		w.WriteHeader(h)
		w.Write(f.data)
	}
	w.Close()
	return b.Bytes()
}

func ociTar(arch string, layers [][]layerFile) ([]byte, error) {
	return ociBuild(arch, layers, ociOptions{})
}

// ociBuild writes an OCI layout in the form buildx writes: the index, the
// manifest, the configuration and one gzip layer for each list of files.
func ociBuild(arch string, layers [][]layerFile, o ociOptions) ([]byte, error) {
	blobs := map[string][]byte{}
	put := func(b []byte) string { d := sum(b); blobs[d] = b; return d }
	if o.os == "" {
		o.os = "linux"
	}
	if o.mediaType == "" {
		o.mediaType = "application/vnd.oci.image.layer.v1.tar+gzip"
	}
	cfg := put([]byte(fmt.Sprintf(`{"architecture":%q,"os":%q}`, arch, o.os)))
	var ls []string
	for _, l := range layers {
		blob := layerTar(l, o.symlink)
		if o.mediaType == "application/vnd.oci.image.layer.v1.tar+gzip" {
			blob = gz(blob)
		}
		d := put(blob)
		size := len(blob)
		if o.wrongSize {
			size++
		}
		ls = append(ls, fmt.Sprintf(`{"mediaType":%q,"digest":"sha256:%s","size":%d}`, o.mediaType, d, size))
		if o.missingLayer {
			delete(blobs, d)
		}
	}
	if o.whiteouts {
		blob := gz(layerTar([]layerFile{{"usr/local/bin/.wh.whimsey", nil, 0o644}}, ""))
		d := put(blob)
		ls = append(ls, fmt.Sprintf(`{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","digest":"sha256:%s","size":%d}`, d, len(blob)))
	}
	manifest := []byte(fmt.Sprintf(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:%s","size":%d},"layers":[%s]}`,
		cfg, len(blobs[cfg]), strings.Join(ls, ",")))
	md := put(manifest)
	entry := fmt.Sprintf(`{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"sha256:%s","size":%d,"platform":{"architecture":%q,"os":%q}}`, md, len(manifest), arch, o.os)
	entries := entry
	if o.extraManifest {
		entries += "," + entry
	}
	index := fmt.Sprintf(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[%s]}`, entries)
	if o.corruptBlob {
		blobs[md] = append([]byte(nil), blobs[md]...)
		blobs[md][5] ^= 1
	}
	var out bytes.Buffer
	w := tar.NewWriter(&out)
	add := func(name string, b []byte) {
		w.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(b)), Typeflag: tar.TypeReg})
		w.Write(b)
	}
	add("oci-layout", []byte(`{"imageLayoutVersion":"1.0.0"}`))
	if !o.noIndex {
		add("index.json", []byte(index))
	}
	for d, b := range blobs {
		add("blobs/sha256/"+d, b)
	}
	return out.Bytes(), w.Close()
}

func writeOCI(t *testing.T, o ociOptions, layers [][]layerFile) string {
	t.Helper()
	b, err := ociBuild("arm64", layers, o)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "image.tar")
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

var wantFiles = []string{"/usr/local/bin/whimsey", "/usr/share/whimsey/policy.toml"}

func baseLayers() [][]layerFile {
	return [][]layerFile{
		{{"etc/os-release", []byte("base"), 0o644}},
		{{"usr/local/bin/whimsey", []byte("program"), 0o755}, {"usr/share/whimsey/policy.toml", []byte("policy"), 0o644}},
	}
}

func TestReadOCIFindsTheFilesAndTheDigest(t *testing.T) {
	data, err := ociBuild("arm64", baseLayers(), ociOptions{})
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "i.tar")
	os.WriteFile(p, data, 0o644)
	img, err := readOCI(p, wantFiles)
	if err != nil {
		t.Fatal(err)
	}
	if string(img.files["/usr/local/bin/whimsey"]) != "program" || string(img.files["/usr/share/whimsey/policy.toml"]) != "policy" {
		t.Errorf("files: %v", img.files)
	}
	if img.arch != "arm64" || !sha256RE.MatchString(img.digest) {
		t.Errorf("image: %+v", img)
	}
	// The digest is the SHA-256 of the manifest: the name a registry gives it.
	if _, err := readLimited(p, 1<<20); err != nil {
		t.Fatal(err)
	}
	again, err := ociBuild("arm64", baseLayers(), ociOptions{})
	if err != nil {
		t.Fatal(err)
	}
	p2 := filepath.Join(t.TempDir(), "i.tar")
	os.WriteFile(p2, again, 0o644)
	img2, err := readOCI(p2, wantFiles)
	if err != nil || img2.digest != img.digest {
		t.Errorf("the same layers gave another digest: %v", err)
	}
	other := baseLayers()
	other[1][0].data = []byte("another program")
	p3 := writeOCI(t, ociOptions{}, other)
	img3, err := readOCI(p3, wantFiles)
	if err != nil || img3.digest == img.digest {
		t.Errorf("another program gave the same digest: %v", err)
	}
}

func TestReadOCILaterLayersWin(t *testing.T) {
	layers := baseLayers()
	layers = append(layers, []layerFile{{"usr/local/bin/whimsey", []byte("newer"), 0o755}})
	img, err := readOCI(writeOCI(t, ociOptions{}, layers), wantFiles)
	if err != nil || string(img.files["/usr/local/bin/whimsey"]) != "newer" {
		t.Errorf("%v %v", img.files, err)
	}
	img, err = readOCI(writeOCI(t, ociOptions{whiteouts: true}, baseLayers()), wantFiles)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := img.files["/usr/local/bin/whimsey"]; ok {
		t.Error("a whiteout left the file in place")
	}
	if string(img.files["/usr/share/whimsey/policy.toml"]) != "policy" {
		t.Error("a whiteout removed another file")
	}
}

func TestReadOCIRefusals(t *testing.T) {
	cases := map[string]ociOptions{
		"a blob that is not its name":       {corruptBlob: true},
		"an index with two manifests":       {extraManifest: true},
		"no index":                          {noIndex: true},
		"a layer that is missing":           {missingLayer: true},
		"a layer of another size":           {wrongSize: true},
		"an image for another system":       {os: "windows"},
		"a layer of a type this tool skips": {mediaType: "application/vnd.docker.image.rootfs.diff.tar.gzip"},
		"a program that is a link":          {symlink: "usr/local/bin/whimsey"},
	}
	for name, o := range cases {
		t.Run(name, func(t *testing.T) {
			if img, err := readOCI(writeOCI(t, o, baseLayers()), wantFiles); err == nil {
				t.Errorf("accepted %s: %+v", name, img)
			}
		})
	}
	t.Run("a file that is not a tar", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "x.tar")
		os.WriteFile(p, []byte("plain text"), 0o644)
		if _, err := readOCI(p, wantFiles); err == nil {
			t.Error("accepted text")
		}
	})
	t.Run("an index with text after it", func(t *testing.T) {
		if err := strictDecode([]byte(`{} {}`), &ociIndex{}, "x"); err == nil {
			t.Error("accepted two documents")
		}
	})
}

func TestImageOfAcceptsTheImageOfTheRelease(t *testing.T) {
	root, out := fixture(t)
	if _, err := os.Stat(filepath.Join(out, "whimsey-v0.1.0-linux-arm64.image.intoto.json")); err != nil {
		t.Fatal(err)
	}
	_, err := os.Stat(filepath.Join(out, "whimsey-v0.1.0-linux-amd64.image.intoto.json"))
	if err != nil {
		t.Fatal(err)
	}
	st, err := parseStatement(readFile(t, filepath.Join(out, "whimsey-v0.1.0-linux-arm64.image.intoto.json")))
	if err != nil {
		t.Fatal(err)
	}
	if st.Subject[0].Name != testImageName || !sha256RE.MatchString(st.Subject[0].Digest["sha256"]) {
		t.Errorf("subject: %+v", st.Subject)
	}
	_ = root
}

func TestImageOfRefusals(t *testing.T) {
	good := func(t *testing.T) (root, out string, layers [][]layerFile) {
		root, out = fixture(t)
		program := readArchiveBinary(t, out, "linux-arm64")
		return copyTree(t, root), out, [][]layerFile{
			{{"etc/os-release", []byte("base"), 0o644}},
			{{"usr/local/bin/whimsey", program, 0o755}, {"usr/share/whimsey/policy.toml", []byte(tinyFiles()["policy/whimsey.toml"]), 0o644}},
		}
	}
	cases := map[string]func(layers [][]layerFile) (ociOptions, [][]layerFile){
		"a program that is not the archive's": func(l [][]layerFile) (ociOptions, [][]layerFile) {
			l[1][0].data = []byte("another program")
			return ociOptions{}, l
		},
		"a policy file that is not the source's": func(l [][]layerFile) (ociOptions, [][]layerFile) {
			l[1][1].data = []byte("another policy")
			return ociOptions{}, l
		},
		"an image with no program": func(l [][]layerFile) (ociOptions, [][]layerFile) {
			return ociOptions{}, [][]layerFile{l[0], l[1][1:]}
		},
		"a program removed by a later layer": func(l [][]layerFile) (ociOptions, [][]layerFile) {
			return ociOptions{whiteouts: true}, l
		},
		"a program replaced by a later layer": func(l [][]layerFile) (ociOptions, [][]layerFile) {
			return ociOptions{}, append(l, []layerFile{{"usr/local/bin/whimsey", []byte("replaced"), 0o755}})
		},
	}
	for name, f := range cases {
		t.Run(name, func(t *testing.T) {
			root, out, layers := good(t)
			o, layers := f(layers)
			p := writeOCI(t, o, layers)
			if file, data, err := imageOf(root, out, p, testImageName); err == nil {
				t.Errorf("accepted %s: %s\n%s", name, file, data)
			}
		})
	}
	t.Run("the good image", func(t *testing.T) {
		root, out, layers := good(t)
		if _, _, err := imageOf(root, out, writeOCI(t, ociOptions{}, layers), testImageName); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("a name that is not an image name", func(t *testing.T) {
		root, out, layers := good(t)
		if _, _, err := imageOf(root, out, writeOCI(t, ociOptions{}, layers), "UPPER/case"); err == nil {
			t.Error("accepted")
		}
	})
	t.Run("an image for an architecture with no archive", func(t *testing.T) {
		root, out, layers := good(t)
		b, err := ociBuild("riscv64", layers, ociOptions{})
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(t.TempDir(), "i.tar")
		os.WriteFile(p, b, 0o644)
		if _, _, err := imageOf(root, out, p, testImageName); err == nil {
			t.Error("accepted")
		}
	})
}

func readArchiveBinary(t *testing.T, dir, platform string) []byte {
	t.Helper()
	a, err := readArchive(dir, "whimsey-v0.1.0-"+platform+".tar.gz")
	if err != nil {
		t.Fatal(err)
	}
	return a.bin
}

func TestVerifyRefusesAnAlteredImageStatement(t *testing.T) {
	file := "whimsey-v0.1.0-linux-arm64.image.intoto.json"
	cases := map[string]func(t *testing.T, root, out string){
		"the base image digest": func(t *testing.T, root, out string) {
			edit(t, filepath.Join(out, file), func(b []byte) []byte {
				return bytes.Replace(b, []byte(strings.Repeat(baseDigest, 32)), []byte(strings.Repeat("12", 32)), 1)
			})
		},
		"the archive digest": func(t *testing.T, root, out string) {
			a := sum(readFile(t, filepath.Join(out, "whimsey-v0.1.0-linux-arm64.tar.gz")))
			edit(t, filepath.Join(out, file), func(b []byte) []byte { return bytes.Replace(b, []byte(a), []byte(strings.Repeat("0", 64)), 1) })
		},
		"the commit": func(t *testing.T, root, out string) {
			edit(t, filepath.Join(out, file), func(b []byte) []byte {
				return bytes.ReplaceAll(b, []byte(testCommit), []byte(strings.Repeat("9", 40)))
			})
		},
		"the platform": func(t *testing.T, root, out string) {
			edit(t, filepath.Join(out, file), func(b []byte) []byte { return bytes.Replace(b, []byte("linux/arm64"), []byte("linux/amd64"), 1) })
		},
		"the target": func(t *testing.T, root, out string) {
			edit(t, filepath.Join(out, file), func(b []byte) []byte {
				return bytes.Replace(b, []byte(`"target": "whimsey"`), []byte(`"target": "demo"`), 1)
			})
		},
		"the build type": func(t *testing.T, root, out string) {
			edit(t, filepath.Join(out, file), func(b []byte) []byte { return bytes.Replace(b, []byte("#image-build-type"), []byte("#build-type"), 1) })
		},
		"an added field": func(t *testing.T, root, out string) {
			edit(t, filepath.Join(out, file), func(b []byte) []byte {
				return bytes.Replace(b, []byte(`"subject"`), []byte(`"extra": 1, "subject"`), 1)
			})
		},
		"a second subject": func(t *testing.T, root, out string) {
			edit(t, filepath.Join(out, file), func(b []byte) []byte {
				return bytes.Replace(b, []byte(`"subject": [`), []byte(`"subject": [{"name": "x/y", "digest": {"sha256": "`+strings.Repeat("0", 64)+`"}},`), 1)
			})
		},
		"an image name that is not a name": func(t *testing.T, root, out string) {
			edit(t, filepath.Join(out, file), func(b []byte) []byte { return bytes.Replace(b, []byte(testImageName), []byte("Bad Name;id"), 1) })
		},
		"a digest that is not a digest": func(t *testing.T, root, out string) {
			edit(t, filepath.Join(out, file), func(b []byte) []byte {
				i := bytes.Index(b, []byte(`"sha256": "`)) + len(`"sha256": "`)
				b[i] = 'z'
				return b
			})
		},
		"the image SBOM": func(t *testing.T, root, out string) {
			edit(t, filepath.Join(out, "whimsey-v0.1.0-linux-arm64.image.cdx.json"), func(b []byte) []byte {
				return bytes.Replace(b, []byte(`"not listed"`), []byte(`"listed"`), 1)
			})
		},
		"the image SBOM removed": func(t *testing.T, root, out string) {
			if err := os.Remove(filepath.Join(out, "whimsey-v0.1.0-linux-arm64.image.cdx.json")); err != nil {
				t.Fatal(err)
			}
		},
		"the image statement of a platform that has no archive": func(t *testing.T, root, out string) {
			put(t, filepath.Join(out, "whimsey-v0.1.0-linux-arm64.image.intoto.json.bak"), "")
			text := readFile(t, filepath.Join(out, file))
			put(t, filepath.Join(out, "whimsey-v0.1.0-linux-amd64.image.intoto.json"), string(text))
		},
		"the Dockerfile base in the source": func(t *testing.T, root, out string) {
			edit(t, filepath.Join(root, "Dockerfile"), func(b []byte) []byte {
				return bytes.Replace(b, []byte("ARG ALPINE_DIGEST=sha256:"+strings.Repeat(baseDigest, 32)), []byte("ARG ALPINE_DIGEST=sha256:"+strings.Repeat("13", 32)), 1)
			})
		},
		"the policy file in the source": func(t *testing.T, root, out string) {
			put(t, filepath.Join(root, "policy/whimsey.toml"), "[policy]\nname = \"changed\"\n")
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

// A statement that names another digest is consistent with the release, so
// verify alone does not see it. The comparison with a rebuilt image does.
func TestACompareFindsAnotherImageDigest(t *testing.T) {
	root, a := fixture(t)
	_, b := fixture(t)
	file := "whimsey-v0.1.0-linux-arm64.image.intoto.json"
	st, err := parseStatement(readFile(t, filepath.Join(b, file)))
	if err != nil {
		t.Fatal(err)
	}
	edit(t, filepath.Join(b, file), func(x []byte) []byte {
		return bytes.Replace(x, []byte(st.Subject[0].Digest["sha256"]), []byte(strings.Repeat("0", 64)), 1)
	})
	if err := verify(root, b); err != nil {
		t.Errorf("a statement of another digest is a statement about the release: %v", err)
	}
	if err := compare(a, b, false); err == nil {
		t.Error("the comparison with the rebuilt image did not see another digest")
	}
	if err := compare(a, b, true); err != nil {
		t.Errorf("with images left out: %v", err)
	}
	if err := os.Remove(filepath.Join(b, file)); err != nil {
		t.Fatal(err)
	}
	if err := compare(a, b, false); err == nil {
		t.Error("an image statement missing from the rebuild passed")
	}
}

func TestParamsCommandListsTheImages(t *testing.T) {
	_, out := fixture(t)
	if err := printImages(out); err != nil {
		t.Fatal(err)
	}
	edit(t, filepath.Join(out, "whimsey-v0.1.0-linux-arm64.image.intoto.json"), func(b []byte) []byte {
		return bytes.Replace(b, []byte(testImageName), []byte("x;id"), 1)
	})
	if err := printImages(out); err == nil {
		t.Error("printed an image name that holds a shell character")
	}
}
