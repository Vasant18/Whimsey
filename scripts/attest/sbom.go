package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/url"
	"path"
	"runtime/debug"
	"sort"
	"strings"
	"time"
)

type sbomInput struct {
	archive, archiveSHA string
	binary, binarySHA   string
	info                *debug.BuildInfo
	goSum               map[string]string
	module              string
	data                []dataFile
	// extra holds the other programs of the archive: the login helper.
	extra []extraProgram
	p     params
}

// extraProgram is a program of the archive besides the broker, with what it embeds.
type extraProgram struct {
	name, sha string
	info      *debug.BuildInfo
	data      []dataFile
}

type bom struct {
	BOMFormat    string       `json:"bomFormat"`
	SpecVersion  string       `json:"specVersion"`
	SerialNumber string       `json:"serialNumber"`
	Version      int          `json:"version"`
	Metadata     bomMetadata  `json:"metadata"`
	Components   []component  `json:"components"`
	Dependencies []dependency `json:"dependencies"`
}

type bomMetadata struct {
	Timestamp string `json:"timestamp"`
	Tools     struct {
		Components []component `json:"components"`
	} `json:"tools"`
	Component component `json:"component"`
}

type component struct {
	Type       string     `json:"type"`
	BOMRef     string     `json:"bom-ref,omitempty"`
	Name       string     `json:"name"`
	Version    string     `json:"version,omitempty"`
	PURL       string     `json:"purl,omitempty"`
	Hashes     []hash     `json:"hashes,omitempty"`
	Properties []property `json:"properties,omitempty"`
}

type hash struct {
	Alg     string `json:"alg"`
	Content string `json:"content"`
}

type property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type dependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn"`
}

func sha256Hash(hexSum string) []hash { return []hash{{"SHA-256", hexSum}} }

// marshal writes indented JSON with a final newline, so the same value always
// gives the same bytes.
func marshal(v any) ([]byte, error) {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	e.SetIndent("", "  ")
	if err := e.Encode(v); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

func purl(modulePath, version string) string {
	parts := strings.Split(modulePath, "/")
	for i, s := range parts {
		parts[i] = url.PathEscape(s)
	}
	return "pkg:golang/" + strings.Join(parts, "/") + "@" + url.PathEscape(version)
}

// programParts lists the program with the modules and the Go release it was
// built from, and the data files compiled into it. at is where the program is
// in the thing the SBOM describes.
func programParts(in sbomInput, goos, goarch, at string) ([]component, dependency, error) {
	set, err := checkBuild(in.info, goos, goarch, in.module)
	if err != nil {
		return nil, dependency{}, err
	}
	gov := goVersionRE.FindStringSubmatch(in.info.GoVersion)[1]
	main := component{
		Type: "application", BOMRef: "main", Name: in.info.Path, Version: in.p.version,
		PURL: purl(in.module, in.p.version), Hashes: sha256Hash(in.binarySHA),
		Properties: []property{{"whimsey:file", at}},
	}
	for _, s := range set {
		main.Properties = append(main.Properties, property{"go:build:" + s[0], s[1]})
	}
	std := component{Type: "library", BOMRef: "stdlib", Name: "stdlib", Version: gov, PURL: "pkg:golang/stdlib@" + gov}
	mods, err := moduleComponents(in.info, in.goSum)
	if err != nil {
		return nil, dependency{}, err
	}
	comps := append([]component{main, std}, mods...)
	deps := dependency{Ref: "main", DependsOn: []string{"stdlib"}}
	for _, c := range mods {
		deps.DependsOn = append(deps.DependsOn, c.BOMRef)
	}
	files := append([]dataFile(nil), in.data...)
	sort.Slice(files, func(i, j int) bool { return files[i].path < files[j].path })
	for _, f := range files {
		if !dataPathRE.MatchString(f.path) || path.Clean(f.path) != f.path || strings.HasPrefix(f.path, "../") || !sha256RE.MatchString(f.sha) {
			return nil, dependency{}, fmt.Errorf("data file %s is not a clean relative path with a SHA-256", show(f.path))
		}
		comps = append(comps, component{Type: "data", BOMRef: "file:" + f.path, Name: f.path, Hashes: sha256Hash(f.sha),
			Properties: []property{{"whimsey:embedded", "true"}}})
	}
	return comps, deps, nil
}

// serialOf makes a repeatable UUID of version 8 from what a document is about.
func serialOf(kind string, parts ...string) string {
	serial := sha256.Sum256([]byte("whimsey-" + kind + "\n" + strings.Join(parts, "\n")))
	serial[6] = serial[6]&0x0f | 0x80
	serial[8] = serial[8]&0x3f | 0x80
	return fmt.Sprintf("urn:uuid:%x-%x-%x-%x-%x", serial[0:4], serial[4:6], serial[6:8], serial[8:10], serial[10:16])
}

func newBOM(kind string, p params, serial string, about component, comps []component, deps []dependency) bom {
	doc := bom{BOMFormat: "CycloneDX", SpecVersion: "1.5", Version: 1, SerialNumber: serial, Components: comps, Dependencies: deps}
	doc.Metadata.Timestamp = time.Unix(p.epoch, 0).UTC().Format(time.RFC3339)
	doc.Metadata.Tools.Components = []component{{Type: "application", Name: "whimsey scripts/attest"}}
	doc.Metadata.Component = about
	return doc
}

func finish(what string, doc bom) ([]byte, error) {
	out, err := marshal(doc)
	if err != nil {
		return nil, err
	}
	if err := scan(what, out); err != nil {
		return nil, err
	}
	return out, nil
}

func checkDigests(in sbomInput) error {
	if !sha256RE.MatchString(in.archiveSHA) || !sha256RE.MatchString(in.binarySHA) {
		return fmt.Errorf("%s: a digest is not SHA-256", show(in.archive))
	}
	return nil
}

// buildSBOM describes one archive.
func buildSBOM(in sbomInput) ([]byte, error) {
	m := archiveRE.FindStringSubmatch(in.archive)
	if m == nil || m[1] != in.p.version {
		return nil, fmt.Errorf("%s is not an archive of %s", show(in.archive), show(in.p.version))
	}
	if err := checkDigests(in); err != nil {
		return nil, err
	}
	comps, deps, err := programParts(in, m[2], m[3], in.binary)
	if err != nil {
		return nil, fmt.Errorf("%s: %v", show(in.archive), err)
	}
	depends := []dependency{deps}
	for _, x := range in.extra {
		if !sha256RE.MatchString(x.sha) {
			return nil, fmt.Errorf("%s: a digest is not SHA-256", show(in.archive))
		}
		more, dep, err := extraParts(in, x, m[2], m[3], comps)
		if err != nil {
			return nil, fmt.Errorf("%s: %v", show(in.archive), err)
		}
		comps, depends = append(comps, more...), append(depends, dep)
	}
	about := component{Type: "file", BOMRef: "archive", Name: in.archive, Hashes: sha256Hash(in.archiveSHA)}
	return finish(in.archive+" SBOM", newBOM("sbom", in.p, serialOf("sbom", in.archiveSHA), about, comps, depends))
}

// extraParts lists another program of the archive, the modules and data it adds
// to what is listed already, and what it depends on.
func extraParts(in sbomInput, x extraProgram, goos, goarch string, listed []component) ([]component, dependency, error) {
	set, err := checkBuild(x.info, goos, goarch, in.module)
	if err != nil {
		return nil, dependency{}, fmt.Errorf("%s: %v", x.name, err)
	}
	if x.info.Path != in.module+"/cmd/"+x.name {
		return nil, dependency{}, fmt.Errorf("%s is the program %s", x.name, show(x.info.Path))
	}
	ref := "program:" + x.name
	prog := component{
		Type: "application", BOMRef: ref, Name: x.info.Path, Version: in.p.version,
		PURL: purl(x.info.Path, in.p.version), Hashes: sha256Hash(x.sha),
		Properties: []property{{"whimsey:file", x.name}},
	}
	for _, s := range set {
		prog.Properties = append(prog.Properties, property{"go:build:" + s[0], s[1]})
	}
	if x.info.GoVersion != in.info.GoVersion {
		return nil, dependency{}, fmt.Errorf("%s is built with %s, the broker with %s", x.name, show(x.info.GoVersion), show(in.info.GoVersion))
	}
	have := map[string]bool{}
	for _, c := range listed {
		have[c.BOMRef] = true
	}
	mods, err := moduleComponents(x.info, in.goSum)
	if err != nil {
		return nil, dependency{}, fmt.Errorf("%s: %v", x.name, err)
	}
	out := []component{prog}
	dep := dependency{Ref: ref, DependsOn: []string{"stdlib"}}
	for _, c := range mods {
		dep.DependsOn = append(dep.DependsOn, c.BOMRef)
		if !have[c.BOMRef] {
			have[c.BOMRef] = true
			out = append(out, c)
		}
	}
	files := append([]dataFile(nil), x.data...)
	sort.Slice(files, func(i, j int) bool { return files[i].path < files[j].path })
	for _, f := range files {
		if !dataPathRE.MatchString(f.path) || path.Clean(f.path) != f.path || strings.HasPrefix(f.path, "../") || !sha256RE.MatchString(f.sha) {
			return nil, dependency{}, fmt.Errorf("data file %s is not a clean relative path with a SHA-256", show(f.path))
		}
		ref := "file:" + f.path
		if !have[ref] {
			have[ref] = true
			out = append(out, component{Type: "data", BOMRef: ref, Name: f.path, Hashes: sha256Hash(f.sha),
				Properties: []property{{"whimsey:embedded", "true"}}})
		}
	}
	return out, dep, nil
}

// checkBuild refuses a binary that cannot be tied to the source and the
// archive's name, and returns its build settings in their order.
func checkBuild(info *debug.BuildInfo, goos, goarch, module string) ([][2]string, error) {
	if info == nil {
		return nil, fmt.Errorf("no build information")
	}
	if err := clean("the Go version", info.GoVersion); err != nil {
		return nil, err
	}
	if !goVersionRE.MatchString(info.GoVersion) {
		return nil, fmt.Errorf("Go version %s is not a release", show(info.GoVersion))
	}
	if err := clean("the main package", info.Path); err != nil {
		return nil, err
	}
	if info.Main.Path != module || (info.Path != module && !strings.HasPrefix(info.Path, module+"/")) {
		return nil, fmt.Errorf("the binary is built from %s, not from %s", show(info.Main.Path), show(module))
	}
	got := map[string]string{}
	var set [][2]string
	for _, s := range info.Settings {
		if err := clean("a build setting", s.Key); err != nil {
			return nil, err
		}
		if err := clean("build setting "+show(s.Key), s.Value); err != nil {
			return nil, err
		}
		if strings.HasPrefix(s.Key, "vcs") {
			return nil, fmt.Errorf("the binary carries version control data (%s): build with -buildvcs=false", show(s.Key))
		}
		got[s.Key] = s.Value
		set = append(set, [2]string{s.Key, s.Value})
	}
	for k, want := range map[string]string{"-trimpath": "true", "CGO_ENABLED": "0", "GOOS": goos, "GOARCH": goarch} {
		if got[k] != want {
			return nil, fmt.Errorf("build setting %s is %s, not %s", k, show(got[k]), want)
		}
	}
	return set, nil
}

func moduleComponents(info *debug.BuildInfo, goSum map[string]string) ([]component, error) {
	var out []component
	seen := map[string]bool{}
	for _, d := range info.Deps {
		m := d
		if d.Replace != nil {
			m = d.Replace
		}
		for what, s := range map[string]string{"module path": m.Path, "module version": m.Version, "module sum": m.Sum, "original path": d.Path} {
			if err := clean(what, s); err != nil {
				return nil, err
			}
		}
		switch {
		case !moduleRE.MatchString(m.Path) || m.Version == "":
			return nil, fmt.Errorf("module %s is replaced by a local path or has no version: a release is built from modules that anyone can fetch", show(d.Path))
		case !modVersion.MatchString(m.Version):
			return nil, fmt.Errorf("module %s has the version %s", show(m.Path), show(m.Version))
		case !sumRE.MatchString(m.Sum):
			return nil, fmt.Errorf("module %s has no usable sum", show(m.Path))
		case goSum[m.Path+" "+m.Version] != m.Sum:
			return nil, fmt.Errorf("go.sum does not hold the sum of %s %s that the binary was built with", show(m.Path), show(m.Version))
		}
		ref := "module:" + m.Path + "@" + m.Version
		if seen[ref] {
			continue
		}
		seen[ref] = true
		c := component{Type: "library", BOMRef: ref, Name: m.Path, Version: m.Version, PURL: purl(m.Path, m.Version),
			Properties: []property{{"go:h1", m.Sum}}}
		if d.Replace != nil {
			c.Properties = append(c.Properties, property{"go:replaces", d.Path + "@" + d.Version})
		}
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].BOMRef < out[j].BOMRef })
	return out, nil
}
