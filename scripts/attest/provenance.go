package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const (
	repoURI        = "https://github.com/Vasant18/Whimsey"
	docURI         = repoURI + "/blob/main/docs/release.md"
	builderID      = docURI + "#builder"
	buildType      = docURI + "#build-type"
	imageBuildType = docURI + "#image-build-type"
	predicate1     = "https://slsa.dev/provenance/v1"
	statement1     = "https://in-toto.io/Statement/v1"
)

type statement struct {
	Type          string    `json:"_type"`
	Subject       []subject `json:"subject"`
	PredicateType string    `json:"predicateType"`
	Predicate     predicate `json:"predicate"`
}

type subject struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

type predicate struct {
	BuildDefinition buildDefinition `json:"buildDefinition"`
	RunDetails      runDetails      `json:"runDetails"`
}

type buildDefinition struct {
	BuildType            string             `json:"buildType"`
	ExternalParameters   externalParameters `json:"externalParameters"`
	InternalParameters   internalParameters `json:"internalParameters"`
	ResolvedDependencies []resource         `json:"resolvedDependencies"`
}

type externalParameters struct {
	Repository      string `json:"repository"`
	Ref             string `json:"ref,omitempty"`
	Version         string `json:"version"`
	SourceDateEpoch string `json:"sourceDateEpoch"`
	Target          string `json:"target,omitempty"`
	Platform        string `json:"platform,omitempty"`
}

type internalParameters struct {
	Command   string            `json:"command"`
	GoVersion string            `json:"goVersion"`
	Build     map[string]string `json:"build"`
	Platforms []string          `json:"platforms,omitempty"`
	// Programs are the files of each archive that were built from the source.
	Programs []string `json:"programs,omitempty"`
}

type resource struct {
	Name   string            `json:"name,omitempty"`
	URI    string            `json:"uri,omitempty"`
	Digest map[string]string `json:"digest,omitempty"`
}

type runDetails struct {
	Builder struct {
		ID string `json:"id"`
	} `json:"builder"`
}

type provenanceInput struct {
	p                  params
	goSumSHA, goModSHA string
	goVersion          string
	build              map[string]string
	platforms          []string
	programs           []string
	subjects           map[string]string
	spec               imageSpec
}

func sortedKeys(m map[string]string) []string {
	names := make([]string, 0, len(m))
	for n := range m {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// sourceOf names the commit, and the tag if there is one, in the form of a
// resolved dependency.
func sourceOf(p params) (externalParameters, resource) {
	src := "git+" + repoURI
	ext := externalParameters{Repository: repoURI, Version: p.version, SourceDateEpoch: strconv.FormatInt(p.epoch, 10)}
	if p.tag != "" {
		ext.Ref = "refs/tags/" + p.tag
		src += "@" + ext.Ref
	}
	return ext, resource{URI: src, Digest: map[string]string{"gitCommit": p.commit}}
}

func moduleFiles(goModSHA, goSumSHA string) ([]resource, error) {
	for _, s := range []struct{ what, v string }{{"go.sum", goSumSHA}, {"go.mod", goModSHA}} {
		if !sha256RE.MatchString(s.v) {
			return nil, fmt.Errorf("the digest of %s is not SHA-256", s.what)
		}
	}
	return []resource{
		{Name: "go.mod", Digest: map[string]string{"sha256": goModSHA}},
		{Name: "go.sum", Digest: map[string]string{"sha256": goSumSHA}},
	}, nil
}

func imageResources(spec imageSpec) []resource {
	out := []resource{{Name: "Dockerfile", Digest: map[string]string{"sha256": spec.sha}},
		{Name: "image base", URI: ociPURL(spec.base), Digest: map[string]string{"sha256": spec.base.digest}}}
	for _, b := range spec.builders {
		out = append(out, resource{Name: "image builder", URI: ociPURL(b), Digest: map[string]string{"sha256": b.digest}})
	}
	return out
}

func writeStatement(what string, st statement) ([]byte, error) {
	out, err := marshal(st)
	if err != nil {
		return nil, err
	}
	if err := scan(what, out); err != nil {
		return nil, err
	}
	return out, nil
}

func buildProvenance(in provenanceInput) ([]byte, error) {
	if err := in.p.check(); err != nil {
		return nil, err
	}
	ext, src := sourceOf(in.p)
	mods, err := moduleFiles(in.goModSHA, in.goSumSHA)
	if err != nil {
		return nil, err
	}
	gov := goVersionRE.FindStringSubmatch(in.goVersion)
	if gov == nil {
		return nil, fmt.Errorf("Go version %s is not a release", show(in.goVersion))
	}
	st := statement{Type: statement1, PredicateType: predicate1}
	for _, n := range sortedKeys(in.subjects) {
		if !sha256RE.MatchString(in.subjects[n]) {
			return nil, fmt.Errorf("the digest of %s is not SHA-256", show(n))
		}
		st.Subject = append(st.Subject, subject{n, map[string]string{"sha256": in.subjects[n]}})
	}
	plat := append([]string(nil), in.platforms...)
	sort.Strings(plat)
	deps := append([]resource{src}, mods...)
	deps = append(deps, resource{Name: "go toolchain", URI: "pkg:golang/stdlib@" + gov[1]})
	deps = append(deps, imageResources(in.spec)...)
	st.Predicate.BuildDefinition = buildDefinition{
		BuildType:            buildType,
		ExternalParameters:   ext,
		InternalParameters:   internalParameters{Command: "make dist", GoVersion: in.goVersion, Build: in.build, Platforms: plat, Programs: in.programs},
		ResolvedDependencies: deps,
	}
	st.Predicate.RunDetails.Builder.ID = builderID
	return writeStatement("provenance", st)
}

type imageProvenanceInput struct {
	p                   params
	platform            string
	name, digest        string
	spec                imageSpec
	archive, archiveSHA string
	sbom, sbomSHA       string
	goSumSHA, goModSHA  string
	goVersion           string
	build               map[string]string
}

// buildImageProvenance names an image by its digest and ties it to the
// release: the commit, the archive whose program it holds, the image SBOM and
// the inputs of the Dockerfile.
func buildImageProvenance(in imageProvenanceInput) ([]byte, error) {
	if err := in.p.check(); err != nil {
		return nil, err
	}
	if !imageNameRE.MatchString(in.name) {
		return nil, fmt.Errorf("image name %s is not a registry path in lower case", show(in.name))
	}
	if !sha256RE.MatchString(in.digest) || !sha256RE.MatchString(in.archiveSHA) || !sha256RE.MatchString(in.sbomSHA) {
		return nil, fmt.Errorf("a digest of the image statement is not SHA-256")
	}
	gov := goVersionRE.FindStringSubmatch(in.goVersion)
	if gov == nil {
		return nil, fmt.Errorf("Go version %s is not a release", show(in.goVersion))
	}
	ext, src := sourceOf(in.p)
	ext.Target, ext.Platform = imageTarget, in.platform
	mods, err := moduleFiles(in.goModSHA, in.goSumSHA)
	if err != nil {
		return nil, err
	}
	deps := append([]resource{src}, imageResources(in.spec)...)
	deps = append(deps, resource{Name: in.archive, Digest: map[string]string{"sha256": in.archiveSHA}},
		resource{Name: in.sbom, Digest: map[string]string{"sha256": in.sbomSHA}})
	deps = append(deps, mods...)
	st := statement{Type: statement1, PredicateType: predicate1,
		Subject: []subject{{in.name, map[string]string{"sha256": in.digest}}}}
	st.Predicate.BuildDefinition = buildDefinition{
		BuildType:            imageBuildType,
		ExternalParameters:   ext,
		InternalParameters:   internalParameters{Command: "make image", GoVersion: in.goVersion, Build: in.build},
		ResolvedDependencies: deps,
	}
	st.Predicate.RunDetails.Builder.ID = builderID
	return writeStatement("image provenance", st)
}

// parseStatement reads a provenance file strictly: an unknown field is an error.
func parseStatement(data []byte) (statement, error) {
	var st statement
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(&st); err != nil {
		return st, fmt.Errorf("provenance: %v", err)
	}
	if _, err := d.Token(); err != io.EOF {
		return st, fmt.Errorf("provenance: text after the statement")
	}
	return st, nil
}

var releaseStatementRE = regexp.MustCompile(`^whimsey-(v[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.+-]{1,64})?)\.intoto\.json$`)
var imageStatementRE = regexp.MustCompile(`^whimsey-v[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.+-]{1,64})?-linux-(?:amd64|arm64)\.image\.intoto\.json$`)

// namesIn lists the files of dir whose names match re, in name order.
func namesIn(dir string, re *regexp.Regexp) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if re.MatchString(e.Name()) {
			out = append(out, e.Name())
		}
	}
	return out, nil
}

// statementOf reads the provenance file of a release.
func statementOf(dir string) (statement, string, error) {
	all, err := namesIn(dir, releaseStatementRE)
	if err != nil {
		return statement{}, "", err
	}
	var m []string
	for _, n := range all {
		// A version may end in words, so the name of an image statement fits too.
		if !imageStatementRE.MatchString(n) {
			m = append(m, n)
		}
	}
	if len(m) != 1 {
		return statement{}, "", fmt.Errorf("want one provenance file in %s, found %d", show(dir), len(m))
	}
	data, err := readLimited(filepath.Join(dir, m[0]), maxMetadata)
	if err != nil {
		return statement{}, "", err
	}
	st, err := parseStatement(data)
	return st, m[0], err
}

// paramsOf reads what the release says it was built from.
func paramsOf(dir string) (params, error) {
	st, file, err := statementOf(dir)
	if err != nil {
		return params{}, err
	}
	bd := st.Predicate.BuildDefinition
	p := params{version: bd.ExternalParameters.Version}
	if ref := bd.ExternalParameters.Ref; ref != "" {
		var ok bool
		if p.tag, ok = strings.CutPrefix(ref, "refs/tags/"); !ok {
			return p, fmt.Errorf("provenance: ref %s is not a tag", show(ref))
		}
	}
	if len(bd.ResolvedDependencies) == 0 {
		return p, fmt.Errorf("provenance: no source")
	}
	p.commit = bd.ResolvedDependencies[0].Digest["gitCommit"]
	if p.epoch, err = strconv.ParseInt(bd.ExternalParameters.SourceDateEpoch, 10, 64); err != nil {
		return p, fmt.Errorf("provenance: source date epoch: %v", err)
	}
	if want := "whimsey-" + p.version + ".intoto.json"; file != want {
		return p, fmt.Errorf("provenance file %s is not called %s", show(file), want)
	}
	return p, p.check()
}
