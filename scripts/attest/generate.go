package main

import (
	"bytes"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"slices"
	"sort"
	"strings"
)

// commonSettings are the build settings that must be the same in every archive.
var commonSettings = []string{"-buildmode", "-compiler", "-trimpath", "CGO_ENABLED"}

func sbomName(archive string) string { return strings.TrimSuffix(archive, ".tar.gz") + ".cdx.json" }

// source is what a release is built from, read from the checkout.
type source struct {
	goMod, goSumRaw []byte
	module          string
	goSum           map[string]string
	data            []dataFile
	// helperData is what the login helper embeds; nil if the source has no helper.
	helperData *[]dataFile
	spec       imageSpec
}

func loadSource(root string) (source, error) {
	var s source
	var err error
	if s.goMod, err = readLimited(filepath.Join(root, "go.mod"), maxMetadata); err != nil {
		return s, err
	}
	if s.goSumRaw, err = readLimited(filepath.Join(root, "go.sum"), maxMetadata); err != nil {
		return s, err
	}
	if s.module, err = moduleOf(s.goMod); err != nil {
		return s, err
	}
	if s.goSum, err = parseGoSum(s.goSumRaw); err != nil {
		return s, err
	}
	if s.data, err = embeddedFiles(root, s.module); err != nil {
		return s, err
	}
	if fi, err := os.Stat(filepath.Join(root, "cmd", helperName)); err == nil && fi.IsDir() {
		data, err := embeddedFilesOf(root, s.module, helperName)
		if err != nil {
			return s, err
		}
		s.helperData = &data
	}
	s.spec, err = parseDockerfile(root)
	return s, err
}

// generate builds the SBOM of every archive, the SBOM of the image of every
// Linux archive, and the provenance of the release. It reads the archives and
// the source tree and writes nothing.
func generate(root, dir string, p params) (map[string][]byte, error) {
	if err := p.check(); err != nil {
		return nil, err
	}
	src, err := loadSource(root)
	if err != nil {
		return nil, err
	}
	names, err := listArchives(dir)
	if err != nil {
		return nil, err
	}
	sums, err := readSums(dir)
	if err != nil {
		return nil, err
	}
	if len(sums) != len(names) {
		return nil, fmt.Errorf("SHA256SUMS names %d archives, the directory holds %d", len(sums), len(names))
	}

	files := map[string][]byte{}
	subjects := map[string]string{}
	var platforms, programs []string
	var goVersion string
	var build map[string]string
	for _, n := range names {
		a, err := readArchive(dir, n)
		if err != nil {
			return nil, err
		}
		if a.version != p.version {
			return nil, fmt.Errorf("%s is not an archive of %s", show(n), show(p.version))
		}
		if err := checkCommit(a.bin, p); err != nil {
			return nil, fmt.Errorf("%s: %v", show(n), err)
		}
		if sums[n] != a.sha {
			return nil, fmt.Errorf("SHA256SUMS does not hold the digest of %s", show(n))
		}
		in := sbomInput{archive: n, archiveSHA: a.sha, binary: a.binName, binarySHA: a.binSHA,
			info: a.info, goSum: src.goSum, module: src.module, data: src.data, p: p}
		for _, x := range a.extra {
			if src.helperData == nil || x.name != helperName {
				return nil, fmt.Errorf("%s holds %s, which the source does not build", show(n), x.name)
			}
			if err := checkCommit(x.bin, p); err != nil {
				return nil, fmt.Errorf("%s: %s: %v", show(n), x.name, err)
			}
			in.extra = append(in.extra, extraProgram{name: x.name, sha: x.sha, info: x.info, data: *src.helperData})
		}
		out, err := buildSBOM(in)
		if err != nil {
			return nil, err
		}
		files[sbomName(n)] = out
		subjects[n], subjects[sbomName(n)] = a.sha, sha(out)
		if a.goos == "linux" {
			img, err := buildImageSBOM(in, src.spec)
			if err != nil {
				return nil, err
			}
			files[imageSBOMName(n)] = img
			subjects[imageSBOMName(n)] = sha(img)
		}
		platforms = append(platforms, a.platform())

		if programs == nil {
			programs = a.programs()
		}
		if !slices.Equal(programs, a.programs()) {
			return nil, fmt.Errorf("%s holds %v, the first archive holds %v", show(n), a.programs(), programs)
		}
		infos := []*debug.BuildInfo{a.info}
		for _, x := range a.extra {
			infos = append(infos, x.info)
		}
		for _, info := range infos {
			b := map[string]string{}
			for _, s := range info.Settings {
				if slices.Contains(commonSettings, s.Key) {
					b[s.Key] = s.Value
				}
			}
			if build == nil {
				goVersion, build = info.GoVersion, b
			}
			if err := sameBuild(goVersion, build, info.GoVersion, b); err != nil {
				return nil, fmt.Errorf("%s: %v", show(n), err)
			}
		}
	}
	prov, err := buildProvenance(provenanceInput{p: p, goSumSHA: sha(src.goSumRaw), goModSHA: sha(src.goMod), goVersion: goVersion,
		build: build, platforms: platforms, programs: programs, subjects: subjects, spec: src.spec})
	if err != nil {
		return nil, err
	}
	files["whimsey-"+p.version+".intoto.json"] = prov
	return files, nil
}

// imageStatement makes the statement for one image of a release, from the
// release in dir, the source, and the image's name and digest.
func imageStatement(root, dir string, p params, platform, name, digest string) (string, []byte, error) {
	src, err := loadSource(root)
	if err != nil {
		return "", nil, err
	}
	goos, arch, _ := strings.Cut(platform, "/")
	if goos != "linux" || (arch != "amd64" && arch != "arm64") {
		return "", nil, fmt.Errorf("platform %s is not linux/amd64 or linux/arm64", show(platform))
	}
	archive := "whimsey-" + p.version + "-linux-" + arch + ".tar.gz"
	a, err := readArchive(dir, archive)
	if err != nil {
		return "", nil, err
	}
	sums, err := readSums(dir)
	if err != nil {
		return "", nil, err
	}
	if sums[archive] != a.sha {
		return "", nil, fmt.Errorf("SHA256SUMS does not hold the digest of %s", show(archive))
	}
	if err := checkCommit(a.bin, p); err != nil {
		return "", nil, fmt.Errorf("%s: %v", show(archive), err)
	}
	sbom, err := readLimited(filepath.Join(dir, imageSBOMName(archive)), maxMetadata)
	if err != nil {
		return "", nil, err
	}
	build := map[string]string{}
	for _, s := range a.info.Settings {
		if slices.Contains(commonSettings, s.Key) {
			build[s.Key] = s.Value
		}
	}
	out, err := buildImageProvenance(imageProvenanceInput{p: p, platform: platform, name: name, digest: digest, spec: src.spec,
		archive: archive, archiveSHA: a.sha, sbom: imageSBOMName(archive), sbomSHA: sha(sbom),
		goSumSHA: sha(src.goSumRaw), goModSHA: sha(src.goMod), goVersion: a.info.GoVersion, build: build})
	return imageStatementName(archive), out, err
}

// readSums reads SHA256SUMS: one "digest  name" line per archive.
func readSums(dir string) (map[string]string, error) {
	b, err := readLimited(filepath.Join(dir, "SHA256SUMS"), maxMetadata)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, l := range lines(string(b)) {
		d, n, ok := strings.Cut(l, "  ")
		if !ok || !sha256RE.MatchString(d) || !archiveRE.MatchString(n) || out[n] != "" {
			return nil, fmt.Errorf("SHA256SUMS has a line that is not %q", "digest  archive")
		}
		out[n] = d
	}
	return out, nil
}

func writeAll(dir string, files map[string][]byte) error {
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if err := os.WriteFile(filepath.Join(dir, n), files[n], 0o644); err != nil {
			return err
		}
	}
	return nil
}

// verify regenerates the SBOMs and the provenance from the archives and the
// source tree, with the parameters the provenance names, and requires the
// files in dir to be those, byte for byte. An image statement is regenerated
// from the digest and the name it gives, so it is checked for what it says
// about the release, not for the digest.
func verify(root, dir string) error {
	p, err := paramsOf(dir)
	if err != nil {
		return err
	}
	want, err := generate(root, dir, p)
	if err != nil {
		return err
	}
	var errs []error
	images, err := namesIn(dir, imageStatementRE)
	if err != nil {
		return err
	}
	for _, n := range images {
		name, w, err := regenerateImage(root, dir, p, n)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %v", show(n), err))
			continue
		}
		want[name] = w
	}
	for n, w := range want {
		got, err := readLimited(filepath.Join(dir, n), maxMetadata)
		switch {
		case err != nil:
			errs = append(errs, fmt.Errorf("%s: %v", show(n), err))
		case !bytes.Equal(got, w):
			errs = append(errs, fmt.Errorf("%s is not what the archives and the source give", show(n)))
		}
	}
	// A second SBOM that no archive explains is as wrong as a missing one.
	m, _ := namesIn(dir, regexp.MustCompile(`\.cdx\.json$`))
	for _, f := range m {
		if _, ok := want[f]; !ok {
			errs = append(errs, fmt.Errorf("%s belongs to no archive", show(f)))
		}
	}
	sort.Slice(errs, func(i, j int) bool { return errs[i].Error() < errs[j].Error() })
	return join(errs)
}

// regenerateImage reads the name and digest an image statement gives, and
// makes the statement again from the release.
func regenerateImage(root, dir string, p params, file string) (string, []byte, error) {
	data, err := readLimited(filepath.Join(dir, file), maxMetadata)
	if err != nil {
		return "", nil, err
	}
	st, err := parseStatement(data)
	if err != nil {
		return "", nil, err
	}
	if len(st.Subject) != 1 || st.Predicate.BuildDefinition.ExternalParameters.Platform == "" {
		return "", nil, fmt.Errorf("an image statement names one image and its platform")
	}
	sub := st.Subject[0]
	name, data, err := imageStatement(root, dir, p, st.Predicate.BuildDefinition.ExternalParameters.Platform, sub.Name, sub.Digest["sha256"])
	if err != nil {
		return "", nil, err
	}
	if name != file {
		return "", nil, fmt.Errorf("it describes %s, not that file's platform", show(name))
	}
	return name, data, nil
}

var comparedRE = regexp.MustCompile(`^(?:whimsey-.*\.(?:tar\.gz|cdx\.json|intoto\.json)|SHA256SUMS)$`)

func compared(dir string, noImages bool) (map[string]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, e := range entries {
		if !comparedRE.MatchString(e.Name()) || noImages && imageStatementRE.MatchString(e.Name()) {
			continue
		}
		b, err := readLimited(filepath.Join(dir, e.Name()), maxArchive)
		if err != nil {
			return nil, err
		}
		out[e.Name()] = sha(b)
	}
	return out, nil
}

// compare requires two releases to hold the same archives, SBOMs, provenance
// and digest files, byte for byte. Other files, such as signatures, are not
// part of what a rebuild can reproduce.
func compare(a, b string, noImages bool) error {
	x, err := compared(a, noImages)
	if err != nil {
		return err
	}
	y, err := compared(b, noImages)
	if err != nil {
		return err
	}
	var errs []error
	for n, d := range x {
		switch e, ok := y[n]; {
		case !ok:
			errs = append(errs, fmt.Errorf("%s is missing from the rebuild", show(n)))
		case e != d:
			errs = append(errs, fmt.Errorf("%s differs: release %s, rebuild %s", show(n), d[:12], e[:12]))
		}
	}
	for n := range y {
		if _, ok := x[n]; !ok {
			errs = append(errs, fmt.Errorf("%s is only in the rebuild", show(n)))
		}
	}
	if len(x) == 0 {
		errs = append(errs, fmt.Errorf("the release holds nothing to compare"))
	}
	sort.Slice(errs, func(i, j int) bool { return errs[i].Error() < errs[j].Error() })
	return join(errs)
}

// checkCommit requires the binary to carry the commit that the provenance
// names, so a statement cannot name another commit than the build. The program
// prints the first 12 digits. The build information of a trimmed binary does
// not hold the linker flags, so the stamp is looked for in the program itself.
func checkCommit(bin []byte, p params) error {
	if !bytes.Contains(bin, []byte(p.commit[:12])) {
		return fmt.Errorf("the binary does not carry the commit %s", p.commit[:12])
	}
	return nil
}

// sameBuild requires two binaries of a release to be built by one Go release
// with the same common settings.
func sameBuild(goVersion string, build map[string]string, otherGo string, other map[string]string) error {
	if goVersion != otherGo || !maps.Equal(build, other) {
		return fmt.Errorf("built with other settings or another Go release than the first archive")
	}
	return nil
}

// imageOf checks an image built from the release's source against the release,
// and makes its statement. The program and every file the Dockerfile copies
// from the repository must be in the image as the release has them.
func imageOf(root, dir, ociFile, name string) (string, []byte, error) {
	p, err := paramsOf(dir)
	if err != nil {
		return "", nil, err
	}
	src, err := loadSource(root)
	if err != nil {
		return "", nil, err
	}
	var want []string
	for _, f := range src.spec.files {
		want = append(want, f.dst)
	}
	img, err := readOCI(ociFile, want)
	if err != nil {
		return "", nil, err
	}
	archive := "whimsey-" + p.version + "-linux-" + img.arch + ".tar.gz"
	a, err := readArchive(dir, archive)
	if err != nil {
		return "", nil, err
	}
	for _, f := range src.spec.files {
		have, ok := img.files[f.dst]
		switch {
		case !ok:
			return "", nil, fmt.Errorf("the image holds no %s", show(f.dst))
		case f.program && sha(have) != a.binSHA:
			return "", nil, fmt.Errorf("the program in the image is not the program in %s", show(archive))
		case !f.program && sha(have) != f.sha:
			return "", nil, fmt.Errorf("%s in the image is not the file of the source", show(f.dst))
		}
	}
	return imageStatement(root, dir, p, "linux/"+img.arch, name, img.digest)
}

// printImages lists the image statements of a release, one line each: the
// platform, the name and the digest.
func printImages(dir string) error {
	names, err := namesIn(dir, imageStatementRE)
	if err != nil {
		return err
	}
	for _, n := range names {
		data, err := readLimited(filepath.Join(dir, n), maxMetadata)
		if err != nil {
			return err
		}
		st, err := parseStatement(data)
		if err != nil {
			return err
		}
		if len(st.Subject) != 1 {
			return fmt.Errorf("%s names %d images", show(n), len(st.Subject))
		}
		plat, name, digest := st.Predicate.BuildDefinition.ExternalParameters.Platform, st.Subject[0].Name, st.Subject[0].Digest["sha256"]
		if (plat != "linux/amd64" && plat != "linux/arm64") || !imageNameRE.MatchString(name) || !sha256RE.MatchString(digest) {
			return fmt.Errorf("%s does not name a platform, an image and a digest in the form this tool writes", show(n))
		}
		fmt.Println(plat, name, digest)
	}
	return nil
}
