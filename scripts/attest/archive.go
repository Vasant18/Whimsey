package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"debug/buildinfo"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"runtime/debug"
	"slices"
	"sort"
	"strings"
)

// The programs an archive holds. The broker is required; the login helper is
// held by every archive of a release that has one, and an earlier release has none.
const (
	brokerName = "whimsey"
	helperName = "whimsey-login"
)

var programNames = []string{brokerName, helperName}

// program is one binary of an archive, read.
type program struct {
	name, sha string
	info      *debug.BuildInfo
	bin       []byte
}

type archiveInfo struct {
	name, version, goos, goarch string
	sha, binName, binSHA        string
	info                        *debug.BuildInfo
	bin                         []byte
	// extra holds the other programs, in programNames order.
	extra []program
}

// programs lists the names of every program the archive holds, in order.
func (a archiveInfo) programs() []string {
	out := []string{a.binName}
	for _, p := range a.extra {
		out = append(out, p.name)
	}
	return out
}

func (a archiveInfo) platform() string { return a.goos + "-" + a.goarch }

// listArchives names the release archives in dir. Anything called whimsey-*.tar.gz
// that does not have the name of an archive is an error.
func listArchives(dir string) ([]string, error) {
	m, err := filepath.Glob(filepath.Join(escapeGlob(dir), "whimsey-*.tar.gz"))
	if err != nil {
		return nil, err
	}
	var names []string
	for _, p := range m {
		n := filepath.Base(p)
		if !archiveRE.MatchString(n) {
			return nil, fmt.Errorf("%s does not have the name of a release archive", show(n))
		}
		names = append(names, n)
	}
	sort.Strings(names)
	if len(names) == 0 {
		return nil, fmt.Errorf("no release archives in %s", show(dir))
	}
	return names, nil
}

func escapeGlob(p string) string {
	var b bytes.Buffer
	for _, r := range p {
		if r == '*' || r == '?' || r == '[' || r == '\\' {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// readArchive reads one archive and the build information of its binary.
func readArchive(dir, name string) (archiveInfo, error) {
	m := archiveRE.FindStringSubmatch(name)
	if m == nil {
		return archiveInfo{}, fmt.Errorf("%s does not have the name of a release archive", show(name))
	}
	a := archiveInfo{name: name, version: m[1], goos: m[2], goarch: m[3], binName: "whimsey"}
	data, err := readLimited(filepath.Join(dir, name), maxArchive)
	if err != nil {
		return a, err
	}
	a.sha = sha(data)
	z, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return a, fmt.Errorf("%s: %v", show(name), err)
	}
	r := tar.NewReader(&limited{r: z, left: maxExpanded})
	top := name[:len(name)-len(".tar.gz")] + "/"
	found := map[string][]byte{}
	for n := 0; ; n++ {
		if n >= maxEntries {
			return a, fmt.Errorf("%s holds more than %d entries", show(name), maxEntries)
		}
		h, err := r.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return a, fmt.Errorf("%s: %v", show(name), err)
		}
		prog := strings.TrimPrefix(h.Name, top)
		if !strings.HasPrefix(h.Name, top) || !slices.Contains(programNames, prog) {
			continue
		}
		if found[prog] != nil || h.Typeflag != tar.TypeReg {
			return a, fmt.Errorf("%s holds %s twice or not as a file", show(name), prog)
		}
		if h.Size > maxBinary {
			return a, fmt.Errorf("%s: the binary %s is larger than %d bytes", show(name), prog, maxBinary)
		}
		bin, err := io.ReadAll(r)
		if err != nil {
			return a, fmt.Errorf("%s: %v", show(name), err)
		}
		if bin == nil {
			bin = []byte{}
		}
		found[prog] = bin
	}
	if found[brokerName] == nil {
		return a, fmt.Errorf("%s holds no %s", show(name), brokerName)
	}
	for _, prog := range programNames {
		bin, ok := found[prog]
		if !ok {
			continue
		}
		info, err := buildinfo.Read(bytes.NewReader(bin))
		if err != nil {
			return a, fmt.Errorf("%s: %s is not a Go program: %v", show(name), prog, err)
		}
		if prog == brokerName {
			a.binSHA, a.bin, a.info = sha(bin), bin, info
			continue
		}
		a.extra = append(a.extra, program{name: prog, sha: sha(bin), info: info, bin: bin})
	}
	return a, nil
}

type limited struct {
	r    io.Reader
	left int64
}

func (l *limited) Read(p []byte) (int, error) {
	if l.left <= 0 {
		return 0, errors.New("the archive expands to more than the limit")
	}
	if int64(len(p)) > l.left {
		p = p[:l.left]
	}
	n, err := l.r.Read(p)
	l.left -= int64(n)
	return n, err
}
