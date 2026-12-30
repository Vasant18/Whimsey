package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"

	"github.com/Vasant18/whimsey/internal/safeout"
)

// Each limit names itself in the error it raises.
const (
	maxString     = 4096
	maxMetadata   = 4 << 20
	maxArchive    = 512 << 20
	maxBinary     = 256 << 20
	maxExpanded   = 1 << 30
	maxEntries    = 100_000
	maxDataFiles  = 10_000
	maxDataFile   = 64 << 20
	maxEpoch      = 253_402_300_799
	maxDockerfile = 64 << 10
	maxLayers     = 128
)

var (
	versionRE   = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.+-]{1,64})?$`)
	commitRE    = regexp.MustCompile(`^[0-9a-f]{40}$`)
	moduleRE    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~/-]{0,255}$`)
	modVersion  = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.+-]{1,128})?$`)
	sumRE       = regexp.MustCompile(`^h1:[A-Za-z0-9+/]{43}=$`)
	archiveRE   = regexp.MustCompile(`^whimsey-(v[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.+-]{1,64})?)-(darwin|linux)-(amd64|arm64)\.tar\.gz$`)
	dataPathRE  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._ /-]{0,255}$`)
	goVersionRE = regexp.MustCompile(`^go([0-9]+\.[0-9]+(?:\.[0-9]+)?)$`)
	sha256RE    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	imageNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,127}(?::[0-9]{1,5})?(?:/[a-z0-9][a-z0-9._-]{0,62}){1,8}$`)
)

// show makes text from a file safe to put in an error message.
func show(s string) string {
	if len(s) > 80 {
		s = s[:80] + "..."
	}
	return safeout.Line(s)
}

// clean refuses a string that is long or holds anything but printable ASCII.
func clean(what, s string) error {
	if len(s) > maxString {
		return fmt.Errorf("%s is longer than %d bytes", what, maxString)
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return fmt.Errorf("%s holds a character that is not printable ASCII", what)
		}
	}
	return nil
}

// params are what a release is built from.
type params struct {
	version, tag, commit string
	epoch                int64
}

func (p params) check() error {
	switch {
	case !versionRE.MatchString(p.version):
		return fmt.Errorf("version %s is not like v1.2.3", show(p.version))
	case p.tag != "" && p.tag != p.version:
		return fmt.Errorf("tag %s is not the version %s", show(p.tag), show(p.version))
	case !commitRE.MatchString(p.commit):
		return fmt.Errorf("commit %s is not 40 lower case hex digits: build from a clean checkout", show(p.commit))
	case p.epoch <= 0 || p.epoch > maxEpoch:
		return fmt.Errorf("epoch %d is out of range", p.epoch)
	}
	return nil
}

// readLimited reads a regular file, not a link, of at most max bytes.
func readLimited(path string, max int64) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", show(path))
	}
	if fi.Size() > max {
		return nil, fmt.Errorf("%s is larger than %d bytes", show(path), max)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("%s is larger than %d bytes", show(path), max)
	}
	return b, nil
}

func join(errs []error) error { return errors.Join(errs...) }

func lines(s string) []string { return strings.Split(strings.TrimSuffix(s, "\n"), "\n") }
