// Command dist turns built binaries into release tarballs and SHA256SUMS. The
// same inputs give the same bytes.
package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Each is <os>-<arch>, the name of its folder under -bin.
var platforms = []string{"darwin-amd64", "darwin-arm64", "linux-amd64", "linux-arm64"}

// The programs in each archive: the broker, then the login helper that runs on
// the host of an MCP client. Each is a file of <bin>/<os>-<arch>.
var programs = []string{"whimsey", "whimsey-login"}

// What goes beside the programs, relative to the repository root.
var (
	files = []string{"LICENSE", "README.md", "DESIGN.md", "CHANGELOG.md", "SECURITY.md", "CONTRIBUTING.md", "RUNNING.md",
		"policy/whimsey.toml"}
	folders = []string{"docs", "examples"}
)

type options struct {
	version        string
	epoch          int64
	root, bin, out string
}

type entry struct {
	name string
	mode int64
	data []byte
}

func main() {
	var o options
	flag.StringVar(&o.version, "version", "", "release version, such as v0.1.0")
	flag.Int64Var(&o.epoch, "epoch", 0, "file time in the archives (SOURCE_DATE_EPOCH)")
	flag.StringVar(&o.root, "root", ".", "repository root")
	flag.StringVar(&o.bin, "bin", "dist/bin", "folder of <os>-<arch>/whimsey and <os>-<arch>/whimsey-login")
	flag.StringVar(&o.out, "out", "dist", "output folder")
	flag.Parse()
	if o.version == "" || o.epoch <= 0 || flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	if err := pack(o); err != nil {
		fmt.Fprintln(os.Stderr, "dist:", err)
		os.Exit(1)
	}
}

func pack(o options) error {
	var beside []entry
	for _, name := range files {
		data, err := os.ReadFile(filepath.Join(o.root, name))
		if err != nil {
			return err
		}
		beside = append(beside, entry{name, 0o644, data})
	}
	for _, folder := range folders {
		found, err := readTree(o.root, folder)
		if err != nil {
			return err
		}
		beside = append(beside, found...)
	}
	if err := os.MkdirAll(o.out, 0o755); err != nil {
		return err
	}
	var sums strings.Builder
	for _, p := range platforms {
		var entries []entry
		for _, name := range programs {
			program, err := os.ReadFile(filepath.Join(o.bin, p, name))
			if err != nil {
				return err
			}
			entries = append(entries, entry{name, 0o755, program})
		}
		base := "whimsey-" + o.version + "-" + p
		data, err := archive(base, time.Unix(o.epoch, 0).UTC(), append(entries, beside...))
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(o.out, base+".tar.gz"), data, 0o644); err != nil {
			return err
		}
		fmt.Fprintf(&sums, "%x  %s.tar.gz\n", sha256.Sum256(data), base)
	}
	return os.WriteFile(filepath.Join(o.out, "SHA256SUMS"), []byte(sums.String()), 0o644)
}

// readTree reads every file under folder, in name order.
func readTree(root, folder string) ([]entry, error) {
	var out []entry
	err := fs.WalkDir(os.DirFS(root), folder, func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || d.Name() == ".DS_Store" || strings.HasSuffix(name, ".pyc") {
			return err
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("%s is not a regular file", name)
		}
		data, err := os.ReadFile(filepath.Join(root, name))
		if err != nil {
			return err
		}
		out = append(out, entry{name, 0o644, data})
		return nil
	})
	return out, err
}

func archive(top string, at time.Time, entries []entry) ([]byte, error) {
	var buf bytes.Buffer
	z, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	w := tar.NewWriter(z)
	for _, e := range entries {
		h := &tar.Header{Typeflag: tar.TypeReg, Name: top + "/" + e.name, Mode: e.mode,
			Size: int64(len(e.data)), ModTime: at, Format: tar.FormatUSTAR}
		if err := w.WriteHeader(h); err != nil {
			return nil, err
		}
		if _, err := w.Write(e.data); err != nil {
			return nil, err
		}
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	if err := z.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
