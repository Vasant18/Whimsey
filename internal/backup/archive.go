//go:build unix

package backup

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/Vasant18/whimsey/internal/chain"
	"github.com/Vasant18/whimsey/internal/clock"
	"github.com/Vasant18/whimsey/internal/safeout"
	"github.com/Vasant18/whimsey/internal/scan"
	"github.com/Vasant18/whimsey/internal/statefs"
	"github.com/Vasant18/whimsey/internal/vault"
)

// ConfigFile is a connection file, or a file one names, as the operator wrote
// it. Path is relative to the folder that holds the connections folder.
type ConfigFile struct {
	Path string
	Data []byte
}

// ConfigSet is what the connections need beside the data directory.
type ConfigSet struct {
	// Dir is the name of the connections folder.
	Dir         string
	Connections []Connection
	Files       []ConfigFile
}

// Result is what a backup or a restore made or found.
type Result struct {
	Manifest
	// Bytes is the size of the archive and SHA256 its trailer, which covers
	// every byte before it.
	Bytes  int64
	SHA256 string
	// Unproven and Torn are what `log verify` says of the chain.
	Unproven []chain.Span
	Torn     bool
	// OtherGenerations counts vault generations that a backup left out.
	OtherGenerations int
	// DataDir and ConnectionsDir are where a restore put them.
	DataDir, ConnectionsDir string
}

// input is a file to write, and where to read it from.
type input struct {
	File
	at io.ReaderAt
}

type counter struct {
	w io.Writer
	n int64
}

func (c *counter) Write(p []byte) (int, error) {
	n, err := len(p), error(nil)
	if c.w != nil {
		n, err = c.w.Write(p)
	}
	c.n += int64(n)
	return n, err
}

// afterDigests runs between the two reads of each file. Tests replace it.
var afterDigests = func() {}

// Create writes the archive of a data directory and the connection files. It
// takes the directory's lock, reads the vault without a key and verifies the
// chain, and writes nothing before all of that is done.
func Create(w io.Writer, dataDir string, cfg ConfigSet, clk clock.Clock) (res Result, err error) {
	data, err := statefs.Open(dataDir)
	if err != nil {
		return res, fmt.Errorf("the data directory: %w", err)
	}
	defer data.Close()
	lock, err := data.Lock()
	if errors.Is(err, statefs.ErrLocked) {
		return res, ErrRunning
	}
	if err != nil {
		return res, err
	}
	defer lock.Close()
	sealed, err := vault.OpenSealed(dataDir, lock)
	if err != nil {
		return res, err
	}
	defer sealed.Close()
	report, err := chain.Verify(dataDir, chain.Options{})
	if err != nil {
		return res, fmt.Errorf("%w: %w", ErrChain, err)
	}

	var inputs []input
	defer func() {
		for _, in := range inputs {
			if c, ok := in.at.(io.Closer); ok {
				c.Close()
			}
		}
	}()
	add := func(area Area, path string, f *os.File) error {
		info, err := f.Stat()
		if err != nil {
			f.Close()
			return err
		}
		inputs = append(inputs, input{File{Area: area, Path: path, Size: info.Size()}, f})
		return nil
	}
	for _, name := range sealed.Files() {
		f, err := sealed.Open(name)
		if err == nil {
			err = add(AreaVault, name, f)
		}
		if err != nil {
			return res, err
		}
	}
	if err := addFolder(data, "chain", AreaChain, chainFiles, true, add); err != nil {
		return res, err
	}
	if err := addFolder(data, "state", AreaState, stateFiles, false, add); err != nil {
		return res, err
	}
	for _, f := range cfg.Files {
		if hits := scan.Shapes(string(f.Data)); len(hits) > 0 {
			return res, fmt.Errorf("%w in %s: it holds what looks like a token or a private key; take it out of the file", ErrSecret, safeout.Line(f.Path))
		}
		inputs = append(inputs, input{File{Area: AreaConfig, Path: f.Path, Size: int64(len(f.Data))}, bytes.NewReader(f.Data)})
	}
	slices.SortFunc(inputs, func(a, b input) int {
		x, y := sortKey(a.File)
		z, v := sortKey(b.File)
		if x != z {
			return x - z
		}
		return strings.Compare(y, v)
	})

	m := &Manifest{
		Schema: Schema, CreatedMs: clk.Now().UnixMilli(), VaultID: sealed.VaultID, KeySource: string(sealed.Source),
		Generation: sealed.Generation,
		Chain: Chain{Records: report.Records, Checkpoints: report.Checkpoints, Head: report.Head,
			LastCheckpoint: string(report.LastCheckpoint)},
		ConnectionsDir: cfg.Dir, Connections: slices.Clone(cfg.Connections),
	}
	slices.SortFunc(m.Connections, func(a, b Connection) int { return strings.Compare(a.Name, b.Name) })
	// Held to the same rules as a reader holds it, before a file is read for its digest.
	for _, in := range inputs {
		in.SHA256 = strings.Repeat("0", 64)
		m.Files = append(m.Files, in.File)
	}
	if err := m.check(DefaultMaxBytes); err != nil {
		return res, err
	}
	for i, in := range inputs {
		sum := sha256.New()
		if _, err := io.Copy(sum, io.NewSectionReader(in.at, 0, in.Size)); err != nil {
			return res, err
		}
		m.Files[i].SHA256 = hex.EncodeToString(sum.Sum(nil))
	}
	afterDigests()
	head, err := m.encode()
	if err != nil {
		return res, err
	}

	out := &counter{w: w}
	whole := sha256.New()
	to := io.MultiWriter(out, whole)
	if _, err := io.WriteString(to, Magic); err != nil {
		return res, err
	}
	if _, err := to.Write(binary.BigEndian.AppendUint32(nil, uint32(len(head)))); err != nil {
		return res, err
	}
	if _, err := to.Write(head); err != nil {
		return res, err
	}
	for i, in := range inputs {
		sum := sha256.New()
		n, err := io.Copy(io.MultiWriter(to, sum), io.NewSectionReader(in.at, 0, in.Size))
		if err != nil {
			return res, err
		}
		if n != in.Size || hex.EncodeToString(sum.Sum(nil)) != m.Files[i].SHA256 {
			return res, fmt.Errorf("%s changed while it was written; nothing is using the data directory, so check the disk", safeout.Line(in.Path))
		}
	}
	trailer := whole.Sum(nil)
	if _, err := to.Write(trailer); err != nil {
		return res, err
	}
	return Result{Manifest: *m, Bytes: out.n, SHA256: hex.EncodeToString(whole.Sum(nil)), Unproven: report.Unproven, Torn: report.Torn,
		OtherGenerations: sealed.Others}, nil
}

// addFolder adds the files of one folder of the data directory. The folder holds
// the names listed and no other; one that is missing is an error only if need.
func addFolder(data *statefs.Dir, name string, area Area, names []string, need bool, add func(Area, string, *os.File) error) error {
	top, err := data.Names()
	if err != nil {
		return err
	}
	if !slices.Contains(top, name) {
		if need {
			return fmt.Errorf("%s: there is none", name)
		}
		return nil
	}
	dir, err := data.Sub(name)
	if err != nil {
		return err
	}
	defer dir.Close()
	have, err := dir.Names()
	if err != nil {
		return err
	}
	for _, n := range have {
		if !slices.Contains(names, n) {
			if area == AreaState {
				continue
			}
			return fmt.Errorf("%s/%s does not belong there; a backup holds only what this release writes", name, safeout.Line(n))
		}
	}
	for _, n := range names {
		if !slices.Contains(have, n) {
			if need {
				return fmt.Errorf("%s/%s is missing", name, n)
			}
			continue
		}
		f, err := dir.OpenRead(n)
		if err == nil {
			err = add(area, n, f)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// Read decodes an archive and gives each file to sink as its bytes arrive; sink
// may read less than all of them. It returns only when the manifest, every file
// size and digest and the trailer are right and nothing follows, and the
// SHA-256 of the whole file, which `sha256sum` prints, is given in hex. Until
// then, nothing it gave
// to sink is to be trusted. A short archive and a changed one are both
// ErrArchive.
func Read(r io.Reader, maxBytes int64, sink func(File, io.Reader) error) (*Manifest, string, error) {
	br := bufio.NewReaderSize(r, 64<<10)
	whole := sha256.New()
	tee := io.TeeReader(br, whole)
	// A read that ends early is a cut archive; any other error is the disk's.
	ended := func(err error, what string) error {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return refused("the archive ends inside %s", what)
		}
		return fmt.Errorf("reading the archive: %w", err)
	}

	magic := make([]byte, len(Magic))
	if _, err := io.ReadFull(tee, magic); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, "", refused("this is not a whimsey backup")
		}
		return nil, "", ended(err, "its first line")
	}
	if !bytes.Equal(magic, []byte(Magic)) {
		if bytes.HasPrefix(magic, []byte(magicTag)) {
			return nil, "", refused("this is another version of the file, which a newer release made; this release reads %s", strings.TrimSpace(Magic))
		}
		return nil, "", refused("this is not a whimsey backup")
	}
	var size [4]byte
	if _, err := io.ReadFull(tee, size[:]); err != nil {
		return nil, "", ended(err, "the manifest's length")
	}
	if n := binary.BigEndian.Uint32(size[:]); n == 0 || n > maxManifest {
		return nil, "", refused("the manifest is %d bytes, which is not from 1 to %d", n, maxManifest)
	}
	head := make([]byte, binary.BigEndian.Uint32(size[:]))
	if _, err := io.ReadFull(tee, head); err != nil {
		return nil, "", ended(err, "the manifest")
	}
	m, err := parseManifest(head, maxBytes)
	if err != nil {
		return nil, "", err
	}
	for _, f := range m.Files {
		limited := &io.LimitedReader{R: tee, N: f.Size}
		sum := sha256.New()
		body := io.TeeReader(limited, sum)
		if err := sink(f, body); err != nil {
			return nil, "", err
		}
		if _, err := io.Copy(io.Discard, body); err != nil {
			return nil, "", ended(err, safeout.Line(f.Path))
		}
		if limited.N != 0 {
			return nil, "", refused("the archive ends inside %s", safeout.Line(f.Path))
		}
		if hex.EncodeToString(sum.Sum(nil)) != f.SHA256 {
			return nil, "", refused("%s is not the file that was listed: its digest differs", safeout.Line(f.Path))
		}
	}
	expected := whole.Sum(nil)
	trailer := make([]byte, sha256.Size)
	if _, err := io.ReadFull(br, trailer); err != nil {
		return nil, "", ended(err, "its trailer")
	}
	if subtle.ConstantTimeCompare(trailer, expected) != 1 {
		return nil, "", refused("the archive was changed: its trailer is not the digest of what comes before it")
	}
	if _, err := br.ReadByte(); !errors.Is(err, io.EOF) {
		if err != nil {
			return nil, "", fmt.Errorf("reading the archive: %w", err)
		}
		return nil, "", refused("there is data after the trailer")
	}
	whole.Write(trailer)
	return m, hex.EncodeToString(whole.Sum(nil)), nil
}
