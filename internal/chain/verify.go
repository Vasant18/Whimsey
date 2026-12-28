//go:build unix

package chain

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"slices"

	"github.com/Vasant18/whimsey/internal/safeout"
	"github.com/Vasant18/whimsey/internal/statefs"
)

var (
	// ErrDamaged is a record or checkpoint changed, missing or out of place.
	ErrDamaged = errors.New("chain: the chain is damaged or was tampered with")
	ErrNoChain = errors.New("chain: there is no chain here")
	// ErrWrongKey is a chain that the expected key does not vouch for.
	ErrWrongKey = errors.New("chain: not signed by the expected key")
)

const (
	chainDirName    = "chain"
	recordsName     = "000001.jsonl"
	checkpointsName = "checkpoints.jsonl"
	keysName        = "keys.json"
	contentName     = "content" // sealed arguments, kept by the broker
)

// Options are what a verification is held against.
type Options struct {
	// Pinned is any of the chain's keys, kept elsewhere; nil proves nothing against a writer.
	Pinned ed25519.PublicKey
	// Anchor is a saved checkpoint line that the chain must still hold.
	Anchor []byte
	// Each sees every record; trust them only if Verify returns no error.
	Each func(Record) error
}

// Report describes a chain that verified.
type Report struct {
	Records     int64
	Checkpoints int64
	Head        string
	// LastCheckpoint is worth keeping outside the data directory.
	LastCheckpoint []byte
	// Unsigned counts records after the last checkpoint, which can be cut unseen.
	Unsigned int64
	// Unproven are the records that may have been written by someone else.
	Unproven []Span
	// Torn is a last line cut short, which was left out.
	Torn bool
	// Keys are the public checkpoint keys, the first one first.
	Keys []ed25519.PublicKey
	// Credentials is each credential as the records show it.
	Credentials map[string]Credential
}

// openDir opens the chain's directory, which must be there.
func openDir(dataDir string) (*statefs.Dir, error) {
	data, err := statefs.Open(dataDir)
	if err != nil {
		return nil, fmt.Errorf("chain: the data directory: %w", err)
	}
	defer data.Close()
	names, err := data.Names()
	if err != nil {
		return nil, fmt.Errorf("chain: the data directory: %w", err)
	}
	if !slices.Contains(names, chainDirName) {
		return nil, ErrNoChain
	}
	return data.Sub(chainDirName)
}

// reading is an open chain and what its walk found.
type reading struct {
	walker
	listed []ed25519.PublicKey // as keys.json has them
}

// read walks the chain in dir. w holds what to look for on the way.
func read(dir *statefs.Dir, w walker) (*reading, error) {
	names, err := dir.Names()
	if err != nil {
		return nil, err
	}
	for _, n := range names {
		if !slices.Contains([]string{recordsName, checkpointsName, keysName, contentName}, n) {
			return nil, damaged("%s does not belong in the chain directory", safeout.Line(n))
		}
	}
	data, err := dir.ReadFile(keysName, maxKeys)
	if err != nil {
		return nil, damaged("%s: %w", keysName, err)
	}
	listed, err := parseKeys(data)
	if err != nil {
		return nil, damaged("%s: %w", keysName, err)
	}
	// Measure checkpoints before reading records: a record is on disk first.
	checkpoints, err := dir.OpenRead(checkpointsName)
	if err != nil {
		return nil, damaged("%w", err)
	}
	defer checkpoints.Close()
	info, err := checkpoints.Stat()
	if err != nil {
		return nil, err
	}
	records, err := dir.OpenRead(recordsName)
	if err != nil {
		return nil, damaged("%w", err)
	}
	defer records.Close()
	w.records, w.checkpoints, w.signedBytes = newLines(records), newLines(checkpoints), info.Size()
	w.epochs = []epoch{{1, listed[0]}}
	if err := w.walk(); err != nil {
		return nil, err
	}
	return &reading{w, listed}, nil
}

// keys.json may lag the records by an interrupted change, but not differ.
func (r *reading) listedAsRead() bool {
	keys := r.keys()
	return len(r.listed) <= len(keys) && slices.EqualFunc(r.listed, keys[:len(r.listed)], samePublic)
}

func samePublic(a, b ed25519.PublicKey) bool { return a.Equal(b) }

// Verify takes no lock and changes nothing, so it works beside a server.
func Verify(dataDir string, opts Options) (Report, error) {
	// An empty key or anchor is a mistake, not a wish for none: hence the nils.
	var anchor Checkpoint
	if opts.Anchor != nil {
		var err error
		if anchor, err = parseCheckpoint(opts.Anchor); err != nil {
			return Report{}, fmt.Errorf("chain: the saved checkpoint: %w", err)
		}
	}
	dir, err := openDir(dataDir)
	if err != nil {
		return Report{}, err
	}
	defer dir.Close()
	r, err := read(dir, walker{anchorSeq: anchor.Seq, each: opts.Each})
	if err != nil {
		return Report{}, err
	}
	switch {
	case opts.Pinned != nil:
		// Each key change is signed by both keys, so any one of them vouches for all.
		if !holdsKey(r.keys(), opts.Pinned) {
			return Report{}, ErrWrongKey
		}
	case !r.listedAsRead():
		return Report{}, damaged("%s does not list the keys the records show", keysName)
	}
	if opts.Anchor != nil {
		switch {
		case anchor.Seq > r.seq:
			return Report{}, damaged("it ends at record %d and the saved checkpoint signs record %d: records were cut, or the directory was put back to an earlier state", r.seq, anchor.Seq)
		case anchor.Head != r.anchorHash:
			return Report{}, damaged("record %d is not the one the saved checkpoint signs", anchor.Seq)
		case !anchor.signedBy(r.keyAt(anchor.Seq)):
			return Report{}, fmt.Errorf("%w: the saved checkpoint is not signed by this chain's key", ErrWrongKey)
		}
	}
	// Those with no signature, no checkpoint and no recovery record yet.
	for i, record := range r.open {
		if !record.signed && !record.named {
			r.doubt(r.last.Seq+1+int64(i), record.afterClose)
		}
	}
	return Report{
		Records: r.seq, Checkpoints: r.count, Head: r.head, LastCheckpoint: r.last.encode(),
		Unsigned: r.seq - r.last.Seq, Torn: r.records.torn() || r.checkpoints.torn(), Keys: r.keys(),
		Unproven: r.unproven, Credentials: r.versions,
	}, nil
}
