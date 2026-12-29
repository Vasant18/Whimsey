//go:build unix

package vault

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/Vasant18/krypt/kem"
	"github.com/Vasant18/krypt/keyfile"
	"github.com/Vasant18/krypt/stream"
	"github.com/Vasant18/krypt/suite"

	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/strictjson"
)

var (
	ErrNotSigned = errors.New("vault: the file is not an export signed by that vault, or it was changed or cut")
	ErrNotEmpty  = errors.New("vault: an import needs a new vault that holds no credential")
	errBadExport = errors.New("vault: the export cannot be read")
)

type frame struct{ header, wrapped, stream []byte }

// readFrame splits an unsigned export into its parts.
func readFrame(data []byte) (frame, error) {
	rest, ok := bytes.CutPrefix(data, []byte(exportMagic))
	if !ok || len(rest) < 4 {
		return frame{}, errBadExport
	}
	n := binary.BigEndian.Uint32(rest)
	rest = rest[4:]
	if n > maxExportHeader || int(n) > len(rest) {
		return frame{}, errBadExport
	}
	f := frame{header: rest[:n]}
	rest = rest[n:]
	if len(rest) < 2 {
		return frame{}, errBadExport
	}
	w := int(binary.BigEndian.Uint16(rest))
	rest = rest[2:]
	if w > maxWrapped || w > len(rest) {
		return frame{}, errBadExport
	}
	f.wrapped, f.stream = rest[:w], rest[w:]
	return f, nil
}

// ExportInfo is the plain header of an export.
type ExportInfo struct {
	VaultID        string
	CreatedMs      int64
	RecipientKeyID string
	Entries        int
	ChainHead      string
}

// verified checks the signature before anything in the file is believed.
func verified(data []byte, from ed25519.PublicKey) (frame, ExportInfo, error) {
	at := len(data) - ed25519.SignatureSize
	if len(from) != ed25519.PublicKeySize || len(data) > MaxExport || at < 0 ||
		!ed25519.Verify(from, ExportSignedMessage(data[:at]), data[at:]) {
		return frame{}, ExportInfo{}, ErrNotSigned
	}
	f, err := readFrame(data[:at])
	if err != nil {
		return frame{}, ExportInfo{}, err
	}
	var h exportHeader
	if err := decodeExact(f.header, maxExportHeader, &h); err != nil || h.Schema != exportSchema ||
		!model.ValidHexID(h.VaultID) || !model.ValidHexID(h.RecipientKeyID) || !checkText.MatchString(h.ChainHead) ||
		h.Entries < 1 || h.Entries > maxEntries {
		return frame{}, ExportInfo{}, errBadExport
	}
	return f, ExportInfo{h.VaultID, h.CreatedMs, h.RecipientKeyID, h.Entries, h.ChainHead}, nil
}

// CheckExport verifies that the vault with the checkpoint key from made the
// file, and reads its header. It opens nothing.
func CheckExport(data []byte, from ed25519.PublicKey) (ExportInfo, error) {
	_, info, err := verified(data, from)
	return info, err
}

type exportedEntry struct {
	exportedMeta
	secret []byte
}

// Exported is an opened export. It holds secrets until Wipe.
type Exported struct {
	Info    ExportInfo
	entries []exportedEntry
}

func (*Exported) Format(f fmt.State, _ rune) { io.WriteString(f, "[export]") }

// ExportedCredential describes one credential of an export, without its secret.
type ExportedCredential struct {
	Name         string
	Kind         Kind
	Version      int64
	Origins      []string
	AllowPrivate []string
}

// List describes what an import would add.
func (e *Exported) List() []ExportedCredential {
	var out []ExportedCredential
	for _, x := range e.entries {
		out = append(out, ExportedCredential{x.Name, x.Kind, x.Version, x.Origins, x.AllowPrivate})
	}
	return out
}

// Wipe overwrites the secrets.
func (e *Exported) Wipe() {
	for _, x := range e.entries {
		clear(x.secret)
	}
	e.entries = nil
}

// OpenExport opens a file signed by the vault with the checkpoint key from, with
// a sealed KRYPT recipient key.
func OpenExport(data []byte, from ed25519.PublicKey, keyFile []byte, passphrase Hidden) (*Exported, error) {
	f, info, err := verified(data, from)
	if err != nil {
		return nil, err
	}
	// The command that imports has opened no vault yet.
	if err := noCoreDumps(); err != nil {
		return nil, err
	}
	if len(keyFile) > MaxKeyFile {
		return nil, errors.New("vault: the recovery key file is too large")
	}
	key, err := keyfile.OpenRecipient(keyFile, passphrase.bytes())
	if err != nil {
		return nil, fmt.Errorf("vault: the recovery key: %w", err)
	}
	if key.Scheme != suite.XWing {
		return nil, errors.New("vault: the recovery key is not MLKEM768-X25519")
	}
	return openSealed(key, f, info)
}

// openSealed opens the frame of a verified export.
func openSealed(key *kem.PrivateKey, f frame, info ExportInfo) (*Exported, error) {
	if id := key.Public().ID().String(); id != info.RecipientKeyID {
		return nil, fmt.Errorf("vault: the export is sealed to the key %s, and this is %s", info.RecipientKeyID, id)
	}
	payload, err := openPayload(key, f)
	if err != nil {
		return nil, err
	}
	defer clear(payload)
	entries, err := parsePayload(payload)
	if err != nil {
		return nil, err
	}
	out := &Exported{info, entries}
	if len(entries) != info.Entries {
		out.Wipe()
		return nil, errBadExport
	}
	return out, nil
}

func openPayload(key *kem.PrivateKey, f frame) ([]byte, error) {
	sum := sha256.Sum256(f.header)
	dek, err := kem.Unwrap(key, exportWrapInfo(sum[:]), f.wrapped)
	if err != nil {
		return nil, errors.New("vault: the export does not open with this key")
	}
	defer clear(dek)
	r, err := stream.NewReader(bytes.NewReader(f.stream), dek, sum[:])
	if err != nil {
		return nil, errBadExport
	}
	// Plaintext is shorter than the stream, so one buffer holds it.
	out := make([]byte, len(f.stream)+1)
	n := 0
	for n < len(out) {
		read, err := r.Read(out[n:])
		n += read
		if errors.Is(err, io.EOF) {
			return out[:n], nil
		}
		if err != nil {
			break
		}
	}
	clear(out)
	return nil, errors.New("vault: the export's payload does not open: it was changed or cut")
}

// parsePayload reads the entries, strictly and without making a string of a
// secret. Each is held to what a credential added by hand is held to.
func parsePayload(data []byte) (_ []exportedEntry, err error) {
	var entries []exportedEntry
	defer func() {
		if err != nil {
			(&Exported{entries: entries}).Wipe()
		}
	}()
	dec := jsontext.NewDecoder(bytes.NewBuffer(data))
	next := func(kind jsontext.Kind) error {
		t, err := dec.ReadToken()
		if err != nil || t.Kind() != kind {
			return errBadExport
		}
		return nil
	}
	if next('{') != nil {
		return nil, errBadExport
	}
	if t, err := dec.ReadToken(); err != nil || t.Kind() != '"' || t.String() != "entries" {
		return nil, errBadExport
	}
	if next('[') != nil {
		return nil, errBadExport
	}
	seen := map[string]bool{}
	for dec.PeekKind() != ']' {
		if len(entries) >= maxEntries-2 {
			return nil, errors.New("vault: the export holds more credentials than a vault does")
		}
		x, err := parseExported(dec)
		entries = append(entries, x)
		if err != nil {
			return nil, err
		}
		if seen[x.Name] {
			return nil, errors.New("vault: the export names a credential twice")
		}
		seen[x.Name] = true
	}
	if next(']') != nil || next('}') != nil {
		return nil, errBadExport
	}
	if _, err := dec.ReadToken(); err != io.EOF {
		return nil, errBadExport
	}
	return entries, nil
}

var exportedKeys = []string{"name", "kind", "version", "origins", "allow_private", "secret"}

// parseExported returns what it read even when it fails, for it to be wiped.
func parseExported(dec *jsontext.Decoder) (x exportedEntry, err error) {
	if t, err := dec.ReadToken(); err != nil || t.Kind() != '{' {
		return x, errBadExport
	}
	seen := 0
	for dec.PeekKind() != '}' {
		name, err := dec.ReadToken()
		if err != nil || name.Kind() != '"' {
			return x, errBadExport
		}
		key := strings.Clone(name.String())
		value, err := dec.ReadValue()
		if err != nil || !slices.Contains(exportedKeys, key) {
			return x, errBadExport
		}
		seen++ // the decoder refuses a repeated key
		switch {
		case key == "secret":
			x.secret = bytes.Clone(value)
		case key == "version" && value.Kind() == '0':
			x.Version, err = strconv.ParseInt(string(value), 10, 64)
		case key == "name" && value.Kind() == '"':
			err = strictjson.Unmarshal(value, maxEntry, &x.Name)
		case key == "kind" && value.Kind() == '"':
			err = strictjson.Unmarshal(value, maxEntry, &x.Kind)
		case key == "origins" && value.Kind() == '[':
			err = strictjson.Unmarshal(value, maxEntry, &x.Origins)
		case key == "allow_private" && value.Kind() == '[':
			err = strictjson.Unmarshal(value, maxEntry, &x.AllowPrivate)
		default:
			return x, errBadExport
		}
		if err != nil {
			return x, errBadExport
		}
	}
	if _, err := dec.ReadToken(); err != nil || seen != len(exportedKeys) {
		return x, errBadExport
	}
	switch {
	case userName(x.Name) != nil, !knownKind(x.Kind), x.Kind.ownKey(), x.Version < 1, x.Version > maxVersion,
		checkDestinations(x.Kind, x.Origins, x.AllowPrivate) != nil:
		return x, errBadExport
	}
	d, err := parseDocument(x.Kind, x.secret)
	if err != nil {
		return x, errBadExport
	}
	d.wipe()
	return x, nil
}

// Import adds every credential of an export to a vault that holds none. They are
// written beside what is there and the header changes last, so that an import
// that stops leaves the vault as it was or with all of them.
func (v *Vault) Import(in *Exported) (_ []Info, err error) {
	if in == nil || len(in.entries) == 0 {
		return nil, errors.New("vault: there is nothing to import")
	}
	v.write.Lock()
	defer v.write.Unlock()
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.key == nil {
		return nil, ErrSealed
	}
	groups, err := v.unchanged()
	if err != nil {
		return nil, err
	}
	for name := range groups {
		if !ownName(name) {
			return nil, ErrNotEmpty
		}
	}
	if err := v.tidy(v.head.Generation); err != nil {
		return nil, err
	}
	head := *v.head
	if head.Generation >= maxVersion {
		return nil, fmt.Errorf("vault: generation %d is the last there can be", head.Generation)
	}
	head.Generation++
	name := generationName(head.Generation)
	dir, err := subDir(v.dir, name)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	attempted := false
	defer func() {
		// Until the header is tried, the new entries are of no use to anyone.
		if err != nil && !attempted {
			err = errors.Join(err, removeGeneration(v.dir, name))
		}
	}()
	for _, versions := range groups {
		for _, e := range versions {
			if err := writeFile(dir, entryName(e.ID, e.Version), e.encode()); err != nil {
				return nil, err
			}
		}
	}
	var added []Info
	now := v.clock.Now().UnixMilli()
	for _, x := range in.entries {
		e, err := newEntry(entry{ID: model.NewHexID(), Name: x.Name, Kind: x.Kind, Version: x.Version, State: stateCurrent,
			CreatedMs: now, Origins: slices.Clone(x.Origins), AllowPrivate: slices.Clone(x.AllowPrivate)},
			v.key.bytes(), head.VaultID, x.secret)
		if err != nil {
			return nil, err
		}
		if err := writeFile(dir, entryName(e.ID, e.Version), e.encode()); err != nil {
			return nil, err
		}
		added = append(added, e.info())
	}
	attempted = true
	if err := writeFile(v.dir, headerName, head.encode()); err != nil {
		v.sealLocked()
		return nil, fmt.Errorf("vault: the import may or may not have taken effect; unseal and list the credentials: %w", err)
	}
	v.head = &head
	index, marks, err := v.load(v.head, v.key.bytes())
	if err != nil {
		v.sealLocked()
		return nil, err
	}
	v.index = index
	v.known.Keep(marks...)
	// What is left of the old generation goes at the next unseal.
	_ = v.tidy(head.Generation)
	return added, nil
}
