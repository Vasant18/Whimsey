//go:build unix

package vault

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/Vasant18/krypt/kem"
	"github.com/Vasant18/krypt/stream"
	"github.com/Vasant18/krypt/suite"
)

// An export is the break-glass copy of the vault: every stored secret, sealed to
// a KRYPT recipient key and signed with the checkpoint key of the vault it came
// from. Its layout is in formats.md.

const (
	exportMagic       = "whimsey-export/1\n"
	exportSchema      = "whimsey.export/1"
	exportInfoLabel   = "whimsey export v1"
	exportSignLabel   = "whimsey export signature v1\x00"
	recipientPEMBlock = "KRYPT RECIPIENT PUBLIC KEY"

	maxExportHeader = 1 << 10
	maxWrapped      = 2 << 10
	// Every entry there can be, each as large as an entry can be.
	maxPayload = 68 << 20
	// MaxExport bounds an export file.
	MaxExport = 70 << 20
	// MaxKeyFile bounds a KRYPT key file, public or sealed.
	MaxKeyFile = 16 << 10
)

var (
	ErrExportChanged = errors.New("vault: the credentials are not those the export was approved for")
	ErrNothingToSeal = errors.New("vault: there is no credential to export")
)

// Recipient is who an export is sealed to.
type Recipient struct{ key *kem.PublicKey }

// Fingerprint is the key ID that `krypt keygen recipient` prints.
func (r *Recipient) Fingerprint() string { return r.key.ID().String() }

// ParseRecipient reads a KRYPT public key file. The fingerprint is the one
// written down at set-up, so that a changed file is not taken.
func ParseRecipient(text []byte, fingerprint string) (*Recipient, error) {
	bad := func(what string) (*Recipient, error) { return nil, errors.New("vault: the recipient file " + what) }
	trimmed := bytes.TrimSpace(text)
	if len(text) > MaxKeyFile || !bytes.HasPrefix(trimmed, []byte("-----BEGIN ")) {
		return bad("is not one KRYPT public key")
	}
	block, rest := pem.Decode(trimmed)
	if block == nil || len(rest) != 0 || len(block.Headers) != 0 || block.Type != recipientPEMBlock {
		return bad("is not one KRYPT public key")
	}
	key, err := kem.ParsePublicKey(block.Bytes)
	if err != nil {
		return bad("cannot be read")
	}
	if key.Scheme != suite.XWing {
		return bad("holds a key that is not MLKEM768-X25519")
	}
	r := &Recipient{key}
	if r.Fingerprint() != fingerprint {
		return bad("holds the key " + r.Fingerprint() + ", which is not the one named by fingerprint")
	}
	return r, nil
}

// Listed is one credential as an export names it, before it is sealed.
type Listed struct {
	Name, ID string
	Kind     Kind
	Version  int64
}

// Listed is every credential the unsealed vault holds, by name, at the version
// in use. Like Held it reads no file.
func (v *Vault) Listed() ([]Listed, error) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.listed()
}

func (v *Vault) listed() ([]Listed, error) {
	if v.key == nil {
		return nil, ErrSealed
	}
	out := []Listed{}
	for name, r := range v.index {
		if !ownName(name) {
			out = append(out, Listed{name, r.id, r.kind, r.version})
		}
	}
	slices.SortFunc(out, func(a, b Listed) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

// ID names the unsealed vault.
func (v *Vault) ID() (string, error) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	if v.head == nil {
		return "", ErrSealed
	}
	return v.head.VaultID, nil
}

type exportHeader struct {
	Schema         string `json:"schema"`
	VaultID        string `json:"vault_id"`
	CreatedMs      int64  `json:"created_ms"`
	RecipientKeyID string `json:"recipient_key_id"`
	Entries        int    `json:"entries"`
	ChainHead      string `json:"chain_head"`
}

// exportedMeta is what the payload says of a credential beside its secret.
type exportedMeta struct {
	Name         string   `json:"name"`
	Kind         Kind     `json:"kind"`
	Version      int64    `json:"version"`
	Origins      []string `json:"origins"`
	AllowPrivate []string `json:"allow_private"`
}

// Export seals the credentials in approved to the recipient, and only if the
// vault holds exactly those. What it returns still needs the signature.
func (v *Vault) Export(to *Recipient, approved []Listed, createdMs int64, chainHead string) ([]byte, error) {
	if to == nil {
		return nil, errors.New("vault: there is no recipient to export to")
	}
	payload, header, err := v.payload(approved)
	if err != nil {
		return nil, err
	}
	defer clear(payload)
	header.CreatedMs, header.RecipientKeyID, header.ChainHead = createdMs, to.Fingerprint(), chainHead
	return sealExport(to, header, payload)
}

// payload reads the secrets. No change to the entries runs meanwhile, a new
// refresh token included.
func (v *Vault) payload(approved []Listed) (_ []byte, header exportHeader, err error) {
	v.write.Lock()
	defer v.write.Unlock()
	v.mu.RLock()
	defer v.mu.RUnlock()
	listed, err := v.listed()
	if err != nil {
		return nil, header, err
	}
	if len(listed) == 0 {
		return nil, header, ErrNothingToSeal
	}
	if !slices.Equal(listed, approved) {
		return nil, header, ErrExportChanged
	}
	dir, err := openGeneration(v.dir, v.head.Generation)
	if err != nil {
		return nil, header, err
	}
	defer dir.Close()
	var metas, secrets [][]byte
	defer func() {
		for _, s := range secrets {
			clear(s)
		}
	}()
	size := 64
	for _, l := range listed {
		e, err := readEntry(dir, ref{l.ID, l.Version, l.Kind}, l.Name)
		if err != nil {
			return nil, header, err
		}
		d, err := openEntry(e, v.key.bytes(), v.head.VaultID)
		if err != nil {
			return nil, header, err
		}
		d.wipe()
		// The document as it was sealed, so no secret is written out again.
		secret, err := e.open(v.key.bytes(), v.head.VaultID)
		if err != nil {
			return nil, header, ErrDamaged
		}
		secrets = append(secrets, secret)
		meta := encode(exportedMeta{e.Name, e.Kind, e.Version, orEmpty(e.Origins), orEmpty(e.AllowPrivate)})
		metas = append(metas, meta)
		size += len(meta) + len(secret) + 16
	}
	if size > maxPayload {
		return nil, header, errors.New("vault: the credentials are too large for one export")
	}
	// Sized first, so that growing leaves no copy behind.
	out := append(make([]byte, 0, size), `{"entries":[`...)
	for i, meta := range metas {
		if i > 0 {
			out = append(out, ',')
		}
		out = append(append(out, meta[:len(meta)-1]...), `,"secret":`...)
		out = append(append(out, secrets[i]...), '}')
	}
	header = exportHeader{Schema: exportSchema, VaultID: v.head.VaultID, Entries: len(listed)}
	return append(out, `]}`...), header, nil
}

func orEmpty(list []string) []string {
	if list == nil {
		return []string{}
	}
	return list
}

func exportWrapInfo(headerSum []byte) []byte {
	return append([]byte(exportInfoLabel), headerSum...)
}

// sealExport writes the frame: the header, the data key wrapped to the
// recipient and the payload sealed under it, both bound to the header.
func sealExport(to *Recipient, header exportHeader, payload []byte) ([]byte, error) {
	head := encode(header)
	sum := sha256.Sum256(head)
	key := make([]byte, keySize)
	defer clear(key)
	rand.Read(key) // never fails: crypto/rand panics instead
	wrapped, err := kem.Wrap(to.key, exportWrapInfo(sum[:]), key)
	if err != nil {
		return nil, fmt.Errorf("vault: the data key cannot be wrapped: %w", err)
	}
	var out bytes.Buffer
	out.Grow(len(exportMagic) + 6 + len(head) + len(wrapped) + int(stream.EncryptedSize(int64(len(payload)))) + 64)
	out.WriteString(exportMagic)
	out.Write(binary.BigEndian.AppendUint32(nil, uint32(len(head))))
	out.Write(head)
	out.Write(binary.BigEndian.AppendUint16(nil, uint16(len(wrapped))))
	out.Write(wrapped)
	if err := stream.Seal(&out, bytes.NewReader(payload), key, sum[:]); err != nil {
		return nil, fmt.Errorf("vault: the payload cannot be sealed: %w", err)
	}
	return out.Bytes(), nil
}

// ExportSignedMessage is what the checkpoint key signs of an export: every byte
// before the signature.
func ExportSignedMessage(unsigned []byte) []byte {
	sum := sha256.Sum256(unsigned)
	return append([]byte(exportSignLabel), sum[:]...)
}
