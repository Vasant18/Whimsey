//go:build unix

package chain

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"slices"
	"strconv"
	"strings"
)

const (
	checkpointSchema = "whimsey.checkpoint/1"
	keysSchema       = "whimsey.keys/1"
	maxKeys          = 1 << 20
)

var strictURL = base64.RawURLEncoding.Strict()

func encodeKey(b []byte) string { return strictURL.EncodeToString(b) }

// decodeExact reads base64 of a known length. The decoder skips line breaks, so
// the text is compared with what would be written.
func decodeExact(text string, size int) ([]byte, error) {
	b, err := strictURL.DecodeString(text)
	if err != nil || len(b) != size || encodeKey(b) != text {
		return nil, errors.New("not unpadded base64url of the expected length")
	}
	return b, nil
}

// FormatPublicKey is the public checkpoint key as it is printed and pinned.
func FormatPublicKey(key ed25519.PublicKey) string { return encodeKey(key) }

// ParsePublicKey reads a pinned key, with or without one newline at its end.
func ParsePublicKey(text string) (ed25519.PublicKey, error) {
	b, err := decodeExact(strings.TrimSuffix(text, "\n"), ed25519.PublicKeySize)
	if err != nil {
		return nil, errors.New("chain: that is not a public checkpoint key")
	}
	return b, nil
}

func keyID(key ed25519.PublicKey) string {
	sum := sha256.Sum256(key)
	return hex.EncodeToString(sum[:8])
}

// Checkpoint signs the head of the chain at one record.
type Checkpoint struct {
	Schema    string `json:"schema"`
	Seq       int64  `json:"seq"`
	Head      string `json:"head"`
	TimeMs    int64  `json:"time_ms"`
	Kid       string `json:"kid"`
	Signature string `json:"signature"`
}

func checkpointMessage(seq int64, head string, timeMs int64) []byte {
	b := []byte("whimsey checkpoint v1\x00")
	b = strconv.AppendInt(b, seq, 10)
	b = append(append(append(b, '\n'), head...), '\n')
	return strconv.AppendInt(b, timeMs, 10)
}

func newCheckpoint(seq int64, head string, timeMs int64, key ed25519.PublicKey, signature []byte) Checkpoint {
	return Checkpoint{checkpointSchema, seq, head, timeMs, keyID(key), encodeKey(signature)}
}

func (c Checkpoint) encode() []byte { return encode(c) }

func (c Checkpoint) signedBy(key ed25519.PublicKey) bool {
	signature, err := decodeExact(c.Signature, ed25519.SignatureSize)
	return err == nil && len(key) == ed25519.PublicKeySize && c.Kid == keyID(key) &&
		ed25519.Verify(key, checkpointMessage(c.Seq, c.Head, c.TimeMs), signature)
}

// parseCheckpoint reads one line. It does not check the signature.
func parseCheckpoint(line []byte) (Checkpoint, error) {
	c, err := decode[Checkpoint](line)
	if err != nil {
		return Checkpoint{}, err
	}
	_, sigErr := decodeExact(c.Signature, ed25519.SignatureSize)
	switch {
	case c.Schema != checkpointSchema:
		return Checkpoint{}, errors.New("not a checkpoint of a version this release reads")
	case c.Seq < 1:
		return Checkpoint{}, errors.New("the number is below 1")
	case !hexHash.MatchString(c.Head):
		return Checkpoint{}, errors.New("head is not a hash")
	case len(c.Kid) != 16 || strings.Trim(c.Kid, "0123456789abcdef") != "":
		return Checkpoint{}, errors.New("kid is not a key ID")
	case sigErr != nil:
		return Checkpoint{}, sigErr
	}
	return c, nil
}

// keyChange is the body of a log.key record. Its fields are in the order of the
// canonical form.
type keyChange struct {
	NewKey       string `json:"new_key"`
	NewKid       string `json:"new_kid"`
	NewSignature string `json:"new_signature"`
	OldKey       string `json:"old_key"`
	OldKid       string `json:"old_kid"`
	OldSignature string `json:"old_signature"`
}

// keyChangeMessage is what both keys sign. prev ties the change to every record
// before it.
func keyChangeMessage(seq int64, prev string, timeMs int64, old, next ed25519.PublicKey) []byte {
	b := []byte("whimsey key change v1\x00")
	b = strconv.AppendInt(b, seq, 10)
	b = append(append(append(b, '\n'), prev...), '\n')
	b = strconv.AppendInt(b, timeMs, 10)
	b = append(append(b, '\n'), encodeKey(old)...)
	return append(append(b, '\n'), encodeKey(next)...)
}

// check returns the two keys of a change that both of them signed.
func (c keyChange) check(seq int64, prev string, timeMs int64) (old, next ed25519.PublicKey, err error) {
	bad := errors.New("a key change that is not signed by both keys")
	old, errOld := decodeExact(c.OldKey, ed25519.PublicKeySize)
	next, errNext := decodeExact(c.NewKey, ed25519.PublicKeySize)
	oldSignature, errOldSig := decodeExact(c.OldSignature, ed25519.SignatureSize)
	newSignature, errNewSig := decodeExact(c.NewSignature, ed25519.SignatureSize)
	if errOld != nil || errNext != nil || errOldSig != nil || errNewSig != nil ||
		c.OldKid != keyID(old) || c.NewKid != keyID(next) {
		return nil, nil, bad
	}
	message := keyChangeMessage(seq, prev, timeMs, old, next)
	if !ed25519.Verify(old, message, oldSignature) || !ed25519.Verify(next, message, newSignature) {
		return nil, nil, bad
	}
	return old, next, nil
}

// keysFile is keys.json: the public checkpoint keys, the first one first. It is
// not signed, so verification trusts it only as far as a pinned key or a key
// change vouches for it.
type keysFile struct {
	Schema string     `json:"schema"`
	Keys   []keyEntry `json:"keys"`
}

type keyEntry struct {
	Kid    string `json:"kid"`
	Public string `json:"public"`
}

func encodeKeys(keys []ed25519.PublicKey) []byte {
	f := keysFile{Schema: keysSchema}
	for _, k := range keys {
		f.Keys = append(f.Keys, keyEntry{keyID(k), encodeKey(k)})
	}
	return encode(f)
}

func parseKeys(data []byte) ([]ed25519.PublicKey, error) {
	f, err := decode[keysFile](data)
	if err != nil {
		return nil, err
	}
	if f.Schema != keysSchema || len(f.Keys) == 0 {
		return nil, errors.New("not a list of checkpoint keys")
	}
	var keys []ed25519.PublicKey
	for _, e := range f.Keys {
		k, err := decodeExact(e.Public, ed25519.PublicKeySize)
		if err != nil || e.Kid != keyID(k) || holdsKey(keys, k) {
			return nil, errors.New("a key that is wrong or listed twice")
		}
		keys = append(keys, k)
	}
	return keys, nil
}

func holdsKey(keys []ed25519.PublicKey, key ed25519.PublicKey) bool {
	return slices.ContainsFunc(keys, func(k ed25519.PublicKey) bool { return k.Equal(key) })
}
