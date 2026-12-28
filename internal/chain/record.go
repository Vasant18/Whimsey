//go:build unix

// Package chain is Whimsey's record of what was done: a hash chain of records,
// checkpoints signed with a key held in the vault, and their verification.
package chain

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/Vasant18/whimsey/internal/strictjson"
)

// Kind says what a record is about.
type Kind string

const (
	KindCallIntent       Kind = "call.intent"
	KindCallResult       Kind = "call.result"
	KindCallRefused      Kind = "call.refused"
	KindCallHeld         Kind = "call.held"
	KindCallCancelled    Kind = "call.cancelled"
	KindCallResolved     Kind = "call.resolved"
	KindRefusedSummary   Kind = "refused.summary"
	KindCredAdd          Kind = "cred.add"
	KindCredRotate       Kind = "cred.rotate"
	KindCredConfirm      Kind = "cred.confirm"
	KindCredRevoke       Kind = "cred.revoke"
	KindCredRefreshStart Kind = "cred.refresh.start"
	KindCredRefreshDone  Kind = "cred.refresh.done"
	KindVaultInit        Kind = "vault.init"
	KindVaultUnseal      Kind = "vault.unseal"
	KindVaultSeal        Kind = "vault.seal"
	KindVaultRekey       Kind = "vault.rekey"
	KindVaultExport      Kind = "vault.export"
	KindConnectorEnable  Kind = "connector.enable"
	KindConnectorDisable Kind = "connector.disable"
	KindTaintClear       Kind = "taint.clear"
	KindLeakResponse     Kind = "leak.response"
	KindLeakEffect       Kind = "leak.effect"
	// The chain alone writes the log kinds: a change of checkpoint key, a clean
	// shutdown, and unsigned records found on disk at a start.
	KindLogKey      Kind = "log.key"
	KindLogClose    Kind = "log.close"
	KindLogRecovery Kind = "log.recovery"
)

var kinds = map[Kind]bool{
	KindCallIntent: true, KindCallResult: true, KindCallRefused: true, KindCallHeld: true, KindCallCancelled: true,
	KindCallResolved: true, KindRefusedSummary: true, KindCredAdd: true, KindCredRotate: true, KindCredConfirm: true,
	KindCredRevoke: true, KindCredRefreshStart: true, KindCredRefreshDone: true, KindVaultInit: true,
	KindVaultUnseal: true, KindVaultSeal: true, KindVaultRekey: true, KindVaultExport: true,
	KindConnectorEnable: true, KindConnectorDisable: true, KindTaintClear: true, KindLeakResponse: true,
	KindLeakEffect: true, KindLogKey: true, KindLogClose: true, KindLogRecovery: true,
}

func (k Kind) ofTheChain() bool { return strings.HasPrefix(string(k), "log.") }

// mustBeSigned are the kinds that are only written while the vault is unsealed:
// the chain's own, and the history of the credentials.
func (k Kind) mustBeSigned() bool { return k.ofTheChain() || strings.HasPrefix(string(k), "cred.") }

const (
	maxBody = 128 << 10
	// A body byte takes at most six in the line that carries it.
	maxLine = 6*maxBody + 1024
)

const zeroHash = "0000000000000000000000000000000000000000000000000000000000000000"

var hexHash = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Record is one line of the chain. Body is JSON text, kept as the exact bytes
// hashed. It holds strings from agents and providers: print it through safeout.
type Record struct {
	Seq    int64  `json:"seq"`
	Prev   string `json:"prev"`
	TimeMs int64  `json:"time_ms"`
	Kind   Kind   `json:"kind"`
	Body   string `json:"body"`
	Hash   string `json:"hash"`
	// Sig is by the checkpoint key over the hash, and empty for a record written
	// while the vault was sealed.
	Sig string `json:"sig"`
}

func hashHex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func (r Record) sum() string {
	b := []byte("whimsey record v1\x00")
	b = strconv.AppendInt(b, r.Seq, 10)
	b = append(append(append(b, '\n'), r.Prev...), '\n')
	b = strconv.AppendInt(b, r.TimeMs, 10)
	b = append(append(append(b, '\n'), r.Kind...), '\n')
	return hashHex(append(b, r.Body...))
}

func recordMessage(hash string) []byte { return []byte("whimsey record signature v1\x00" + hash) }

func (r Record) signedBy(key ed25519.PublicKey) bool {
	signature, err := decodeExact(r.Sig, ed25519.SignatureSize)
	return err == nil && ed25519.Verify(key, recordMessage(r.Hash), signature)
}

// encode is the only way a value is written, so a line that differs from it is
// refused.
func encode(v any) []byte {
	data, err := json.Marshal(v)
	if err != nil {
		panic(err) // strings and integers always encode
	}
	return data
}

func (r Record) encode() []byte { return encode(r) }

// decode reads a line that must be exactly what encode writes.
func decode[T any](line []byte) (T, error) {
	var v T
	if err := strictjson.Unmarshal(line, maxLine, &v); err != nil {
		return v, err
	}
	if !bytes.Equal(encode(v), line) {
		return v, errors.New("not written the way Whimsey writes it")
	}
	return v, nil
}

// bodyTree reads a body, which is one canonical JSON object.
func bodyTree(body string) (map[string]any, error) {
	if len(body) > maxBody {
		return nil, fmt.Errorf("the body is %d bytes, over the limit of %d", len(body), maxBody)
	}
	v, err := strictjson.Decode([]byte(body), maxBody)
	if err != nil {
		return nil, err
	}
	tree, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("the body is not an object")
	}
	canonical, err := strictjson.Canonical(tree)
	if err != nil {
		return nil, err
	}
	if string(canonical) != body {
		return nil, errors.New("the body is not in canonical form")
	}
	return tree, nil
}

// parseRecord checks all that one line can show by itself.
func parseRecord(line []byte) (Record, error) {
	r, err := decode[Record](line)
	switch {
	case err != nil:
		return Record{}, err
	case r.Seq < 1:
		return Record{}, errors.New("the number is below 1")
	case !hexHash.MatchString(r.Prev):
		return Record{}, errors.New("prev is not a hash")
	case !kinds[r.Kind]:
		return Record{}, errors.New("a kind that is not known")
	case r.Hash != r.sum():
		return Record{}, errors.New("the hash does not match the record")
	case r.Sig == "" && r.Kind.mustBeSigned():
		return Record{}, errors.New("a kind of record that is always signed has no signature")
	}
	if r.Sig != "" {
		if _, err := decodeExact(r.Sig, ed25519.SignatureSize); err != nil {
			return Record{}, err
		}
	}
	if _, err := bodyTree(r.Body); err != nil {
		return Record{}, err
	}
	return r, nil
}
