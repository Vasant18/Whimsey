package vault

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"regexp"
	"strconv"

	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/strictjson"
)

const (
	headerSchema = "whimsey.vault/1"
	entrySchema  = "whimsey.entry/1"
	headerName   = "vault.json"

	maxHeader   = 4 << 10
	maxEntry    = 256 << 10
	maxDocument = 64 << 10
	maxVersion  = 1<<31 - 1
	maxListed   = 8

	minIterations = 210_000
	maxIterations = 10_000_000

	nonceSize = 12
	saltSize  = 16
	tagSize   = 16

	stateCurrent     = "current"
	stateUnconfirmed = "unconfirmed"
	statePrevious    = "previous"
)

var (
	checkText = regexp.MustCompile(`^[0-9a-f]{64}$`)
	setText   = regexp.MustCompile(`^[0-9a-f]{16}$`)
	printText = regexp.MustCompile(`^[0-9a-f]{4}$`)

	originText = regexp.MustCompile(`^https?://(\[[0-9a-f:.]+\]|[a-z0-9]([a-z0-9._-]*[a-z0-9])?)(:[1-9][0-9]{0,4})?$`)

	entryFileName = regexp.MustCompile(`^([0-9a-f]{32})\.([1-9][0-9]{0,9})\.json$`)
	generationDir = regexp.MustCompile(`^entries\.([1-9][0-9]{0,9})$`)
)

type keyParams struct {
	Source     Source `json:"source"`
	Salt       string `json:"salt,omitempty"`
	Iterations int    `json:"iterations,omitempty"`
	Set        string `json:"set,omitempty"`
	Threshold  int    `json:"threshold,omitempty"`
	Shares     int    `json:"shares,omitempty"`
}

type header struct {
	Schema     string    `json:"schema"`
	VaultID    string    `json:"vault_id"`
	CreatedMs  int64     `json:"created_ms"`
	Generation int64     `json:"generation"`
	Check      string    `json:"check"`
	Key        keyParams `json:"key"`
}

type sealed struct {
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
}

type entry struct {
	Schema       string   `json:"schema"`
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	Kind         Kind     `json:"kind"`
	Version      int64    `json:"version"`
	State        string   `json:"state"`
	CreatedMs    int64    `json:"created_ms"`
	Origins      []string `json:"origins"`
	AllowPrivate []string `json:"allow_private"`
	Fingerprint  string   `json:"fingerprint"`
	Key          sealed   `json:"key"`
	Secret       sealed   `json:"secret"`
}

func encode(v any) []byte {
	data, err := json.Marshal(v)
	if err != nil {
		panic(err) // strings, integers and lists of strings always encode
	}
	return data
}

func (h *header) encode() []byte { return encode(h) }
func (e *entry) encode() []byte  { return encode(e) }

// decodeExact reads a stored file into v and refuses it unless v says exactly
// what the file says, so that a missing key is not read as an empty one.
func decodeExact(data []byte, maxBytes int, v any) error {
	if err := strictjson.Unmarshal(data, maxBytes, v); err != nil {
		return err
	}
	read, err := strictjson.Decode(data, maxBytes)
	if err != nil {
		return err
	}
	written, err := json.Marshal(v)
	if err != nil {
		return err
	}
	// Writing back may spell a string longer than it was read.
	kept, err := strictjson.Decode(written, 6*maxBytes)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(read, kept) {
		return errors.New("a key is missing or has an empty value that is not written")
	}
	return nil
}

func decodedLen(s string) int {
	b, err := strictURL.DecodeString(s)
	// The decoder skips line breaks; a second spelling is not accepted.
	if err != nil || strictURL.EncodeToString(b) != s {
		return -1
	}
	return len(b)
}

func parseHeader(data []byte) (*header, error) {
	h := &header{}
	if err := decodeExact(data, maxHeader, h); err != nil {
		return nil, err
	}
	k := h.Key
	bad := func(what string) (*header, error) { return nil, errors.New("bad " + what) }
	switch {
	case h.Schema != headerSchema:
		return bad("schema")
	case !model.ValidHexID(h.VaultID):
		return bad("vault_id")
	case h.Generation < 1 || h.Generation > maxVersion:
		return bad("generation")
	case !checkText.MatchString(h.Check):
		return bad("check")
	}
	switch k.Source {
	case SourcePassphrase:
		if decodedLen(k.Salt) != saltSize || k.Iterations < minIterations || k.Iterations > maxIterations ||
			k != (keyParams{Source: k.Source, Salt: k.Salt, Iterations: k.Iterations}) {
			return bad("passphrase parameters")
		}
	case SourceShamir:
		if !setText.MatchString(k.Set) || k.Threshold < 2 || k.Shares < k.Threshold || k.Shares > 255 ||
			k != (keyParams{Source: k.Source, Set: k.Set, Threshold: k.Threshold, Shares: k.Shares}) {
			return bad("share parameters")
		}
	case SourceKeyFile:
		if k != (keyParams{Source: k.Source}) {
			return bad("key file parameters")
		}
	default:
		return bad("key source")
	}
	return h, nil
}

func knownKind(k Kind) bool {
	switch k {
	case KindAPIKey, KindAppKey, KindOAuthRefresh, KindOAuthClient, KindAWSAccessKey, KindSigningKey, KindHeldKey:
		return true
	}
	return false
}

// checkDestinations holds the origins and private ranges to one spelling, so
// that what is sealed is what egress compares.
func checkDestinations(kind Kind, origins, allowPrivate []string) error {
	for _, list := range [][]string{origins, allowPrivate} {
		if len(list) > maxListed {
			return fmt.Errorf("%d origins or private ranges, over the limit of %d", len(list), maxListed)
		}
		seen := map[string]bool{}
		for _, s := range list {
			if seen[s] {
				return errors.New("an origin or private range is listed twice")
			}
			seen[s] = true
		}
	}
	if kind.ownKey() {
		if len(origins)+len(allowPrivate) != 0 {
			return errors.New("a signing key is sent nowhere")
		}
		return nil
	}
	if len(origins) == 0 {
		return errors.New("a credential needs at least one origin")
	}
	for _, o := range origins {
		if !validOrigin(o) {
			return errors.New("an origin must be http or https, a lower-case host and an optional port")
		}
	}
	for _, c := range allowPrivate {
		p, err := netip.ParsePrefix(c)
		if err != nil || p != p.Masked() || p.String() != c || p.Bits() == 0 || p.Addr().Is4In6() {
			return errors.New("a private range must be a CIDR in its shortest form, and not every address")
		}
	}
	return nil
}

func validOrigin(o string) bool {
	m := originText.FindStringSubmatch(o)
	if m == nil || len(o) > 270 {
		return false
	}
	if host := m[1]; host[0] == '[' {
		if a, err := netip.ParseAddr(host[1 : len(host)-1]); err != nil || !a.Is6() {
			return false
		}
	}
	if m[3] != "" {
		if port, _ := strconv.Atoi(m[3][1:]); port > 65535 {
			return false
		}
	}
	return true
}

func parseEntry(data []byte) (*entry, error) {
	e := &entry{}
	if err := decodeExact(data, maxEntry, e); err != nil {
		return nil, err
	}
	bad := func(what string) (*entry, error) { return nil, errors.New("bad " + what) }
	switch {
	case e.Schema != entrySchema:
		return bad("schema")
	case !model.ValidHexID(e.ID):
		return bad("id")
	case !model.ValidCredentialName(e.Name):
		return bad("name")
	case !knownKind(e.Kind):
		return bad("kind")
	case e.Version < 1 || e.Version > maxVersion:
		return bad("version")
	case e.State != stateCurrent && e.State != stateUnconfirmed && e.State != statePrevious:
		return bad("state")
	case !printText.MatchString(e.Fingerprint):
		return bad("fingerprint")
	case decodedLen(e.Key.Nonce) != nonceSize || decodedLen(e.Key.Ciphertext) != keySize+tagSize:
		return bad("data key")
	}
	if n := decodedLen(e.Secret.Ciphertext); decodedLen(e.Secret.Nonce) != nonceSize || n <= tagSize || n > maxDocument+tagSize {
		return bad("secret")
	}
	if err := checkDestinations(e.Kind, e.Origins, e.AllowPrivate); err != nil {
		return nil, err
	}
	return e, nil
}

func entryName(id string, version int64) string {
	return id + "." + strconv.FormatInt(version, 10) + ".json"
}

func parseEntryName(name string) (id string, version int64, ok bool) {
	m := entryFileName.FindStringSubmatch(name)
	if m == nil {
		return "", 0, false
	}
	version, err := strconv.ParseInt(m[2], 10, 64)
	if err != nil || version > maxVersion {
		return "", 0, false
	}
	return m[1], version, true
}

func generationName(n int64) string { return "entries." + strconv.FormatInt(n, 10) }

func parseGenerationName(name string) (int64, bool) {
	m := generationDir.FindStringSubmatch(name)
	if m == nil {
		return 0, false
	}
	n, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil || n > maxVersion {
		return 0, false
	}
	return n, true
}
