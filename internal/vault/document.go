package vault

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json/jsontext"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/Vasant18/whimsey/internal/scan"
)

const (
	minRSABits = 2048
	maxScopes  = 64
)

var (
	longTermKeyID   = regexp.MustCompile(`^AKIA[A-Z0-9]{12,124}$`)
	secretAccessKey = regexp.MustCompile(`^[A-Za-z0-9/+=]{32,128}$`)
)

// document is the sealed plaintext of an entry. It is read by hand so that no
// secret becomes a string, which could not be overwritten.
type document struct {
	kind         Kind
	value        []byte
	privateKey   []byte
	clientID     []byte
	clientSecret []byte
	refreshToken []byte
	tokenURL     []byte
	revokeURL    []byte
	account      []byte
	seed         []byte
	// The two halves of a long-term AWS access key.
	accessKeyID     []byte
	secretAccessKey []byte
	// bodyFormat and clientAuth say how a provider is asked for tokens. They are
	// nil where the entry says nothing, which reads as the first release did.
	bodyFormat []byte
	clientAuth []byte
	scopes     []string
}

// encodeRefresh writes an oauth-refresh document, again without making a string
// of a secret. The caller overwrites it.
func (d *document) encodeRefresh() ([]byte, error) {
	size := 256
	for _, b := range [][]byte{d.clientID, d.clientSecret, d.refreshToken, d.tokenURL, d.revokeURL, d.account, d.bodyFormat} {
		size += 6*len(b) + 2
	}
	for _, s := range d.scopes {
		size += 6*len(s) + 3
	}
	// Room for the longest spelling, so that growing leaves no copy behind.
	out := append(make([]byte, 0, size), '{')
	var err error
	add := func(key string, value []byte) {
		if len(out) > 1 {
			out = append(out, ',')
		}
		out = append(append(append(out, '"'), key...), '"', ':')
		if err == nil {
			out, err = jsontext.AppendQuote(out, value)
		}
	}
	add("client_id", d.clientID)
	add("client_secret", d.clientSecret)
	add("refresh_token", d.refreshToken)
	add("token_url", d.tokenURL)
	if d.revokeURL != nil {
		add("revoke_url", d.revokeURL)
	}
	if d.account != nil {
		add("account", d.account)
	}
	if d.bodyFormat != nil {
		add("body_format", d.bodyFormat)
	}
	out = append(out, `,"scopes":[`...)
	for i, s := range d.scopes {
		if i > 0 {
			out = append(out, ',')
		}
		if err == nil {
			out, err = jsontext.AppendQuote(out, s)
		}
	}
	if err != nil {
		clear(out[:cap(out)])
		return nil, d.fail("a value is not text")
	}
	return append(out, `]}`...), nil
}

// watchable refuses a secret that no search of an answer could find.
func (d *document) watchable() error {
	for _, secret := range d.secrets() {
		if len(secret) > 0 && !scan.Markable(secret) {
			return d.fail("a secret is too short to be watched for: it needs 4 characters other than spaces")
		}
	}
	return nil
}

// secrets are the values that must never be seen outside the vault.
func (d *document) secrets() [][]byte {
	return [][]byte{d.value, d.privateKey, d.clientSecret, d.refreshToken, d.seed, d.accessKeyID, d.secretAccessKey}
}

// primary is the value the fingerprint is taken of.
func (d *document) primary() []byte {
	switch d.kind {
	case KindAPIKey:
		return d.value
	case KindAppKey:
		return d.privateKey
	case KindOAuthRefresh:
		return d.refreshToken
	case KindOAuthClient:
		return d.clientSecret
	case KindAWSAccessKey:
		return d.secretAccessKey
	case KindSigningKey, KindHeldKey:
		return d.seed
	}
	return nil
}

func (d *document) wipe() {
	for _, b := range d.secrets() {
		clear(b)
	}
}

// field is where a string of this kind goes, or nil for a key it does not have.
func (d *document) field(name string) *[]byte {
	oauth := d.kind == KindOAuthRefresh || d.kind == KindOAuthClient
	switch {
	case d.kind == KindAPIKey && name == "value":
		return &d.value
	case d.kind == KindAppKey && name == "pem":
		return &d.privateKey
	case d.kind.ownKey() && name == "seed":
		return &d.seed
	case oauth && name == "client_id":
		return &d.clientID
	case oauth && name == "client_secret":
		return &d.clientSecret
	case oauth && name == "token_url":
		return &d.tokenURL
	case d.kind == KindOAuthRefresh && name == "refresh_token":
		return &d.refreshToken
	case d.kind == KindOAuthRefresh && name == "revoke_url":
		return &d.revokeURL
	case d.kind == KindOAuthRefresh && name == "account":
		return &d.account
	case d.kind == KindOAuthRefresh && name == "body_format":
		return &d.bodyFormat
	case d.kind == KindOAuthClient && name == "client_auth":
		return &d.clientAuth
	case d.kind == KindAWSAccessKey && name == "access_key_id":
		return &d.accessKeyID
	case d.kind == KindAWSAccessKey && name == "secret_access_key":
		return &d.secretAccessKey
	}
	return nil
}

var requiredFields = map[Kind][]string{
	KindAPIKey:       {"value"},
	KindAppKey:       {"pem"},
	KindSigningKey:   {"seed"},
	KindHeldKey:      {"seed"},
	KindOAuthClient:  {"client_id", "client_secret", "token_url"},
	KindOAuthRefresh: {"client_id", "client_secret", "refresh_token", "token_url", "scopes"},
	KindAWSAccessKey: {"access_key_id", "secret_access_key"},
}

// Errors name only the kind and the fields known here, never anything read.
func (d *document) fail(what string) error {
	return fmt.Errorf("vault: the secret of kind %s: %s", d.kind, what)
}

// parseDocument reads the secret of one kind. The caller wipes the result.
func parseDocument(kind Kind, data []byte) (_ *document, err error) {
	if !knownKind(kind) {
		return nil, errors.New("vault: unknown kind")
	}
	d := &document{kind: kind}
	defer func() {
		if err != nil {
			d.wipe()
		}
	}()
	if len(data) > maxDocument {
		return nil, d.fail(fmt.Sprintf("%d bytes, over the limit of %d", len(data), maxDocument))
	}
	// A *bytes.Buffer is read in place, so no second copy of data is made.
	dec := jsontext.NewDecoder(bytes.NewBuffer(data))
	if t, err := dec.ReadToken(); err != nil || t.Kind() != '{' {
		return nil, d.fail("not a JSON object")
	}
	seen := map[string]bool{}
	for dec.PeekKind() != '}' {
		name, err := dec.ReadToken()
		if err != nil || name.Kind() != '"' {
			return nil, d.fail("not valid JSON, or a key is repeated")
		}
		key := strings.Clone(name.String())
		if seen[key] {
			return nil, d.fail("a key is repeated")
		}
		seen[key] = true
		if key == "scopes" && (kind == KindOAuthRefresh || kind == KindOAuthClient) {
			if d.scopes, err = readScopes(dec); err != nil {
				return nil, d.fail("scopes must be a list of words of 1 to 256 printable ASCII characters")
			}
			if len(d.scopes) > maxScopes {
				return nil, d.fail(fmt.Sprintf("%d scopes, over the limit of %d", len(d.scopes), maxScopes))
			}
			continue
		}
		into := d.field(key)
		if into == nil {
			return nil, d.fail("it has a key this kind does not have")
		}
		if *into, err = readString(dec); err != nil {
			return nil, d.fail("a value is not a string")
		}
	}
	if _, err := dec.ReadToken(); err != nil {
		return nil, d.fail("not valid JSON")
	}
	if _, err := dec.ReadToken(); err != io.EOF {
		return nil, d.fail("there is data after the object")
	}
	for _, name := range requiredFields[kind] {
		if !seen[name] {
			return nil, d.fail("missing " + name)
		}
	}
	if err := d.check(seen); err != nil {
		return d, err
	}
	return d, d.watchable()
}

func readString(dec *jsontext.Decoder) ([]byte, error) {
	raw, err := dec.ReadValue()
	if err != nil || raw.Kind() != '"' {
		return nil, errors.New("not a string")
	}
	// Unquoting never grows, so one buffer holds it and no copy is left behind.
	return jsontext.AppendUnquote(make([]byte, 0, len(raw)), raw)
}

func readScopes(dec *jsontext.Decoder) ([]string, error) {
	if t, err := dec.ReadToken(); err != nil || t.Kind() != '[' {
		return nil, errors.New("not a list")
	}
	scopes := []string{}
	for dec.PeekKind() != ']' {
		b, err := readString(dec)
		if err != nil || len(b) == 0 || len(b) > 256 || !visible(b) || bytes.IndexByte(b, ' ') >= 0 {
			return nil, errors.New("bad scope")
		}
		scopes = append(scopes, string(b))
	}
	_, err := dec.ReadToken()
	return scopes, err
}

// visible reports printable ASCII with no space at either end, which is what
// can be put in a header or a form as it is.
func visible(b []byte) bool {
	if len(b) == 0 || b[0] == ' ' || b[len(b)-1] == ' ' {
		return false
	}
	return !slices.ContainsFunc(b, func(c byte) bool { return c < 0x20 || c > 0x7e })
}

func (d *document) check(seen map[string]bool) error {
	text := func(b []byte, least, most int) bool { return len(b) >= least && len(b) <= most && visible(b) }
	switch d.kind {
	case KindAPIKey:
		if !text(d.value, 8, 8192) {
			return d.fail("value must be 8 to 8192 printable ASCII characters with no space at the ends")
		}
	case KindAppKey:
		if len(d.privateKey) > 16384 || !rsaKey(d.privateKey) {
			return d.fail(fmt.Sprintf("pem must be one unencrypted RSA private key of %d bits or more", minRSABits))
		}
	case KindAWSAccessKey:
		// A temporary key, which starts ASIA, is no use without its session token.
		if !longTermKeyID.Match(d.accessKeyID) {
			return d.fail("access_key_id must be that of a long-term access key, which starts AKIA")
		}
		if !secretAccessKey.Match(d.secretAccessKey) {
			return d.fail("secret_access_key must be 32 to 128 letters, digits, \"/\", \"+\" or \"=\"")
		}
	case KindSigningKey, KindHeldKey:
		seed := make([]byte, ed25519.SeedSize)
		defer clear(seed)
		if len(d.seed) != strictURL.EncodedLen(ed25519.SeedSize) || !decodes(seed, d.seed) {
			return d.fail("seed must be 32 bytes in base64url")
		}
	case KindOAuthClient, KindOAuthRefresh:
		if !text(d.clientID, 1, 512) || !text(d.clientSecret, 1, 8192) {
			return d.fail("client_id and client_secret must be printable ASCII")
		}
		if d.kind == KindOAuthRefresh && !text(d.refreshToken, 1, 8192) {
			return d.fail("refresh_token must be printable ASCII")
		}
		if !httpsURL(d.tokenURL) || seen["revoke_url"] && !httpsURL(d.revokeURL) {
			return d.fail("token_url and revoke_url must be https URLs with no user or fragment")
		}
		if seen["account"] && !text(d.account, 3, 254) {
			return d.fail("account must be the address that consented")
		}
		if seen["body_format"] && string(d.bodyFormat) != "form" && string(d.bodyFormat) != "json" {
			return d.fail("body_format is form or json")
		}
		if seen["client_auth"] && string(d.clientAuth) != "basic" && string(d.clientAuth) != "body" {
			return d.fail("client_auth is basic or body")
		}
	}
	return nil
}

func decodes(into, text []byte) bool {
	n, err := strictURL.Decode(into, text)
	return err == nil && n == len(into)
}

func rsaKey(text []byte) bool {
	if !bytes.HasPrefix(text, []byte("-----BEGIN ")) {
		return false
	}
	block, rest := pem.Decode(text)
	if block == nil || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return false
	}
	defer clear(block.Bytes)
	var key any
	var err error
	switch block.Type {
	case "RSA " + "PRIVATE KEY":
		key, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	case "PRIVATE " + "KEY":
		key, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	default:
		return false
	}
	k, ok := key.(*rsa.PrivateKey)
	return err == nil && ok && k.N.BitLen() >= minRSABits
}

func httpsURL(b []byte) bool {
	if len(b) > 2048 || !visible(b) || bytes.ContainsAny(b, " #") {
		return false
	}
	u, err := url.Parse(string(b))
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.Opaque == ""
}

func orDefault(b []byte, fallback string) string {
	if b == nil {
		return fallback
	}
	return string(b)
}
