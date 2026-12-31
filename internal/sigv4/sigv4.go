// Package sigv4 signs a request with AWS Signature Version 4. It is a pure
// function of the request, the time, the region, the service and the key.
package sigv4

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	algorithm  = "AWS4-HMAC-SHA256"
	terminator = "aws4_request"
)

// Key is an AWS credential. It prints as nothing.
type Key struct {
	ID     string
	Secret []byte
	Token  []byte // the session token; empty for a long-term key
}

const redacted = "[secret]"

func (Key) Format(f fmt.State, _ rune) { io.WriteString(f, redacted) }
func (Key) String() string             { return redacted }
func (Key) MarshalJSON() ([]byte, error) {
	return nil, errors.New("sigv4: a key is never serialised")
}

// Scope is where a signature is good.
type Scope struct{ Region, Service string }

// Request is what is signed. Path is as it goes on the request line, and every
// header given is signed.
type Request struct {
	Method string
	Host   string
	Path   string
	Query  url.Values
	Header map[string][]string
	Body   []byte
}

// Signed is what a signature adds to a request.
type Signed struct {
	Header    map[string]string // to set on the request
	Query     string            // to send as it is, so that it is what was signed
	Signature string
}

var (
	method     = regexp.MustCompile(`^[A-Z]{1,16}$`)
	hostName   = regexp.MustCompile(`^[A-Za-z0-9._:\[\]-]{1,260}$`)
	headerName = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)
	scopeName  = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)
	keyID      = regexp.MustCompile(`^[A-Za-z0-9_]{1,128}$`)
	s3Path     = regexp.MustCompile(`^/(?:[A-Za-z0-9._~/-]|%[0-9A-F]{2})*$`)
)

// The headers that only the signer writes.
var own = []string{"authorization", "host", "x-amz-date", "x-amz-security-token"}

// Sign signs a request. Nothing it was given is in an error.
func Sign(r Request, k Key, s Scope, at time.Time) (Signed, error) {
	no := func(what string) (Signed, error) { return Signed{}, errors.New("sigv4: " + what) }
	switch {
	case !method.MatchString(r.Method):
		return no("the method is not one word in capitals")
	case !hostName.MatchString(r.Host):
		return no("the host is not a host name")
	case !strings.HasPrefix(r.Path, "/") || strings.ContainsFunc(r.Path, func(c rune) bool { return c < ' ' || c == 0x7f || c == '?' || c == '#' }):
		return no("the path is not a path")
	case s.Service == "s3" && !s3Path.MatchString(r.Path):
		return no("an S3 path is given percent-encoded")
	case !scopeName.MatchString(s.Region) || !scopeName.MatchString(s.Service):
		return no("the region or the service is not a name")
	case !keyID.MatchString(k.ID) || len(k.Secret) == 0:
		return no("there is no key")
	case slices.ContainsFunc(k.Token, func(c byte) bool { return c <= ' ' || c > '~' }):
		return no("the session token cannot go in a header")
	case at.IsZero() || at.UTC().Year() < 2000 || at.UTC().Year() > 9999:
		return no("there is no time")
	}
	at = at.UTC()
	stamp, date := at.Format("20060102T150405Z"), at.Format("20060102")
	sum := sha256.Sum256(r.Body)
	payload := hex.EncodeToString(sum[:])

	headers := map[string]string{}
	for name, values := range r.Header {
		lower := strings.ToLower(name)
		if _, twice := headers[lower]; twice {
			return no("a header is given twice")
		}
		if !headerName.MatchString(name) || slices.Contains(own, lower) {
			return no("a header that cannot be given")
		}
		clean := make([]string, len(values))
		for i, v := range values {
			if strings.ContainsFunc(v, func(c rune) bool { return c < ' ' || c > '~' }) {
				return no("a header value is not printable ASCII")
			}
			if lower == "x-amz-content-sha256" && v != payload {
				return no("the hash given is not the body's")
			}
			clean[i] = strings.Join(strings.FieldsFunc(v, func(c rune) bool { return c == ' ' }), " ")
		}
		headers[lower] = strings.Join(clean, ",")
	}
	add := map[string]string{"X-Amz-Date": stamp}
	headers["host"], headers["x-amz-date"] = r.Host, stamp
	if len(k.Token) > 0 {
		add["X-Amz-Security-Token"] = string(k.Token)
		headers["x-amz-security-token"] = string(k.Token)
	}
	if s.Service == "s3" {
		add["X-Amz-Content-Sha256"] = payload
		headers["x-amz-content-sha256"] = payload
	}

	names := slices.Sorted(maps.Keys(headers))
	signedHeaders := strings.Join(names, ";")
	query := canonicalQuery(r.Query)
	var canonical strings.Builder
	canonical.WriteString(r.Method + "\n" + canonicalPath(s.Service, r.Path) + "\n" + query + "\n")
	for _, name := range names {
		canonical.WriteString(name + ":" + headers[name] + "\n")
	}
	canonical.WriteString("\n" + signedHeaders + "\n" + payload)

	scope := date + "/" + s.Region + "/" + s.Service + "/" + terminator
	hashed := sha256.Sum256([]byte(canonical.String()))
	toSign := algorithm + "\n" + stamp + "\n" + scope + "\n" + hex.EncodeToString(hashed[:])

	secret := append([]byte("AWS4"), k.Secret...)
	defer clear(secret)
	signing := secret
	for _, part := range []string{date, s.Region, s.Service, terminator} {
		signing = mac(signing, part)
		defer clear(signing)
	}
	signature := hex.EncodeToString(mac(signing, toSign))
	add["Authorization"] = algorithm + " Credential=" + k.ID + "/" + scope +
		",SignedHeaders=" + signedHeaders + ",Signature=" + signature
	return Signed{Header: add, Query: query, Signature: signature}, nil
}

func mac(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(data))
	return h.Sum(nil)
}

// encode percent-encodes all but the unreserved characters, and "/" in a path.
func encode(s string, path bool) string {
	const digits = "0123456789ABCDEF"
	var b strings.Builder
	for _, c := range []byte(s) {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
			strings.IndexByte("-._~", c) >= 0 || path && c == '/' {
			b.WriteByte(c)
		} else {
			b.Write([]byte{'%', digits[c>>4], digits[c&15]})
		}
	}
	return b.String()
}

// canonicalPath is the path as signed: S3 takes it as sent, and every other
// service without "." and ".." segments and encoded once more.
func canonicalPath(service, path string) string {
	if service == "s3" {
		return path
	}
	var kept []string
	parts := strings.Split(path, "/")
	for _, p := range parts {
		switch p {
		case "", ".":
		case "..":
			if len(kept) > 0 {
				kept = kept[:len(kept)-1]
			}
		default:
			kept = append(kept, p)
		}
	}
	clean := "/" + strings.Join(kept, "/")
	if len(kept) > 0 && parts[len(parts)-1] == "" {
		clean += "/"
	}
	return encode(clean, true)
}

// canonicalQuery sorts the pairs after encoding them, by name and then value.
func canonicalQuery(q url.Values) string {
	type pair struct{ name, value string }
	var pairs []pair
	for name, values := range q {
		for _, v := range values {
			pairs = append(pairs, pair{encode(name, false), encode(v, false)})
		}
	}
	slices.SortFunc(pairs, func(a, b pair) int {
		if c := strings.Compare(a.name, b.name); c != 0 {
			return c
		}
		return strings.Compare(a.value, b.value)
	})
	out := make([]string, len(pairs))
	for i, p := range pairs {
		out[i] = p.name + "=" + p.value
	}
	return strings.Join(out, "&")
}
