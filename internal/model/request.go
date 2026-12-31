package model

import (
	"errors"
	"net/url"
	"regexp"
	"strings"

	"github.com/Vasant18/whimsey/internal/safeout"
)

// Segment is one part of a request path: written by the connector, or a value
// that egress percent-encodes.
type Segment struct {
	text    string
	literal bool
}

// Lit is a path segment fixed in the connector's code.
func Lit(s string) Segment { return Segment{text: s, literal: true} }

// Arg is a path segment taken from an argument.
func Arg(s string) Segment { return Segment{text: s} }

func (s Segment) Text() string  { return s.text }
func (s Segment) Literal() bool { return s.literal }

var literalSegment = regexp.MustCompile(`^[A-Za-z0-9._~-]+$`)

// Check refuses a segment that could add, remove or change another segment.
func (s Segment) Check() error {
	bad := s.text == "" || s.text == "." || s.text == ".." || len(s.text) > 1024 ||
		strings.ContainsAny(s.text, `/\%`) || strings.ContainsFunc(s.text, hidden) ||
		strings.ToValidUTF8(s.text, "") != s.text ||
		s.literal && !literalSegment.MatchString(s.text)
	if bad {
		return errors.New("request: a path segment is refused")
	}
	return nil
}

func hidden(r rune) bool { return safeout.Invisible(r) }

// Request is what a connector asks egress to send. It names no host and no
// credential: egress takes both from the connection and the vault entry.
type Request struct {
	Method string
	Path   []Segment
	// Root says the path is "/", for a provider that takes every call there.
	Root     bool
	Query    url.Values
	Header   map[string]string // only names on the egress allowlist
	Body     []byte
	ReadOnly bool // may be retried
}

var headerName = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)

// Check refuses a request that is not well formed. Egress applies its own
// rules on top.
func (r Request) Check() error {
	switch r.Method {
	case "GET", "HEAD":
	case "POST", "PUT", "PATCH", "DELETE":
		if r.ReadOnly {
			return errors.New("request: only GET and HEAD may be retried")
		}
	default:
		return errors.New("request: unknown method")
	}
	if r.Root == (len(r.Path) > 0) {
		return errors.New("request: no path")
	}
	for _, s := range r.Path {
		if err := s.Check(); err != nil {
			return err
		}
	}
	seen := map[string]bool{}
	for name, value := range r.Header {
		lower := strings.ToLower(name)
		if !headerName.MatchString(name) || seen[lower] || len(value) > 1024 ||
			strings.ContainsFunc(value, func(c rune) bool { return c < ' ' || c > '~' }) {
			return errors.New("request: a header is refused")
		}
		seen[lower] = true
	}
	return nil
}

// Response is a provider's answer. Every field of it is hostile.
type Response struct {
	Status      int
	ContentType string
	Body        []byte // bounded by egress
	ETag        string // the header, if it was a plain tag
}
