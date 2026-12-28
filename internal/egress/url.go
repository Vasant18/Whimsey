package egress

import (
	"errors"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// endpoint is where one request goes, read from a URL that has only one
// reading.
type endpoint struct {
	host string // a lower-case name or an address, with no brackets
	port uint16
	base []string // the path segments every request starts with
}

var (
	urlText   = regexp.MustCompile(`^https://(\[[0-9a-f:.]+\]|[a-z0-9._-]+)(?::([1-9][0-9]{0,4}))?(/.*)?$`)
	hostLabel = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$`)
	// A name whose last label is a number is read by some resolvers as an
	// IPv4 address in an old spelling.
	numberLabel = regexp.MustCompile(`^(0x[0-9a-f]*|[0-9]+)$`)
	pathSegment = regexp.MustCompile(`^[A-Za-z0-9._~-]+$`)
)

var errURL = errors.New("an https URL with a lower-case host, an optional port and a plain path")

// splitURL reads the host and port and returns the rest as written.
func splitURL(s string) (e endpoint, rest string, err error) {
	if len(s) > 2048 || strings.ContainsFunc(s, func(r rune) bool { return r <= ' ' || r > '~' || r == '\\' || r == '#' }) {
		return e, "", errURL
	}
	m := urlText.FindStringSubmatch(s)
	if m == nil {
		return e, "", errURL
	}
	e.host, e.port = m[1], 443
	if inner, ok := strings.CutPrefix(e.host, "["); ok {
		a, err := netip.ParseAddr(strings.TrimSuffix(inner, "]"))
		if err != nil || !a.Is6() || a.Is4In6() {
			return e, "", errURL
		}
		e.host = a.String()
	} else if !validHost(e.host) {
		return e, "", errURL
	}
	if m[2] != "" {
		port, err := strconv.ParseUint(m[2], 10, 16)
		if err != nil {
			return e, "", errURL
		}
		e.port = uint16(port)
	}
	return e, m[3], nil
}

func validHost(h string) bool {
	if a, err := netip.ParseAddr(h); err == nil {
		return a.Is4()
	}
	if len(h) > 253 {
		return false
	}
	labels := strings.Split(h, ".")
	for _, l := range labels {
		if !hostLabel.MatchString(l) {
			return false
		}
	}
	return !numberLabel.MatchString(labels[len(labels)-1])
}

// parseBase reads a connection's base URL.
func parseBase(s string) (endpoint, error) {
	e, path, err := splitURL(s)
	if err != nil {
		return e, err
	}
	path = strings.TrimSuffix(strings.TrimPrefix(path, "/"), "/")
	if path == "" {
		if strings.HasSuffix(s, "//") {
			return e, errURL
		}
		return e, nil
	}
	e.base = strings.Split(path, "/")
	for _, p := range e.base {
		if p == "." || p == ".." || !pathSegment.MatchString(p) {
			return e, errURL
		}
	}
	return e, nil
}

// parseToken reads a token endpoint as it was sealed, path and query kept.
func parseToken(s string) (endpoint, *url.URL, error) {
	e, rest, err := splitURL(s)
	if err != nil {
		return e, nil, err
	}
	if rest == "" {
		rest = "/"
	}
	u, err := url.ParseRequestURI(rest)
	if err != nil {
		return e, nil, errURL
	}
	return e, u, nil
}

// hostPort is what goes in the Host header and in an origin.
func (e endpoint) hostPort() string {
	if e.port != 443 {
		return net.JoinHostPort(e.host, strconv.Itoa(int(e.port)))
	}
	if strings.Contains(e.host, ":") {
		return "[" + e.host + "]"
	}
	return e.host
}

func (e endpoint) origin() string { return "https://" + e.hostPort() }

// sealedFor reports whether one of the sealed origins is this endpoint's. An
// origin that is not https matches nothing.
func (e endpoint) sealedFor(origins []string) bool {
	for _, o := range origins {
		s, rest, err := splitURL(o)
		if err == nil && rest == "" && s.host == e.host && s.port == e.port {
			return true
		}
	}
	return false
}

// Join puts path segments on a base URL, under the same rules as a call.
func Join(base string, segments ...string) (string, error) {
	e, err := parseBase(base)
	if err != nil {
		return "", fail(ErrRefused, "the base URL is not "+err.Error())
	}
	path := ""
	for _, s := range append(slices.Clone(e.base), segments...) {
		path += "/" + escape(s)
	}
	return e.origin() + path, nil
}
