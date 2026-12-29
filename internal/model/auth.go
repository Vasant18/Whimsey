package model

import (
	"regexp"
	"slices"
	"strings"
)

var authHeader = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)

// Headers that no credential may be sent in: they steer the request.
var reservedHeaders = []string{
	"accept", "accept-encoding", "connection", "content-encoding", "content-length", "content-type",
	"cookie", "expect", "host", "keep-alive", "proxy-authorization", "proxy-connection", "te",
	"trailer", "transfer-encoding", "upgrade", "user-agent", "x-github-api-version",
}

// ValidAuthHeader reports whether a credential may be sent in this header.
func ValidAuthHeader(name string) bool {
	return authHeader.MatchString(name) && !slices.Contains(reservedHeaders, strings.ToLower(name))
}

// ValidBasicUser reports whether a name may stand before the ":" of basic
// authorisation.
func ValidBasicUser(u string) bool {
	return len(u) <= 256 && !strings.ContainsFunc(u, func(r rune) bool { return r < ' ' || r > '~' || r == ':' })
}
