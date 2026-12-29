package config

import (
	"bytes"
	"testing"
)

// A connection file is taken whole or refused, whatever it holds.
func FuzzParseConnection(f *testing.F) {
	f.Add([]byte(gh))
	f.Add([]byte("schema = 1\n[bounds]\n[[operation]]\n"))
	f.Add([]byte("Repos = []\n[bounds.permissions_max]\nissues = 1.5\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		link, err := ParseConnection("github", data, t.TempDir(), registry(t))
		if err == nil && (link.Connection.Name != "github" || len(link.Connection.Version) != 16) {
			t.Fatalf("%+v", link.Connection)
		}
	})
}

// A policy from an operator's file is checked without a panic, and one that
// does not deny the anonymous is never clean.
func FuzzCheckPolicy(f *testing.F) {
	f.Add([]byte("anonymous = \"deny\"\n[[role]]\nname = \"a\"\nask = [\"whimsey:*\"]\n"))
	f.Add([]byte("approvers = 2\n[[rule]]\nwhen = 'call.args.ctx.floor == \"ask\"'\neffect = \"ask\"\n"))
	f.Add([]byte("Approvers = 9\n[[role]]\nallow = [\"***:***\"]\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		findings, _, err := CheckPolicy(data, nil, registry(t))
		if err == nil && len(findings) == 0 && !bytes.Contains(data, []byte("deny")) {
			t.Fatalf("%q is clean", data)
		}
	})
}
