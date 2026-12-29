package config

import "testing"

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
