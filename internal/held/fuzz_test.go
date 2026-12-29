//go:build unix

package held

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/Vasant18/whimsey/internal/strictjson"
)

// A held file changed in any way stops the store, or opens to the tree that was
// held, or does not open.
func FuzzHeldFile(f *testing.F) {
	data, lock, v := setup(f)
	s, err := Open(data, lock)
	if err != nil {
		f.Fatal(err)
	}
	c := call()
	if err := s.Add(c, tree, v); err != nil {
		f.Fatal(err)
	}
	s.Close()
	path := filepath.Join(data, "held", c.ID+".json")
	raw, err := os.ReadFile(path)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(raw)
	f.Add(bytes.Replace(raw, []byte("support-agent"), []byte("other-agent"), 1))
	f.Add(bytes.Replace(raw, []byte(`"pending"`), []byte(`"done"`), 1))
	f.Add([]byte("{}"))
	f.Fuzz(func(t *testing.T, changed []byte) {
		if err := os.WriteFile(path, changed, 0o600); err != nil {
			t.Fatal(err)
		}
		s, err := Open(data, lock)
		if err != nil {
			return
		}
		defer s.Close()
		got, ok := s.Get(c.ID)
		if !ok {
			return
		}
		opened, err := s.Tree(c.ID, v)
		if err == nil && (strictjson.Hash(opened) != got.EffectSHA256 || !bytes.Equal(opened, tree) || got.Agent != c.Agent ||
			got.Approval != c.Approval || got.ExpiresMs != c.ExpiresMs || got.Connection != c.Connection || got.Tool != c.Tool) {
			t.Fatalf("%q opened as %+v", changed, got)
		}
	})
}
