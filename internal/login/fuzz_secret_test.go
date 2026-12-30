//go:build unix

package login

import (
	"os"
	"path/filepath"
	"testing"
)

// Only 43 characters of base64url and one newline are a pairing secret, in a file only the user reads.
func FuzzReadSecret(f *testing.F) {
	for _, seed := range []string{"", "\n", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n",
		"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa+\n", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\x00\n", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"} {
		f.Add([]byte(seed))
	}
	dir := f.TempDir()
	f.Fuzz(func(t *testing.T, data []byte) {
		path := filepath.Join(dir, "pairing")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Skip()
		}
		secret, err := readSecret(path)
		if err != nil {
			return
		}
		if len(data) != secretLen+1 || data[secretLen] != '\n' || string(secret) != string(data[:secretLen]) {
			t.Fatalf("%q was taken as a secret", data)
		}
		for _, c := range secret {
			if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				t.Fatalf("%q holds %q", secret, c)
			}
		}
	})
}
