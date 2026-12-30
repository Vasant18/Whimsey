//go:build unix

package agentkey

import "testing"

// A file of any content is refused or read, and never panics or shows itself.
func FuzzKeyFile(f *testing.F) {
	f.Add([]byte(encoded(make([]byte, 32)) + "\n"))
	f.Add([]byte(""))
	f.Add([]byte("\xff\x00AAAA"))
	f.Fuzz(func(t *testing.T, data []byte) {
		k, err := Read(keyFile(t, string(data), 0o600))
		if err != nil {
			if reasonOf(err) == "" {
				t.Fatalf("an error with no reason: %v", err)
			}
			return
		}
		defer k.Close()
		if len(k.ID()) != 16 || len(k.Sign(data)) != 64 {
			t.Fatal("a read key does not sign")
		}
	})
}
