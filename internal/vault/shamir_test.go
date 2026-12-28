//go:build unix

package vault

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

func TestFieldArithmetic(t *testing.T) {
	if gfMul(0x53, 0xca) != 1 || gfMul(0x57, 0x83) != 0xc1 {
		t.Fatal("not the field of polynomial 0x11b")
	}
	for a := 1; a < 256; a++ {
		if gfMul(byte(a), gfInv(byte(a))) != 1 {
			t.Fatalf("no inverse for %d", a)
		}
		if gfMul(byte(a), 1) != byte(a) || gfMul(byte(a), 0) != 0 {
			t.Fatalf("identity for %d", a)
		}
	}
}

func newKEK(t testing.TB) []byte {
	t.Helper()
	b := make([]byte, keySize)
	rand.Read(b)
	return b
}

func TestAnyThresholdSharesGiveTheKey(t *testing.T) {
	key := newKEK(t)
	for _, c := range []struct{ k, n int }{{2, 2}, {2, 3}, {3, 5}, {5, 5}, {2, 255}, {255, 255}} {
		shares := split(key, c.k, c.n)
		if len(shares) != c.n {
			t.Fatalf("%d shares", len(shares))
		}
		for start := range min(c.n-c.k+1, 4) {
			if got := combine(shares[start : start+c.k]); !bytes.Equal(got, key) {
				t.Errorf("%d of %d from %d: wrong key", c.k, c.n, start)
			}
		}
		if c.k > 2 {
			if got := combine(shares[:c.k-1]); bytes.Equal(got, key) {
				t.Errorf("%d of %d: one share too few gave the key", c.k, c.n)
			}
		}
		for _, s := range shares {
			if bytes.Equal(s.y[:], key) {
				t.Errorf("%d of %d: a share is the key", c.k, c.n)
			}
		}
	}
}

func resum(body string) string {
	sum := sha256.Sum256([]byte(body))
	return body + ":" + hex.EncodeToString(sum[:4])
}

func TestShareText(t *testing.T) {
	s := split(newKEK(t), 2, 3)[1]
	s.set = "00112233aabbccdd"
	line := s.format()
	got, err := parseShare([]byte(line + "\r\n"))
	if err != nil || got != s {
		t.Fatalf("round trip: %v", err)
	}
	f := strings.Split(line, ":")
	with := func(i int, v string) string {
		g := append([]string(nil), f[:5]...)
		g[i] = v
		return resum(strings.Join(g, ":"))
	}
	y := f[4]
	bad := map[string]string{
		"empty": "", "no checksum": strings.Join(f[:5], ":"), "extra field": resum(strings.Join(f[:5], ":") + ":x"),
		"other version": with(0, "whimsey-share-2"), "short set": with(1, "0011"), "upper set": with(1, "00112233AABBCCDD"),
		"threshold 1": with(2, "1"), "threshold 0": with(2, "0"), "threshold 256": with(2, "256"), "leading zero": with(2, "02"),
		"signed": with(2, "+2"), "x 0": with(3, "0"), "x 256": with(3, "256"), "x leading zero": with(3, "02"),
		"short y": with(4, y[:42]), "long y": with(4, y+"A"), "padded y": with(4, y+"="),
		"y with a newline": with(4, y[:20]+"\n"+y[20:]),
		"upper sum":        strings.Join(f[:5], ":") + ":" + strings.ToUpper(f[5]), "changed sum": line[:len(line)-1] + flip(line[len(line)-1]),
		"space inside": line[:20] + " " + line[20:], "non-breaking space": line + " ", "nul": line + "\x00",
	}
	for name, text := range bad {
		if name == "upper sum" && f[5] == strings.ToUpper(f[5]) {
			continue
		}
		if _, err := parseShare([]byte(text)); err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), y[:12]) {
			t.Errorf("%s: the error shows the share: %v", name, err)
		}
	}
	// The last character of y has two unused bits; only one spelling is read.
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	other := alphabet[strings.IndexByte(alphabet, y[42])^1]
	if _, err := parseShare([]byte(with(4, y[:42]+string(other)))); err == nil {
		t.Error("a second spelling of y was accepted")
	}
}

func flip(c byte) string {
	if c == '0' {
		return "1"
	}
	return "0"
}

func FuzzShare(f *testing.F) {
	s := split(bytes.Repeat([]byte{7}, keySize), 2, 3)[0]
	s.set = "00112233aabbccdd"
	f.Add([]byte(s.format()))
	f.Add([]byte("whimsey-share-1:::::"))
	f.Fuzz(func(t *testing.T, text []byte) {
		got, err := parseShare(text)
		if err != nil {
			return
		}
		if got.format() != strings.Trim(string(text), " \t\r\n") {
			t.Errorf("accepted a second spelling: %q", text)
		}
		if got.k < 2 || got.k > 255 || got.x < 1 || got.x > 255 {
			t.Errorf("out of range: %d %d", got.k, got.x)
		}
	})
}
