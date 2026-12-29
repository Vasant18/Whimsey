package scan

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"strings"
	"testing"
)

// keys makes a fresh private key of each layout.
func keys(t *testing.T) map[string]string {
	t.Helper()
	encode := func(kind string, der []byte, err error) string {
		if err != nil {
			t.Fatal(err)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}))
	}
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, edwards, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	private, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8 := func(key any) string {
		der, err := x509.MarshalPKCS8PrivateKey(key)
		return encode("PRIVATE "+"KEY", der, err)
	}
	sec1 := func(key *ecdsa.PrivateKey) string {
		der, err := x509.MarshalECPrivateKey(key)
		return encode("EC "+"PRIVATE KEY", der, err)
	}
	return map[string]string{
		"SEC1 P-256": sec1(p256), "SEC1 P-384": sec1(p384), "PKCS8 P-256": pkcs8(p256),
		"PKCS8 Ed25519": pkcs8(edwards),
		"PKCS1 RSA":     encode("RSA "+"PRIVATE KEY", x509.MarshalPKCS1PrivateKey(private), nil),
		"PKCS8 RSA":     pkcs8(private),
	}
}

func TestEachLineOfEveryKindOfKeyIsKnown(t *testing.T) {
	others := keys(t)
	for name, key := range keys(t) {
		lines := strings.Split(strings.TrimSpace(key), "\n")
		body := lines[1 : len(lines)-1]
		for layout, laid := range map[string]string{
			"lines": key, "written out": strings.Join(lines, `\n`), "one line": strings.Join(lines, ""),
		} {
			s := setWith(laid)
			if found(t, s, body[0]) == "" {
				t.Errorf("%s, %s: the first line alone is not found", name, layout)
			}
			if found(t, s, body[len(body)/2]) == "" {
				t.Errorf("%s, %s: a middle line alone is not found", name, layout)
			}
			// What every key of the kind starts with is no evidence.
			start := strings.Split(others[name], "\n")[1]
			shared := 0
			for shared < len(start) && start[shared] == body[0][shared] {
				shared++
			}
			if found(t, s, body[0][:min(shared, len(body[0]))]) != "" {
				t.Errorf("%s, %s: matched on the %d characters two keys share", name, layout, shared)
			}
		}
	}
}

func TestTextAroundAKeyIsKnownToo(t *testing.T) {
	outside := secretOf("", "beside the key", 24)
	for _, secret := range []string{outside + "\n" + keys(t)["SEC1 P-256"], keys(t)["PKCS8 Ed25519"] + outside} {
		if found(t, setWith(secret), outside) == "" {
			t.Error("what stands beside the key is not found")
		}
	}
}

// The skipped start is exactly what the layout fixes: less would report every
// key of a kind, more would miss the first line of a short one.
func TestOnlyTheFramingOfAKeyIsSkipped(t *testing.T) {
	// Characters that hold any byte of the DER before the first that varies.
	want := map[string]int{
		"SEC1 P-256": 10, "SEC1 P-384": 11, "PKCS8 P-256": 48, "PKCS8 Ed25519": 22,
		"PKCS1 RSA": 16, "PKCS8 RSA": 51,
	}
	for name, key := range keys(t) {
		lines := strings.Split(strings.TrimSpace(key), "\n")
		body := strings.Join(lines[1:len(lines)-1], "")
		if got := framing([]byte(body)); got != want[name] {
			t.Errorf("%s: %d", name, got)
		}
	}
}
