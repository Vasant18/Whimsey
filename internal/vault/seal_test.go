//go:build unix

package vault

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

func testEntry() *entry {
	return &entry{
		Schema: entrySchema, ID: hex32, Name: "github", Kind: KindAPIKey, Version: 3, State: stateCurrent,
		Origins: []string{"https://a.example", "https://b.example"}, AllowPrivate: []string{"10.0.0.0/8"},
	}
}

func TestAdditionalDataIsAsWritten(t *testing.T) {
	want := `["whimsey-vault-v1","` + hex32 + `","` + hex32 + `",3,"github","api-key",["https://a.example","https://b.example"],["10.0.0.0/8"]]`
	if got := string(testEntry().additionalData(hex32)); got != want {
		t.Errorf("got %s", got)
	}
	e := testEntry()
	e.Origins, e.AllowPrivate = []string{}, []string{}
	if got := string(e.additionalData(hex32)); got[len(got)-7:] != `,[],[]]` {
		t.Errorf("empty lists: %s", got)
	}
}

func TestCheckValueIsAsWritten(t *testing.T) {
	key := newKEK(t)
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("whimsey kek check v1" + hex32))
	if got := checkValue(key, hex32); got != hex.EncodeToString(mac.Sum(nil)) {
		t.Error("not HMAC-SHA-256 over the label and the vault id")
	}
}

func TestSealBindsTheEntry(t *testing.T) {
	key, secret := newKEK(t), []byte(filler("sealed-", 4))
	e := testEntry()
	e.seal(key, hex32, secret)
	got, err := e.open(key, hex32)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatal(err)
	}
	if bytes.Contains(e.encode(), []byte(b64(secret))) || bytes.Contains(e.encode(), secret) {
		t.Fatal("the secret is in the file")
	}
	if _, err := e.open(newKEK(t), hex32); err == nil {
		t.Error("another key opened it")
	}
	if _, err := e.open(key, "f"+hex32[1:]); err == nil {
		t.Error("another vault opened it")
	}

	again := testEntry()
	again.seal(key, hex32, secret)
	if again.Secret == e.Secret || again.Key.Nonce == e.Key.Nonce || again.Secret.Nonce == e.Secret.Nonce {
		t.Error("a nonce or data key was used twice")
	}
	mixed := *e
	mixed.Secret = again.Secret
	if _, err := mixed.open(key, hex32); err == nil {
		t.Error("a secret from another writing opened under this data key")
	}

	next := newKEK(t)
	before := e.Key
	must(t, e.rewrap(key, next, hex32))
	if e.Key.Nonce == before.Nonce || e.Key.Ciphertext == before.Ciphertext {
		t.Error("the data key was not sealed again")
	}
	if _, err := e.open(key, hex32); err == nil {
		t.Error("the old key still opens")
	}
	if got, err := e.open(next, hex32); err != nil || !bytes.Equal(got, secret) {
		t.Errorf("the new key: %v", err)
	}
}
