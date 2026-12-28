package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"

	"github.com/Vasant18/whimsey/internal/strictjson"
)

const (
	aadLabel   = "whimsey-vault-v1"
	checkLabel = "whimsey kek check v1"
)

// The key is always 32 bytes, so AES cannot refuse it.
func gcm(key []byte) cipher.AEAD {
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	return aead
}

func gcmSeal(key, plaintext, aad []byte) sealed {
	nonce := make([]byte, nonceSize)
	rand.Read(nonce) // never fails: crypto/rand panics instead
	return sealed{strictURL.EncodeToString(nonce), strictURL.EncodeToString(gcm(key).Seal(nil, nonce, plaintext, aad))}
}

func gcmOpen(key []byte, s sealed, aad []byte) ([]byte, error) {
	nonce, err := strictURL.DecodeString(s.Nonce)
	if err != nil || len(nonce) != nonceSize {
		return nil, ErrDamaged
	}
	ciphertext, err := strictURL.DecodeString(s.Ciphertext)
	if err != nil {
		return nil, ErrDamaged
	}
	plaintext, err := gcm(key).Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, ErrDamaged
	}
	return plaintext, nil
}

func checkValue(kek []byte, vaultID string) string {
	mac := hmac.New(sha256.New, kek)
	mac.Write([]byte(checkLabel))
	mac.Write([]byte(vaultID))
	return hex.EncodeToString(mac.Sum(nil))
}

// additionalData is what both seals of an entry authenticate: where it is, what
// it is and where it may be sent.
func (e *entry) additionalData(vaultID string) []byte {
	list := func(values []string) []any {
		l := []any{}
		for _, v := range values {
			l = append(l, v)
		}
		return l
	}
	data, err := strictjson.Canonical([]any{
		aadLabel, vaultID, e.ID, e.Version, e.Name, string(e.Kind), list(e.Origins), list(e.AllowPrivate),
	})
	if err != nil {
		panic(fmt.Sprintf("vault: an entry that passed its checks cannot be written: %v", err))
	}
	return data
}

// seal puts plaintext under a new data key, and that key under kek.
func (e *entry) seal(kek []byte, vaultID string, plaintext []byte) {
	dek := make([]byte, keySize)
	defer clear(dek)
	rand.Read(dek)
	aad := e.additionalData(vaultID)
	e.Key = gcmSeal(kek, dek, aad)
	e.Secret = gcmSeal(dek, plaintext, aad)
}

func (e *entry) dataKey(kek []byte, vaultID string) ([]byte, error) {
	dek, err := gcmOpen(kek, e.Key, e.additionalData(vaultID))
	if err == nil && len(dek) != keySize {
		return nil, ErrDamaged
	}
	return dek, err
}

// open returns the plaintext, which the caller overwrites.
func (e *entry) open(kek []byte, vaultID string) ([]byte, error) {
	dek, err := e.dataKey(kek, vaultID)
	if err != nil {
		return nil, err
	}
	defer clear(dek)
	return gcmOpen(dek, e.Secret, e.additionalData(vaultID))
}

// rewrap moves the data key from one key encryption key to another.
func (e *entry) rewrap(old, next []byte, vaultID string) error {
	dek, err := e.dataKey(old, vaultID)
	if err != nil {
		return err
	}
	defer clear(dek)
	e.Key = gcmSeal(next, dek, e.additionalData(vaultID))
	return nil
}
