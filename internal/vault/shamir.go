package vault

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"regexp"
	"strconv"
)

const (
	keySize     = 32
	sharePrefix = "whimsey-share-1"
)

var (
	errShare = errors.New("vault: not a whole Whimsey share; check that it was copied completely")

	shareText = regexp.MustCompile(`^` + sharePrefix + `:([0-9a-f]{16}):([1-9][0-9]{0,2}):([1-9][0-9]{0,2}):([A-Za-z0-9_-]{43}):([0-9a-f]{8})$`)
	strictURL = base64.RawURLEncoding.Strict()
)

type share struct {
	set  string
	k, x int
	y    [keySize]byte
}

// gfMul multiplies in GF(256) with the polynomial 0x11b, without tables or
// branches that depend on the values.
func gfMul(a, b byte) byte {
	var p byte
	for range 8 {
		p ^= a & -(b & 1)
		a = a<<1 ^ 0x1b&-(a>>7)
		b >>= 1
	}
	return p
}

// gfInv is a to the power 254.
func gfInv(a byte) byte {
	r := byte(1)
	for range 7 {
		a = gfMul(a, a)
		r = gfMul(r, a)
	}
	return r
}

// split makes n shares of which any k give the key back.
func split(key []byte, k, n int) []share {
	coefficients := make([]byte, keySize*(k-1))
	defer clear(coefficients)
	rand.Read(coefficients) // never fails: crypto/rand panics instead
	shares := make([]share, n)
	for i := range shares {
		x := byte(i + 1)
		shares[i] = share{k: k, x: i + 1}
		for b := range keySize {
			var y byte
			for c := k - 2; c >= 0; c-- {
				y = gfMul(y, x) ^ coefficients[c*keySize+b]
			}
			shares[i].y[b] = gfMul(y, x) ^ key[b]
		}
	}
	return shares
}

// combine interpolates at zero. The shares must have different x.
func combine(shares []share) []byte {
	key := make([]byte, keySize)
	for i, s := range shares {
		weight := byte(1)
		for j, other := range shares {
			if i != j {
				weight = gfMul(weight, gfMul(byte(other.x), gfInv(byte(other.x)^byte(s.x))))
			}
		}
		for b := range key {
			key[b] ^= gfMul(weight, s.y[b])
		}
	}
	return key
}

func (s share) body() string {
	return sharePrefix + ":" + s.set + ":" + strconv.Itoa(s.k) + ":" + strconv.Itoa(s.x) + ":" + strictURL.EncodeToString(s.y[:])
}

func shareSum(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:4])
}

func (s share) format() string {
	body := s.body()
	return body + ":" + shareSum([]byte(body))
}

// parseShare reads one share line. Its errors never quote the line.
func parseShare(text []byte) (share, error) {
	// Kept as bytes, so no copy of the share is made that cannot be overwritten.
	line := bytes.Trim(text, " \t\r\n")
	m := shareText.FindSubmatch(line)
	if m == nil {
		return share{}, errShare
	}
	s := share{set: string(m[1])}
	s.k, _ = strconv.Atoi(string(m[2]))
	s.x, _ = strconv.Atoi(string(m[3]))
	y, err := strictURL.AppendDecode(make([]byte, 0, keySize+1), m[4])
	defer clear(y)
	if err != nil || len(y) != keySize || s.k < 2 || s.k > 255 || s.x > 255 {
		return share{}, errShare
	}
	copy(s.y[:], y)
	if subtle.ConstantTimeCompare([]byte(shareSum(line[:len(line)-len(m[5])-1])), m[5]) != 1 {
		return share{}, errShare
	}
	return s, nil
}
