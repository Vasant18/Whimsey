//go:build unix

// Package agentkey reads the agent's private key and signs with it. The key
// sits in a locked page outside the Go heap, and it cannot be printed, logged
// or serialised.
package agentkey

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"syscall"

	"github.com/Vasant18/whimsey/internal/statefs"
)

// Reason is why a key file is refused. It is one of these words and never holds
// text from the file.
type Reason string

const (
	NotRegular    Reason = "not_regular"
	Link          Reason = "link"
	OthersCanRead Reason = "others_can_read"
	WrongSize     Reason = "wrong_size"
	WrongEncoding Reason = "wrong_encoding"
	Unreadable    Reason = "unreadable"
	// Memory is a key that cannot be kept out of swap and core dumps.
	Memory Reason = "memory"
)

var messages = map[Reason]string{
	NotRegular:    "it is not a regular file",
	Link:          "it is a link",
	OthersCanRead: "others have access to it, or it has a second name, or it is another user's",
	WrongSize:     "it is not one base64 line of a 32-byte seed",
	WrongEncoding: "it is not the base64 of a 32-byte seed",
	Unreadable:    "it cannot be read",
	Memory:        "the key cannot be locked in memory with core dumps off",
}

// Refusal is a key file that is not used.
type Refusal struct{ Reason Reason }

func (r *Refusal) Error() string { return "agentkey: the key file is refused: " + messages[r.Reason] }

const (
	// A seed is 32 bytes, so its base64 is 44 characters, and one newline may follow.
	textLen = 44
	maxFile = textLen + 1

	// The page holds the seed, then scratch for the decoded seed and the text.
	seedEnd    = ed25519.SeedSize
	scratchAt  = seedEnd
	seedRoom   = 36
	textAt     = scratchAt + seedRoom
	pageNeeded = textAt + maxFile
)

// Tests replace these.
var (
	mlock     = syscall.Mlock
	munmap    = syscall.Munmap
	setrlimit = syscall.Setrlimit
)

type holder struct {
	mu   sync.RWMutex
	page []byte
	id   string
}

// Key is the agent's private key. Its zero value signs nothing.
type Key struct {
	// A function, so that a printer that walks fields by reflection finds only
	// an address.
	open func() *holder
}

const redacted = "agentkey.Key{}"

var errSerialise = errors.New("agentkey: a key is never serialised")

func (Key) Format(f fmt.State, _ rune)   { io.WriteString(f, redacted) }
func (Key) String() string               { return redacted }
func (Key) GoString() string             { return redacted }
func (Key) LogValue() slog.Value         { return slog.StringValue(redacted) }
func (Key) MarshalJSON() ([]byte, error) { return nil, errSerialise }
func (Key) MarshalText() ([]byte, error) { return nil, errSerialise }
func (Key) GobEncode() ([]byte, error)   { return nil, errSerialise }

func refuse(reason Reason) error { return &Refusal{reason} }

// Read reads a key file as `veilctl agent keygen` writes it: the base64 of the
// 32-byte seed, on one line. The file is a regular file of this user that no one
// else can reach, and not a link.
func Read(path string) (Key, error) {
	if err := setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{}); err != nil {
		return Key{}, refuse(Memory)
	}
	page, err := syscall.Mmap(-1, 0, syscall.Getpagesize(), syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_ANON|syscall.MAP_PRIVATE)
	if err != nil {
		return Key{}, refuse(Memory)
	}
	if mlock(page) != nil {
		munmap(page)
		return Key{}, refuse(Memory)
	}
	h, err := load(path, page)
	if err != nil {
		clear(page)
		munmap(page)
		return Key{}, err
	}
	return Key{func() *holder { return h }}, nil
}

func load(path string, page []byte) (*holder, error) {
	n, err := statefs.ReadPrivateFileInto(path, page[textAt:textAt+maxFile])
	switch {
	case errors.Is(err, statefs.ErrLink):
		return nil, refuse(Link)
	case errors.Is(err, statefs.ErrNotRegular):
		return nil, refuse(NotRegular)
	case errors.Is(err, statefs.ErrNotPrivate):
		return nil, refuse(OthersCanRead)
	case errors.Is(err, statefs.ErrTooBig):
		return nil, refuse(WrongSize)
	case err != nil:
		return nil, refuse(Unreadable)
	}
	text := page[textAt : textAt+n]
	switch {
	case n != textLen && n != maxFile:
		return nil, refuse(WrongSize)
	case n == maxFile && text[textLen] != '\n':
		return nil, refuse(WrongEncoding)
	}
	text = text[:textLen]
	// The decoder skips line breaks, so the alphabet is checked first.
	for i, c := range text {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/' || c == '=' && i == textLen-1) {
			return nil, refuse(WrongEncoding)
		}
	}
	scratch := page[scratchAt : scratchAt+seedRoom]
	if m, err := base64.StdEncoding.Strict().Decode(scratch, text); err != nil || m != ed25519.SeedSize {
		return nil, refuse(WrongEncoding)
	}
	copy(page[:seedEnd], scratch)
	priv := ed25519.NewKeyFromSeed(page[:seedEnd])
	sum := sha256.Sum256(priv[ed25519.SeedSize:])
	clear(priv)
	clear(page[scratchAt:pageNeeded])
	return &holder{page: page, id: hex.EncodeToString(sum[:8])}, nil
}

// ID names the key as AgentShield does: 16 hex digits of the SHA-256 of the
// public key.
func (k Key) ID() string {
	if k.open == nil {
		return ""
	}
	return k.open().id
}

// Sign signs msg. It returns nil for a key that is closed.
func (k Key) Sign(msg []byte) []byte {
	if k.open == nil {
		return nil
	}
	h := k.open()
	h.mu.RLock()
	defer h.mu.RUnlock()
	if h.page == nil {
		return nil
	}
	// The standard library's signer caches by address and cannot take memory
	// outside the heap, so the expanded key is made for the one signature.
	priv := ed25519.NewKeyFromSeed(h.page[:seedEnd])
	defer clear(priv)
	return ed25519.Sign(priv, msg)
}

// Close overwrites the key and gives the page back. Closing twice is harmless.
func (k Key) Close() {
	if k.open == nil {
		return
	}
	h := k.open()
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.page != nil {
		clear(h.page)
		// Unmapping also unlocks.
		munmap(h.page)
		h.page = nil
	}
}
