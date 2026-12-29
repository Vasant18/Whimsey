// Package scan finds secrets in text: the ones Whimsey holds, by fingerprints of
// their pieces, and anything shaped like a known token.
package scan

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
)

const (
	piece = 10 // bytes of a secret that one fingerprint covers
	least = 4  // a shorter secret would match ordinary text
)

var (
	// ErrClosed is a search while there is nothing to search with: the vault is
	// sealed, so no answer can be called clean.
	ErrClosed = errors.New("scan: the secrets are not loaded")
	// ErrTooMuch is text that costs more to decode than one search may spend.
	ErrTooMuch = errors.New("scan: too much to decode")
	// ErrNoMarks is a secret too short to tell from ordinary text, which no
	// search would find.
	ErrNoMarks = errors.New("scan: a secret is too short to be watched for")
)

// Hit is a stored or minted secret, or a piece of one, seen in text.
type Hit struct {
	Label    string // the entry's name
	Encoding string // "plain", "base64", "url", "json" or "hex"
}

type mark struct {
	width int
	roll  uint64
	sum   [sha256.Size]byte
}

// Marks are the fingerprints of one secret. They hold none of it.
type Marks struct {
	label string
	marks []mark
}

// Set is the secrets to look for. It keeps keyed fingerprints of pieces, never
// a secret. It starts closed.
type Set struct {
	key  [32]byte
	base uint64

	mu     sync.RWMutex
	open   bool
	widths map[int]map[uint64]map[[sha256.Size]byte]string // width, rolling hash, keyed sum: label
}

func New() *Set {
	s := &Set{}
	var b [8]byte
	rand.Read(s.key[:]) // never fails: crypto/rand panics instead
	rand.Read(b[:])
	s.base = binary.BigEndian.Uint64(b[:]) | 1
	return s
}

func (*Set) Format(f fmt.State, _ rune) { io.WriteString(f, "[scan]") }

func (s *Set) roll(window []byte) (h uint64) {
	for _, c := range window {
		h = h*s.base + uint64(c)
	}
	return h
}

func (s *Set) sum(window []byte) [sha256.Size]byte {
	h := sha256.New()
	h.Write(s.key[:])
	h.Write(window)
	return [sha256.Size]byte(h.Sum(nil))
}

// Markable reports whether a secret can be fingerprinted. One that cannot must
// not be stored or used.
func Markable(secret []byte) bool {
	found := false
	for i, body := range bodies(secret) {
		found = found || i == 0 && len(body) >= least
		clear(body)
	}
	return found
}

// Mark fingerprints a secret without adding it.
func (s *Set) Mark(label string, secret []byte) (Marks, error) {
	out := Marks{label: label}
	if !Markable(secret) {
		return Marks{}, ErrNoMarks
	}
	for _, body := range bodies(secret) {
		if len(body) < least {
			continue
		}
		width := min(piece, len(body))
		for at := 0; ; at += width {
			// Pieces do not overlap, so none helps to guess the next; the last
			// one ends where the secret does.
			at = min(at, len(body)-width)
			window := body[at : at+width]
			out.marks = append(out.marks, mark{width, s.roll(window), s.sum(window)})
			if at == len(body)-width {
				break
			}
		}
		clear(body)
	}
	return out, nil
}

// bodies are the parts of a secret that tell it from any other, with no white
// space, which a search also leaves out.
func bodies(secret []byte) [][]byte {
	if keys, ok := keyBodies(secret); ok {
		return keys
	}
	out := [][]byte{skipPrefix(compact(secret))}
	if slices.Contains(secret, ' ') {
		// A form writes a space as "+".
		plus := slices.Clone(secret)
		for i, c := range plus {
			if c == ' ' {
				plus[i] = '+'
			}
		}
		out = append(out, skipPrefix(compact(plus)))
		clear(plus)
	}
	return out
}

// skipPrefix leaves out what every token of a kind starts with.
func skipPrefix(secret []byte) []byte {
	skip := 0
	for _, p := range prefixes {
		if len(p) > skip && len(secret) >= len(p) && string(secret[:len(p)]) == p {
			skip = len(p)
		}
	}
	if len(secret) > 3 && string(secret[:3]) == "eyJ" {
		if at := slices.Index(secret, '.'); at >= 0 {
			skip = at + 1
		}
	}
	if len(secret)-skip < 8 {
		return secret
	}
	return secret[skip:]
}

// Keep adds fingerprints. It does not open a closed set.
func (s *Set) Keep(all ...Marks) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.keep(all)
}

func (s *Set) keep(all []Marks) {
	if s.widths == nil {
		s.widths = map[int]map[uint64]map[[sha256.Size]byte]string{}
	}
	for _, m := range all {
		for _, x := range m.marks {
			rolls := s.widths[x.width]
			if rolls == nil {
				rolls = map[uint64]map[[sha256.Size]byte]string{}
				s.widths[x.width] = rolls
			}
			if rolls[x.roll] == nil {
				rolls[x.roll] = map[[sha256.Size]byte]string{}
			}
			if _, ok := rolls[x.roll][x.sum]; !ok {
				rolls[x.roll][x.sum] = m.label
			}
		}
	}
}

// Add marks a secret and keeps it.
func (s *Set) Add(label string, secret []byte) error {
	marks, err := s.Mark(label, secret)
	if err == nil {
		s.Keep(marks)
	}
	return err
}

// Open adds fingerprints and lets the set be searched.
func (s *Set) Open(all ...Marks) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.open = true
	s.keep(all)
}

// Close forgets everything.
func (s *Set) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.open, s.widths = false, nil
}

// Find reports each secret, once for every encoding it is seen in, looking
// through the encodings a provider could plainly give it back in.
func (s *Set) Find(text string) ([]Hit, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if !s.open {
		return nil, ErrClosed
	}
	var hits []Hit
	err := newWork(len(text)).walk([]byte(text), "plain", 0, func(view []byte, encoding string) {
		s.search(compact(view), func(label string, _ [sha256.Size]byte) {
			if h := (Hit{label, encoding}); !slices.Contains(hits, h) {
				hits = append(hits, h)
			}
		})
	})
	if err != nil {
		return hits, err
	}
	return hits, nil
}

// Match is one thing a search turns up, named by what was matched.
type Match struct {
	Label string // the entry's name; empty for a token shape
	sum   [sha256.Size]byte
}

// Found says where a match was seen.
type Found struct {
	Plain    int    // times in the text itself
	Encoding string // of the first view that held it
}

// Matches reports every held secret and every token shape in the text and in
// each decoding of it, so that what two texts hold can be told from what they
// hold only together.
func (s *Set) Matches(text string) (map[Match]Found, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if !s.open {
		return nil, ErrClosed
	}
	out := map[Match]Found{}
	err := newWork(len(text)).walk([]byte(text), "plain", 0, func(view []byte, encoding string) {
		add := func(m Match) {
			f, ok := out[m]
			if !ok {
				f.Encoding = encoding
			}
			if encoding == "plain" {
				f.Plain++
			}
			out[m] = f
		}
		s.search(compact(view), func(label string, sum [sha256.Size]byte) { add(Match{label, sum}) })
		shown := seen(view, nil)
		for _, r := range every(shown) {
			add(Match{sum: s.sum(shown[r[0]:r[1]])})
		}
	})
	return out, err
}

// search rolls a hash of every width over the text. The caller holds mu.
func (s *Set) search(text []byte, hit func(label string, sum [sha256.Size]byte)) {
	for width, rolls := range s.widths {
		if len(text) < width {
			continue
		}
		top := uint64(1)
		for range width {
			top *= s.base
		}
		h := s.roll(text[:width])
		for at := 0; ; at++ {
			if sums, ok := rolls[h]; ok {
				sum := s.sum(text[at : at+width])
				if label, ok := sums[sum]; ok {
					hit(label, sum)
				}
			}
			if at+width == len(text) {
				break
			}
			h = h*s.base + uint64(text[at+width]) - uint64(text[at])*top
		}
	}
}
