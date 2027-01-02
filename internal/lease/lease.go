//go:build unix

// Package lease keeps the credentials that are lent, one sealed file each, until
// they are revoked or the provider has ended them.
package lease

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"slices"
	"strings"
	"sync"

	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/statefs"
	"github.com/Vasant18/whimsey/internal/strictjson"
	"github.com/Vasant18/whimsey/internal/vault"
)

const (
	schemaName = "whimsey.lease/1"
	dirName    = "leases"
	// Room for a CA file of a megabyte, twice encoded.
	maxFile = 4 << 20
	// Far more than can be live; more means the folder is not what it was.
	maxFiles = 1000
)

// The providers that lend.
const (
	GitHub = "github"
	AWS    = "aws"
)

var (
	ErrNotFound = errors.New("lease: no such lease")
	ErrDamaged  = errors.New("lease: a lease file is damaged or was tampered with")
)

// Lease is what is known of a lease without opening it.
type Lease struct {
	ID, Agent, Connection, Grant, Credential, Provider string
	// EndsMs is when the lease ends; DiesMs when the provider ends what was lent.
	CreatedMs, EndsMs, DiesMs int64

	// These two change while a lease lives, and each change seals it anew.
	RevokeFailed bool
	Ended        bool // its end was recorded
}

// Revocable reports whether Whimsey can end what the lease lent. No AWS call
// ends one role session.
func (l Lease) Revocable() bool { return l.Provider == GitHub }

// Secret is what is sealed: enough to revoke what was lent, or to say how it can
// be denied, and to know it again.
type Secret struct {
	// A GitHub installation token, or the session token of an AWS session.
	Token        []byte            `json:"token"`
	BaseURL      string            `json:"base_url,omitempty"`
	CA           []byte            `json:"ca,omitempty"`
	Origins      []string          `json:"origins,omitempty"`
	Private      []string          `json:"allow_private,omitempty"`
	Repositories []string          `json:"repositories,omitempty"`
	Permissions  map[string]string `json:"permissions,omitempty"`

	// An AWS session.
	KeyID     []byte   `json:"access_key_id,omitempty"`
	SecretKey []byte   `json:"secret_access_key,omitempty"`
	SessionID string   `json:"assumed_role_id,omitempty"` // what a role policy can deny
	RoleARN   string   `json:"role_arn,omitempty"`
	Region    string   `json:"region,omitempty"`
	S3Read    []string `json:"s3_read,omitempty"`
	S3Write   []string `json:"s3_write,omitempty"`
	LogGroups []string `json:"log_groups,omitempty"`
}

// Values are every part of what was lent, none of which may show again.
func (s Secret) Values() [][]byte {
	if s.KeyID == nil {
		return [][]byte{s.Token}
	}
	return [][]byte{s.KeyID, s.SecretKey, s.Token}
}

// Format keeps a secret out of anything that is printed.
func (Secret) Format(f fmt.State, _ rune) { io.WriteString(f, "[secret]") }

// Wipe overwrites what was lent.
func (s *Secret) Wipe() {
	for _, v := range s.Values() {
		clear(v)
	}
}

// complete reports whether a secret holds what a lease of the provider needs.
func (s Secret) complete(provider string) bool {
	if len(s.Token) == 0 {
		return false
	}
	if provider == AWS {
		return len(s.KeyID) > 0 && len(s.SecretKey) > 0 && s.SessionID != "" && s.RoleARN != ""
	}
	return len(s.Origins) > 0
}

// Sealer is what a *vault.Vault does for leases.
type Sealer interface {
	SealLease(bound []any, plain []byte) (key, payload vault.Box, err error)
	OpenLease(bound []any, key, payload vault.Box) ([]byte, error)
}

type file struct {
	Schema       string    `json:"schema"`
	ID           string    `json:"id"`
	Agent        string    `json:"agent"`
	Connection   string    `json:"connection"`
	Grant        string    `json:"grant"`
	Credential   string    `json:"credential"`
	Provider     string    `json:"provider"`
	CreatedMs    int64     `json:"created_ms"`
	EndsMs       int64     `json:"ends_ms"`
	DiesMs       int64     `json:"provider_ends_ms"`
	RevokeFailed bool      `json:"revoke_failed,omitempty"`
	Ended        bool      `json:"ended,omitempty"`
	Key          vault.Box `json:"key"`
	Payload      vault.Box `json:"payload"`
}

func (f file) lease() Lease {
	return Lease{f.ID, f.Agent, f.Connection, f.Grant, f.Credential, f.Provider, f.CreatedMs, f.EndsMs, f.DiesMs, f.RevokeFailed, f.Ended}
}

func written(l Lease, key, payload vault.Box) file {
	return file{schemaName, l.ID, l.Agent, l.Connection, l.Grant, l.Credential, l.Provider, l.CreatedMs, l.EndsMs, l.DiesMs,
		l.RevokeFailed, l.Ended, key, payload}
}

// Every plain field of the file is in the additional data.
func bound(l Lease) []any {
	return []any{l.ID, l.Agent, l.Connection, l.Grant, l.Credential, l.Provider, l.CreatedMs, l.EndsMs, l.DiesMs,
		l.RevokeFailed, l.Ended}
}

func (l Lease) valid() bool {
	return model.ValidCallID(l.ID) && model.ValidAgentName(l.Agent) && model.ValidConnectionName(l.Connection) &&
		model.ValidConnectionName(l.Grant) && model.ValidCredentialName(l.Credential) && (l.Provider == GitHub || l.Provider == AWS) &&
		l.CreatedMs > 0 && l.EndsMs > l.CreatedMs && l.DiesMs >= l.EndsMs
}

// parse reads one file, which must be of the lease named.
func parse(data []byte, id string) (file, error) {
	var f file
	if err := strictjson.Unmarshal(data, maxFile, &f); err != nil {
		return file{}, fmt.Errorf("%w: %w", ErrDamaged, err)
	}
	if f.Schema != schemaName || f.ID != id || !f.lease().valid() {
		return file{}, ErrDamaged
	}
	return f, nil
}

// Store is the leases of one data directory, safe for concurrent use.
type Store struct {
	mu     sync.Mutex
	dir    *statefs.Dir
	leases map[string]Lease
}

// Open reads every lease. One that cannot be read stops it.
func Open(dataDir string, lock *statefs.Lock) (*Store, error) {
	if lock == nil {
		return nil, errors.New("lease: take the data directory's lock first")
	}
	data, err := statefs.Open(dataDir)
	if err != nil {
		return nil, fmt.Errorf("lease: the data directory: %w", err)
	}
	defer data.Close()
	dir, err := data.Sub(dirName)
	if err != nil {
		return nil, fmt.Errorf("lease: %w", err)
	}
	s := &Store{dir: dir, leases: map[string]Lease{}}
	if err := s.load(); err != nil {
		dir.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) load() error {
	if _, err := s.dir.RemoveTemporary(); err != nil {
		return err
	}
	names, err := s.dir.Names()
	if err != nil {
		return err
	}
	if len(names) > maxFiles {
		return fmt.Errorf("lease: %d files, over the limit of %d", len(names), maxFiles)
	}
	for _, name := range names {
		id, ok := strings.CutSuffix(name, ".json")
		if !ok || !model.ValidCallID(id) {
			return fmt.Errorf("%w: a file that is not a lease", ErrDamaged)
		}
		f, err := s.read(id)
		if err != nil {
			return fmt.Errorf("%s: %w", id, err)
		}
		s.leases[id] = f.lease()
	}
	return nil
}

func (s *Store) read(id string) (file, error) {
	data, err := s.dir.ReadFile(id+".json", maxFile)
	if errors.Is(err, fs.ErrNotExist) {
		return file{}, ErrNotFound
	}
	if err != nil {
		return file{}, fmt.Errorf("%w: %w", ErrDamaged, err)
	}
	return parse(data, id)
}

func (s *Store) write(f file) error {
	data, err := json.Marshal(f)
	if err != nil {
		return err
	}
	return s.dir.WriteFile(f.ID+".json", data)
}

// Add seals a lease and returns once it is on disk.
func (s *Store) Add(l Lease, secret Secret, sealer Sealer) error {
	if !l.valid() || !secret.complete(l.Provider) {
		return errors.New("lease: a lease without all it needs")
	}
	plain, err := json.Marshal(secret)
	if err != nil {
		return err
	}
	defer clear(plain)
	key, payload, err := sealer.SealLease(bound(l), plain)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, taken := s.leases[l.ID]; taken {
		return errors.New("lease: that ID is taken")
	}
	if len(s.leases) >= maxFiles {
		return fmt.Errorf("lease: over the limit of %d files", maxFiles)
	}
	if err := s.write(written(l, key, payload)); err != nil {
		return err
	}
	s.leases[l.ID] = l
	return nil
}

func (s *Store) Get(id string) (Lease, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	l, ok := s.leases[id]
	return l, ok
}

// List returns every lease, the oldest first.
func (s *Store) List() []Lease {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Lease
	for _, l := range s.leases {
		out = append(out, l)
	}
	slices.SortFunc(out, func(a, b Lease) int {
		if a.CreatedMs != b.CreatedMs {
			return int(min(max(a.CreatedMs-b.CreatedMs, -1), 1))
		}
		return strings.Compare(a.ID, b.ID)
	})
	return out
}

// Secret opens what a lease lent. The caller wipes it.
func (s *Store) Secret(id string, sealer Sealer) (Secret, error) {
	s.mu.Lock()
	l, ok := s.leases[id]
	if !ok {
		s.mu.Unlock()
		return Secret{}, ErrNotFound
	}
	f, err := s.read(id)
	s.mu.Unlock()
	if err != nil {
		return Secret{}, err
	}
	plain, err := openSealed(l, f, sealer)
	if err != nil {
		return Secret{}, err
	}
	defer clear(plain)
	var out Secret
	if err := strictjson.Unmarshal(plain, maxFile, &out); err != nil || !out.complete(l.Provider) {
		return Secret{}, ErrDamaged
	}
	return out, nil
}

// openSealed opens a file's seal. What the lease is, is taken from memory; the two
// fields that change are the file's, which the seal holds it to.
func openSealed(l Lease, f file, sealer Sealer) ([]byte, error) {
	l.RevokeFailed, l.Ended = f.RevokeFailed, f.Ended
	plain, err := sealer.OpenLease(bound(l), f.Key, f.Payload)
	if errors.Is(err, vault.ErrDamaged) {
		return nil, ErrDamaged
	}
	return plain, err
}

// Mark records that a revoke failed, or that the end was recorded, and seals the
// lease anew. It is held in memory even where it cannot be written, so that the
// revoke is tried again.
func (s *Store) Mark(id string, revokeFailed, ended bool, sealer Sealer) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	l, ok := s.leases[id]
	if !ok {
		return ErrNotFound
	}
	l.RevokeFailed, l.Ended = revokeFailed, ended
	s.leases[id] = l
	f, err := s.read(id)
	if err != nil {
		return err
	}
	plain, err := openSealed(l, f, sealer)
	if err != nil {
		return err
	}
	defer clear(plain)
	key, payload, err := sealer.SealLease(bound(l), plain)
	if err != nil {
		return err
	}
	return s.write(written(l, key, payload))
}

// Remove forgets a lease.
func (s *Store) Remove(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.leases[id]; !ok {
		return ErrNotFound
	}
	if err := s.dir.Remove(id + ".json"); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	delete(s.leases, id)
	return nil
}

func (s *Store) Close() error { return s.dir.Close() }
