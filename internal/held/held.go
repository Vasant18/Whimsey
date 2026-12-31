//go:build unix

// Package held keeps calls that wait for a person, one sealed file each. What
// is held in memory is the truth while the process runs: a file changed under it
// changes nothing.
package held

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"sync"

	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/statefs"
	"github.com/Vasant18/whimsey/internal/strictjson"
	"github.com/Vasant18/whimsey/internal/vault"
)

// State is where a held call is in its life.
type State string

const (
	Pending        State = "pending"
	Executing      State = "executing"
	Done           State = "done"
	Failed         State = "failed"
	OutcomeUnknown State = "outcome_unknown"
	Cancelled      State = "cancelled"
)

const (
	schemaName = "whimsey.held/1"
	dirName    = "held"
	// A tree of at most 1 MiB, in base64url, with room for the rest.
	maxFile = 2 << 20
)

var (
	ErrNotFound = errors.New("held: no such call")
	ErrDamaged  = errors.New("held: a held call's file is damaged or was tampered with")
)

// Call is one held call, without its sealed content.
type Call struct {
	ID, Agent, Connection, Tool, Approval, EffectSHA256 string
	CreatedMs, ExpiresMs                                int64
	State                                               State
	Reason                                              string
	// What a lease call keeps of its result: never what was lent.
	LeaseID     string
	LeaseEndsMs int64
}

// Sealer is what a *vault.Vault does for held calls.
type Sealer interface {
	SealPayload(bound []any, plain []byte) (key, payload vault.Box, err error)
	OpenPayload(bound []any, key, payload vault.Box) ([]byte, error)
}

type file struct {
	Schema       string    `json:"schema"`
	ID           string    `json:"id"`
	Agent        string    `json:"agent"`
	Connection   string    `json:"connection"`
	Tool         string    `json:"tool"`
	Approval     string    `json:"approval"`
	EffectSHA256 string    `json:"effect_sha256"`
	CreatedMs    int64     `json:"created_ms"`
	ExpiresMs    int64     `json:"expires_ms"`
	State        State     `json:"state"`
	Reason       string    `json:"reason,omitempty"`
	LeaseID      string    `json:"lease_id,omitempty"`
	LeaseEndsMs  int64     `json:"lease_ends_ms,omitempty"`
	Key          vault.Box `json:"key"`
	Payload      vault.Box `json:"payload"`
}

// The state and the reason change during a call's life and are left out.
func bound(c Call) []any {
	return []any{c.ID, c.Agent, c.Connection, c.Tool, c.Approval, c.EffectSHA256, c.CreatedMs, c.ExpiresMs}
}

// Store is the held calls of one data directory, safe for concurrent use.
type Store struct {
	mu    sync.Mutex
	dir   *statefs.Dir
	calls map[string]Call
}

// Open reads every held call. One that cannot be read stops it.
func Open(dataDir string, lock *statefs.Lock) (*Store, error) {
	if lock == nil {
		return nil, errors.New("held: take the data directory's lock first")
	}
	data, err := statefs.Open(dataDir)
	if err != nil {
		return nil, fmt.Errorf("held: the data directory: %w", err)
	}
	defer data.Close()
	dir, err := data.Sub(dirName)
	if err != nil {
		return nil, fmt.Errorf("held: %w", err)
	}
	s := &Store{dir: dir, calls: map[string]Call{}}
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
	for _, name := range names {
		id, ok := strings.CutSuffix(name, ".json")
		if !ok || !model.ValidCallID(id) {
			return fmt.Errorf("%w: a file that is not a held call", ErrDamaged)
		}
		f, err := s.read(id)
		if err != nil {
			return err
		}
		s.calls[id] = f.call()
	}
	return nil
}

func (f file) call() Call {
	return Call{f.ID, f.Agent, f.Connection, f.Tool, f.Approval, f.EffectSHA256, f.CreatedMs, f.ExpiresMs, f.State, f.Reason,
		f.LeaseID, f.LeaseEndsMs}
}

func (s *Store) read(id string) (file, error) {
	data, err := s.dir.ReadFile(id+".json", maxFile)
	if errors.Is(err, fs.ErrNotExist) {
		return file{}, ErrNotFound
	}
	if err != nil {
		return file{}, fmt.Errorf("%w: %w", ErrDamaged, err)
	}
	var f file
	if err := strictjson.Unmarshal(data, maxFile, &f); err != nil {
		return file{}, fmt.Errorf("%w: %w", ErrDamaged, err)
	}
	states := []State{Pending, Executing, Done, Failed, OutcomeUnknown, Cancelled}
	if f.Schema != schemaName || f.ID != id || !slices.Contains(states, f.State) || f.Approval == "" ||
		!model.ValidAgentName(f.Agent) || !heldFor(f.Connection, f.Tool) {
		return file{}, ErrDamaged
	}
	return f, nil
}

// heldFor allows the reserved connection for the vault export alone.
func heldFor(connection, tool string) bool {
	if connection == model.ReservedConnection {
		return tool == model.ExportTool
	}
	return model.ValidConnectionName(connection) && model.ValidToolName(tool)
}

func (s *Store) write(f file) error {
	data, err := json.Marshal(f)
	if err != nil {
		return err
	}
	return s.dir.WriteFile(f.ID+".json", data)
}

// Add seals a new call's tree and returns once it is on disk.
func (s *Store) Add(c Call, tree []byte, sealer Sealer) error {
	if !model.ValidCallID(c.ID) || strictjson.Hash(tree) != c.EffectSHA256 {
		return errors.New("held: a call without an ID, or a tree that is not the one it names")
	}
	key, payload, err := sealer.SealPayload(bound(c), tree)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, taken := s.calls[c.ID]; taken {
		return errors.New("held: that ID is taken")
	}
	f := file{schemaName, c.ID, c.Agent, c.Connection, c.Tool, c.Approval, c.EffectSHA256,
		c.CreatedMs, c.ExpiresMs, c.State, c.Reason, c.LeaseID, c.LeaseEndsMs, key, payload}
	if err := s.write(f); err != nil {
		return err
	}
	s.calls[c.ID] = c
	return nil
}

func (s *Store) Get(id string) (Call, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.calls[id]
	return c, ok
}

// List returns every call, the oldest first.
func (s *Store) List() []Call {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Call
	for _, c := range s.calls {
		out = append(out, c)
	}
	slices.SortFunc(out, func(a, b Call) int {
		if a.CreatedMs != b.CreatedMs {
			return int(min(max(a.CreatedMs-b.CreatedMs, -1), 1))
		}
		return strings.Compare(a.ID, b.ID)
	})
	return out
}

// SetState returns once the new state is on disk, and changes nothing if it
// cannot be written.
func (s *Store) SetState(id string, state State, reason string) error {
	return s.change(id, func(c *Call) { c.State, c.Reason = state, reason })
}

// Begin moves a waiting call to executing, and says false if it waits no longer.
func (s *Store) Begin(id string) (began bool, err error) {
	err = s.change(id, func(c *Call) {
		if began = c.State == Pending; began {
			c.State, c.Reason = Executing, ""
		}
	})
	return began && err == nil, err
}

// End cancels a call that still waits. Unlike SetState it holds in this process
// even where it cannot be written.
func (s *Store) End(id, reason string) (ended bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.calls[id]
	if !ok || c.State != Pending {
		return false, nil
	}
	f, err := s.read(id)
	c.State, c.Reason = Cancelled, reason
	s.calls[id] = c
	if err != nil {
		return true, err
	}
	return true, s.write(file{schemaName, c.ID, c.Agent, c.Connection, c.Tool, c.Approval, c.EffectSHA256,
		c.CreatedMs, c.ExpiresMs, c.State, c.Reason, c.LeaseID, c.LeaseEndsMs, f.Key, f.Payload})
}

// SetLease keeps the ID and the end of the lease a call was given.
func (s *Store) SetLease(id, lease string, endsMs int64) error {
	return s.change(id, func(c *Call) { c.LeaseID, c.LeaseEndsMs = lease, endsMs })
}

func (s *Store) change(id string, with func(*Call)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.calls[id]
	if !ok {
		return ErrNotFound
	}
	f, err := s.read(id)
	if err != nil {
		return err
	}
	with(&c)
	// What the file says about the call is not taken: only its sealed parts.
	next := file{schemaName, c.ID, c.Agent, c.Connection, c.Tool, c.Approval, c.EffectSHA256,
		c.CreatedMs, c.ExpiresMs, c.State, c.Reason, c.LeaseID, c.LeaseEndsMs, f.Key, f.Payload}
	if err := s.write(next); err != nil {
		return err
	}
	s.calls[id] = c
	return nil
}

// Tree opens a call's sealed tree and checks it is the one that was held.
func (s *Store) Tree(id string, sealer Sealer) ([]byte, error) {
	s.mu.Lock()
	c, ok := s.calls[id]
	if !ok {
		s.mu.Unlock()
		return nil, ErrNotFound
	}
	f, err := s.read(id)
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	tree, err := sealer.OpenPayload(bound(c), f.Key, f.Payload)
	if errors.Is(err, vault.ErrDamaged) {
		return nil, ErrDamaged
	}
	if err != nil {
		return nil, err
	}
	if strictjson.Hash(tree) != c.EffectSHA256 {
		return nil, ErrDamaged
	}
	return tree, nil
}

// Remove forgets a call.
func (s *Store) Remove(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.calls[id]; !ok {
		return ErrNotFound
	}
	if err := s.dir.Remove(id + ".json"); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	delete(s.calls, id)
	return nil
}

func (s *Store) Close() error { return s.dir.Close() }
