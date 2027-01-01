//go:build unix

// Package broker runs each call: who asks, what would happen, whether it may,
// and only then the provider. It holds no secret of its own.
package broker

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Vasant18/whimsey/internal/chain"
	"github.com/Vasant18/whimsey/internal/clock"
	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/egress"
	"github.com/Vasant18/whimsey/internal/held"
	"github.com/Vasant18/whimsey/internal/lease"
	"github.com/Vasant18/whimsey/internal/mint"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/safeout"
	"github.com/Vasant18/whimsey/internal/scan"
	"github.com/Vasant18/whimsey/internal/shield"
	"github.com/Vasant18/whimsey/internal/statefs"
	"github.com/Vasant18/whimsey/internal/token"
	"github.com/Vasant18/whimsey/internal/vault"
)

const (
	stateDir = "state"
	// Long polls that wait at AgentShield at once.
	maxWaiters = 32
)

// Shield is what a *shield.Client does for the broker.
type Shield interface {
	Authorize(ctx context.Context, agent token.Claims, tree []byte) (shield.Decision, error)
	Wait(ctx context.Context, approval string, d time.Duration) (shield.Status, error)
}

// Options are what a broker runs with.
type Options struct {
	DataDir  string
	Clock    clock.Clock
	Shield   Shield
	Registry *connector.Registry
	Network  egress.Options
	Limits   Limits
	// Recipient is who an export is sealed to; nil refuses every export.
	Recipient *vault.Recipient
	// TaintWindow is how long an agent stays tainted after untrusted content.
	TaintWindow time.Duration
	// Log takes one line that is already safe to print.
	Log func(string)
}

// Link is one connection as loaded, with the content of its ca_file.
type Link struct {
	Connection connector.Connection
	CA         []byte
}

type link struct {
	conn  connector.Connection
	ca    []byte
	tools map[string]connector.Tool
}

// Broker is safe for concurrent use.
type Broker struct {
	dataDir   string
	clock     clock.Clock
	shield    Shield
	registry  *connector.Registry
	logLine   func(string)
	recipient *vault.Recipient

	lock   *statefs.Lock
	vault  *vault.Vault
	chain  *chain.Chain
	held   *held.Store
	leases *lease.Store
	state  *statefs.Dir
	net    *egress.Client
	minter *mint.Minter
	taint  *taint
	limits *limits
	uses   *uses

	// ready is true once the vault is unsealed and what that needs is done.
	ready  atomic.Bool
	closed atomic.Bool
	// op serialises unseal, rekey, credential and configuration changes.
	op      sync.Mutex
	links   atomic.Pointer[map[string]*link]
	keys    keyLocks
	holding sync.Mutex // check of the held limits and the add
	waiters chan struct{}
	large   sync.Mutex // held while a large answer is read

	// The limits of leases, and the seal and record of each one.
	leasing    sync.Mutex
	issuing    map[string]string // by agent and connection, the ID being made
	leaseEpoch atomic.Uint64     // bumped under leasing when leases or credentials are revoked
	revoking   int
	connected  bool // connections were loaded; guarded by op
	sweeps     sync.WaitGroup

	mu         sync.Mutex
	ran        map[string]bool       // held calls the chain shows were run
	unresolved map[string]Unresolved // writes whose outcome is not known
	lost       map[string]bool       // credentials whose refresh token may be spent
	atOnce     map[string]int        // calls under way, by agent and connection
	warnings   []string
	refusals   map[refusalKey]*refusal
	flushed    time.Time
	ending     map[string]bool      // leases being ended aside
	tried      map[string]time.Time // when a lease's revoke last failed
	withheld   map[string]bool      // revoked unsent, with no record of it yet
	unfiled    map[string]unfiled   // not sent, not revoked and not sealed
	// crash is for tests: it stops a call where the process could die.
	crash func(point string)
}

// Unresolved is a write that may or may not have reached its provider.
type Unresolved struct {
	ID         string `json:"id"`
	Agent      string `json:"agent"`
	Connection string `json:"connection"`
	Tool       string `json:"tool"`
}

// New opens a data directory, sealed. Close lets go of it.
func New(o Options) (_ *Broker, err error) {
	if o.DataDir == "" || o.Clock == nil || o.Shield == nil || o.Registry == nil {
		return nil, errors.New("broker: a data directory, a clock, AgentShield and the connectors are needed")
	}
	if o.Limits == (Limits{}) {
		o.Limits = DefaultLimits
	}
	if o.TaintWindow <= 0 {
		o.TaintWindow = time.Hour
	}
	if o.Log == nil {
		o.Log = func(string) {}
	}
	b := &Broker{
		dataDir: o.DataDir, clock: o.Clock, shield: o.Shield, registry: o.Registry, logLine: o.Log,
		net: egress.New(o.Network), recipient: o.Recipient, waiters: make(chan struct{}, maxWaiters),
		ran: map[string]bool{}, unresolved: map[string]Unresolved{}, lost: map[string]bool{}, atOnce: map[string]int{},
		refusals: map[refusalKey]*refusal{}, flushed: o.Clock.Now(),
		issuing: map[string]string{}, ending: map[string]bool{}, tried: map[string]time.Time{}, withheld: map[string]bool{},
		unfiled: map[string]unfiled{},
	}
	defer func() {
		if err != nil {
			b.release()
		}
	}()
	data, err := statefs.Open(o.DataDir)
	if err != nil {
		return nil, fmt.Errorf("broker: the data directory: %w", err)
	}
	defer data.Close()
	if b.lock, err = data.Lock(); err != nil {
		return nil, fmt.Errorf("broker: %w", err)
	}
	if b.vault, err = vault.Open(o.DataDir, b.lock, o.Clock); err != nil {
		return nil, err
	}
	if b.chain, err = chain.Open(o.DataDir, b.lock, b.vault, o.Clock); err != nil {
		return nil, err
	}
	if b.held, err = held.Open(o.DataDir, b.lock); err != nil {
		return nil, err
	}
	if b.leases, err = lease.Open(o.DataDir, b.lock); err != nil {
		return nil, err
	}
	if b.state, err = data.Sub(stateDir); err != nil {
		return nil, err
	}
	if _, err := b.state.RemoveTemporary(); err != nil {
		return nil, err
	}
	if b.taint, err = openTaint(b.state, o.Clock, o.TaintWindow); err != nil {
		return nil, err
	}
	if b.limits, err = openLimits(b.state, o.Clock, o.Limits); err != nil {
		return nil, err
	}
	if b.uses, err = openUses(b.state, o.Clock); err != nil {
		return nil, err
	}
	b.minter = mint.New(b.vault, b.net, o.Clock, b)
	b.links.Store(&map[string]*link{})
	if err := b.recover(); err != nil {
		return nil, err
	}
	return b, nil
}

func (b *Broker) release() {
	if b.chain != nil {
		if err := b.chain.Close(); err != nil {
			b.logf("the chain was not closed cleanly: %v", err)
		}
	}
	if b.vault != nil {
		if err := b.vault.Close(); err != nil {
			b.logf("the vault was not closed cleanly: %v", err)
		}
	}
	if b.minter != nil {
		b.minter.Forget()
	}
	if b.held != nil {
		b.held.Close()
	}
	if b.leases != nil {
		b.leases.Close()
	}
	if b.state != nil {
		b.state.Close()
	}
	if b.lock != nil {
		b.lock.Close()
	}
}

// Close signs off the chain, seals the vault and lets go of the directory.
func (b *Broker) Close() {
	if !b.closed.CompareAndSwap(false, true) {
		return
	}
	b.ready.Store(false)
	// No sweep starts once this is taken after closed is set.
	b.mu.Lock()
	b.mu.Unlock()
	b.sweeps.Wait()
	b.flushRefusals()
	b.release()
}

// logf writes one line that drives no terminal and holds no secret.
func (b *Broker) logf(format string, args ...any) {
	line := fmt.Sprintf(format, args...)
	if b.vault != nil {
		if hits, err := b.vault.Known().Find(line); len(hits) > 0 || errors.Is(err, scan.ErrTooMuch) {
			line = "a log line was withheld: it may hold a secret"
		}
	}
	line, _ = scan.Redact(line)
	b.logLine(safeout.Line(line))
}

func (b *Broker) warn(format string, args ...any) {
	text := safeout.Line(fmt.Sprintf(format, args...))
	b.mu.Lock()
	b.warnings = append(b.warnings, text)
	b.mu.Unlock()
	b.logf("warning: %s", text)
}

// usable reports whether calls may be made at all.
func (b *Broker) usable() bool { return b.ready.Load() && !b.vault.Sealed() }

// Ready says why calls cannot be served, or "" if they can.
func (b *Broker) Ready() model.Code {
	switch {
	case !b.usable():
		return model.CodeSealed
	case b.chain.Tick() != nil:
		return model.CodeChainUnavailable
	}
	return ""
}

// SetConnections replaces every connection, or none. A change while running is
// recorded.
func (b *Broker) SetConnections(list []Link) error {
	b.op.Lock()
	defer b.op.Unlock()
	next := map[string]*link{}
	for _, l := range list {
		c := l.Connection
		if next[c.Name] != nil {
			return fmt.Errorf("connection %s: listed twice", safeout.Line(c.Name))
		}
		if c.RecordContent {
			return fmt.Errorf("connection %s: record_content is not built yet", safeout.Line(c.Name))
		}
		tools, err := b.registry.Tools(c)
		if err != nil {
			return err
		}
		next[c.Name] = &link{conn: c, ca: slices.Clone(l.CA), tools: tools}
	}
	old := *b.links.Load()
	if b.started() {
		for _, name := range slices.Sorted(maps.Keys(next)) {
			l := next[name]
			if o := old[name]; o == nil || o.conn.Version != l.conn.Version {
				if err := b.record(chain.KindConnectorEnable, connectorBody(l.conn)); err != nil {
					return err
				}
			}
		}
		for _, name := range slices.Sorted(maps.Keys(old)) {
			if next[name] == nil {
				if err := b.record(chain.KindConnectorDisable, connectorBody(old[name].conn)); err != nil {
					return err
				}
			}
		}
	}
	b.links.Store(&next)
	b.connected = true
	if b.usable() {
		b.endUncovered()
	}
	return nil
}

// started reports whether connections were loaded before, so that the load at
// start is not recorded as a change.
func (b *Broker) started() bool { return len(*b.links.Load()) > 0 || b.usable() }

func connectorBody(c connector.Connection) map[string]any {
	return map[string]any{"connection": c.Name, "connector": c.Connector, "connection_version": c.Version}
}

func (b *Broker) link(name string) *link { return (*b.links.Load())[name] }

// for_ is the connection as one agent's call sees it.
func (l *link) forAgent(agent string) connector.Connection {
	c := l.conn
	c.Agent = agent
	return c
}

// keyLocks serialises the work on one call or one effect.
type keyLocks struct {
	mu    sync.Mutex
	locks map[string]*keyLock
}

type keyLock struct {
	sync.Mutex
	users int
}

func (k *keyLocks) lock(key string) (unlock func()) {
	k.mu.Lock()
	if k.locks == nil {
		k.locks = map[string]*keyLock{}
	}
	l := k.locks[key]
	if l == nil {
		l = &keyLock{}
		k.locks[key] = l
	}
	l.users++
	k.mu.Unlock()
	l.Lock()
	var once sync.Once
	return func() {
		once.Do(func() {
			l.Unlock()
			k.mu.Lock()
			defer k.mu.Unlock()
			if l.users--; l.users == 0 {
				delete(k.locks, key)
			}
		})
	}
}

func (b *Broker) stop(point string) {
	if b.crash != nil {
		b.crash(point)
	}
}
