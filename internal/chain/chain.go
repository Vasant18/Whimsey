//go:build unix

package chain

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/Vasant18/whimsey/internal/clock"
	"github.com/Vasant18/whimsey/internal/statefs"
	"github.com/Vasant18/whimsey/internal/strictjson"
	"github.com/Vasant18/whimsey/internal/vault"
)

var (
	ErrExists = errors.New("chain: there is a chain here already")
	// ErrBroken follows a failed write. Opening again cuts off what was half
	// written.
	ErrBroken = errors.New("chain: a write failed; nothing more is written until a restart")
	// ErrUnsigned is a record that would be one too many without a checkpoint.
	ErrUnsigned = errors.New("chain: no checkpoint can be signed, so no more records are written")

	errClosed = errors.New("chain: closed")
)

// signEvery is how long a new record waits for a checkpoint.
const signEvery = time.Minute

// Signer keeps the checkpoint key. A *vault.Vault is one.
type Signer interface {
	SigningKey() (int64, ed25519.PublicKey, error)
	Sign(version int64, message []byte) ([]byte, error)
	RotateSigningKey() (int64, ed25519.PublicKey, error)
	ConfirmSigningKey() error
}

type appender interface {
	Append([]byte) error
	Truncate(int64) error
	Close() error
}

// Tests replace this.
var openLog = func(dir *statefs.Dir, name string) (appender, error) {
	log, err := dir.Append(name)
	if err != nil {
		return nil, err // not a nil *Log, which would pass for a log
	}
	return log, nil
}

// Chain is the one writer of a data directory's chain. It is safe for
// concurrent use.
type Chain struct {
	mu                   sync.Mutex
	dir                  *statefs.Dir
	records, checkpoints appender
	signer               Signer
	clock                clock.Clock

	seq, signed int64 // the last record, and the last one a checkpoint signs
	head        string
	signedMs    int64
	keys        []ed25519.PublicKey // the last is in use
	version     int64               // the signer's version of it, 0 until found
	inherited   *Span               // unsigned records found by Open, not yet named
	recoveries  int64               // log.recovery records after the last checkpoint
	recovered   bool
	credentials map[string]Credential
	broken      error
}

// Create starts the chain of a new data directory with its vault.init record and
// a checkpoint. The vault is unsealed.
func Create(dataDir string, lock *statefs.Lock, signer Signer, clk clock.Clock, body map[string]any) (*Chain, error) {
	if lock == nil {
		return nil, errors.New("chain: take the data directory's lock first")
	}
	version, key, err := signer.SigningKey()
	if err != nil {
		return nil, fmt.Errorf("chain: the checkpoint key: %w", err)
	}
	data, err := statefs.Open(dataDir)
	if err != nil {
		return nil, fmt.Errorf("chain: the data directory: %w", err)
	}
	defer data.Close()
	dir, err := data.Sub(chainDirName)
	if err != nil {
		return nil, fmt.Errorf("chain: %w", err)
	}
	c := &Chain{dir: dir, signer: signer, clock: clk, head: zeroHash, keys: []ed25519.PublicKey{key}, version: version,
		credentials: map[string]Credential{}}
	if err := c.start(body); err != nil {
		c.closeFiles()
		return nil, err
	}
	return c, nil
}

func (c *Chain) start(body map[string]any) error {
	if _, err := c.dir.RemoveTemporary(); err != nil {
		return err
	}
	names, err := c.dir.Names()
	if err != nil {
		return err
	}
	if len(names) != 0 {
		return ErrExists
	}
	if err := c.dir.WriteFile(keysName, encodeKeys(c.keys)); err != nil {
		return err
	}
	if err := c.openLogs(); err != nil {
		return err
	}
	if _, err := c.Append(KindVaultInit, body); err != nil {
		return err
	}
	return c.Checkpoint()
}

func (c *Chain) openLogs() (err error) {
	if c.records, err = openLog(c.dir, recordsName); err != nil {
		return err
	}
	c.checkpoints, err = openLog(c.dir, checkpointsName)
	return err
}

func (c *Chain) closeFiles() error {
	var errs []error
	if c.records != nil {
		errs = append(errs, c.records.Close())
	}
	if c.checkpoints != nil {
		errs = append(errs, c.checkpoints.Close())
	}
	return errors.Join(append(errs, c.dir.Close())...)
}

// Open checks the whole chain, cuts off a torn last line and carries it on. A
// damaged chain is left exactly as it is. Unsigned records after the last
// checkpoint are not taken on trust: see Inherited.
func Open(dataDir string, lock *statefs.Lock, signer Signer, clk clock.Clock) (*Chain, error) {
	if lock == nil {
		return nil, errors.New("chain: take the data directory's lock first")
	}
	dir, err := openDir(dataDir)
	if err != nil {
		return nil, err
	}
	c := &Chain{dir: dir, signer: signer, clock: clk}
	if err := c.load(); err != nil {
		c.closeFiles()
		return nil, err
	}
	return c, nil
}

func (c *Chain) load() error {
	if _, err := c.dir.RemoveTemporary(); err != nil {
		return err
	}
	r, err := read(c.dir, walker{})
	if err != nil {
		return err
	}
	if !r.listedAsRead() {
		return damaged("%s does not list the keys the records show", keysName)
	}
	c.seq, c.head, c.signed, c.signedMs, c.keys = r.seq, r.head, r.last.Seq, r.last.TimeMs, r.keys()
	c.recoveries, c.inherited, c.credentials = r.exempt, inherited(r.last.Seq, r.open), r.versions
	// While sealed this waits for the first write or checkpoint.
	if err := c.trust(); err != nil && !errors.Is(err, vault.ErrSealed) {
		return err
	}
	if err := c.openLogs(); err != nil {
		return err
	}
	if r.records.torn() {
		if err := c.records.Truncate(r.records.read); err != nil {
			return err
		}
		c.recovered = true
	}
	if r.checkpoints.torn() {
		if err := c.checkpoints.Truncate(r.checkpoints.read); err != nil {
			return err
		}
		c.recovered = true
	}
	if len(r.listed) < len(c.keys) {
		return c.dir.WriteFile(keysName, encodeKeys(c.keys))
	}
	return nil
}

// inherited is the range of the unsigned records that nothing names yet.
func inherited(signed int64, open []unsigned) *Span {
	var span *Span
	for i, record := range open {
		if record.signed || record.named {
			continue
		}
		seq := signed + 1 + int64(i)
		if span == nil {
			span = &Span{From: seq}
		}
		span.To, span.AfterClose = seq, span.AfterClose || record.afterClose
	}
	return span
}

// Inherited is the range of unsigned records Open found, if any. Verify goes on
// reporting them as unproven. Read it before the first checkpoint.
func (c *Chain) Inherited() (Span, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.inherited == nil {
		return Span{}, false
	}
	return *c.inherited, true
}

func (c *Chain) key() ed25519.PublicKey { return c.keys[len(c.keys)-1] }

// find looks up the signer's version of the key in use. After an interrupted
// change of key it is not the newest.
func (c *Chain) find() (int64, error) {
	newest, public, err := c.signer.SigningKey()
	if err != nil {
		return 0, err
	}
	if public.Equal(c.key()) {
		return newest, nil
	}
	probe := []byte("whimsey key probe v1\x00")
	for v := newest - 1; v >= 1; v-- {
		signature, err := c.signer.Sign(v, probe)
		if errors.Is(err, vault.ErrSealed) {
			return 0, err
		}
		if err == nil && ed25519.Verify(c.key(), probe, signature) {
			return v, nil
		}
	}
	return 0, fmt.Errorf("%w: the vault does not hold the key this chain is signed with", ErrWrongKey)
}

// trust makes sure, once, that the chain is this vault's.
func (c *Chain) trust() error {
	if c.version != 0 {
		return nil
	}
	version, err := c.find()
	c.version = version
	return err
}

// use signs with the key in use.
func (c *Chain) use(message []byte) ([]byte, error) {
	if err := c.trust(); err != nil {
		return nil, err
	}
	signature, err := c.signature(c.version, c.key(), message)
	if err == nil || errors.Is(err, vault.ErrSealed) {
		return signature, err
	}
	// The version may have moved; look again.
	c.version = 0
	if err := c.trust(); err != nil {
		return nil, err
	}
	return c.signature(c.version, c.key(), message)
}

// signature signs with the key in use, and checks what it was given.
func (c *Chain) signature(version int64, key ed25519.PublicKey, message []byte) ([]byte, error) {
	signature, err := c.signer.Sign(version, message)
	if err != nil {
		return nil, err
	}
	if !ed25519.Verify(key, message, signature) {
		return nil, fmt.Errorf("%w: the signature is not by that key", ErrWrongKey)
	}
	return signature, nil
}

// Append writes one record and returns once it is on disk. A body holds only the
// types strictjson.Canonical takes: integers are int64.
func (c *Chain) Append(kind Kind, body map[string]any) (Record, error) {
	switch {
	case kind.ofTheChain() || !kinds[kind]:
		return Record{}, errors.New("chain: not a kind of record that can be appended")
	case body == nil:
		return Record{}, errors.New("chain: a record needs a body")
	}
	text, err := strictjson.Canonical(body)
	if err != nil {
		return Record{}, fmt.Errorf("chain: the body: %w", err)
	}
	if len(text) > maxBody {
		return Record{}, fmt.Errorf("chain: the body is %d bytes, over the limit of %d", len(text), maxBody)
	}
	name, held, isCredential, err := credential(kind, body)
	if err != nil {
		return Record{}, fmt.Errorf("chain: %w", err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.room(); err != nil {
		return Record{}, err
	}
	record, err := c.write(kind, string(text), c.now())
	if err != nil {
		return Record{}, err
	}
	if isCredential {
		apply(c.credentials, kind, name, held)
	}
	// The record is on disk, so a failure here is not this call's. One to sign
	// is tried again, and at the limit it stops the chain.
	if c.due() {
		_ = c.sign()
	}
	return record, nil
}

func (c *Chain) now() int64 { return c.clock.Now().UnixMilli() }

// room checks that one more record may be written.
func (c *Chain) room() error {
	if c.broken != nil {
		return c.broken
	}
	if err := c.trust(); err != nil && !errors.Is(err, vault.ErrSealed) {
		return err
	}
	if c.seq-c.signed-c.recoveries >= maxTail {
		if err := c.sign(); err != nil {
			return fmt.Errorf("%w: %w", ErrUnsigned, err)
		}
	}
	return nil
}

// next is the record that would follow the last one.
func (c *Chain) next(kind Kind, body string, timeMs int64) Record {
	r := Record{Seq: c.seq + 1, Prev: c.head, TimeMs: timeMs, Kind: kind, Body: body}
	r.Hash = r.sum()
	return r
}

// write adds a record, signed if the vault is unsealed.
func (c *Chain) write(kind Kind, body string, timeMs int64) (Record, error) {
	r := c.next(kind, body, timeMs)
	signature, err := c.use(recordMessage(r.Hash))
	switch {
	case err == nil:
		r.Sig = encodeKey(signature)
	case !errors.Is(err, vault.ErrSealed) || kind.mustBeSigned():
		return Record{}, fmt.Errorf("chain: the record cannot be signed: %w", err)
	}
	return r, c.put(r)
}

func (c *Chain) put(r Record) error {
	if err := c.records.Append(append(r.encode(), '\n')); err != nil {
		c.broken = fmt.Errorf("%w: %w", ErrBroken, err)
		return c.broken
	}
	c.seq, c.head = r.Seq, r.Hash
	return nil
}

// name records that the unsigned records found at the start are not vouched for,
// before a checkpoint covers them.
func (c *Chain) name() error {
	if c.inherited == nil {
		return nil
	}
	body := encode(recovery{c.inherited.From, c.inherited.To})
	if _, err := c.write(KindLogRecovery, string(body), c.now()); err != nil {
		return err
	}
	c.inherited, c.recoveries = nil, c.recoveries+1
	return nil
}

// due reports whether there is something to sign and it is time to.
func (c *Chain) due() bool {
	age := c.now() - c.signedMs
	// A clock that went back says nothing about how long it has been.
	return c.seq > c.signed && (c.seq-c.signed-c.recoveries >= maxTail || age >= signEvery.Milliseconds() || age < 0)
}

// sign writes a checkpoint of the head, if it has none.
func (c *Chain) sign() error {
	if c.seq == c.signed {
		return nil
	}
	if err := c.name(); err != nil {
		return err
	}
	now := c.now()
	signature, err := c.use(checkpointMessage(c.seq, c.head, now))
	if err != nil {
		return err
	}
	line := newCheckpoint(c.seq, c.head, now, c.key(), signature).encode()
	if err := c.checkpoints.Append(append(line, '\n')); err != nil {
		c.broken = fmt.Errorf("%w: %w", ErrBroken, err)
		return c.broken
	}
	c.signed, c.signedMs, c.recoveries = c.seq, now, 0
	return nil
}

// Checkpoint signs what is new. Call it after unsealing, which also checks that
// the chain is the vault's, and before sealing.
func (c *Chain) Checkpoint() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.broken != nil {
		return c.broken
	}
	if _, err := c.find(); err != nil {
		return err
	}
	return c.sign()
}

// Tick signs what has waited a minute. The server calls it every few seconds.
func (c *Chain) Tick() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.broken != nil {
		return c.broken
	}
	if !c.due() {
		return nil
	}
	return c.sign()
}

// Head is the number and hash of the last record.
func (c *Chain) Head() (int64, string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.seq, c.head
}

// Recovered reports that Open cut off a torn line.
func (c *Chain) Recovered() bool { return c.recovered }

// Close writes the signed record of a clean shutdown, signs it and lets go of
// the files. Close the chain before the vault is sealed. An error means the last
// records are unsigned.
func (c *Chain) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if errors.Is(c.broken, errClosed) {
		return nil
	}
	err := c.broken
	if err == nil {
		err = c.markClosed()
	}
	c.broken = errClosed
	return errors.Join(err, c.closeFiles())
}

func (c *Chain) markClosed() error {
	_, err := c.find()
	switch {
	// Sealed with everything signed is a shutdown with nothing left to say.
	case errors.Is(err, vault.ErrSealed):
		return c.sign()
	case err != nil:
		return err
	}
	if err := c.room(); err != nil {
		return err
	}
	// Any doubt is recorded first: the close is the last thing written.
	if err := c.name(); err != nil {
		return err
	}
	if _, err := c.write(KindLogClose, "{}", c.now()); err != nil {
		return err
	}
	return c.sign()
}
