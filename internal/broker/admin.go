//go:build unix

package broker

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Vasant18/whimsey/internal/chain"
	"github.com/Vasant18/whimsey/internal/held"
	"github.com/Vasant18/whimsey/internal/lease"
	"github.com/Vasant18/whimsey/internal/mint"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/safeout"
	"github.com/Vasant18/whimsey/internal/statefs"
	"github.com/Vasant18/whimsey/internal/vault"
)

// Init makes the vault and the chain of an empty data directory, and returns
// the public checkpoint key. deliver is given the shares of a shamir vault.
func Init(o Options, key vault.KeyOptions, deliver func(shares []string) error) (ed25519.PublicKey, error) {
	dir, err := statefs.Create(o.DataDir)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	lock, err := dir.Lock()
	if err != nil {
		return nil, fmt.Errorf("broker: %w", err)
	}
	defer lock.Close()
	names, err := dir.Names()
	if err != nil {
		return nil, err
	}
	if slices.ContainsFunc(names, func(n string) bool { return n != "lock" }) {
		return nil, ErrNotEmpty
	}
	var shares []string
	defer func() {
		// A refused init leaves no empty folder to refuse the next one; this
		// removes nothing that holds a file.
		_ = os.Remove(filepath.Join(o.DataDir, "vault"))
	}()
	public, err := vault.Init(o.DataDir, lock, o.Clock, key, func(s vault.Shares) error {
		shares = s.Reveal()
		return deliver(shares)
	})
	if err != nil {
		return nil, err
	}
	v, err := vault.Open(o.DataDir, lock, o.Clock)
	if err != nil {
		return nil, err
	}
	defer v.Close()
	switch key.Source {
	case vault.SourcePassphrase:
		err = v.UnsealPassphrase(key.Passphrase)
	case vault.SourceKeyFile:
		err = v.UnsealKeyFile(key.KeyFile)
	case vault.SourceShamir:
		for _, line := range shares[:key.Threshold] {
			if _, _, err = v.UnsealShare(vault.Hide([]byte(line))); err != nil {
				break
			}
		}
	}
	if err != nil {
		return nil, err
	}
	c, err := chain.Create(o.DataDir, lock, v, o.Clock, map[string]any{"source": string(key.Source)})
	if err != nil {
		return nil, err
	}
	return public, c.Close()
}

// ErrNotEmpty is a data directory that already holds something.
var ErrNotEmpty = errors.New("broker: the data directory is not empty")

// Source says how the vault is unsealed.
func (b *Broker) Source() (vault.Source, error) { return b.vault.Source() }

func (b *Broker) UnsealPassphrase(passphrase vault.Hidden) error {
	b.op.Lock()
	defer b.op.Unlock()
	if err := b.vault.UnsealPassphrase(passphrase); err != nil {
		return err
	}
	return b.opened()
}

func (b *Broker) UnsealKeyFile(path string) error {
	b.op.Lock()
	defer b.op.Unlock()
	if err := b.vault.UnsealKeyFile(path); err != nil {
		return err
	}
	return b.opened()
}

// UnsealShare takes one share. The vault is open when have reaches need.
func (b *Broker) UnsealShare(line vault.Hidden) (have, need int, err error) {
	b.op.Lock()
	defer b.op.Unlock()
	have, need, err = b.vault.UnsealShare(line)
	if err != nil || b.vault.Sealed() {
		return have, need, err
	}
	return have, need, b.opened()
}

// opened does what must be done before the first call after an unseal. A
// failure seals the vault again.
func (b *Broker) opened() (err error) {
	defer func() {
		if err != nil {
			b.vault.Seal()
		}
	}()
	// Asked first: the checkpoint names the records and forgets them.
	span, inherited := b.chain.Inherited()
	if err := b.chain.Checkpoint(); err != nil {
		return err
	}
	history := &leaseHistory{}
	report, err := chain.Verify(b.dataDir, chain.Options{Each: history.add})
	if err != nil {
		return err
	}
	b.mu.Lock()
	b.warnings = nil
	b.mu.Unlock()
	if inherited {
		b.warn("records %d to %d were found unsigned at start and are not proven", span.From, span.To)
	}
	for _, s := range report.Unproven {
		b.warn("records %d to %d are unproven: they may have been written by someone else", s.From, s.To)
	}
	holds, err := b.vault.Held()
	if err != nil {
		return err
	}
	for _, d := range chain.Compare(b.chain.Credentials(), holds) {
		b.warn("credential %s: the chain records version %d and the vault holds version %d; it may have been removed or put back",
			d.Name, d.Recorded.Version, d.Held.Version)
	}
	source, err := b.vault.Source()
	if err != nil {
		return err
	}
	// Before any call is served, so that no answer returns what was lent.
	if err := b.knowLeases(); err != nil {
		return err
	}
	if _, err := b.chain.Append(chain.KindVaultUnseal, map[string]any{"source": string(source)}); err != nil {
		return err
	}
	b.endOnOpen(history)
	b.ready.Store(true)
	return nil
}

// Seal drops the keys and the minted tokens. It always takes effect.
func (b *Broker) Seal() {
	b.ready.Store(false)
	// A lease being made gives up and revokes.
	b.stopLending()()
	if !b.vault.Sealed() {
		if source, err := b.vault.Source(); err == nil {
			_ = b.record(chain.KindVaultSeal, map[string]any{"source": string(source)})
		}
		if err := b.chain.Checkpoint(); err != nil {
			b.logf("no checkpoint was signed before sealing: %v", err)
		}
	}
	b.vault.Seal()
	b.minter.Forget()
}

// entryID is the ID of a credential the unsealed vault holds.
func (b *Broker) entryID(name string) (string, bool) {
	holds, err := b.vault.Held()
	if err != nil {
		return "", false
	}
	for _, h := range holds {
		if h.Name == name {
			return h.ID, true
		}
	}
	return "", false
}

// RefreshStart records, for mint, that a refresh token is about to be offered.
func (b *Broker) RefreshStart(name string, from int64) error {
	id, ok := b.entryID(name)
	if !ok {
		return errors.New("broker: no such credential")
	}
	return b.record(chain.KindCredRefreshStart, map[string]any{"name": name, "id": id, "from_version": from})
}

// RefreshDone records what is stored after an exchange.
func (b *Broker) RefreshDone(name string, from, to int64) error {
	id, ok := b.entryID(name)
	if !ok {
		return errors.New("broker: no such credential")
	}
	return b.record(chain.KindCredRefreshDone, map[string]any{"name": name, "id": id, "from_version": from, "to_version": to})
}

// vaultError is a vault's refusal as an operator may see it.
func (b *Broker) vaultError(err error) error {
	switch {
	case errors.Is(err, vault.ErrSealed):
		return errSealed
	case errors.Is(err, vault.ErrExists):
		return refuse(model.CodeBadRequest, "a credential with that name exists")
	case errors.Is(err, vault.ErrNotFound):
		return refuse(model.CodeNotFound, "there is no credential with that name")
	case errors.Is(err, vault.ErrNothingToConfirm):
		return refuse(model.CodeBadRequest, "no new version is waiting to be confirmed")
	case errors.Is(err, vault.ErrDamaged):
		return refuse(model.CodeInternal, "the vault is damaged or was tampered with")
	}
	// The vault's texts name kinds and fields, never what was read.
	return refuse(model.CodeBadRequest, safeout.Line(err.Error()))
}

func credentialBody(i vault.Info) map[string]any {
	origins := []any{}
	for _, o := range i.Origins {
		origins = append(origins, o)
	}
	return map[string]any{"name": i.Name, "id": i.ID, "kind": string(i.Kind), "version": i.Version, "origins": origins}
}

// CredentialAdd seals a new credential. secret is the JSON document of its kind,
// which the caller overwrites.
func (b *Broker) CredentialAdd(name string, kind vault.Kind, origins, allowPrivate []string, secret []byte) (vault.Info, error) {
	b.op.Lock()
	defer b.op.Unlock()
	if !b.usable() {
		return vault.Info{}, errSealed
	}
	return b.add(name, kind, origins, allowPrivate, secret)
}

// add seals and records a new credential; b.op is held.
func (b *Broker) add(name string, kind vault.Kind, origins, allowPrivate []string, secret []byte) (vault.Info, error) {
	info, err := b.vault.Add(name, kind, origins, allowPrivate, secret)
	if err != nil {
		return vault.Info{}, b.vaultError(err)
	}
	if err := b.record(chain.KindCredAdd, credentialBody(info)); err != nil {
		if failed := b.vault.Remove(name); failed != nil {
			b.logf("a credential that was not recorded is still there: %v", failed)
		}
		return vault.Info{}, err
	}
	b.found(name)
	return info, nil
}

// CredentialRotate adds a version, used from now on.
func (b *Broker) CredentialRotate(name string, secret []byte) (vault.Info, error) {
	b.op.Lock()
	defer b.op.Unlock()
	if !b.usable() {
		return vault.Info{}, errSealed
	}
	return b.rotate(name, secret)
}

// rotate seals and records a new version; b.op is held.
func (b *Broker) rotate(name string, secret []byte) (vault.Info, error) {
	info, err := b.vault.Rotate(name, secret)
	if err != nil {
		return vault.Info{}, b.vaultError(err)
	}
	if err := b.record(chain.KindCredRotate, credentialBody(info)); err != nil {
		return info, err
	}
	b.found(name)
	return info, nil
}

// CredentialSignIn exchanges the code of a sign-in and seals the refresh token:
// as a new credential to the destinations given, or with renew as a new version
// of the named one, which keeps its own. The token never leaves the server.
func (b *Broker) CredentialSignIn(ctx context.Context, name string, origins, allowPrivate []string, renew bool,
	s mint.SignIn) (vault.Info, error) {
	b.op.Lock()
	defer b.op.Unlock()
	if !b.usable() {
		return vault.Info{}, errSealed
	}
	// All that can be refused is refused before the code is spent.
	var to *mint.Destinations
	held, err := b.info(name)
	switch {
	case renew && err != nil:
		return vault.Info{}, err
	case renew && held.Kind != vault.KindOAuthRefresh:
		return vault.Info{}, refuse(model.CodeBadRequest, "only an oauth-refresh credential is renewed by a sign-in")
	case renew && len(origins)+len(allowPrivate) > 0:
		return vault.Info{}, refuse(model.CodeBadRequest, "a renewed credential keeps its destinations")
	case !renew && err == nil:
		return vault.Info{}, refuse(model.CodeBadRequest, "a credential with that name exists already")
	case !renew:
		if err := vault.CheckNew(name, vault.KindOAuthRefresh, origins, allowPrivate); err != nil {
			return vault.Info{}, refuse(model.CodeBadRequest, err.Error())
		}
		to = &mint.Destinations{Origins: origins, AllowPrivate: allowPrivate}
	}
	document, err := b.minter.SignIn(ctx, name, s, to)
	if err != nil {
		return vault.Info{}, b.asModel(err)
	}
	defer clear(document)
	if renew {
		return b.rotate(name, document)
	}
	return b.add(name, vault.KindOAuthRefresh, origins, allowPrivate, document)
}

func (b *Broker) info(name string) (vault.Info, error) {
	list, err := b.vault.List()
	if err != nil {
		return vault.Info{}, b.vaultError(err)
	}
	for _, i := range list {
		if i.Name == name {
			return i, nil
		}
	}
	return vault.Info{}, refuse(model.CodeNotFound, "there is no credential with that name")
}

// CredentialConfirm erases the versions before the newest one.
func (b *Broker) CredentialConfirm(name string) (vault.Info, error) {
	b.op.Lock()
	defer b.op.Unlock()
	if !b.usable() {
		return vault.Info{}, errSealed
	}
	if err := b.vault.Confirm(name); err != nil {
		return vault.Info{}, b.vaultError(err)
	}
	info, err := b.info(name)
	if err != nil {
		return vault.Info{}, err
	}
	return info, b.record(chain.KindCredConfirm, credentialBody(info))
}

// users are the connections that use a credential.
func (b *Broker) users(credential string) []string {
	var names []string
	for name, l := range *b.links.Load() {
		if l.conn.Credential == credential {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}

func (b *Broker) erase(info vault.Info, answer string) error {
	if err := b.vault.Remove(info.Name); err != nil {
		return b.vaultError(err)
	}
	b.minter.Forget()
	body := credentialBody(info)
	body["provider_answer"] = answer
	return b.record(chain.KindCredRevoke, body)
}

// CredentialRemove erases a credential no connection uses.
func (b *Broker) CredentialRemove(name string) error {
	b.op.Lock()
	defer b.op.Unlock()
	if !b.usable() {
		return errSealed
	}
	info, err := b.info(name)
	if err != nil {
		return err
	}
	if users := b.users(name); len(users) > 0 {
		return refuse(model.CodeBadRequest, "the credential is used by "+strings.Join(users, ", "))
	}
	return b.erase(info, "not asked: removed")
}

// Revoked is what became of one credential.
type Revoked struct {
	Name string `json:"name"`
	// Reached is false where the provider was to be told and was not.
	Reached bool   `json:"reached"`
	Answer  string `json:"answer"`
	// Leases from it that cannot be revoked and still work.
	Leases []LeaseEnded `json:"leases,omitempty"`
}

// Revoke tells the provider where it can be told, and erases. An empty
// connection means every credential.
func (b *Broker) Revoke(ctx context.Context, connection string) ([]Revoked, error) {
	b.op.Lock()
	defer b.op.Unlock()
	if !b.usable() {
		return nil, errSealed
	}
	var names []string
	cas := map[string][]byte{}
	for _, l := range *b.links.Load() {
		cas[l.conn.Credential] = l.ca
	}
	if connection == "" {
		holds, err := b.vault.Held()
		if err != nil {
			return nil, b.vaultError(err)
		}
		for _, h := range holds {
			names = append(names, h.Name)
		}
	} else {
		l := b.link(connection)
		if l == nil {
			return nil, refuse(model.CodeNotFound, "there is no connection with that name")
		}
		names = []string{l.conn.Credential}
	}
	// A lease being made now gives up, and no approval given for a waiting one
	// serves afterwards, so none outlives the credential.
	defer b.stopLending()()
	unended := b.endRequests(func(c held.Call) bool {
		l := b.link(c.Connection)
		// A connection that is away may come back with the same credential.
		return connection == "" || l == nil || slices.Contains(names, l.conn.Credential)
	})
	// A caller that hangs up must not leave a revoke half done.
	whole := context.WithoutCancel(ctx)
	out := []Revoked{}
	if connection == "" {
		// Also the leases of a credential that is gone already.
		gone := map[string]bool{}
		for _, l := range b.leases.List() {
			if !slices.Contains(names, l.Credential) {
				gone[l.Credential] = true
			}
		}
		for _, name := range slices.Sorted(maps.Keys(gone)) {
			r := Revoked{Name: name, Reached: true, Answer: "the credential was gone already"}
			r.lent(b.endLeases(whole, byCredential, func(l lease.Lease) bool { return l.Credential == name }))
			out = append(out, r)
		}
	}
	// Every lease first: an erase that fails stops the loop below.
	lent := map[string][]LeaseEnded{}
	for _, name := range names {
		lent[name] = b.endLeases(whole, byCredential, func(l lease.Lease) bool { return l.Credential == name })
	}
	for _, name := range names {
		info, err := b.info(name)
		if err != nil {
			var e *model.Error
			if len(lent[name]) == 0 || !errors.As(err, &e) || e.Code != model.CodeNotFound {
				return out, err
			}
			// Its leases are still told of: a session outlives its key.
			r := Revoked{Name: name, Reached: true, Answer: "the credential was gone already"}
			r.lent(lent[name])
			out = append(out, r)
			continue
		}
		r := Revoked{Name: name, Reached: true, Answer: "the provider has no call for this: revoke it in the provider's settings"}
		switch asked, err := b.minter.Revoke(whole, name, cas[name]); {
		case err != nil:
			r.Reached, r.Answer = false, "the provider was not reached: the token may still work there"
			b.logf("revoking %s: %v", name, err)
		case asked:
			r.Answer = "the provider revoked the refresh token"
		case info.Kind == vault.KindAWSAccessKey:
			r.Reached, r.Answer = false, "AWS still holds the access key: deactivate or delete it in IAM"
		case info.Kind == vault.KindOAuthRefresh:
			// A refresh token lives on at a provider that has no call to end it.
			r.Reached, r.Answer = false, "the provider has no call for this: the token may still work there until the app is removed in the provider's settings"
		}
		r.lent(lent[name])
		if err := b.erase(info, r.Answer); err != nil {
			return out, err
		}
		out = append(out, r)
	}
	return out, unended
}

// lent adds how the revokes of a credential's leases went. Those that cannot be
// revoked are given back, with what an operator can do.
func (r *Revoked) lent(leases []LeaseEnded) {
	n, failed := 0, 0
	for _, e := range leases {
		switch e.Outcome {
		case endImpossible:
			r.Leases = append(r.Leases, e)
			continue
		case endRevoked:
		default:
			failed++
		}
		n++
	}
	if n > 0 {
		r.Answer += fmt.Sprintf("; %d of %d leases from it revoked", n-failed, n)
	}
	if failed > 0 {
		r.Reached = false
		r.Answer += ": see lease list"
	}
	if len(r.Leases) > 0 {
		r.Reached = false
		r.Answer += fmt.Sprintf("; %d AWS leases from it cannot be revoked and work until AWS ends them", len(r.Leases))
	}
}

// HeldView is a held or unresolved call, never its content.
type HeldView struct {
	ID         string `json:"id"`
	Agent      string `json:"agent"`
	Connection string `json:"connection"`
	Tool       string `json:"tool"`
	State      string `json:"state"`
	Reason     string `json:"reason,omitempty"`
	ExpiresMs  int64  `json:"expires_ms,omitempty"`
}

// Calls lists held and unresolved calls, or only those pending or unresolved.
func (b *Broker) Calls(pending, unresolved bool) []HeldView {
	out := []HeldView{}
	b.mu.Lock()
	open := maps.Clone(b.unresolved)
	b.mu.Unlock()
	for _, c := range b.held.List() {
		_, unknown := open[c.ID]
		if pending && c.State != held.Pending || unresolved && !unknown {
			continue
		}
		delete(open, c.ID)
		out = append(out, HeldView{c.ID, c.Agent, c.Connection, c.Tool, string(c.State), c.Reason, c.ExpiresMs})
	}
	if pending {
		return out
	}
	for _, id := range slices.Sorted(maps.Keys(open)) {
		u := open[id]
		// A listed held call that is not unresolved was shown above.
		out = append(out, HeldView{ID: id, Agent: u.Agent, Connection: u.Connection, Tool: u.Tool, State: string(held.OutcomeUnknown)})
	}
	return out
}

// Resolve closes an unknown outcome after someone checked at the provider.
func (b *Broker) Resolve(id string, sent bool) error {
	b.op.Lock()
	defer b.op.Unlock()
	if !b.usable() {
		return errSealed
	}
	b.mu.Lock()
	_, open := b.unresolved[id]
	b.mu.Unlock()
	if !open {
		return refuse(model.CodeNotFound, "there is no unresolved call with that ID")
	}
	outcome, state := "not_sent", held.Failed
	if sent {
		outcome, state = "sent", held.Done
	}
	if err := b.record(chain.KindCallResolved, map[string]any{"call_id": id, "outcome": outcome, "by": "operator"}); err != nil {
		return err
	}
	b.mu.Lock()
	delete(b.unresolved, id)
	b.mu.Unlock()
	if c, ok := b.held.Get(id); ok && c.State == held.OutcomeUnknown {
		b.settle(id, state, "resolved")
	}
	return nil
}

// TaintList is every tainted agent.
func (b *Broker) TaintList() []Taint { return b.taint.list() }

// TaintClear removes an agent's taint and records that.
func (b *Broker) TaintClear(agent string) error {
	b.op.Lock()
	defer b.op.Unlock()
	if !b.usable() {
		return errSealed
	}
	if !model.ValidAgentName(agent) {
		return refuse(model.CodeBadRequest, "not an agent name")
	}
	// Recorded first: a cleared taint is never one nobody knows of.
	if err := b.record(chain.KindTaintClear, map[string]any{"agent": agent, "by": "operator"}); err != nil {
		return err
	}
	cleared, err := b.taint.clear(agent)
	if err != nil {
		return err
	}
	if !cleared {
		return refuse(model.CodeNotFound, "that agent is not tainted")
	}
	return nil
}

// Rekey seals the vault under a new key. Held calls stay: their key moves with
// the rest.
func (b *Broker) Rekey(key vault.KeyOptions, deliver func([]string) error) error {
	b.op.Lock()
	defer b.op.Unlock()
	if !b.usable() {
		return errSealed
	}
	err := b.vault.Rekey(key, func(s vault.Shares) error { return deliver(s.Reveal()) })
	if errors.Is(err, vault.ErrOldFilesRemain) {
		b.warn("the new key is in use; files sealed under the old one remain until the next unseal")
		err = nil
	}
	if err != nil {
		return b.vaultError(err)
	}
	holds, err := b.vault.Held()
	if err != nil {
		return b.vaultError(err)
	}
	return b.record(chain.KindVaultRekey, map[string]any{"source": string(key.Source), "entries": int64(len(holds))})
}

// RotateLogKey changes the checkpoint key and returns the new public one.
func (b *Broker) RotateLogKey() (ed25519.PublicKey, error) {
	b.op.Lock()
	defer b.op.Unlock()
	if !b.usable() {
		return nil, errSealed
	}
	public, err := b.chain.Rotate()
	if err != nil {
		b.logf("rotating the checkpoint key: %v", err)
		if public == nil {
			return nil, refuse(model.CodeChainUnavailable, "the checkpoint key cannot be changed")
		}
		b.warn("the checkpoint key is changed, but the change is not finished")
	}
	return public, nil
}

// ConnectionView is one loaded connection.
type ConnectionView struct {
	Name       string `json:"name"`
	Connector  string `json:"connector"`
	Credential string `json:"credential"`
	Version    string `json:"version"`
	// NeedsReconnect is a refresh token that may be spent.
	NeedsReconnect bool `json:"needs_reconnect,omitempty"`
}

// Report is the broker's state for an operator.
type Report struct {
	Sealed      bool             `json:"sealed"`
	Source      string           `json:"source"`
	Connections []ConnectionView `json:"connections"`
	Held        int              `json:"held"`
	Unresolved  int              `json:"unresolved"`
	Records     int64            `json:"records"`
	Warnings    []string         `json:"warnings,omitempty"`
}

// Report describes the broker now.
func (b *Broker) Report() Report {
	r := Report{Sealed: !b.usable(), Connections: []ConnectionView{}}
	if source, err := b.vault.Source(); err == nil {
		r.Source = string(source)
	}
	links := *b.links.Load()
	for _, name := range slices.Sorted(maps.Keys(links)) {
		c := links[name].conn
		r.Connections = append(r.Connections, ConnectionView{name, c.Connector, c.Credential, c.Version, b.isLost(c.Credential)})
	}
	r.Held = len(b.Calls(true, false))
	r.Records, _ = b.chain.Head()
	b.mu.Lock()
	r.Unresolved, r.Warnings = len(b.unresolved), slices.Clone(b.warnings)
	b.mu.Unlock()
	return r
}
