//go:build unix

package broker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"

	"github.com/Vasant18/whimsey/internal/chain"
	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/held"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/shield"
	"github.com/Vasant18/whimsey/internal/statefs"
	"github.com/Vasant18/whimsey/internal/strictjson"
	"github.com/Vasant18/whimsey/internal/token"
	"github.com/Vasant18/whimsey/internal/vault"
)

const exportVersion = 1

// Exported is the answer to a request for an export: it waits for a person, or
// it is the file.
type Exported struct {
	CallID    string
	Pending   bool
	Approval  string
	ExpiresMs int64

	File      []byte
	SHA256    string
	Recipient string
	// Signer is the checkpoint key that an import is given.
	Signer  string
	Entries int
}

func staleExport() *model.Error {
	return &model.Error{Code: model.CodeCallStale,
		Message: "the recipient or the credentials changed since the export was asked for; ask again"}
}

// exportJob is the call that stands for one export: who gets it and exactly
// which credentials it holds are what a person approves.
func (b *Broker) exportJob(claims token.Claims, id string, tainted bool) (*job, []vault.Listed, error) {
	listed, err := b.vault.Listed()
	if err != nil {
		return nil, nil, b.vaultError(err)
	}
	vaultID, err := b.vault.ID()
	if err != nil {
		return nil, nil, b.vaultError(err)
	}
	if len(listed) == 0 {
		return nil, nil, refuse(model.CodeBadRequest, "the vault holds no credential to export")
	}
	entries := []any{}
	for _, l := range listed {
		entries = append(entries, map[string]any{"name": l.Name, "id": l.ID, "kind": string(l.Kind), "version": l.Version})
	}
	to := b.recipient.Fingerprint()
	effect := model.Effect{Tool: model.ExportTool, ToolVersion: exportVersion, Risk: model.RiskIrreversible, External: true,
		Fields: map[string]any{"recipient": to, "vault_id": vaultID, "entries": entries}}
	version := hashOf(map[string]any{"recipient": to, "tool_version": int64(exportVersion)})[:16]
	tree, err := model.CallTree(model.Context{
		Connection: model.ReservedConnection, ConnectionVersion: version, Floor: model.FloorAsk, Tainted: tainted,
	}, effect)
	if err != nil {
		return nil, nil, err
	}
	return &job{
		id: id, claims: claims, conn: connector.Connection{Name: model.ReservedConnection, Version: version},
		info: connector.Info{Name: model.ExportTool}, effect: effect, tree: tree, sha: strictjson.Hash(tree),
		floor: model.FloorAsk, tainted: tainted,
	}, listed, nil
}

// Export seals the vault to the configured recipient. It takes a person's
// approval: with no resume ID it asks and holds, and with the ID of an approved
// request it gives the file, once.
func (b *Broker) Export(ctx context.Context, claims token.Claims, resume string) (Exported, error) {
	out, err := b.export(ctx, claims, resume)
	if err != nil {
		return Exported{}, b.asModel(err)
	}
	return out, nil
}

func (b *Broker) export(ctx context.Context, claims token.Claims, resume string) (Exported, error) {
	switch {
	case claims.Bearer() == "" || claims.Agent == "":
		return Exported{}, refuse(model.CodeUnauthenticated, "the call has no verified token")
	case !b.usable():
		return Exported{}, errSealed
	case resume != "":
		return b.resumeExport(ctx, claims, resume)
	case b.recipient == nil:
		return Exported{}, refuse(model.CodeBadRequest, "no [export] recipient is configured")
	// An approval must not be asked for, or spent, on what cannot be recorded.
	case b.chain.Tick() != nil:
		return Exported{}, refuse(model.CodeChainUnavailable, "the record cannot be written")
	}
	if after, ok := b.limits.call(claims.Agent, model.ReservedConnection); !ok {
		return Exported{}, &model.Error{Code: model.CodeRateLimited, Message: "too many calls", RetryAfterS: after}
	}
	j, listed, err := b.exportJob(claims, model.NewCallID(), b.taint.has(claims.Agent))
	if err != nil {
		return Exported{}, err
	}
	unlock := b.keys.lock(claims.Agent + "\x00" + j.sha)
	defer unlock()
	if c, ok := b.alike(j); ok {
		return waiting(c.ID, c.Approval, c.ExpiresMs), nil
	}
	if !b.room(claims.Agent) {
		return Exported{}, b.refused(j, tooManyHeld())
	}
	d, err := b.shield.Authorize(ctx, claims, j.tree)
	switch {
	case err != nil:
		return Exported{}, b.refused(j, b.decided(d, err))
	case d.Action == shield.Hold:
		out, err := b.hold(j, d)
		if err != nil {
			return Exported{}, b.refused(j, err)
		}
		return waiting(out.CallID, out.Approval, out.ExpiresMs), nil
	case d.Action == shield.Run && d.Step == stepApproved && d.Approval != "":
		return b.sealExport(j, d, listed)
	case d.Action == shield.Run:
		return Exported{}, b.refused(j,
			&model.Error{Code: model.CodeFloorNotMet, Message: "a person must approve an export, and none did", Step: d.Step, Rule: d.Rule})
	}
	return Exported{}, b.refused(j, refuse(model.CodeControlPlaneRefused, "AgentShield's answer allows nothing"))
}

func waiting(id, approval string, expiresMs int64) Exported {
	return Exported{CallID: id, Pending: true, Approval: approval, ExpiresMs: expiresMs}
}

func (b *Broker) resumeExport(ctx context.Context, claims token.Claims, id string) (Exported, error) {
	c, err := b.mine(claims, id)
	if err != nil {
		return Exported{}, err
	}
	if c.Connection != model.ReservedConnection || c.Tool != model.ExportTool {
		return Exported{}, errNotFound
	}
	unlockEffect := b.keys.lock(c.Agent + "\x00" + c.EffectSHA256)
	defer unlockEffect()
	unlockCall := b.keys.lock(c.ID)
	defer unlockCall()

	c, ok := b.held.Get(id)
	if !ok {
		return Exported{}, errNotFound
	}
	if c.State != held.Pending {
		return Exported{}, over(c)
	}
	if b.wasRun(c.ID) {
		b.settle(c.ID, held.Done, "")
		return Exported{}, refuse(model.CodeAlreadyRun, "the export was already given")
	}
	if b.clock.Now().UnixMilli() >= c.ExpiresMs {
		return Exported{}, b.cancel(c, reasonExpired, expired())
	}
	if after, ok := b.limits.call(c.Agent, c.Connection); !ok {
		return Exported{}, &model.Error{Code: model.CodeRateLimited, Message: "too many calls", RetryAfterS: after}
	}
	if b.recipient == nil {
		return Exported{}, b.cancel(c, reasonStale, staleExport())
	}
	tree, err := b.held.Tree(c.ID, b.vault)
	if err != nil {
		if b.vault.Sealed() {
			return Exported{}, errSealed
		}
		if errors.Is(err, held.ErrDamaged) {
			return Exported{}, b.cancel(c, reasonStale, err)
		}
		return Exported{}, err
	}
	was, _, err := model.ParseCallTree(tree)
	if err != nil {
		return Exported{}, b.cancel(c, reasonStale, err)
	}
	// The call as it would be asked now has to be the one that was held.
	j, listed, err := b.exportJob(claims, c.ID, was.Tainted)
	if err != nil {
		var e *model.Error
		if errors.As(err, &e) && e.Code == model.CodeBadRequest {
			return Exported{}, b.cancel(c, reasonStale, staleExport())
		}
		return Exported{}, err
	}
	if !bytes.Equal(j.tree, tree) {
		return Exported{}, b.cancel(c, reasonStale, staleExport())
	}
	if b.chain.Tick() != nil {
		return Exported{}, refuse(model.CodeChainUnavailable, "the record cannot be written")
	}

	d, err := b.shield.Authorize(ctx, claims, tree)
	if err != nil {
		failure := b.refused(j, b.decided(d, err))
		if b.asModel(failure).Code == model.CodeApprovalDenied {
			return Exported{}, b.cancel(c, reasonDenied, failure)
		}
		return Exported{}, failure
	}
	b.stop("authorized")
	switch {
	case d.Action == shield.Hold && d.Approval == c.Approval:
		return waiting(c.ID, c.Approval, c.ExpiresMs), nil
	case d.Action == shield.Hold:
		return Exported{}, b.cancel(c, reasonStale, staleExport())
	case d.Action != shield.Run:
		return Exported{}, b.refused(j, refuse(model.CodeControlPlaneRefused, "AgentShield's answer allows nothing"))
	case d.Step != stepApproved || d.Approval != c.Approval:
		return Exported{}, b.cancel(c, reasonStale, b.refused(j,
			&model.Error{Code: model.CodeFloorNotMet, Message: "the approval this export was held on was not spent", Step: d.Step, Rule: d.Rule}))
	}
	if err := b.held.SetState(c.ID, held.Executing, ""); err != nil {
		return Exported{}, err
	}
	b.stop("executing")
	out, err := b.sealExport(j, d, listed)
	state := held.Done
	if err != nil {
		state = held.Failed
	}
	b.settle(c.ID, state, "")
	return out, err
}

// sealExport makes the file and gives it out only once the record of it, with
// its hash, is on disk.
func (b *Broker) sealExport(j *job, d shield.Decision, listed []vault.Listed) (Exported, error) {
	source, err := b.vault.Source()
	if err != nil {
		return Exported{}, b.vaultError(err)
	}
	_, head := b.chain.Head()
	unsigned, err := b.vault.Export(b.recipient, listed, b.clock.Now().UnixMilli(), head)
	switch {
	case errors.Is(err, vault.ErrExportChanged):
		return Exported{}, b.refused(j, staleExport())
	case err != nil:
		return Exported{}, b.refused(j, b.vaultError(err))
	}
	signature, public, err := b.chain.SignExport(unsigned)
	if err != nil {
		b.logf("an export was not signed: %v", err)
		return Exported{}, refuse(model.CodeChainUnavailable, "the export cannot be signed")
	}
	file := slices.Concat(unsigned, signature)
	sum := sha256.Sum256(file)
	b.stop("signed")
	out := Exported{
		CallID: j.id, File: file, SHA256: hex.EncodeToString(sum[:]), Recipient: b.recipient.Fingerprint(),
		Signer: chain.FormatPublicKey(public), Entries: len(listed),
	}
	if err := b.record(chain.KindVaultExport, map[string]any{
		"call_id": j.id, "agent": j.claims.Agent, "jti": j.claims.ID, "connection": j.conn.Name, "tool": j.info.Name,
		"effect_sha256": j.sha, "step": d.Step, "rule": d.Rule, "approval": d.Approval, "source": string(source),
		"recipient_fingerprint": out.Recipient, "file_sha256": out.SHA256, "entries": int64(out.Entries),
	}); err != nil {
		return Exported{}, err
	}
	b.stop("exported")
	return out, nil
}

// Tests replace this.
var appendImport = (*chain.Chain).Append

// Import moves what an export holds into a new, empty vault, sealed under that
// vault's key. It runs while no server does, and unlock unseals the vault.
func Import(o Options, unlock func(*vault.Vault) error, in *vault.Exported) ([]vault.Info, error) {
	dir, err := statefs.Open(o.DataDir)
	if err != nil {
		return nil, fmt.Errorf("broker: the data directory: %w", err)
	}
	defer dir.Close()
	lock, err := dir.Lock()
	if err != nil {
		return nil, fmt.Errorf("broker: %w", err)
	}
	defer lock.Close()
	v, err := vault.Open(o.DataDir, lock, o.Clock)
	if err != nil {
		return nil, err
	}
	defer v.Close()
	if err := unlock(v); err != nil {
		return nil, err
	}
	if v.Sealed() {
		return nil, errSealed
	}
	c, err := chain.Open(o.DataDir, lock, v, o.Clock)
	if err != nil {
		return nil, err
	}
	// Before the vault is sealed, which the deferred calls do after this.
	defer c.Close()
	// Names whatever was found unsigned, as an unseal does.
	if err := c.Checkpoint(); err != nil {
		return nil, err
	}
	added, err := v.Import(in)
	if errors.Is(err, vault.ErrNotEmpty) {
		return nil, refuse(model.CodeBadRequest, "an import needs a new vault that holds no credential")
	}
	if err != nil {
		return nil, err
	}
	for _, info := range added {
		if _, err := appendImport(c, chain.KindCredAdd, credentialBody(info)); err != nil {
			// All or none: what was recorded and is gone is reported at unseal.
			for _, a := range added {
				err = errors.Join(err, v.Remove(a.Name))
			}
			return nil, fmt.Errorf("broker: the import was not recorded: %w", err)
		}
	}
	return added, nil
}
