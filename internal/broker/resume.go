//go:build unix

package broker

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/Vasant18/whimsey/internal/chain"
	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/held"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/shield"
	"github.com/Vasant18/whimsey/internal/token"
)

// Why a held call was cancelled.
const (
	reasonDenied     = "approval_denied"
	reasonExpired    = "expired"
	reasonStale      = "stale"
	reasonUnrecorded = "not_recorded"
	reasonRevoked    = "revoked"
)

// Calls finished this long after they expired are removed. The chain keeps them.
const keepFinished = 24 * time.Hour

func expired() *model.Error {
	return &model.Error{Code: model.CodeCallExpired, Message: "the approval ran out; call again"}
}

func stale() *model.Error {
	return &model.Error{Code: model.CodeCallStale, Message: "the connection or the policy changed since the call was held; call again"}
}

// mine finds a held call of this agent. Another agent's is as good as none.
func (b *Broker) mine(claims token.Claims, id string) (held.Call, error) {
	if claims.Bearer() == "" || claims.Agent == "" {
		return held.Call{}, refuse(model.CodeUnauthenticated, "the call has no verified token")
	}
	if !b.usable() {
		return held.Call{}, errSealed
	}
	if !model.ValidCallID(id) {
		return held.Call{}, errNotFound
	}
	c, ok := b.held.Get(id)
	if !ok || c.Agent != claims.Agent {
		b.count(claims.Agent, model.CodeNotFound)
		return held.Call{}, errNotFound
	}
	return c, nil
}

// Resume runs an approved held call, once.
func (b *Broker) Resume(ctx context.Context, claims token.Claims, id string) (Outcome, error) {
	out, err := b.resume(ctx, claims, id)
	if err != nil {
		e := b.asModel(err)
		// The ID is given back only to the agent whose call it is.
		e.CallID = out.CallID
		return Outcome{CallID: out.CallID}, e
	}
	return out, nil
}

// over is the answer for a call that no longer waits.
func over(c held.Call) error {
	switch {
	case c.State != held.Cancelled:
		return refuse(model.CodeAlreadyRun, "the held call was already resumed")
	case c.Reason == reasonDenied:
		return refuse(model.CodeApprovalDenied, "a person denied the call")
	case c.Reason == reasonExpired:
		return expired()
	case c.Reason == reasonRevoked:
		return revokedMeanwhile()
	}
	return stale()
}

// cancel ends a waiting call and records why.
func (b *Broker) cancel(c held.Call, reason string, answer error) error {
	b.settle(c.ID, held.Cancelled, reason)
	if err := b.record(chain.KindCallCancelled, map[string]any{"call_id": c.ID, "reason": reason}); err != nil {
		return err
	}
	return answer
}

func (b *Broker) resume(ctx context.Context, claims token.Claims, id string) (Outcome, error) {
	c, err := b.mine(claims, id)
	if err != nil {
		return Outcome{}, err
	}
	out := Outcome{CallID: c.ID}
	// The same lock as a call with this effect, so neither spends the other's
	// approval.
	unlockEffect := b.keys.lock(c.Agent + "\x00" + c.EffectSHA256)
	defer unlockEffect()
	unlockCall := b.keys.lock(c.ID)
	defer unlockCall()

	// Read before the call's state: a revocation from here on is seen.
	epoch := b.lendingEpoch()
	c, ok := b.held.Get(id)
	if !ok {
		return Outcome{}, errNotFound
	}
	// An export is resumed only from the operator's socket, and is left waiting.
	if c.Connection == model.ReservedConnection {
		return Outcome{}, errNotFound
	}
	if c.State != held.Pending {
		// A request ended by a revocation spends its approval when its agent
		// comes back, and is then stale like any other.
		if c.Tool == leaseName && c.State == held.Cancelled && c.Reason == reasonRevoked &&
			b.clock.Now().UnixMilli() < c.ExpiresMs {
			if _, ok := b.limits.call(c.Agent, c.Connection); ok && b.spend(ctx, claims, c) {
				b.settle(c.ID, held.Cancelled, reasonStale)
				return out, revokedMeanwhile()
			}
		}
		return out, over(c)
	}
	if b.wasRun(c.ID) {
		b.settle(c.ID, held.Done, "")
		return out, refuse(model.CodeAlreadyRun, "the held call was already resumed")
	}
	if b.clock.Now().UnixMilli() >= c.ExpiresMs {
		return out, b.cancel(c, reasonExpired, expired())
	}
	if after, ok := b.limits.call(c.Agent, c.Connection); !ok {
		return out, &model.Error{Code: model.CodeRateLimited, Message: "too many calls on this connection", RetryAfterS: after}
	}

	l := b.link(c.Connection)
	lend := c.Tool == leaseName && l != nil && l.conn.Lease != nil
	tool, err := b.toolFor(l, c.Tool, c.Agent, lend)
	if err != nil {
		return out, err
	}
	if tool == nil {
		return out, b.cancel(c, reasonStale, stale())
	}
	tree, err := b.held.Tree(c.ID, b.vault)
	if err != nil {
		if b.vault.Sealed() {
			return out, errSealed
		}
		if errors.Is(err, held.ErrDamaged) {
			return out, b.cancel(c, reasonStale, err)
		}
		return out, err
	}
	context_, effect, err := model.ParseCallTree(tree)
	if err != nil {
		return out, b.cancel(c, reasonStale, err)
	}
	j := &job{
		id: c.ID, claims: claims, link: l, conn: l.forAgent(c.Agent), tool: tool, effect: effect,
		tree: tree, sha: c.EffectSHA256, floor: context_.Floor, tainted: context_.Tainted, epoch: epoch,
	}
	j.info = j.tool.Info()
	if context_.Connection != c.Connection || context_.ConnectionVersion != l.conn.Version || effect.Tool != c.Tool ||
		lend && context_.Floor != model.FloorAsk || connector.CheckEffect(j.info, effect) != nil {
		return out, b.cancel(c, reasonStale, stale())
	}
	// A request resumed by a tainted session is ended and its approval spent, so
	// that it does not serve once the taint is cleared. One that is not answered
	// yet cannot be spent; hold takes no new request on it.
	if lend && b.taint.has(c.Agent) {
		b.spend(ctx, claims, c)
		return out, b.cancel(c, reasonStale, b.refused(j, taintedNoLease()))
	}
	if b.isLost(j.conn.Credential) {
		return out, refuse(model.CodeNeedsReconnect, "the refresh token was lost or revoked; connect the account again")
	}
	if err := b.vet(j); err != nil {
		var e *model.Error
		if errors.As(err, &e) && (e.Code == model.CodeBoundViolation || e.Code == model.CodeSecretInRequest) {
			return out, b.cancel(c, reasonStale, b.refused(j, err))
		}
		return out, b.refused(j, err)
	}
	if j.external() && !b.limits.writeLeft(c.Agent) {
		return out, b.refused(j, dailyLimit())
	}
	// The limits again, before the approval is spent.
	if lend {
		b.stop("untainted")
		// A session tainted just now goes on: its approval is spent and the
		// lease is refused where it would be made.
		if err := b.mayBeLent(c.Agent, c.Connection); err != nil && !b.taint.has(c.Agent) {
			return out, b.refused(j, err)
		}
	}

	leave, err := b.share(c.Agent, c.Connection)
	if err != nil {
		return out, err
	}
	defer leave()

	// This spends the approval, and checks the token, the agent and the policy
	// as they are now.
	d, err := b.shield.Authorize(ctx, claims, tree)
	if err != nil {
		failure := b.refused(j, b.decided(d, err))
		if b.asModel(failure).Code == model.CodeApprovalDenied {
			return out, b.cancel(c, reasonDenied, failure)
		}
		return out, failure
	}
	b.stop("authorized")
	switch {
	case d.Action == shield.Hold && d.Approval == c.Approval:
		return pending(c), nil
	case d.Action == shield.Hold:
		// The approval this call was held on is gone.
		return out, b.cancel(c, reasonStale, stale())
	case d.Action != shield.Run:
		return out, b.refused(j, refuse(model.CodeControlPlaneRefused, "AgentShield's answer allows nothing"))
	case d.Step != stepApproved || d.Approval != c.Approval:
		// A held call runs on the approval it was held on, or not at all.
		return out, b.cancel(c, reasonStale, b.refused(j,
			&model.Error{Code: model.CodeFloorNotMet, Message: "the approval this call was held on was not spent", Step: d.Step, Rule: d.Rule}))
	}
	began, err := b.held.Begin(c.ID)
	if err != nil {
		return out, err
	}
	if !began {
		ended, _ := b.held.Get(c.ID)
		return out, over(ended)
	}
	b.stop("executing")
	run := b.send
	if lend {
		run = b.issue
	}
	done, state, err := run(ctx, j, d)
	b.settle(c.ID, state, "")
	if done.lentUntil != 0 {
		// The ID and the end alone: what was lent is in the answer and nowhere else.
		if err := b.held.SetLease(c.ID, c.ID, done.lentUntil); err != nil {
			b.logf("the lease of %s was not written: %v", c.ID, err)
		}
	}
	return done, err
}

// spend uses up the approval of a lease request that will lend nothing, and
// reports whether nothing is left of it to spend.
func (b *Broker) spend(ctx context.Context, claims token.Claims, c held.Call) bool {
	// Asking about one that is used or gone would put a new one before a person.
	switch s, err := b.shield.Wait(ctx, c.Approval, 0); {
	case err != nil || s.State == shield.Pending:
		return false
	case s.State != shield.Approved:
		return true
	}
	tree, err := b.held.Tree(c.ID, b.vault)
	if err != nil {
		return false
	}
	// Whatever the answer, nothing is done on it.
	d, err := b.shield.Authorize(ctx, claims, tree)
	if err != nil {
		return b.asModel(err).Code == model.CodeApprovalDenied
	}
	return d.Action == shield.Run || d.Action == shield.Hold && d.Approval != c.Approval
}

// CallStatus is where a held call stands. It never holds the content.
type CallStatus struct {
	CallID     string `json:"call_id"`
	Status     string `json:"status"`
	Connection string `json:"connection"`
	Tool       string `json:"tool"`
	ExpiresMs  int64  `json:"expires_ms"`
	// The lease a lease call was given: never what it lent.
	LeaseID     string `json:"lease_id,omitempty"`
	LeaseEndsMs int64  `json:"lease_ends_ms,omitempty"`
}

// Status reports a held call, waiting up to wait for a person. It runs nothing.
func (b *Broker) Status(ctx context.Context, claims token.Claims, id string, wait time.Duration) (CallStatus, error) {
	c, err := b.mine(claims, id)
	if err != nil {
		return CallStatus{}, b.asModel(err)
	}
	report := func(status string) (CallStatus, error) {
		return CallStatus{CallID: c.ID, Status: status, Connection: c.Connection, Tool: c.Tool, ExpiresMs: c.ExpiresMs,
			LeaseID: c.LeaseID, LeaseEndsMs: c.LeaseEndsMs}, nil
	}
	var answer shield.State
	if c.State == held.Pending && b.clock.Now().UnixMilli() < c.ExpiresMs {
		select {
		case b.waiters <- struct{}{}:
			defer func() { <-b.waiters }()
		default:
			wait = 0
		}
		s, err := b.shield.Wait(ctx, c.Approval, min(max(wait, 0), time.Minute))
		if err != nil {
			return CallStatus{}, b.asModel(err)
		}
		answer = s.State
		// The call may have been resumed while this waited.
		if now, ok := b.held.Get(id); ok {
			c = now
		}
	}
	switch {
	case c.State == held.Cancelled && c.Reason == reasonDenied:
		return report("denied")
	case c.State == held.Cancelled && c.Reason == reasonExpired:
		return report("expired")
	case c.State != held.Pending:
		return report(string(c.State))
	case b.clock.Now().UnixMilli() >= c.ExpiresMs:
		return report("expired")
	}
	switch answer {
	case shield.Approved:
		return report("approved")
	case shield.Denied:
		return report("denied")
	case shield.Expired:
		return report("expired")
	case shield.Used:
		return report("cancelled")
	}
	return report("pending")
}

// ToolInfo is one tool as an agent is shown it.
type ToolInfo struct {
	Connection string
	Info       connector.Info
}

// Tools lists what a token's scopes allow, in a fixed order. The agent's roles
// are applied when a call is decided.
func (b *Broker) Tools(claims token.Claims) ([]ToolInfo, error) {
	if claims.Bearer() == "" || claims.Agent == "" {
		return nil, refuse(model.CodeUnauthenticated, "the call has no verified token")
	}
	if !b.usable() {
		return nil, errSealed
	}
	out := []ToolInfo{}
	for name, l := range *b.links.Load() {
		if !l.conn.Allows(claims.Agent) {
			continue
		}
		for tool, t := range l.tools {
			if claims.Permits(name, tool) {
				out = append(out, ToolInfo{name, t.Info()})
			}
		}
	}
	slices.SortFunc(out, func(a, b ToolInfo) int {
		if c := strings.Compare(a.Connection, b.Connection); c != 0 {
			return c
		}
		return strings.Compare(a.Info.Name, b.Info.Name)
	})
	return out, nil
}

// sweep expires what waited too long and forgets what finished long ago.
func (b *Broker) sweep() {
	now := b.clock.Now()
	for _, c := range b.held.List() {
		switch {
		case c.State == held.Pending && now.UnixMilli() >= c.ExpiresMs:
			unlock := b.keys.lock(c.ID)
			if again, ok := b.held.Get(c.ID); ok && again.State == held.Pending {
				_ = b.cancel(again, reasonExpired, nil)
			}
			unlock()
		case c.State != held.Pending && c.State != held.Executing && now.Sub(time.UnixMilli(c.ExpiresMs)) > keepFinished:
			if err := b.held.Remove(c.ID); err != nil {
				b.logf("%s was not removed: %v", c.ID, err)
			}
		}
	}
}

// Tick signs what has waited, writes the refusal summaries and sweeps the held
// calls. The server calls it every few seconds.
func (b *Broker) Tick() {
	if err := b.chain.Tick(); err != nil {
		b.logf("the chain cannot be signed: %v", err)
	}
	if !b.usable() {
		return
	}
	b.mu.Lock()
	due := b.clock.Now().Sub(b.flushed) >= flushEvery
	b.mu.Unlock()
	if due {
		b.flushRefusals()
	}
	b.sweep()
	b.expireLeases()
}
