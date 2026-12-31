//go:build unix

package broker

import (
	"context"
	"slices"
	"strings"

	"github.com/Vasant18/whimsey/internal/chain"
	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/held"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/respond"
	"github.com/Vasant18/whimsey/internal/schema"
	"github.com/Vasant18/whimsey/internal/shield"
	"github.com/Vasant18/whimsey/internal/strictjson"
	"github.com/Vasant18/whimsey/internal/token"
)

// MaxBody bounds a call's JSON.
const MaxBody = 256 << 10

// Outcome is what became of a call: done with a result, or waiting.
type Outcome struct {
	CallID    string
	Pending   bool
	Approval  string
	ExpiresMs int64
	Result    respond.Result
	lentUntil int64 // the end of the lease this call was given
}

// job is one call on its way.
type job struct {
	id     string
	claims token.Claims
	link   *link
	conn   connector.Connection // the link's, for this agent
	tool   connector.Tool
	info   connector.Info

	effect  model.Effect
	tree    []byte
	sha     string
	argsSHA string
	floor   model.Floor
	tainted bool
	// For a lease: the revocations seen before AgentShield was asked.
	epoch uint64
}

func (j *job) lends() bool {
	_, ok := j.tool.(*leaseTool)
	return ok
}

func (j *job) external() bool { return j.effect.External && j.effect.Risk != model.RiskRead }

// floorFor is the least AgentShield's answer must be.
func floorFor(e model.Effect, c connector.Connection) model.Floor {
	switch {
	case e.Risk == model.RiskRead:
		return model.FloorNone
	case e.Risk == model.RiskIrreversible && slices.Contains(c.Unattended, e.Tool):
		return model.FloorNone
	case e.Risk == model.RiskWrite && !e.External:
		return model.FloorNone
	}
	return model.FloorAsk
}

func parseCall(body []byte) (conn, tool string, args any, err error) {
	bad := refuse(model.CodeBadRequest, "the body is one object with connection, tool and args")
	tree, e := strictjson.Decode(body, MaxBody)
	if e != nil {
		return "", "", nil, refuse(model.CodeBadRequest, "the body is not strict JSON within the limit")
	}
	object, _ := tree.(map[string]any)
	conn, okConn := object["connection"].(string)
	tool, okTool := object["tool"].(string)
	args, okArgs := object["args"].(map[string]any)
	if len(object) != 3 || !okConn || !okTool || !okArgs {
		return "", "", nil, bad
	}
	return conn, tool, args, nil
}

var (
	errSealed   = refuse(model.CodeSealed, "the vault is sealed")
	errNotFound = refuse(model.CodeNotFound, "there is no such connection, tool or call for this agent")
)

// Call runs one call, or holds it for a person.
func (b *Broker) Call(ctx context.Context, claims token.Claims, body []byte) (Outcome, error) {
	return b.outcome(b.call(ctx, claims, false, func() (string, string, any, error) { return parseCall(body) }))
}

// CallTool is Call for a request that the caller has read: args are of the
// types strictjson.Decode returns.
func (b *Broker) CallTool(ctx context.Context, claims token.Claims, connection, tool string, args map[string]any) (Outcome, error) {
	if args == nil {
		args = map[string]any{}
	}
	return b.outcome(b.call(ctx, claims, false, func() (string, string, any, error) { return connection, tool, args, nil }))
}

func (b *Broker) outcome(out Outcome, err error) (Outcome, error) {
	if err != nil {
		return Outcome{CallID: out.CallID}, b.asModel(err)
	}
	return out, nil
}

// call runs one call of a tool, or with lend asks for a lease, which goes the
// same way up to the point where something is sent.
func (b *Broker) call(ctx context.Context, claims token.Claims, lend bool, read func() (string, string, any, error)) (Outcome, error) {
	// Only token.Verify makes claims that carry a token.
	if claims.Bearer() == "" || claims.Agent == "" {
		return Outcome{}, refuse(model.CodeUnauthenticated, "the call has no verified token")
	}
	if !b.usable() {
		return Outcome{}, errSealed
	}
	connName, toolName, args, err := read()
	if err != nil {
		b.count(claims.Agent, model.CodeBadRequest)
		return Outcome{}, err
	}
	l := b.link(connName)
	tool, err := b.toolFor(l, toolName, claims.Agent, lend)
	if err != nil {
		return Outcome{}, err
	}
	if tool == nil {
		b.count(claims.Agent, model.CodeNotFound)
		return Outcome{}, errNotFound
	}
	if after, ok := b.limits.call(claims.Agent, connName); !ok {
		b.count(claims.Agent, model.CodeRateLimited)
		return Outcome{}, &model.Error{Code: model.CodeRateLimited, Message: "too many calls on this connection", RetryAfterS: after}
	}
	j := &job{id: model.NewCallID(), claims: claims, link: l, conn: l.forAgent(claims.Agent), tool: tool}
	j.info = j.tool.Info()

	if err := b.render(j, args); err != nil {
		return Outcome{CallID: j.id}, b.refused(j, err)
	}
	// Refused without asking anyone.
	if lend {
		if err := b.mayBeLent(claims.Agent, connName); err != nil {
			return Outcome{CallID: j.id}, b.refused(j, err)
		}
	}
	if j.external() && !b.limits.writeLeft(claims.Agent) {
		return Outcome{CallID: j.id}, b.refused(j, dailyLimit())
	}

	// One identical call at a time: a second one finds the first held.
	unlock := b.keys.lock(claims.Agent + "\x00" + j.sha)
	defer unlock()
	if c, ok := b.alike(j); ok {
		return pending(c), nil
	}
	if j.floor == model.FloorAsk && !b.room(claims.Agent) {
		return Outcome{CallID: j.id}, b.refused(j, tooManyHeld())
	}
	leave, err := b.share(claims.Agent, connName)
	if err != nil {
		b.count(claims.Agent, model.CodeBusy)
		return Outcome{CallID: j.id}, err
	}
	defer leave()
	j.epoch = b.lendingEpoch()
	d, err := b.shield.Authorize(ctx, claims, j.tree)
	b.stop("authorized")
	if err != nil {
		return Outcome{CallID: j.id}, b.refused(j, b.decided(d, err))
	}
	switch d.Action {
	case shield.Hold:
		out, err := b.hold(j, d)
		if err != nil {
			return Outcome{CallID: j.id}, b.refused(j, err)
		}
		return out, nil
	case shield.Run:
		// The client checks this too. A tool with a floor never runs unseen.
		if j.floor != model.FloorNone && (d.Step != stepApproved || d.Approval == "") {
			return Outcome{CallID: j.id}, b.refused(j,
				&model.Error{Code: model.CodeFloorNotMet, Message: "a person must approve this call, and none did", Step: d.Step, Rule: d.Rule})
		}
		unlock()
		// A lease is given to a request that waited for it and to no other: an
		// approval that is left over, spent now, lends nothing.
		if lend {
			return Outcome{CallID: j.id}, b.refused(j, refuse(model.CodeCallStale,
				"that approval belongs to no waiting request, so nothing is lent; ask again"))
		}
		out, _, err := b.send(ctx, j, d)
		return out, err
	}
	return Outcome{CallID: j.id}, b.refused(j, refuse(model.CodeControlPlaneRefused, "AgentShield's answer allows nothing"))
}

const stepApproved = "approved"

// decided is the error of a refusal, carrying the step and the rule.
func (b *Broker) decided(d shield.Decision, err error) error {
	e := b.asModel(err)
	if e.Step == "" {
		e.Step, e.Rule = d.Step, d.Rule
	}
	return e
}

func dailyLimit() *model.Error {
	return &model.Error{Code: model.CodeRateLimited, Message: "the daily limit of external writes is reached", RetryAfterS: 3600}
}

func tooManyHeld() *model.Error {
	return &model.Error{Code: model.CodeRateLimited, Message: "too many calls are waiting for a person", RetryAfterS: 60}
}

// render checks the arguments, the bounds and what would be sent, all before
// anyone is asked.
func (b *Broker) render(j *job, args any) error {
	if b.isLost(j.conn.Credential) {
		return refuse(model.CodeNeedsReconnect, "the refresh token was lost or revoked; connect the account again")
	}
	value, err := j.info.Args.Validate(args)
	if err != nil {
		if bad, ok := err.(*schema.Error); ok {
			return &model.Error{Code: model.CodeBadRequest, Message: bad.Error(), Field: bad.Field}
		}
		return err
	}
	j.argsSHA = hashOf(args)
	effect, err := j.tool.Render(value, j.conn)
	if err != nil {
		return err
	}
	if err := connector.CheckEffect(j.info, effect); err != nil {
		return err
	}
	j.effect, j.floor, j.tainted = effect, floorFor(effect, j.conn), b.taint.has(j.claims.Agent)
	// A lease always asks, whatever a connection says runs unattended.
	if _, lend := j.tool.(*leaseTool); lend {
		j.floor = model.FloorAsk
	}
	tree, err := model.CallTree(model.Context{
		Connection: j.conn.Name, ConnectionVersion: j.conn.Version, Floor: j.floor, Tainted: j.tainted,
	}, effect)
	if err != nil {
		if strings.Contains(err.Error(), "over the limit") {
			return refuse(model.CodeTooLarge, "the call is too large to be shown to an approver")
		}
		return err
	}
	j.tree, j.sha = tree, strictjson.Hash(tree)
	return b.vet(j)
}

func hashOf(v any) string {
	data, err := strictjson.Canonical(v)
	if err != nil {
		return ""
	}
	return strictjson.Hash(data)
}

// vet applies the bounds to the effect again and looks at the request it would
// make.
func (b *Broker) vet(j *job) error {
	if err := j.tool.Check(j.effect, j.conn); err != nil {
		return err
	}
	request, err := j.tool.Build(j.effect)
	if err != nil {
		return err
	}
	hits, err := b.holdsSecret(j.effect, j.info.ContentKeys, request)
	if err != nil {
		return err
	}
	if guard, ok, err := b.guardOf(j); err != nil {
		return err
	} else if ok {
		more, err := b.holdsSecret(j.effect, j.info.ContentKeys, guard)
		if err != nil {
			return err
		}
		for _, h := range more {
			if !slices.Contains(hits, h) {
				hits = append(hits, h)
			}
		}
	}
	if len(hits) == 0 {
		return nil
	}
	for _, h := range hits {
		if err := b.record(chain.KindLeakEffect, map[string]any{
			"call_id": j.id, "connection": j.conn.Name, "entry": h.Label, "encoding": h.Encoding,
		}); err != nil {
			return err
		}
	}
	return refuse(model.CodeSecretInRequest, "the content holds a stored secret")
}

// refused records a refusal of a call and gives it back.
func (b *Broker) refused(j *job, err error) error {
	e := b.asModel(err)
	if e.Code == model.CodeRateLimited || e.Code == model.CodeSealed {
		b.count(j.claims.Agent, e.Code)
		return e
	}
	body := map[string]any{
		"call_id": j.id, "agent": j.claims.Agent, "jti": j.claims.ID, "connection": j.conn.Name, "tool": j.info.Name,
		"code": string(e.Code), "step": e.Step, "rule": e.Rule,
	}
	// A hash of content that holds a secret would be a way to guess it.
	if e.Code != model.CodeSecretInRequest {
		body["effect_sha256"] = j.sha
	}
	if failed := b.record(chain.KindCallRefused, body); failed != nil {
		return failed
	}
	return e
}

func pending(c held.Call) Outcome {
	return Outcome{CallID: c.ID, Pending: true, Approval: c.Approval, ExpiresMs: c.ExpiresMs}
}

// alike finds a waiting call with the same effect from the same agent. It is
// matched before AgentShield is asked, so it cannot spend the approval.
func (b *Broker) alike(j *job) (held.Call, bool) {
	now := b.clock.Now().UnixMilli()
	for _, c := range b.held.List() {
		if c.State == held.Pending && c.Agent == j.claims.Agent && c.Connection == j.conn.Name &&
			c.Tool == j.info.Name && c.EffectSHA256 == j.sha && now < c.ExpiresMs {
			return c, true
		}
	}
	return held.Call{}, false
}

// room reports whether one more call may wait.
func (b *Broker) room(agent string) bool {
	now := b.clock.Now().UnixMilli()
	mine, all := 0, 0
	for _, c := range b.held.List() {
		if c.State != held.Pending || now >= c.ExpiresMs {
			continue
		}
		all++
		if c.Agent == agent {
			mine++
		}
	}
	return mine < b.limits.most.HeldPerAgent && all < b.limits.most.HeldTotal
}

// hold seals the tree and records the wait. A lease asked while leases were
// being revoked is kept as ended, so that its approval is known for spent.
func (b *Broker) hold(j *job, d shield.Decision) (Outcome, error) {
	b.holding.Lock()
	defer b.holding.Unlock()
	now := b.clock.Now().UnixMilli()
	switch {
	case d.ExpiresMs <= now:
		return Outcome{}, refuse(model.CodeControlPlaneRefused, "AgentShield's approval request has already expired")
	case !b.room(j.claims.Agent):
		return Outcome{}, tooManyHeld()
	}
	c := held.Call{
		ID: j.id, Agent: j.claims.Agent, Connection: j.conn.Name, Tool: j.info.Name, Approval: d.Approval,
		EffectSHA256: j.sha, CreatedMs: now, ExpiresMs: d.ExpiresMs, State: held.Pending,
	}
	revoked := false
	if j.lends() {
		// Only a request that was ended can have left its approval open.
		if slices.ContainsFunc(b.held.List(), func(o held.Call) bool { return o.State == held.Cancelled && o.Approval == d.Approval }) {
			return Outcome{}, refuse(model.CodeCallStale,
				"an earlier request for this lease was ended while its approval was open; ask again once that is answered")
		}
		b.leasing.Lock()
		defer b.leasing.Unlock()
		if revoked = b.revoking > 0 || b.leaseEpoch.Load() != j.epoch; revoked {
			c.State, c.Reason = held.Cancelled, reasonRevoked
		}
	}
	if err := b.held.Add(c, j.tree, b.vault); err != nil {
		if b.vault.Sealed() {
			return Outcome{}, errSealed
		}
		return Outcome{}, err
	}
	err := b.record(chain.KindCallHeld, map[string]any{
		"call_id": c.ID, "agent": c.Agent, "connection": c.Connection, "tool": c.Tool,
		"effect_sha256": c.EffectSHA256, "approval": c.Approval, "expires_ms": c.ExpiresMs,
	})
	if err != nil {
		b.settle(c.ID, held.Cancelled, reasonUnrecorded)
		return Outcome{}, err
	}
	if revoked {
		if err := b.record(chain.KindCallCancelled, map[string]any{"call_id": c.ID, "reason": c.Reason}); err != nil {
			return Outcome{}, err
		}
		return Outcome{}, stale()
	}
	return pending(c), nil
}

func (b *Broker) settle(id string, state held.State, reason string) {
	if err := b.held.SetState(id, state, reason); err != nil {
		b.logf("the state of %s was not written: %v", id, err)
	}
}
