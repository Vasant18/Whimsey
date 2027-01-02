//go:build unix

package broker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Vasant18/whimsey/internal/chain"
	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/held"
	"github.com/Vasant18/whimsey/internal/lease"
	"github.com/Vasant18/whimsey/internal/mint"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/respond"
	"github.com/Vasant18/whimsey/internal/schema"
	"github.com/Vasant18/whimsey/internal/shield"
	"github.com/Vasant18/whimsey/internal/strictjson"
	"github.com/Vasant18/whimsey/internal/token"
	"github.com/Vasant18/whimsey/internal/vault"
)

const (
	leaseName  = "lease"
	mostLeases = 10
	maxReason  = 200

	// Past the provider's own end by this much, what was lent is taken for dead.
	deadAfter = 5 * time.Minute
	// How often a revoke that failed is tried again.
	retryEvery = 30 * time.Second
	// How long the revokes at unseal may take together before calls are served.
	openingTime = 30 * time.Second

	leaseWarning = "no tool stands between: until it ends, whoever holds this credential can do all that these " +
		"permissions allow on these repositories, such as pushing to any branch the repository's rules leave open"
)

// Who ended a lease before anything else did; "" is time, or a retry.
const (
	byOperator      = "operator"
	byCredential    = "credential"
	byConfiguration = "configuration"
	byRestart       = "restart"
	byRetry         = "retry"
	byWithheld      = "withheld"
)

// How a revoke went.
const (
	endRevoked = "revoked"
	endFailed  = "failed"
)

// LeaseSchema is what an agent gives to ask for a lease.
func LeaseSchema() schema.Schema {
	return schema.Schema{Type: schema.Object, Required: []string{"grant", "minutes", "reason"}, Properties: map[string]*schema.Schema{
		"grant":   {Type: schema.String, Description: "the name of a grant of the connection", MaxLength: new(64)},
		"minutes": {Type: schema.Integer, Description: "how long to hold it", Minimum: new(int64(1)), Maximum: new(int64(connector.MostMinutes))},
		"reason":  {Type: schema.String, Description: "why it is needed, shown to the person who approves", MinLength: new(1), MaxLength: new(maxReason)},
	}}
}

var leaseArgs = sync.OnceValues(func() (*schema.Compiled, error) { return schema.Compile(LeaseSchema()) })

// leaseTool lets a lease be shown, held and approved as a call is. It is not a
// tool of any connector, and it never goes to egress.
type leaseTool struct {
	conn connector.Connection // the link's, for the agent
	args *schema.Compiled
}

func (t *leaseTool) Info() connector.Info {
	return connector.Info{
		Name: leaseName, Version: 1, Risk: model.RiskIrreversible, Args: t.args,
		Description: "Borrow a short-lived credential named by a grant, for a tool that cannot go through Whimsey",
		EffectKeys: []string{"grant", "minutes", "provider", "repositories", "permissions", "contents", "issues",
			"pull_requests", "agent_says", "warning"},
		ContentKeys: []string{"agent_says"}, TrustedResult: true,
	}
}

func leaseEffect(g connector.Grant, minutes int64, reason string) model.Effect {
	repositories := []any{}
	for _, r := range g.Repositories {
		repositories = append(repositories, r)
	}
	permissions := map[string]any{}
	for name, level := range g.Permissions {
		permissions[name] = level
	}
	return model.Effect{Tool: leaseName, ToolVersion: 1, Risk: model.RiskIrreversible, External: true, Fields: map[string]any{
		"grant": g.Name, "minutes": minutes, "provider": lease.GitHub, "repositories": repositories, "permissions": permissions,
		"agent_says": reason, "warning": leaseWarning,
	}}
}

func (t *leaseTool) Render(args schema.Value, c connector.Connection) (model.Effect, error) {
	name, _ := args.Get("grant").Text()
	minutes, _ := args.Get("minutes").Int()
	reason, _ := args.Get("reason").Text()
	g, ok := c.GrantFor(name, c.Agent)
	if !ok {
		return model.Effect{}, refuse(model.CodeNotFound, "there is no such grant for this agent")
	}
	if minutes > int64(g.MaxMinutes) {
		return model.Effect{}, &model.Error{Code: model.CodeBadRequest, Field: "minutes",
			Message: "this grant lends for at most " + strconv.Itoa(g.MaxMinutes) + " minutes"}
	}
	if connector.CheckLine(reason) != nil {
		return model.Effect{}, &model.Error{Code: model.CodeBadRequest, Field: "reason",
			Message: "the reason is one line of characters that can be seen"}
	}
	return leaseEffect(g, minutes, reason), nil
}

// Check holds the effect to the grant as it is now, field for field.
func (t *leaseTool) Check(e model.Effect, c connector.Connection) error {
	name, _ := e.Fields["grant"].(string)
	minutes, _ := e.Fields["minutes"].(int64)
	reason, _ := e.Fields["agent_says"].(string)
	g, ok := c.GrantFor(name, c.Agent)
	if ok && minutes >= 1 && minutes <= int64(g.MaxMinutes) {
		got, err := strictjson.Canonical(e.Fields)
		want, failed := strictjson.Canonical(leaseEffect(g, minutes, reason).Fields)
		if err == nil && failed == nil && bytes.Equal(got, want) {
			return nil
		}
	}
	return refuse(model.CodeBoundViolation, "the grant does not allow this lease")
}

// Build is the request that mint makes, for the search for secrets and the
// record.
func (t *leaseTool) Build(e model.Effect) (model.Request, error) {
	g, ok := t.conn.GrantFor(textOf(e.Fields["grant"]), t.conn.Agent)
	if !ok {
		return model.Request{}, refuse(model.CodeBoundViolation, "the grant does not allow this lease")
	}
	var names []string
	for _, r := range g.Repositories {
		_, name, _ := strings.Cut(r, "/")
		names = append(names, name)
	}
	body, err := json.Marshal(map[string]any{"repositories": names, "permissions": g.Permissions})
	if err != nil {
		return model.Request{}, err
	}
	return model.Request{Method: "POST", Body: body, Header: map[string]string{"Content-Type": "application/json"},
		Path: []model.Segment{model.Lit("app"), model.Lit("installations"),
			model.Arg(strconv.FormatInt(t.conn.InstallationID, 10)), model.Lit("access_tokens")}}, nil
}

func textOf(v any) string {
	s, _ := v.(string)
	return s
}

func (t *leaseTool) Filter(model.Response) (connector.Result, error) {
	return connector.Result{}, errors.New("broker: a lease has no answer to filter")
}

// toolFor is the tool a call of this agent names: the lease tool only where a
// grant lists the agent.
func (b *Broker) toolFor(l *link, name, agent string, lend bool) (connector.Tool, error) {
	if l == nil || !l.conn.Allows(agent) {
		return nil, nil
	}
	if !lend {
		return l.tools[name], nil
	}
	// An AWS grant loads before anything here can lend it.
	if !l.conn.Lends(agent) || l.conn.IsAWS() {
		return nil, nil
	}
	args, err := leaseArgs()
	if err != nil {
		return nil, err
	}
	return &leaseTool{l.forAgent(agent), args}, nil
}

// MayLease reports whether any grant lists the agent of the token.
func (b *Broker) MayLease(claims token.Claims) bool {
	if claims.Bearer() == "" || claims.Agent == "" || !b.usable() {
		return false
	}
	for name, l := range *b.links.Load() {
		if l.conn.Lends(claims.Agent) && claims.Permits(name, leaseName) {
			return true
		}
	}
	return false
}

// Lease asks for a lease with the body of the HTTP API.
func (b *Broker) Lease(ctx context.Context, claims token.Claims, connection string, body []byte) (Outcome, error) {
	return b.outcome(b.call(ctx, claims, true, func() (string, string, any, error) {
		tree, err := strictjson.Decode(body, MaxBody)
		object, ok := tree.(map[string]any)
		if err != nil || !ok {
			return "", "", nil, refuse(model.CodeBadRequest, "the body is one object with grant, minutes and reason")
		}
		return connection, leaseName, object, nil
	}))
}

// LeaseTool is Lease for a request that the caller has read.
func (b *Broker) LeaseTool(ctx context.Context, claims token.Claims, connection string, args map[string]any) (Outcome, error) {
	if args == nil {
		args = map[string]any{}
	}
	return b.outcome(b.call(ctx, claims, true, func() (string, string, any, error) { return connection, leaseName, args, nil }))
}

func taintedNoLease() *model.Error {
	return refuse(model.CodeDenied, "this agent has read what someone else wrote; it gets no lease")
}

// leaseRefused says why this agent gets no lease on the connection now.
// b.leasing is held.
func (b *Broker) leaseRefused(agent, connection string) error {
	if b.taint.has(agent) {
		return taintedNoLease()
	}
	now := b.clock.Now().UnixMilli()
	live, mine, until := 0, false, now
	for _, l := range b.leases.List() {
		live++
		if l.Agent == agent && l.Connection == connection {
			mine, until = true, max(until, l.EndsMs)
		}
	}
	for key, id := range b.issuing {
		if _, sealed := b.leases.Get(id); sealed {
			continue
		}
		live++
		mine = mine || key == agent+"\x00"+connection
	}
	switch {
	case mine:
		return &model.Error{Code: model.CodeRateLimited, Message: "this agent already holds a lease on this connection",
			RetryAfterS: max(1, (until-now)/1000)}
	case live >= mostLeases:
		return &model.Error{Code: model.CodeRateLimited, Message: "ten leases are live, which is the most", RetryAfterS: 60}
	}
	return nil
}

func (b *Broker) mayBeLent(agent, connection string) error {
	b.leasing.Lock()
	defer b.leasing.Unlock()
	return b.leaseRefused(agent, connection)
}

// reserve takes the agent's one place on a connection for a lease about to be
// made.
func (b *Broker) reserve(j *job) (leave func(), err error) {
	b.leasing.Lock()
	defer b.leasing.Unlock()
	if err := b.leaseRefused(j.claims.Agent, j.conn.Name); err != nil {
		return nil, err
	}
	if b.revoking > 0 || b.leaseEpoch.Load() != j.epoch {
		return nil, revokedMeanwhile()
	}
	key := j.claims.Agent + "\x00" + j.conn.Name
	b.issuing[key] = j.id
	return func() {
		b.leasing.Lock()
		defer b.leasing.Unlock()
		delete(b.issuing, key)
	}, nil
}

func revokedMeanwhile() *model.Error {
	return refuse(model.CodeCallStale, "leases or credentials were revoked meanwhile; ask again")
}

// lendingEpoch is read before a call's state or AgentShield is, and takes no
// lock: every call of the broker would wait behind a lease being sealed.
func (b *Broker) lendingEpoch() uint64 { return b.leaseEpoch.Load() }

// endRequests ends the lease requests that wait, so that no approval given for
// one serves after a revocation.
func (b *Broker) endRequests(match func(held.Call) bool) error {
	var failed error
	for _, c := range b.held.List() {
		link := b.link(c.Connection)
		// A connector may have a tool of its own by this name.
		if c.Tool != leaseName || link != nil && link.tools[leaseName] != nil || !match(c) {
			continue
		}
		ended, err := b.held.End(c.ID, reasonRevoked)
		if !ended {
			continue
		}
		if err != nil {
			b.logf("%s was not ended on disk: %v", c.ID, err)
			failed = refuse(model.CodeInternal,
				"what could be revoked was, see lease list and cred list; a waiting lease request could not be ended on disk: do not approve it")
		}
		_ = b.record(chain.KindCallCancelled, map[string]any{"call_id": c.ID, "reason": reasonRevoked})
	}
	return failed
}

// stopLending makes every lease that is being made give up, until the returned
// function is called.
func (b *Broker) stopLending() (resume func()) {
	b.leasing.Lock()
	defer b.leasing.Unlock()
	b.leaseEpoch.Add(1)
	b.revoking++
	return func() {
		b.leasing.Lock()
		defer b.leasing.Unlock()
		b.leaseEpoch.Add(1)
		b.revoking--
	}
}

// intent is what is recorded before anything is sent.
func (b *Broker) intent(j *job, d shield.Decision) map[string]any {
	return map[string]any{
		"call_id": j.id, "agent": j.claims.Agent, "jti": j.claims.ID, "connection": j.conn.Name, "tool": j.info.Name,
		"args_sha256": j.argsSHA, "effect_sha256": j.sha, "step": d.Step, "rule": d.Rule, "approval": d.Approval,
		"tainted": j.tainted, "floor": string(j.floor), "connection_version": j.conn.Version,
		"effect": redacted(j.info, j.effect, j.tree),
	}
}

// issue makes a lease that a person approved: the intent, the mint, the seal,
// the record and only then the answer. Whatever fails after the mint revokes.
func (b *Broker) issue(ctx context.Context, j *job, d shield.Decision) (Outcome, held.State, error) {
	out := Outcome{CallID: j.id}
	if j.floor != model.FloorAsk || d.Step != stepApproved || d.Approval == "" {
		return out, held.Failed, b.refused(j, &model.Error{Code: model.CodeFloorNotMet,
			Message: "a person must approve a lease, and none did", Step: d.Step, Rule: d.Rule})
	}
	if err := j.tool.Check(j.effect, j.conn); err != nil {
		return out, held.Failed, b.refused(j, err)
	}
	request, err := j.tool.Build(j.effect)
	if err != nil {
		return out, held.Failed, b.refused(j, err)
	}
	minutes, _ := j.effect.Fields["minutes"].(int64)
	g, ok := j.conn.GrantFor(textOf(j.effect.Fields["grant"]), j.claims.Agent)
	if !ok {
		return out, held.Failed, b.refused(j, stale())
	}
	if !b.usable() {
		return out, held.Failed, errSealed
	}
	leave, err := b.reserve(j)
	if err != nil {
		return out, held.Failed, b.refused(j, err)
	}
	defer leave()
	if err := b.limits.takeWrite(j.claims.Agent); err != nil {
		if errors.Is(err, errDailyLimit) {
			err = dailyLimit()
		}
		return out, held.Failed, b.refused(j, err)
	}
	if err := b.record(chain.KindCallIntent, b.intent(j, d)); err != nil {
		return out, held.Failed, err
	}
	b.stop("intent recorded")
	b.used(j.conn.Credential)

	// An agent that hangs up must not leave a credential that nobody revokes.
	ctx = context.WithoutCancel(ctx)
	started := b.clock.Now()
	result := func(state held.State, code model.Code, status int64) {
		// The intent stands if this fails: at the next start the call shows as
		// unresolved. No hash of the answer: a token is in it.
		_ = b.record(chain.KindCallResult, map[string]any{
			"call_id": j.id, "outcome": string(state), "code": string(code), "status": status,
			"host": host(j), "method": request.Method, "path_template": template(request),
			"bytes_in": int64(0), "bytes_out": int64(len(request.Body)),
			"response_sha256": strictjson.Hash(nil), "redactions": int64(0),
			"duration_ms": max(0, b.clock.Now().Sub(started).Milliseconds()),
		})
	}
	lent, err := b.minter.Lease(ctx, mint.LeaseAsk{Connection: j.conn, CA: j.link.ca,
		Repositories: slices.Clone(g.Repositories), Permissions: g.Permissions})
	defer clear(lent.Token)
	b.stop("minted")

	now := b.clock.Now()
	ends := now.Add(time.Duration(minutes) * time.Minute)
	dies := lent.Expires
	if err != nil {
		dies = now.Add(mint.LongestLent)
	}
	if ends.After(dies) {
		ends = dies
	}
	l := lease.Lease{ID: j.id, Agent: j.claims.Agent, Connection: j.conn.Name, Grant: g.Name, Credential: j.conn.Credential,
		Provider: lease.GitHub, CreatedMs: now.UnixMilli(), EndsMs: ends.UnixMilli(), DiesMs: dies.UnixMilli()}
	secret := lease.Secret{Token: lent.Token, BaseURL: lent.End.BaseURL, CA: lent.End.CA, Origins: lent.End.Origins,
		Private: lent.End.Private, Repositories: slices.Clone(g.Repositories), Permissions: g.Permissions}
	issued := false
	if err == nil {
		err = b.keepLease(l, secret, j.epoch, j.conn.Version)
		issued = err == nil
	}
	if issued {
		b.stop("issued")
		err = b.stillLent(l, secret, j.epoch, j.conn.Version)
	}
	if err != nil {
		if lent.Token != nil {
			b.unsent(ctx, l, secret, issued)
		}
		switch {
		case errors.Is(err, vault.ErrSealed):
			err = errSealed
		case errors.Is(err, vault.ErrNotFound):
			err = refuse(model.CodeDenied, "the vault holds no credential of that name")
		}
		failure := b.asModel(err)
		result(held.Failed, failure.Code, 0)
		return out, held.Failed, failure
	}
	result(held.Done, "", 201)

	repositories := []any{}
	for _, r := range g.Repositories {
		repositories = append(repositories, r)
	}
	permissions := map[string]any{}
	for name, level := range g.Permissions {
		permissions[name] = level
	}
	out.lentUntil = l.EndsMs
	out.Result = respond.Result{Data: map[string]any{
		"lease_id": l.ID, "provider": l.Provider, "grant": l.Grant, "token": string(lent.Token),
		"repositories": repositories, "permissions": permissions, "ends_ms": l.EndsMs,
	}, Notes: []string{
		"this credential is in this answer only; no later answer or record holds it",
		"Whimsey revokes it at ends_ms; if Whimsey is sealed or stopped, it lasts until GitHub ends it, within the hour",
	}}
	return out, held.Done, nil
}

// keepLease seals and records a lease, if nothing has changed since it was
// asked for that would refuse it now.
func (b *Broker) keepLease(l lease.Lease, secret lease.Secret, epoch uint64, approved string) error {
	b.leasing.Lock()
	defer b.leasing.Unlock()
	link := b.link(l.Connection)
	switch {
	case !b.usable():
		return errSealed
	case b.revoking > 0 || b.leaseEpoch.Load() != epoch:
		return revokedMeanwhile()
	case link == nil || link.conn.Version != approved || !covered(link, l, secret):
		return refuse(model.CodeCallStale, "the connection changed while the lease was being made; ask again")
	case b.taint.has(l.Agent):
		return taintedNoLease()
	}
	known := b.vault.Known()
	marks, err := known.Mark(l.Credential, secret.Token)
	if err != nil {
		return refuse(model.CodeUpstreamError, "a token cannot be watched for in answers, so it is not lent")
	}
	if err := b.leases.Add(l, secret, b.vault); err != nil {
		if b.vault.Sealed() {
			return errSealed
		}
		return err
	}
	// Kept again, after the file is there: a seal and unseal during the mint
	// forgot it, and one from here on reads the file.
	known.Keep(marks)
	b.stop("sealed")
	return b.record(chain.KindLeaseIssued, map[string]any{
		"lease_id": l.ID, "call_id": l.ID, "agent": l.Agent, "connection": l.Connection, "grant": l.Grant,
		"ends_ms": l.EndsMs, "provider_ends_ms": l.DiesMs, "fingerprint": fingerprint(secret.Token),
	})
}

// stillLent is the last look before the answer: what changed while the lease was
// sealed and recorded withholds it.
func (b *Broker) stillLent(l lease.Lease, secret lease.Secret, epoch uint64, approved string) error {
	// A revoke of this lease that is under way may yet be refused.
	unlock := b.keys.lock("lease\x00" + l.ID)
	defer unlock()
	b.leasing.Lock()
	defer b.leasing.Unlock()
	kept, live := b.leases.Get(l.ID)
	link := b.link(l.Connection)
	switch {
	case !b.usable():
		return errSealed
	case b.taint.has(l.Agent):
		return taintedNoLease()
	case !live || kept.RevokeFailed || b.revoking > 0 || b.leaseEpoch.Load() != epoch:
		return revokedMeanwhile()
	case link == nil || link.conn.Version != approved || !covered(link, l, secret):
		return refuse(model.CodeCallStale, "the connection changed while the lease was being made; ask again")
	}
	return nil
}

// fingerprint is the last four hex digits of a secret's SHA-256, as the vault's.
func fingerprint(secret []byte) string {
	sum := strictjson.Hash(secret)
	return sum[len(sum)-4:]
}

// unsent revokes what was made and is not lent. A revoke that fails is kept, to
// be tried again; so is one that cannot yet be recorded, for a lease that was.
func (b *Broker) unsent(ctx context.Context, l lease.Lease, secret lease.Secret, issued bool) {
	unlock := b.keys.lock("lease\x00" + l.ID)
	defer unlock()
	err := b.minter.RevokeLease(ctx, endOf(l, secret), secret.Token)
	_, kept := b.leases.Get(l.ID)
	if err == nil {
		if !kept {
			return
		}
		if issued && b.record(chain.KindLeaseRevoked, ended(l, endRevoked, byWithheld)) != nil {
			b.mu.Lock()
			b.withheld[l.ID] = true
			b.mu.Unlock()
			return
		}
		if err := b.leases.Remove(l.ID); err != nil {
			b.logf("the lease %s was revoked and its file was not removed: %v", l.ID, err)
		}
		return
	}
	b.logf("a credential that was not lent could not be revoked: %v", err)
	if issued {
		_ = b.record(chain.KindLeaseRevoked, ended(l, endFailed, byWithheld))
	}
	b.mu.Lock()
	b.tried[l.ID] = b.clock.Now()
	b.mu.Unlock()
	l.RevokeFailed, l.Ended = true, true
	if kept {
		if err := b.leases.Mark(l.ID, true, true, b.vault); err != nil {
			b.logf("that it is not revoked was not written; after a restart it is revoked at its end at the latest: %v", err)
		}
		return
	}
	if err := b.leases.Add(l, secret, b.vault); err != nil {
		secret.Token = slices.Clone(secret.Token) // the caller wipes its own
		b.mu.Lock()
		b.unfiled[l.ID] = unfiled{l, secret}
		b.mu.Unlock()
		b.logf("it was not sealed to leases/ either; it is held in memory to be tried again, and a stop of Whimsey loses it: %v", err)
	}
}

// unfiled is a token that no file holds, so it is in memory alone.
type unfiled struct {
	lease  lease.Lease
	secret lease.Secret
}

// retryUnfiled seals such a token, and failing that revokes it.
func (b *Broker) retryUnfiled(u unfiled) {
	id := u.lease.ID
	sealed := b.leases.Add(u.lease, u.secret, b.vault) == nil
	if !sealed {
		err := b.minter.RevokeLease(context.Background(), endOf(u.lease, u.secret), u.secret.Token)
		if err != nil && !b.dead(u.lease) {
			b.logf("a credential that was not lent could not be revoked: %v", err)
			b.mu.Lock()
			b.tried[id] = b.clock.Now()
			b.mu.Unlock()
			return
		}
	}
	b.mu.Lock()
	delete(b.unfiled, id)
	b.mu.Unlock()
	u.secret.Wipe()
	if sealed {
		if _, err := b.endLease(context.Background(), id, ""); err != nil {
			b.logf("the end of the lease %s: %v", id, err)
		}
		return
	}
	b.mu.Lock()
	delete(b.tried, id)
	b.mu.Unlock()
}

// ended is the body of a record of a lease's end.
func ended(l lease.Lease, outcome, by string) map[string]any {
	body := map[string]any{"lease_id": l.ID, "call_id": l.ID, "agent": l.Agent, "connection": l.Connection,
		"grant": l.Grant, "outcome": outcome}
	if by != "" {
		body["by"] = by
	}
	return body
}

func endOf(l lease.Lease, s lease.Secret) mint.LeaseEnd {
	return mint.LeaseEnd{Connection: l.Connection, BaseURL: s.BaseURL, CA: s.CA, Origins: s.Origins, Private: s.Private}
}

// covered reports whether a connection still allows what was lent.
func covered(link *link, l lease.Lease, s lease.Secret) bool {
	if link == nil || link.conn.Credential != l.Credential {
		return false
	}
	g, ok := link.conn.GrantFor(l.Grant, l.Agent)
	if !ok {
		return false
	}
	for _, repo := range s.Repositories {
		if !slices.ContainsFunc(g.Repositories, func(r string) bool { return strings.EqualFold(r, repo) }) {
			return false
		}
	}
	for name, level := range s.Permissions {
		if most := g.Permissions[name]; most != "write" && (most != "read" || level != "read") {
			return false
		}
	}
	return true
}

// LeaseEnded is how one revoke went.
type LeaseEnded struct {
	ID         string `json:"id"`
	Agent      string `json:"agent"`
	Connection string `json:"connection"`
	Grant      string `json:"grant"`
	Outcome    string `json:"outcome"` // revoked or failed
}

func (b *Broker) over(l lease.Lease) bool {
	now := b.clock.Now().UnixMilli()
	// A clock that went back would stretch a lease.
	return now >= l.EndsMs || now < l.CreatedMs-time.Minute.Milliseconds()
}

func (b *Broker) dead(l lease.Lease) bool {
	return b.clock.Now().UnixMilli() >= l.DiesMs+deadAfter.Milliseconds()
}

// endLease revokes one lease at its provider, records how that went and forgets
// the lease once nothing is left to revoke.
func (b *Broker) endLease(ctx context.Context, id, by string) (LeaseEnded, error) {
	unlock := b.keys.lock("lease\x00" + id)
	defer unlock()
	l, ok := b.leases.Get(id)
	if !ok {
		return LeaseEnded{}, refuse(model.CodeNotFound, "there is no live lease with that ID")
	}
	result := LeaseEnded{l.ID, l.Agent, l.Connection, l.Grant, endFailed}
	secret, err := b.leases.Secret(id, b.vault)
	switch {
	case err == nil:
		err = b.minter.RevokeLease(ctx, endOf(l, secret), secret.Token)
		secret.Wipe()
		if err == nil {
			result.Outcome = endRevoked
		} else {
			b.logf("the lease %s was not revoked: %v", id, err)
		}
	case b.vault.Sealed():
		return result, errSealed
	default:
		b.logf("the file of the lease %s cannot be opened, so it cannot be revoked: %v", id, err)
	}
	over, dead := b.over(l) || b.dead(l), b.dead(l)
	kind, body := chain.KindLeaseRevoked, ended(l, result.Outcome, by)
	switch {
	case by != "":
	case !l.Ended && over:
		kind = chain.KindLeaseExpired
	case result.Outcome == endRevoked:
		body["by"] = byRetry
	default:
		kind = ""
	}
	// What becomes of the lease does not wait on the record of it: a revoke that
	// failed is tried again whether or not it could be written.
	var recorded error
	if kind != "" {
		recorded = b.record(kind, body)
	}
	if result.Outcome == endRevoked || dead {
		b.mu.Lock()
		delete(b.tried, id)
		delete(b.withheld, id)
		b.mu.Unlock()
		err = b.leases.Remove(id)
	} else {
		b.mu.Lock()
		b.tried[id] = b.clock.Now()
		b.mu.Unlock()
		err = b.leases.Mark(id, true, l.Ended || by == "" && over && recorded == nil, b.vault)
	}
	if recorded != nil {
		return result, recorded
	}
	return result, err
}

// endLeases revokes every lease that matches.
func (b *Broker) endLeases(ctx context.Context, by string, match func(lease.Lease) bool) []LeaseEnded {
	out := []LeaseEnded{}
	for _, l := range b.leases.List() {
		if !match(l) {
			continue
		}
		// The outcome is the provider's, whatever became of the record.
		result, err := b.endLease(ctx, l.ID, by)
		if err != nil {
			var e *model.Error
			if errors.As(err, &e) && e.Code == model.CodeNotFound {
				continue // it ended meanwhile
			}
			b.logf("the end of the lease %s: %v", l.ID, err)
			if result.ID == "" {
				continue
			}
		}
		out = append(out, result)
	}
	return out
}

// LeaseRevoke revokes the named lease, or every one.
func (b *Broker) LeaseRevoke(ctx context.Context, id string, all bool) ([]LeaseEnded, error) {
	if !b.usable() {
		return nil, errSealed
	}
	if all == (id != "") {
		return nil, refuse(model.CodeBadRequest, "name one lease, or all")
	}
	var failed error
	if all {
		defer b.stopLending()()
		failed = b.endRequests(func(held.Call) bool { return true })
	} else if _, ok := b.leases.Get(id); !ok {
		return nil, refuse(model.CodeNotFound, "there is no live lease with that ID")
	}
	// An operator who hangs up must not leave a revoke half done.
	return b.endLeases(context.WithoutCancel(ctx), byOperator, func(l lease.Lease) bool { return all || l.ID == id }), failed
}

// LeaseView is one lease as the operator sees it, never what was lent.
type LeaseView struct {
	ID             string `json:"id"`
	Agent          string `json:"agent"`
	Connection     string `json:"connection"`
	Grant          string `json:"grant"`
	State          string `json:"state"` // live, ending or revoke_failed
	CreatedMs      int64  `json:"created_ms"`
	EndsMs         int64  `json:"ends_ms"`
	ProviderEndsMs int64  `json:"provider_ends_ms"`
}

// Leases lists what is lent and not yet known to be over.
func (b *Broker) Leases() []LeaseView {
	out := []LeaseView{}
	for _, l := range b.leases.List() {
		state := "live"
		switch {
		case l.RevokeFailed:
			state = "revoke_failed"
		case b.over(l):
			state = "ending"
		}
		out = append(out, LeaseView{l.ID, l.Agent, l.Connection, l.Grant, state, l.CreatedMs, l.EndsMs, l.DiesMs})
	}
	return out
}

// expireLeases revokes, aside from the caller, the leases whose time is up and
// tries again those that failed.
func (b *Broker) expireLeases() {
	for _, l := range b.leases.List() {
		b.mu.Lock()
		// A revoke that failed waits before the next try; nothing else in a file
		// puts one off.
		due := b.over(l)
		if l.RevokeFailed {
			// Its end is seen to once when it comes, however lately it was tried.
			due = b.over(l) && !l.Ended && b.tried[l.ID].UnixMilli() < l.EndsMs ||
				b.clock.Now().Sub(b.tried[l.ID]) >= retryEvery
		}
		if due || b.dead(l) {
			b.aside(l.ID, func() {
				if _, err := b.endLease(context.Background(), l.ID, ""); err != nil {
					b.logf("the end of the lease %s: %v", l.ID, err)
				}
			})
		}
		b.mu.Unlock()
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for id, u := range b.unfiled {
		if b.clock.Now().Sub(b.tried[id]) >= retryEvery || b.dead(u.lease) {
			b.aside(id, func() { b.retryUnfiled(u) })
		}
	}
}

// aside runs the end of one lease off the caller, once at a time. b.mu is held.
func (b *Broker) aside(id string, end func()) {
	if b.ending[id] || b.closed.Load() {
		return
	}
	b.ending[id] = true
	b.sweeps.Add(1)
	go func() {
		defer b.sweeps.Done()
		end()
		b.mu.Lock()
		delete(b.ending, id)
		b.mu.Unlock()
	}()
}

// endUncovered revokes the leases that the configuration no longer allows.
func (b *Broker) endUncovered() {
	// A lease being sealed now is either listed here or checked against the new
	// connections.
	b.leasing.Lock()
	list := b.leases.List()
	b.leasing.Unlock()
	for _, l := range list {
		if b.stillCovered(l) {
			continue
		}
		b.endLeases(context.Background(), byConfiguration, func(other lease.Lease) bool { return other.ID == l.ID })
	}
}

// leaseHistory is what the chain says of the leases.
type leaseHistory struct {
	issued map[string]int64 // ID to the provider's own end of what was lent
	closed map[string]bool  // revoked
}

func (h *leaseHistory) add(r chain.Record) error {
	switch r.Kind {
	case chain.KindLeaseIssued, chain.KindLeaseExpired, chain.KindLeaseRevoked:
	default:
		return nil
	}
	tree, err := strictjson.Decode([]byte(r.Body), len(r.Body))
	body, ok := tree.(map[string]any)
	if err != nil || !ok {
		return errors.New("broker: a lease record cannot be read")
	}
	id := textOf(body["lease_id"])
	switch {
	case r.Kind == chain.KindLeaseIssued:
		if h.issued == nil {
			h.issued = map[string]int64{}
		}
		h.issued[id], _ = body["provider_ends_ms"].(int64)
	case textOf(body["outcome"]) == endRevoked:
		if h.closed == nil {
			h.closed = map[string]bool{}
		}
		h.closed[id] = true
	}
	return nil
}

// knowLeases makes every lent value known to the scanner again. A lease file
// that does not open keeps the vault sealed.
func (b *Broker) knowLeases() error {
	for _, l := range b.leases.List() {
		secret, err := b.leases.Secret(l.ID, b.vault)
		if err != nil {
			return errors.New("broker: the lease file of " + l.ID + " cannot be opened; it was changed or moved")
		}
		known := b.vault.Known()
		marks, err := known.Mark(l.Credential, secret.Token)
		secret.Wipe()
		if err != nil {
			return errors.New("broker: what the lease " + l.ID + " lent cannot be watched for")
		}
		known.Keep(marks)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, u := range b.unfiled {
		known := b.vault.Known()
		if marks, err := known.Mark(u.lease.Credential, u.secret.Token); err == nil {
			known.Keep(marks)
		}
	}
	return nil
}

// endOnOpen revokes, before any call is served, what should not be held any
// more: the overdue leases first.
func (b *Broker) endOnOpen(history *leaseHistory) {
	list := b.leases.List()
	slices.SortStableFunc(list, func(x, y lease.Lease) int {
		switch {
		case b.over(x) == b.over(y):
			return 0
		case b.over(x):
			return -1
		}
		return 1
	})
	ctx, cancel := context.WithTimeout(context.Background(), openingTime)
	defer cancel()
	for _, l := range list {
		_, issued := history.issued[l.ID]
		b.mu.Lock()
		withheld := b.withheld[l.ID]
		b.mu.Unlock()
		by := ""
		switch {
		case withheld:
			by = byWithheld
		case !issued:
			// It was sealed and never recorded, so nothing was sent.
			by = byRestart
		case b.over(l) || l.RevokeFailed:
		case b.connected && !b.stillCovered(l):
			by = byConfiguration
		default:
			continue
		}
		if _, err := b.endLease(ctx, l.ID, by); err != nil {
			b.warn("the lease %s could not be ended: %v", l.ID, err)
		}
	}
	now := b.clock.Now().UnixMilli()
	for id, ends := range history.issued {
		if _, there := b.leases.Get(id); !there && !history.closed[id] && ends > now {
			b.warn("the lease %s is not recorded as revoked and its file is missing: it cannot be revoked", id)
		}
	}
}

// stillCovered opens a lease and asks its connection as it is loaded now.
func (b *Broker) stillCovered(l lease.Lease) bool {
	secret, err := b.leases.Secret(l.ID, b.vault)
	defer secret.Wipe()
	return err == nil && covered(b.link(l.Connection), l, secret)
}
