//go:build unix

package broker

import (
	"context"
	"errors"
	"net/url"
	"strings"

	"github.com/Vasant18/whimsey/internal/chain"
	"github.com/Vasant18/whimsey/internal/egress"
	"github.com/Vasant18/whimsey/internal/held"
	"github.com/Vasant18/whimsey/internal/mint"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/respond"
	"github.com/Vasant18/whimsey/internal/shield"
	"github.com/Vasant18/whimsey/internal/strictjson"
	"github.com/Vasant18/whimsey/internal/vault"
)

const (
	noteUnread  = "the provider accepted the call; its answer could not be read"
	noteTaint   = "the provider accepted the call; its answer is not shown: the taint state cannot be written"
	unknownText = "the write was sent and no answer came: do not repeat it; check at the provider"
)

// send makes a call that was allowed. The intent is on disk before the first
// byte goes out, and the result after. The state is what a held call becomes.
func (b *Broker) send(ctx context.Context, j *job, d shield.Decision) (Outcome, held.State, error) {
	out := Outcome{CallID: j.id}
	// The bounds again: a person or AgentShield may have taken their time.
	if err := j.tool.Check(j.effect, j.conn); err != nil {
		return out, held.Failed, b.refused(j, err)
	}
	request, err := j.tool.Build(j.effect)
	if err != nil {
		return out, held.Failed, b.refused(j, err)
	}
	guard, guarded, err := b.guardOf(j)
	if err != nil {
		return out, held.Failed, b.refused(j, err)
	}
	if !b.usable() {
		return out, held.Failed, errSealed
	}
	write := j.effect.Risk != model.RiskRead
	if j.external() {
		if err := b.limits.takeWrite(j.claims.Agent); err != nil {
			if errors.Is(err, errDailyLimit) {
				return out, held.Failed, b.refused(j, dailyLimit())
			}
			return out, held.Failed, b.refused(j, err)
		}
	}
	intent := map[string]any{
		"call_id": j.id, "agent": j.claims.Agent, "jti": j.claims.ID, "connection": j.conn.Name, "tool": j.info.Name,
		"args_sha256": j.argsSHA, "effect_sha256": j.sha, "step": d.Step, "rule": d.Rule, "approval": d.Approval,
		"tainted": j.tainted, "floor": string(j.floor), "connection_version": j.conn.Version,
		"effect": redacted(j.info, j.effect, j.tree),
	}
	if err := b.record(chain.KindCallIntent, intent); err != nil {
		return out, held.Failed, err
	}
	b.stop("intent recorded")
	b.used(j.conn.Credential)

	repository, _ := j.effect.Fields["repo"].(string)
	if write {
		// An agent that hangs up must not turn a write into an unknown one.
		ctx = context.WithoutCancel(ctx)
	}
	if guarded {
		if err := b.guard(ctx, j, guard, request); err != nil {
			return out, held.Failed, err
		}
	}
	started := b.clock.Now()
	reply, err := b.minter.Send(ctx, mint.Call{
		Connection: j.conn, CA: j.link.ca, Request: request, Tool: j.info.Name, Repository: repository, Rights: j.info.Rights,
	})
	b.stop("sent")

	var result respond.Result
	state, failure := held.Done, error(nil)
	status := reply.Status
	switch {
	case err == nil:
		done := b.reading(len(reply.Response.Body))
		result, failure = respond.Process(j.tool, respond.Answer{
			Response: reply.Response, RetryAfterS: reply.RetryAfterS, Echoed: reply.Echoed, Effect: j.effect,
		}, b.vault.Known())
		done()
		switch {
		case failure != nil && write && (status >= 500 || unsure(failure)):
			// A server that failed may have done the work first, and so may
			// one whose answer the connector could not take as a yes or a no.
			state, failure = held.OutcomeUnknown, refuse(model.CodeOutcomeUnknown, unknownText)
		case failure != nil:
			state = held.Failed
		}
	default:
		state, result, failure, status = b.undone(err, write)
	}
	// Content someone else wrote taints the agent before any of it leaves.
	if !j.info.TrustedResult && status >= 200 && status <= 299 {
		if err := b.taint.mark(j.claims.Agent); err != nil {
			b.logf("the taint state was not written: %v", err)
			if write && state == held.Done {
				result = respond.Result{Notes: []string{noteTaint}}
			} else {
				result, state = respond.Result{Leaks: result.Leaks}, held.Failed
				failure = refuse(model.CodeInternal, "the answer is withheld: the taint state cannot be written")
			}
		}
	}

	var code string
	if failure != nil {
		e := b.asModel(failure)
		e.CallID = j.id
		failure, code = e, string(e.Code)
		if e.Code == model.CodeNeedsReconnect {
			b.lose(j.conn.Credential)
		}
	}
	for _, leak := range result.Leaks {
		_ = b.record(chain.KindLeakResponse, map[string]any{
			"call_id": j.id, "connection": j.conn.Name, "entry": leak.Entry, "encoding": leak.Encoding,
		})
	}
	// The intent stands if this fails: at the next start the call shows as
	// unresolved.
	_ = b.record(chain.KindCallResult, map[string]any{
		"call_id": j.id, "outcome": string(state), "code": code, "status": int64(status),
		"host": host(j), "method": request.Method, "path_template": template(request),
		"bytes_in": int64(len(reply.Body)), "bytes_out": int64(len(request.Body)),
		"response_sha256": strictjson.Hash(reply.Body), "redactions": int64(result.Redactions),
		"duration_ms": max(0, b.clock.Now().Sub(started).Milliseconds()),
	})
	if state == held.OutcomeUnknown && write {
		b.mu.Lock()
		b.unresolved[j.id] = Unresolved{ID: j.id, Agent: j.claims.Agent, Connection: j.conn.Name, Tool: j.info.Name}
		b.mu.Unlock()
	}
	b.stop("result recorded")
	if failure != nil {
		return out, state, failure
	}
	out.Result = result
	return out, state, nil
}

func unsure(failure error) bool {
	var e *model.Error
	return errors.As(failure, &e) && e.Code == model.CodeOutcomeUnknown
}

// undone is what a failed send comes to. status is that of an answer's head.
func (b *Broker) undone(err error, write bool) (held.State, respond.Result, error, int) {
	var notSent *mint.Error
	var failed *egress.Error
	switch {
	// Asked first: it may wrap the failure of a token exchange, which was sent.
	case errors.As(err, &notSent):
		return held.Failed, respond.Result{}, err, 0
	case errors.As(err, &failed):
		status := failed.Status
		switch {
		case !failed.Sent || !write:
			return held.Failed, respond.Result{}, refuse(failed.Code, failed.Error()), status
		case status >= 200 && status <= 299:
			return held.Done, respond.Result{Notes: []string{noteUnread}}, nil, status
		// Of the redirects only 307 and 308 say that nothing was done.
		case status == 0 || status >= 500 || status >= 300 && status <= 399 && status != 307 && status != 308:
			return held.OutcomeUnknown, respond.Result{}, refuse(model.CodeOutcomeUnknown, unknownText), status
		}
		return held.Failed, respond.Result{}, refuse(model.CodeUpstreamError, "the provider failed the call"), status
	case errors.Is(err, vault.ErrSealed):
		return held.Failed, respond.Result{}, errSealed, 0
	case errors.Is(err, vault.ErrNotFound):
		return held.Failed, respond.Result{}, refuse(model.CodeDenied, "the vault holds no credential of that name"), 0
	}
	return held.Failed, respond.Result{}, err, 0
}

func host(j *job) string {
	base := j.conn.BaseURL
	if base == "" {
		return j.conn.Connector
	}
	u, err := url.Parse(base)
	if err != nil {
		return ""
	}
	return u.Host
}

// template is a request's path without its values.
func template(r model.Request) string {
	if r.Root {
		return "/"
	}
	var b strings.Builder
	for _, s := range r.Path {
		if s.Literal() {
			b.WriteString("/" + s.Text())
		} else {
			b.WriteString("/{}")
		}
	}
	return b.String()
}

// used notes a credential's use. It is for the operator, so a failure to write
// it stops nothing.
func (b *Broker) used(credential string) {
	var known []string
	for _, l := range *b.links.Load() {
		known = append(known, l.conn.Credential)
	}
	if err := b.uses.mark(credential, known); err != nil {
		b.logf("the use of %s was not written: %v", credential, err)
	}
}
