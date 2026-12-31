//go:build unix

package broker

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"github.com/Vasant18/whimsey/internal/chain"
	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/egress"
	"github.com/Vasant18/whimsey/internal/mint"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/respond"
	"github.com/Vasant18/whimsey/internal/strictjson"
)

// What became of a guard.
const (
	guardAdmitted = "admitted"
	guardRefused  = "refused"
	guardFailed   = "failed"
)

// guardOf builds a guarded tool's read from the effect alone and holds it to a
// read. A fault of the tool is Whimsey's, and the words of it are not passed on.
func (b *Broker) guardOf(j *job) (model.Request, bool, error) {
	g, ok := j.tool.(connector.Guarded)
	if !ok {
		return model.Request{}, false, nil
	}
	request, err := g.Guard(j.effect, j.conn)
	if err == nil {
		err = connector.CheckGuard(request)
	}
	if err != nil {
		var mine *model.Error
		if errors.As(err, &mine) {
			return model.Request{}, false, err
		}
		b.logf("the guard of %s cannot be built: %v", j.info.Name, err)
		return model.Request{}, false, refuse(model.CodeInternal, "the tool's guard is not a read of the effect")
	}
	return request, true, nil
}

// guard sends a guarded tool's read, with the connection's credential and under
// the rules of any request, and lets the write go on only if the tool admits
// the answer. The answer is judged and dropped: of it the chain keeps a hash and
// a count. A guard that does not admit ends the call, whose intent is closed with
// a result that says it failed; nothing was written.
func (b *Broker) guard(ctx context.Context, j *job, request, write model.Request) error {
	g := j.tool.(connector.Guarded)
	repository, _ := j.effect.Fields["repo"].(string)
	started := b.clock.Now()
	reply, err := b.minter.Send(ctx, mint.Call{
		Connection: j.conn, CA: j.link.ca, Request: request, Tool: j.info.Name, Repository: repository, Rights: j.info.Rights,
	})

	outcome, status := guardAdmitted, reply.Status
	var failure error
	var leaks []respond.Leak
	if err != nil {
		_, _, failure, status = b.undone(err, false)
		outcome = guardFailed
	} else {
		done := b.reading(len(reply.Response.Body))
		outcome, failure, leaks = b.judge(g, j, reply)
		done()
	}
	for _, leak := range leaks {
		_ = b.record(chain.KindLeakResponse, map[string]any{
			"call_id": j.id, "connection": j.conn.Name, "entry": leak.Entry, "encoding": leak.Encoding,
		})
	}
	if err := b.record(chain.KindCallGuard, map[string]any{
		"call_id": j.id, "host": host(j), "method": request.Method, "path_template": template(request),
		"status": int64(status), "outcome": outcome, "response_sha256": strictjson.Hash(reply.Body),
		"bytes_in": int64(len(reply.Body)),
	}); err != nil {
		return err
	}
	b.stop("guarded")
	if failure == nil {
		return nil
	}
	e := b.asModel(failure)
	e.CallID = j.id
	if e.Code == model.CodeNeedsReconnect {
		b.lose(j.conn.Credential)
	}
	// The result closes the intent: no write was sent.
	_ = b.record(chain.KindCallResult, map[string]any{
		"call_id": j.id, "outcome": "failed", "code": string(e.Code), "status": int64(0),
		"host": host(j), "method": write.Method, "path_template": template(write),
		"bytes_in": int64(0), "bytes_out": int64(0), "response_sha256": strictjson.Hash(nil), "redactions": int64(0),
		"duration_ms": max(0, b.clock.Now().Sub(started).Milliseconds()),
	})
	return e
}

// judge says what an answer to a guard comes to: whether it holds a secret,
// whether it is a 200, and whether the tool admits it.
func (b *Broker) judge(g connector.Guarded, j *job, reply egress.Reply) (string, error, []respond.Leak) {
	leaks, err := respond.Inspect(respond.Answer{Response: reply.Response, Echoed: reply.Echoed}, b.vault.Known())
	switch {
	case err != nil:
		return guardFailed, err, leaks
	case len(leaks) > 0:
		return guardFailed, refuse(model.CodeUpstreamError, "the answer to the guard held a secret, so it is not used"), leaks
	case reply.Status != 200:
		return guardFailed, refuse(model.CodeUpstreamError,
			fmt.Sprintf("the thing could not be found out: the provider answered %d to the read that says where it is", reply.Status)), nil
	}
	if err := admit(g, j, reply.Response); err != nil {
		var mine *model.Error
		if errors.As(err, &mine) && mine.Code == model.CodeUpstreamError {
			return guardFailed, refuse(model.CodeUpstreamError, "the answer to the guard could not be used"), nil
		}
		return guardRefused, refuse(model.CodeBoundViolation, "the thing is not where the connection's bounds say"), nil
	}
	return guardAdmitted, nil, nil
}

// admit asks the tool on a copy of the answer. A fault of the tool refuses.
func admit(g connector.Guarded, j *job, r model.Response) (err error) {
	defer func() {
		if recover() != nil {
			err = &model.Error{Code: model.CodeUpstreamError, Message: "the tool failed on the answer"}
		}
	}()
	r.Body = bytes.Clone(r.Body)
	return g.Admit(r, j.effect, j.conn)
}
