//go:build unix

package broker

import (
	"errors"
	"slices"
	"time"

	"github.com/Vasant18/whimsey/internal/chain"
	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/strictjson"
)

const (
	flushEvery = time.Minute
	// What a redacted effect may take of a record, which holds 128 KiB.
	maxRecorded = 96 << 10
)

// record appends to the chain. An error is one the caller may show.
func (b *Broker) record(kind chain.Kind, body map[string]any) error {
	if _, err := b.chain.Append(kind, body); err != nil {
		b.logf("a %s record was not written: %v", kind, err)
		return refuse(model.CodeChainUnavailable, "the record cannot be written")
	}
	return nil
}

func refuse(code model.Code, message string) *model.Error {
	return &model.Error{Code: code, Message: message}
}

// redacted is the effect as it is recorded: what a tool marks as content is a
// hash and a length.
func redacted(info connector.Info, e model.Effect, tree []byte) any {
	var walk func(any) any
	walk = func(v any) any {
		switch t := v.(type) {
		case map[string]any:
			out := map[string]any{}
			for k, x := range t {
				if !slices.Contains(info.ContentKeys, k) {
					out[k] = walk(x)
					continue
				}
				text, ok := x.(string)
				if !ok {
					data, err := strictjson.Canonical(x)
					if err != nil {
						out[k] = "unrecordable"
						continue
					}
					text = string(data)
				}
				out[k] = map[string]any{"sha256": strictjson.Hash([]byte(text)), "bytes": int64(len(text))}
			}
			return out
		case []any:
			out := []any{}
			for _, x := range t {
				out = append(out, walk(x))
			}
			return out
		}
		return v
	}
	out, _ := walk(e.Fields).(map[string]any)
	out["tool"], out["tool_version"] = e.Tool, int64(e.ToolVersion)
	out["risk"], out["external"] = string(e.Risk), e.External
	if data, err := strictjson.Canonical(out); err != nil || len(data) > maxRecorded {
		return map[string]any{"sha256": strictjson.Hash(tree), "bytes": int64(len(tree))}
	}
	return out
}

type refusalKey struct {
	agent string
	code  model.Code
}

type refusal struct {
	count, since int64
}

// count keeps a refusal for the next summary, so that no flood fills the disk.
func (b *Broker) count(agent string, code model.Code) {
	b.mu.Lock()
	defer b.mu.Unlock()
	key := refusalKey{agent, code}
	r := b.refusals[key]
	if r == nil {
		r = &refusal{since: b.clock.Now().UnixMilli()}
		b.refusals[key] = r
	}
	r.count++
}

// Unauthenticated counts a request that had no valid token.
func (b *Broker) Unauthenticated() { b.count("", model.CodeUnauthenticated) }

// BadRequest counts an agent's request that did not get as far as a call.
func (b *Broker) BadRequest(agent string) { b.count(agent, model.CodeBadRequest) }

// flushRefusals records the counts. While sealed they wait.
func (b *Broker) flushRefusals() {
	if !b.usable() {
		return
	}
	b.mu.Lock()
	due := b.refusals
	b.refusals = map[refusalKey]*refusal{}
	b.flushed = b.clock.Now()
	b.mu.Unlock()
	for key, r := range due {
		if err := b.record(chain.KindRefusedSummary, map[string]any{
			"agent": key.agent, "code": string(key.code), "count": r.count, "since_ms": r.since,
		}); err != nil {
			return
		}
	}
}

// asModel is an error as a caller may see it. Anything else is a fault of
// Whimsey's: its text goes to the log, under an ID.
func (b *Broker) asModel(err error) *model.Error {
	var mine *model.Error
	if errors.As(err, &mine) {
		copied := *mine
		return &copied
	}
	id := model.NewErrorID()
	b.logf("%s: %v", id, err)
	return refuse(model.CodeInternal, "a fault in Whimsey; the log has it under "+id)
}
