//go:build unix

package broker

import (
	"errors"
	"fmt"

	"github.com/Vasant18/whimsey/internal/chain"
	"github.com/Vasant18/whimsey/internal/held"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/strictjson"
)

// recover reads from the chain what a stop may have left open: held calls that
// ran, writes with no known outcome and refresh tokens that may be spent.
func (b *Broker) recover() error {
	heldIDs := map[string]bool{}
	for _, c := range b.held.List() {
		heldIDs[c.ID] = true
	}
	writes := map[string]Unresolved{}
	ended := map[string]held.State{}
	refreshing := map[string]bool{}
	var revoked []string // lease requests that a revocation ended
	_, err := chain.Verify(b.dataDir, chain.Options{Each: func(r chain.Record) error {
		switch r.Kind {
		case chain.KindCallIntent, chain.KindCallResult, chain.KindCallResolved, chain.KindCredAdd,
			chain.KindCredRotate, chain.KindCredConfirm, chain.KindCredRevoke,
			chain.KindCredRefreshStart, chain.KindCredRefreshDone, chain.KindVaultExport, chain.KindCallCancelled:
		default:
			return nil
		}
		tree, err := strictjson.Decode([]byte(r.Body), len(r.Body))
		body, ok := tree.(map[string]any)
		if err != nil || !ok {
			return fmt.Errorf("record %d cannot be read", r.Seq)
		}
		text := func(key string) string { s, _ := body[key].(string); return s }
		id := text("call_id")
		switch r.Kind {
		case chain.KindCallIntent:
			if heldIDs[id] {
				b.ran[id] = true
			}
			effect, _ := body["effect"].(map[string]any)
			// An effect too large to record is a write: a read never is.
			if risk, _ := effect["risk"].(string); risk != string(model.RiskRead) {
				writes[id] = Unresolved{ID: id, Agent: text("agent"), Connection: text("connection"), Tool: text("tool")}
			}
		case chain.KindCallResult:
			outcome := held.State(text("outcome"))
			if heldIDs[id] && (outcome == held.Done || outcome == held.Failed) {
				ended[id] = outcome
			}
			if outcome != held.OutcomeUnknown {
				delete(writes, id)
			}
		case chain.KindVaultExport:
			if heldIDs[id] {
				b.ran[id], ended[id] = true, held.Done
			}
		case chain.KindCallCancelled:
			if heldIDs[id] && text("reason") == reasonRevoked {
				revoked = append(revoked, id)
			}
		case chain.KindCallResolved:
			delete(writes, id)
		case chain.KindCredRefreshStart:
			refreshing[text("name")] = true
		default:
			delete(refreshing, text("name"))
		}
		return nil
	}})
	if err != nil {
		return fmt.Errorf("broker: %w", err)
	}
	b.unresolved, b.lost = writes, refreshing

	// The record stands where the held file was not written, or was put back.
	for _, id := range revoked {
		if _, err := b.held.End(id, reasonRevoked); err != nil {
			return errors.New("broker: a held call that was ended cannot be marked")
		}
	}

	// A call that was being run when the process stopped is never run again.
	for _, c := range b.held.List() {
		if c.State != held.Executing {
			continue
		}
		// The result may be on the chain though the state was not written.
		state, known := ended[c.ID]
		// A file is given only after its record, so without one none was.
		if !known && c.Connection == model.ReservedConnection {
			state, known = held.Failed, true
		}
		if !known {
			state = held.OutcomeUnknown
			b.unresolved[c.ID] = Unresolved{ID: c.ID, Agent: c.Agent, Connection: c.Connection, Tool: c.Tool}
		}
		if err := b.held.SetState(c.ID, state, "restart"); err != nil {
			return errors.New("broker: a held call that was running cannot be marked")
		}
	}
	return nil
}

func (b *Broker) wasRun(id string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.ran[id]
}

func (b *Broker) isLost(credential string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.lost[credential]
}

func (b *Broker) lose(credential string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.lost[credential] = true
}

func (b *Broker) found(credential string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.lost, credential)
}
