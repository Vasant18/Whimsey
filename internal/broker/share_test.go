//go:build unix

package broker

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Vasant18/whimsey/internal/model"
)

// A provider is called a few times at once on one connection, and one agent's
// slow calls may not be all of them.
func TestOneAgentCannotFillAConnection(t *testing.T) {
	w := start(t)
	release := make(chan struct{})
	var stalled atomic.Int32
	w.things.answer(func(_ http.ResponseWriter, r *http.Request) bool {
		if r.ContentLength > 20 {
			stalled.Add(1)
			<-release
		}
		return false
	})
	call := func(agent, text string) error {
		_, err := w.b.Call(context.Background(), w.claims(agent),
			callBody(t, "things", "poke", map[string]any{"text": text, "inside": true}))
		return err
	}
	var wg sync.WaitGroup
	var busy atomic.Int32
	for i := range 8 {
		claims := w.claims(agent)
		body := callBody(t, "things", "poke", map[string]any{"text": strings.Repeat("slow ", i+4), "inside": true})
		wg.Go(func() {
			if _, err := w.b.Call(context.Background(), claims, body); code(err) == model.CodeBusy {
				busy.Add(1)
			}
		})
	}
	for range 500 {
		if stalled.Load()+busy.Load() == 8 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := call("other-agent", "hi"); err != nil {
		t.Errorf("another agent's call while one agent is slow: %v", err)
	}
	close(release)
	wg.Wait()
	if stalled.Load() != agentAtOnce || busy.Load() != 8-agentAtOnce {
		t.Errorf("%d at the provider, %d told to wait", stalled.Load(), busy.Load())
	}
	// The places are given back.
	if err := call(agent, "again"); err != nil {
		t.Error(err)
	}
}

func TestLargeAnswersAreReadOneAtATime(t *testing.T) {
	b := &Broker{}
	done := b.reading(largeAnswer + 1)
	b.reading(largeAnswer)() // a small one does not wait
	second := make(chan struct{})
	go func() {
		b.reading(8 << 20)()
		close(second)
	}()
	select {
	case <-second:
		t.Fatal("two large answers are read at once")
	case <-time.After(50 * time.Millisecond):
	}
	done()
	<-second
}
