//go:build unix

package broker

import "github.com/Vasant18/whimsey/internal/model"

// agentAtOnce is one agent's share of the calls a connection may have under way
// at its provider: half of them.
const agentAtOnce = 4

// share takes one of an agent's places on a connection, before anything is
// spent on the call.
func (b *Broker) share(agent, connection string) (leave func(), err error) {
	key := agent + "\x00" + connection
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.atOnce[key] >= agentAtOnce {
		return nil, &model.Error{Code: model.CodeBusy, Message: "too many of your calls are on this connection at once", RetryAfterS: 1}
	}
	b.atOnce[key]++
	return func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		if b.atOnce[key]--; b.atOnce[key] == 0 {
			delete(b.atOnce, key)
		}
	}, nil
}

// Reading a large answer takes many times its size in memory, so large ones are
// read one at a time.
const largeAnswer = 256 << 10

func (b *Broker) reading(size int) (done func()) {
	if size <= largeAnswer {
		return func() {}
	}
	b.large.Lock()
	return b.large.Unlock
}
