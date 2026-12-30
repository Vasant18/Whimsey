//go:build unix

package login

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/Vasant18/whimsey/internal/agentlogin"
	"github.com/Vasant18/whimsey/internal/clock"
	"github.com/Vasant18/whimsey/internal/model"
)

const (
	// A token is not used with less than this left.
	useMargin = 30 * time.Second
	// A login made because Whimsey refused a token may not follow another within this.
	forcedGap = 5 * time.Second
	// A clock that is wrong is not tried again for the longest back-off.
	clockWait    = 60 * time.Second
	loginTimeout = 30 * time.Second
)

var backoff = []time.Duration{1, 2, 4, 8, 16, 32, 60}

// held is the token in use. It renews at two thirds of its life.
type held struct {
	tok     agentlogin.Token
	renewAt time.Time
	// dead is a token that Whimsey did not accept.
	dead bool
}

type flight struct {
	done chan struct{}
	err  error
}

// session keeps the one token of the helper: it logs in when there is none or
// it is due, one login at a time for all callers, and backs off after a failure.
type session struct {
	client *agentlogin.Client
	clk    clock.Clock
	j      *journal

	mu       sync.Mutex
	cur      *held
	flight   *flight
	failures int
	retryAt  time.Time
	forcedAt time.Time
}

func usable(t agentlogin.Token, now time.Time) bool { return t.Expires().Sub(now) >= useMargin }

func (c *held) ok(now time.Time) bool { return c != nil && !c.dead && usable(c.tok, now) }

// token returns the token to use now, logging in first if it must.
func (s *session) token(ctx context.Context) (agentlogin.Token, error) {
	for {
		s.mu.Lock()
		now := s.clk.Now()
		if c := s.cur; c.ok(now) && now.Before(c.renewAt) {
			s.mu.Unlock()
			return c.tok, nil
		}
		f := s.flight
		if f == nil {
			if now.Before(s.retryAt) {
				c, wait := s.cur, s.retryAt.Sub(now)
				s.mu.Unlock()
				if c.ok(now) {
					return c.tok, nil
				}
				return agentlogin.Token{}, &model.Error{Code: model.CodeControlPlaneUnavailable,
					Message: "AgentShield is not asked again yet", RetryAfterS: int64((wait + time.Second - 1) / time.Second)}
			}
			f = &flight{done: make(chan struct{})}
			s.flight = f
			go s.run(f)
		}
		s.mu.Unlock()
		select {
		case <-f.done:
		case <-ctx.Done():
			return agentlogin.Token{}, ctx.Err()
		}
		s.mu.Lock()
		c, err, now := s.cur, f.err, s.clk.Now()
		s.mu.Unlock()
		switch {
		case err == nil:
			continue
		case c.ok(now):
			// A renewal that failed leaves the token that still has time.
			return c.tok, nil
		}
		return agentlogin.Token{}, err
	}
}

// run makes the login of one flight and records what came of it.
func (s *session) run(f *flight) {
	ctx, cancel := context.WithTimeout(context.Background(), loginTimeout)
	defer cancel()
	tok, err := s.client.Login(ctx)
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.clk.Now()
	if err == nil {
		life := tok.Expires().Sub(tok.Issued())
		s.cur = &held{tok: tok, renewAt: tok.Issued().Add(life * 2 / 3)}
		s.failures, s.retryAt = 0, time.Time{}
		s.j.write("login.ok", map[string]any{"jti": tok.ID(), "iat": tok.Issued().Unix(), "exp": tok.Expires().Unix(), "key_id": s.client.KeyID()})
	} else {
		failure := &agentlogin.Failure{Reason: agentlogin.Unreachable}
		errors.As(err, &failure)
		s.failures++
		wait := backoff[min(s.failures, len(backoff))-1] * time.Second
		if failure.Reason == agentlogin.Clock {
			wait = clockWait
		}
		s.retryAt = now.Add(wait)
		if failure.Token {
			s.j.write("token.refused", map[string]any{"reason": string(failure.Reason)})
		} else {
			s.j.write("login.failed", map[string]any{"reason": string(failure.Reason), "consecutive": s.failures})
		}
		f.err = failure.Model()
	}
	s.flight = nil
	close(f.done)
}

// after401 is asked when Whimsey did not accept a token. It returns the token to
// send the request again with, or false for no second try: a token another call
// already replaced is a ready second try, and a login forced by a refusal is made
// once in a few seconds, so that a Whimsey that always says 401 cannot make the
// helper log in without end.
func (s *session) after401(ctx context.Context, used agentlogin.Token) (agentlogin.Token, bool, error) {
	s.mu.Lock()
	now := s.clk.Now()
	switch c := s.cur; {
	case c != nil && c.tok.ID() != used.ID():
		s.mu.Unlock()
		return c.tok, true, nil
	case c != nil && !c.dead:
		if !s.forcedAt.IsZero() && now.Sub(s.forcedAt) < forcedGap {
			s.mu.Unlock()
			return agentlogin.Token{}, false, nil
		}
		c.dead, s.forcedAt = true, now
	}
	s.mu.Unlock()
	tok, err := s.token(ctx)
	if err != nil {
		return agentlogin.Token{}, false, err
	}
	return tok, tok.ID() != used.ID(), nil
}
