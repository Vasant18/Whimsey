//go:build unix

package agentlogin

import (
	"context"
	"testing"
	"time"

	"github.com/Vasant18/whimsey/internal/clock"
	"github.com/Vasant18/whimsey/internal/testkit/loginworld"
)

var epoch = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

// rig is a helper's world: AgentShield, Whimsey, a key and a clock the test moves.
type rig struct {
	shield  *loginworld.Shield
	whimsey *loginworld.Whimsey
	key     loginworld.Pair
	clk     *clock.Manual
	cfg     Config
}

func newRig(t testing.TB, change ...func(*Config)) *rig {
	t.Helper()
	clk := clock.NewManual(epoch)
	shield := loginworld.NewShield(t, clk)
	key := loginworld.NewKey(t)
	shield.AddAgent(loginworld.Agent, key.Public)
	r := &rig{shield: shield, whimsey: loginworld.NewWhimsey(t, shield), key: key, clk: clk}
	r.cfg = Config{
		Agent: loginworld.Agent, KeyFile: key.File, Scopes: []string{"github:get_issue", "github:list_issues"}, TTL: 300 * time.Second,
		Plane: loginworld.Plane, Shield: Destination{URL: shield.URL}, IssuerPins: []string{shield.Pin()},
		Whimsey: Destination{URL: r.whimsey.URL}, Clock: clk,
	}
	for _, c := range change {
		if c != nil {
			c(&r.cfg)
		}
	}
	return r
}

func (r *rig) client(t testing.TB) *Client {
	t.Helper()
	c, err := New(r.cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return c
}

func ctx() context.Context { return context.Background() }

func reasonOf(err error) Reason {
	if f, ok := err.(*Failure); ok {
		return f.Reason
	}
	return ""
}

func clockAt(t time.Time) clock.Clock { return clock.NewManual(t) }
