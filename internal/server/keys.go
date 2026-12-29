package server

import (
	"context"
	"slices"
	"sync"

	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/token"
)

// KeySource is what a *shield.Client does for the issuer keys.
type KeySource interface {
	Keys(context.Context) ([]token.Key, error)
}

// Keys keeps the verifier's issuer keys current and remembers whether
// AgentShield answered.
type Keys struct {
	source   KeySource
	verifier *token.Verifier

	mu       sync.Mutex
	failed   bool
	unpinned []string
}

// NewKeys makes a watcher that has not asked yet.
func NewKeys(source KeySource, verifier *token.Verifier) *Keys {
	return &Keys{source: source, verifier: verifier, failed: true}
}

// Refresh asks once. Keys already held are kept if AgentShield does not answer.
func (k *Keys) Refresh(ctx context.Context) error {
	served, err := k.source.Keys(ctx)
	var unpinned []string
	if err == nil {
		unpinned = k.verifier.SetKeys(served)
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	k.failed = err != nil
	if err == nil {
		k.unpinned = unpinned
	}
	return err
}

// State says why tokens or decisions cannot be had, or "".
func (k *Keys) State() model.Code {
	k.mu.Lock()
	defer k.mu.Unlock()
	switch {
	case k.failed:
		return model.CodeControlPlaneUnavailable
	case !k.verifier.Usable():
		return model.CodeControlPlaneRefused
	}
	return ""
}

// Unpinned are served keys that could sign a token and are not trusted.
func (k *Keys) Unpinned() []string {
	k.mu.Lock()
	defer k.mu.Unlock()
	return slices.Clone(k.unpinned)
}
