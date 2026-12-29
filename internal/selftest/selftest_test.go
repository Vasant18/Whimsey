//go:build unix

package selftest

import (
	"context"
	"testing"
)

func TestThisBuildHoldsItsOwnChecks(t *testing.T) {
	checks := 0
	failed, err := Run(context.Background(), func(check string, err error) {
		checks++
		if err != nil {
			t.Errorf("%s: %v", check, err)
		}
	})
	if err != nil || failed != 0 || checks < 13 {
		t.Fatal(checks, failed, err)
	}
}

func TestAStoppedSelfTestPassesNothing(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	failed, err := Run(ctx, func(string, error) {})
	if err == nil && failed == 0 {
		t.Fatal("a self-test that did not run has passed")
	}
}
