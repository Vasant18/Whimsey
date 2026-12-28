//go:build unix

package egress

import (
	"io"
	"log"
	"path/filepath"
	"testing"

	"github.com/Vasant18/whimsey/internal/clock"
	"github.com/Vasant18/whimsey/internal/statefs"
	"github.com/Vasant18/whimsey/internal/vault"
)

func discardLog() *log.Logger { return log.New(io.Discard, "", 0) }

func testVault(t testing.TB) *vault.Vault {
	t.Helper()
	base := t.TempDir()
	data := filepath.Join(base, "data")
	d, err := statefs.Create(data)
	if err != nil {
		t.Fatal(err)
	}
	lock, err := d.Lock()
	if err != nil {
		t.Fatal(err)
	}
	d.Close()
	t.Cleanup(func() { lock.Close() })
	opts := vault.KeyOptions{Source: vault.SourceKeyFile, KeyFile: filepath.Join(base, "key")}
	if _, err := vault.Init(data, lock, clock.System{}, opts, func(vault.Shares) error { return nil }); err != nil {
		t.Fatal(err)
	}
	v, err := vault.Open(data, lock, clock.System{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { v.Close() })
	if err := v.UnsealKeyFile(opts.KeyFile); err != nil {
		t.Fatal(err)
	}
	return v
}
