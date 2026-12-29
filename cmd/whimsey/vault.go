//go:build unix

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"strings"

	"github.com/Vasant18/whimsey/internal/broker"
	"github.com/Vasant18/whimsey/internal/chain"
	"github.com/Vasant18/whimsey/internal/clock"
	"github.com/Vasant18/whimsey/internal/config"
	"github.com/Vasant18/whimsey/internal/token"
	"github.com/Vasant18/whimsey/internal/vault"
)

// vaultExport asks the server for the sealed copy of the vault and writes it.
// The server never writes it itself.
func (c *cli) vaultExport(args []string) error {
	const form = "vault export --agent-token-file F -out FILE [--resume ID]"
	fs := set("vault export")
	tokenFile := fs.String("agent-token-file", "", "")
	out := fs.String("out", "", "")
	resume := fs.String("resume", "", "")
	if _, err := exactly(fs, args, 0, form); err != nil {
		return err
	}
	if *tokenFile == "" || *out == "" {
		return wrongUse("usage: whimsey %s", form)
	}
	_, client, err := c.client()
	if err != nil {
		return err
	}
	agent, err := config.ReadFile(*tokenFile, token.MaxBytes+2)
	if err != nil {
		return fail(exitUsage, "vault export", err)
	}
	// Made before anything is asked, so that no approval is spent on a file that
	// cannot be written, and nothing is ever written over.
	file, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fail(exitUsage, "vault export", err)
	}
	written := false
	defer func() {
		file.Close()
		if !written {
			os.Remove(*out)
		}
	}()
	got, err := client.Export(strings.TrimRight(string(agent), "\r\n"), *resume)
	if err != nil {
		return err
	}
	if got.Pending {
		c.printf("waiting for a person to approve %s, until %s\nthen run this again with --resume %s\n",
			got.Approval, when(got.ExpiresMs), got.CallID)
		return fail(exitHeld, "vault export", errors.New("held for approval"))
	}
	sum := sha256.Sum256(got.File)
	if len(got.File) == 0 || hex.EncodeToString(sum[:]) != got.SHA256 {
		return fail(exitFailed, "vault export", errors.New("the file did not arrive whole; ask again"))
	}
	if _, err := file.Write(got.File); err != nil {
		return fail(exitFailed, "vault export: the approval is spent, ask again", err)
	}
	if err := errors.Join(file.Sync(), file.Close()); err != nil {
		return fail(exitFailed, "vault export: the approval is spent, ask again", err)
	}
	written = true
	c.printf("wrote %s: %d credentials, sealed to the key %s\nsha256 %s\n", *out, got.Entries, got.Recipient, got.SHA256)
	c.printf("An import needs this checkpoint key. Keep it apart from the file:\n%s\n", got.Signer)
	return nil
}

// vaultImport puts an export into a new vault. It runs with no server, and
// prints no secret.
func (c *cli) vaultImport(args []string) error {
	const form = "vault import FILE -key KEYFILE --from CHECKPOINTKEY"
	fs := set("vault import")
	keyFile := fs.String("key", "", "")
	fromFile := fs.String("from", "", "")
	rest, err := exactly(fs, args, 1, form)
	if err != nil {
		return err
	}
	if *keyFile == "" || *fromFile == "" {
		return wrongUse("usage: whimsey %s", form)
	}
	cfg, err := c.load()
	if err != nil {
		return err
	}
	refused := func(err error) error { return fail(exitFailed, "vault import", err) }
	data, err := config.ReadFile(rest[0], vault.MaxExport)
	if err != nil {
		return refused(err)
	}
	pinned, err := config.ReadFile(*fromFile, 4<<10)
	if err != nil {
		return refused(err)
	}
	from, err := chain.ParsePublicKey(strings.TrimSpace(string(pinned)))
	if err != nil {
		return fail(exitUsage, "vault import: the checkpoint key file", err)
	}
	// Checked before anyone is asked for a passphrase.
	info, err := vault.CheckExport(data, from)
	if err != nil {
		return refused(err)
	}
	sealedKey, err := config.ReadFile(*keyFile, vault.MaxKeyFile)
	if err != nil {
		return refused(err)
	}
	passphrase, err := c.secretLine("Passphrase of the recovery key")
	if err != nil {
		return refused(err)
	}
	defer clear(passphrase)
	in, err := vault.OpenExport(data, from, sealedKey, vault.Hide(passphrase))
	if err != nil {
		return refused(err)
	}
	defer in.Wipe()
	added, err := broker.Import(broker.Options{DataDir: cfg.DataDir, Clock: clock.System{}},
		func(v *vault.Vault) error { return c.unlock(v, cfg) }, in)
	if err != nil {
		return refused(err)
	}
	c.printf("imported %d credentials of vault %s, exported %s\n", len(added), info.VaultID, when(info.CreatedMs))
	for _, a := range added {
		c.printf("  %s  %s  version %d  origins %s\n", a.Name, string(a.Kind), a.Version, a.Origins)
	}
	c.printf("Connection files are not part of an export.\n")
	return nil
}

// unlock unseals a vault for a command that runs without a server.
func (c *cli) unlock(v *vault.Vault, cfg *config.Config) error {
	source, err := v.Source()
	if err != nil {
		return err
	}
	switch source {
	case vault.SourceKeyFile:
		if cfg.KeyFile == "" {
			return errors.New("set [key] file to the key file of this vault")
		}
		return v.UnsealKeyFile(cfg.KeyFile)
	case vault.SourcePassphrase:
		passphrase, err := c.secretLine("Passphrase of the new vault")
		if err != nil {
			return err
		}
		defer clear(passphrase)
		return v.UnsealPassphrase(vault.Hide(passphrase))
	}
	for v.Sealed() {
		share, err := c.secretLine("Share")
		if err != nil {
			return err
		}
		_, _, err = v.UnsealShare(vault.Hide(share))
		clear(share)
		if err != nil {
			return err
		}
	}
	return nil
}
