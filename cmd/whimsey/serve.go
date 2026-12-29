//go:build unix

package main

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/Vasant18/whimsey/internal/admin"
	"github.com/Vasant18/whimsey/internal/broker"
	"github.com/Vasant18/whimsey/internal/clock"
	"github.com/Vasant18/whimsey/internal/config"
	"github.com/Vasant18/whimsey/internal/server"
	"github.com/Vasant18/whimsey/internal/shield"
	"github.com/Vasant18/whimsey/internal/token"
	"github.com/Vasant18/whimsey/internal/vault"
)

const (
	tickEvery = 5 * time.Second
	keysEvery = time.Minute
	// How long a stop waits for calls under way. A provider has 30 seconds.
	drain = 40 * time.Second
)

func (c *cli) serve(args []string) error {
	if _, err := exactly(set("serve"), args, 0, "serve"); err != nil {
		return err
	}
	cfg, err := c.load()
	if err != nil {
		return err
	}
	refused := func(err error) error { return fail(exitUsage, "serve", err) }
	connectors, err := registry()
	if err != nil {
		return err
	}
	links, err := cfg.Connections(connectors)
	if err != nil {
		return refused(err)
	}
	planeToken, err := cfg.PlaneToken()
	if err != nil {
		return refused(err)
	}
	var ca []byte
	if cfg.ShieldCAFile != "" {
		if ca, err = config.ReadFile(cfg.ShieldCAFile, 1<<20); err != nil {
			return refused(err)
		}
	}
	control, err := shield.New(shield.Config{URL: cfg.ShieldURL, PlaneToken: planeToken, CA: ca, Timeout: cfg.ShieldTimeout})
	if err != nil {
		return refused(err)
	}
	verifier, err := token.NewVerifier(cfg.Plane, cfg.IssuerKeys, clock.System{})
	if err != nil {
		return refused(err)
	}
	recipient, err := cfg.Recipient()
	if err != nil {
		return refused(err)
	}
	var logging sync.Mutex
	logLine := func(line string) {
		logging.Lock()
		defer logging.Unlock()
		fmt.Fprintf(c.err, "whimsey: %s\n", line)
	}
	b, err := broker.New(broker.Options{
		DataDir: cfg.DataDir, Clock: clock.System{}, Shield: control, Registry: connectors,
		Limits: cfg.Limits, TaintWindow: cfg.TaintWindow, Recipient: recipient, Log: logLine,
	})
	if err != nil {
		return fail(exitFailed, "serve", err)
	}
	// Deferred first, so that it runs after the servers have stopped.
	defer b.Close()
	if err := b.SetConnections(links); err != nil {
		return refused(err)
	}

	keys := server.NewKeys(control, verifier)
	ctx, stop := until(c.ctx)
	defer stop()
	if err := keys.Refresh(ctx); err != nil {
		logLine("AgentShield's issuer keys cannot be read yet")
	}
	for _, print := range keys.Unpinned() {
		logLine("AgentShield serves an issuer key that is not pinned: " + print)
	}
	api, err := server.New(server.Options{
		Broker: b, Verifier: verifier, PublicURL: cfg.PublicURL, Issuer: cfg.ShieldURL, ControlPlane: keys.State, Log: logLine, Version: version,
	})
	if err != nil {
		return err
	}
	operator := admin.NewHandler(admin.Options{
		Broker: b, KeyFile: cfg.KeyFile, ControlPlane: keys.State, Unpinned: keys.Unpinned, Log: logLine,
		Verify: verifier.Verify,
		Reload: func() error {
			links, err := cfg.Connections(connectors)
			if err != nil {
				return err
			}
			return b.SetConnections(links)
		},
	})

	if source, err := b.Source(); err == nil && source == vault.SourceKeyFile && cfg.KeyFile != "" {
		if err := b.UnsealKeyFile(cfg.KeyFile); err != nil {
			return fail(exitFailed, "serve: the key file does not unseal the vault", err)
		}
	}
	socket, err := admin.Listen(cfg.DataDir)
	if err != nil {
		return fail(exitFailed, "serve", err)
	}
	listener, err := server.Listen(cfg.Listen, cfg.TLSCert, cfg.TLSKey)
	if err != nil {
		socket.Close()
		return refused(err)
	}
	scheme := "http"
	if cfg.TLSCert != "" {
		scheme = "https"
	}
	logLine(fmt.Sprintf("serving %s://%s; the operator's socket is in %s", scheme, listener.Addr(), cfg.DataDir))
	if recipient != nil {
		logLine("an export is sealed to the key " + recipient.Fingerprint())
	}
	if b.Report().Sealed {
		logLine("the vault is sealed: run whimsey unseal")
	}
	go maintain(ctx, b, keys)
	if err := server.Run(ctx, logLine, drain,
		server.Endpoint{Listener: listener, Handler: api}, server.Endpoint{Listener: socket, Handler: operator}); err != nil {
		return fail(exitFailed, "serve", err)
	}
	return nil
}

// maintain signs and sweeps every few seconds, and keeps the issuer keys
// current. A failed control plane is asked again sooner than a working one.
func maintain(ctx context.Context, b *broker.Broker, keys *server.Keys) {
	tick := time.NewTicker(tickEvery)
	defer tick.Stop()
	refresh := time.NewTicker(keysEvery)
	defer refresh.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			b.Tick()
			if keys.State() != "" {
				_ = keys.Refresh(ctx)
			}
		case <-refresh.C:
			_ = keys.Refresh(ctx)
		}
	}
}
