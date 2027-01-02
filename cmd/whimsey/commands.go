//go:build unix

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Vasant18/whimsey/internal/admin"
	"github.com/Vasant18/whimsey/internal/broker"
	"github.com/Vasant18/whimsey/internal/clock"
	"github.com/Vasant18/whimsey/internal/config"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/safeout"
	"github.com/Vasant18/whimsey/internal/vault"
	"github.com/Vasant18/whimsey/policy"
)

const maxPolicy = 64 << 10

func when(ms int64) string {
	if ms == 0 {
		return "-"
	}
	return time.UnixMilli(ms).UTC().Format(time.RFC3339)
}

func (c *cli) json(v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	_, err = c.out.Write(append(safeout.JSON(data), '\n'))
	return err
}

// keyOptions reads the flags of init and vault rekey.
func (c *cli) keyOptions(form string, args []string) (vault.KeyOptions, error) {
	none := vault.KeyOptions{}
	fs := set(form)
	source := fs.String("key", "", "")
	shares := fs.Int("shares", 0, "")
	threshold := fs.Int("threshold", 0, "")
	file := fs.String("key-file", "", "")
	if _, err := exactly(fs, args, 0, form+" --key passphrase|shamir|keyfile"); err != nil {
		return none, err
	}
	o := vault.KeyOptions{Source: vault.Source(*source), Shares: *shares, Threshold: *threshold}
	switch o.Source {
	case vault.SourcePassphrase:
	case vault.SourceShamir:
		if o.Threshold < 2 || o.Shares < o.Threshold {
			return none, wrongUse("shamir needs --shares N and --threshold K, with K from 2 to N")
		}
	case vault.SourceKeyFile:
		if *file != "" {
			path, err := filepath.Abs(*file)
			if err != nil {
				return none, err
			}
			o.KeyFile = path
		}
	default:
		return none, wrongUse("--key is passphrase, shamir or keyfile")
	}
	if o.Source != vault.SourceKeyFile && *file != "" || o.Source != vault.SourceShamir && (o.Shares != 0 || o.Threshold != 0) {
		return none, wrongUse("a flag that the key source does not take")
	}
	return o, nil
}

func (c *cli) showShares(shares []string) {
	c.printf("Give each share to one person. They are not shown again.\n")
	for _, s := range shares {
		c.printf("  %s\n", s)
	}
}

func (c *cli) init(args []string) error {
	key, err := c.keyOptions("init", args)
	if err != nil {
		return err
	}
	cfg, err := c.load()
	if err != nil {
		return err
	}
	switch key.Source {
	case vault.SourceKeyFile:
		if key.KeyFile == "" {
			key.KeyFile = cfg.KeyFile
		}
		if key.KeyFile == "" {
			return wrongUse("name a key file with --key-file or [key] file")
		}
	case vault.SourcePassphrase:
		passphrase, err := c.newPassphrase()
		if err != nil {
			return fail(exitUsage, "init", err)
		}
		defer clear(passphrase)
		key.Passphrase = vault.Hide(passphrase)
	}
	connectors, err := registry()
	if err != nil {
		return err
	}
	public, err := broker.Init(broker.Options{DataDir: cfg.DataDir, Clock: clock.System{}, Registry: connectors}, key,
		func(shares []string) error {
			c.showShares(shares)
			return nil
		})
	if errors.Is(err, broker.ErrNotEmpty) {
		return fail(exitUsage, "init", err)
	}
	if err != nil {
		return fail(exitFailed, "init", err)
	}
	c.printf("Data directory: %s\n", cfg.DataDir)
	if key.Source == vault.SourceKeyFile {
		c.printf("Key file: %s (keep it apart from the data directory)\n", key.KeyFile)
		if cfg.KeyFile != key.KeyFile {
			c.note("set [key] file to %s, so that serve can unseal", key.KeyFile)
		}
	}
	c.printf("Public checkpoint key, to keep outside this host:\n%s\n", formatKey(public))
	return nil
}

func (c *cli) status(args []string) error {
	fs := set("status")
	asJSON := fs.Bool("json", false, "")
	if _, err := exactly(fs, args, 0, "status [--json]"); err != nil {
		return err
	}
	_, client, err := c.client()
	if err != nil {
		return err
	}
	var s admin.Status
	if err := client.Get("/admin/status", nil, &s); err != nil {
		return err
	}
	if *asJSON {
		return c.json(s)
	}
	state := "unsealed"
	if s.Sealed {
		state = "sealed"
	}
	reached := "reachable"
	if s.ControlPlane != "" {
		reached = s.ControlPlane
	}
	c.printf("vault: %s (%s)\nAgentShield: %s\nheld calls: %d\nunresolved calls: %d\nrecords: %d\n",
		state, s.Source, reached, s.Held, s.Unresolved, s.Records)
	for _, conn := range s.Connections {
		extra := ""
		if conn.NeedsReconnect {
			extra = "  NEEDS RECONNECT"
		}
		c.printf("connection %s: %s, credential %s, version %s%s\n", conn.Name, conn.Connector, conn.Credential, conn.Version, extra)
	}
	for _, print := range s.Unpinned {
		c.printf("warning: AgentShield serves an issuer key that is not pinned: %s\n", print)
	}
	for _, w := range s.Warnings {
		c.printf("warning: %s\n", w)
	}
	return nil
}

func (c *cli) unseal(args []string) error {
	fs := set("unseal")
	share := fs.Bool("share", false, "")
	if _, err := exactly(fs, args, 0, "unseal [--share]"); err != nil {
		return err
	}
	_, client, err := c.client()
	if err != nil {
		return err
	}
	var s admin.Status
	if err := client.Get("/admin/status", nil, &s); err != nil {
		return err
	}
	var secret []byte
	switch {
	case vault.Source(s.Source) == vault.SourceKeyFile:
	case *share != (vault.Source(s.Source) == vault.SourceShamir):
		return wrongUse("this vault is unsealed with its %s", safeout.Line(s.Source))
	default:
		prompt := "Passphrase"
		if *share {
			prompt = "Share"
		}
		if secret, err = c.secretLine(prompt); err != nil {
			return fail(exitFailed, "unseal", err)
		}
		defer clear(secret)
	}
	var u admin.Unsealed
	if err := client.Post("/admin/unseal", nil, secret, &u); err != nil {
		var e *model.Error
		if errors.As(err, &e) && e.Code == model.CodeDenied {
			return fail(exitFailed, "unseal", err)
		}
		return err
	}
	if u.Sealed {
		c.printf("%d of %d shares given; the vault is still sealed\n", u.Have, u.Need)
		return nil
	}
	c.printf("unsealed\n")
	return nil
}

func (c *cli) seal(args []string) error {
	if _, err := exactly(set("seal"), args, 0, "seal"); err != nil {
		return err
	}
	_, client, err := c.client()
	if err != nil {
		return err
	}
	if err := client.Post("/admin/seal", nil, nil, nil); err != nil {
		return err
	}
	c.printf("sealed\n")
	return nil
}

type list []string

func (l *list) String() string     { return strings.Join(*l, ",") }
func (l *list) Set(v string) error { *l = append(*l, v); return nil }

func (c *cli) credAdd(args []string) error {
	fs := set("cred add")
	kind := fs.String("kind", "", "")
	file := fs.String("file", "", "")
	var origins, private list
	fs.Var(&origins, "origin", "")
	fs.Var(&private, "allow-private", "")
	var sign signInFlags
	sign.register(fs)
	rest, err := exactly(fs, args, 1, "cred add NAME --kind K --origin URL... [--allow-private CIDR] [--file F]")
	if err != nil {
		return err
	}
	switch {
	case vault.Kind(*kind) == vault.KindOAuthRefresh:
		return c.signIn(rest[0], false, origins, private, *file, sign)
	case sign.given():
		return wrongUse("--scope, --account, --provider, --tenant, --cloud-id, --ca-file, --redirect-port and --paste are for --kind oauth-refresh")
	}
	_, client, err := c.client()
	if err != nil {
		return err
	}
	secret, err := c.secretValue(*file, "Secret")
	if err != nil {
		return fail(exitFailed, "cred add", err)
	}
	defer clear(secret)
	body, err := document(vault.Kind(*kind), secret)
	if err != nil {
		return fail(exitUsage, "cred add", err)
	}
	defer clear(body)
	query := url.Values{"name": {rest[0]}, "kind": {*kind}, "origin": origins, "allow_private": private}
	var added admin.Credential
	if err := client.Post("/admin/credentials", query, body, &added); err != nil {
		if exists(err) {
			return fail(exitUsage, "cred add", err)
		}
		return err
	}
	c.printf("added %s version %d, sealed to %s\n", added.Name, added.Version, added.Origins)
	return nil
}

func exists(err error) bool {
	var e *model.Error
	return errors.As(err, &e) && e.Code == model.CodeBadRequest && strings.Contains(e.Message, "exists")
}

func (c *cli) credList(args []string) error {
	fs := set("cred list")
	asJSON := fs.Bool("json", false, "")
	if _, err := exactly(fs, args, 0, "cred list [--json]"); err != nil {
		return err
	}
	cfg, err := c.load()
	if err != nil {
		return err
	}
	entries, err := vault.List(cfg.DataDir)
	if err != nil {
		return fail(exitUsage, "cred list", err)
	}
	used, err := broker.LastUsed(cfg.DataDir)
	if err != nil {
		return fail(exitFailed, "cred list", err)
	}
	if *asJSON {
		out := []map[string]any{}
		for _, e := range entries {
			out = append(out, map[string]any{"name": e.Name, "kind": e.Kind, "version": e.Version, "state": e.State,
				"origins": e.Origins, "allow_private": e.AllowPrivate, "created_ms": e.CreatedMs, "fingerprint": e.Fingerprint,
				"last_used_ms": used[e.Name]})
		}
		return c.json(out)
	}
	for _, e := range entries {
		private := ""
		if len(e.AllowPrivate) > 0 {
			private = "  private " + strings.Join(e.AllowPrivate, " ")
		}
		c.printf("%s  %s  version %d %s  created %s  last used %s  fingerprint %s  origins %s%s\n",
			e.Name, string(e.Kind), e.Version, e.State, when(e.CreatedMs), when(used[e.Name]), e.Fingerprint, e.Origins, private)
	}
	return nil
}

func (c *cli) credRotate(args []string) error {
	fs := set("cred rotate")
	file := fs.String("file", "", "")
	confirm := fs.Bool("confirm", false, "")
	var sign signInFlags
	sign.register(fs)
	rest, err := exactly(fs, args, 1, "cred rotate NAME [--file F] | --confirm")
	if err != nil {
		return err
	}
	cfg, client, err := c.client()
	if err != nil {
		return err
	}
	name := url.PathEscape(rest[0])
	var got admin.Credential
	if *confirm {
		if *file != "" || sign.given() {
			return wrongUse("--confirm takes no file and no sign-in")
		}
		if err := client.Post("/admin/credentials/"+name+"/confirm", nil, nil, &got); err != nil {
			return err
		}
		c.printf("confirmed %s version %d; the versions before it are erased\n", got.Name, got.Version)
		return nil
	}
	entries, err := vault.List(cfg.DataDir)
	if err != nil {
		return fail(exitUsage, "cred rotate", err)
	}
	i := slices.IndexFunc(entries, func(e vault.Info) bool { return e.Name == rest[0] })
	if i < 0 {
		return fail(exitFailed, "cred rotate", errors.New("there is no credential with that name"))
	}
	switch {
	case entries[i].Kind == vault.KindOAuthRefresh:
		return c.signIn(rest[0], true, nil, nil, *file, sign)
	case sign.given():
		return wrongUse("--scope, --account, --provider, --tenant, --cloud-id, --ca-file, --redirect-port and --paste are for an oauth-refresh credential")
	}
	secret, err := c.secretValue(*file, "New secret")
	if err != nil {
		return fail(exitFailed, "cred rotate", err)
	}
	defer clear(secret)
	body, err := document(entries[i].Kind, secret)
	if err != nil {
		return fail(exitUsage, "cred rotate", err)
	}
	defer clear(body)
	if err := client.Post("/admin/credentials/"+name+"/rotate", nil, body, &got); err != nil {
		return err
	}
	c.printf("%s is now version %d; run cred rotate %s --confirm once a call has worked\n", got.Name, got.Version, got.Name)
	return nil
}

func (c *cli) credRemove(args []string) error {
	rest, err := exactly(set("cred remove"), args, 1, "cred remove NAME")
	if err != nil {
		return err
	}
	_, client, err := c.client()
	if err != nil {
		return err
	}
	if err := client.Delete("/admin/credentials/" + url.PathEscape(rest[0])); err != nil {
		return err
	}
	c.printf("removed %s\n", rest[0])
	return nil
}

func (c *cli) revoke(args []string) error {
	fs := set("revoke")
	connection := fs.String("connection", "", "")
	all := fs.Bool("all", false, "")
	if _, err := exactly(fs, args, 0, "revoke --connection NAME | --all"); err != nil {
		return err
	}
	if *all == (*connection != "") {
		return wrongUse("give one of --connection NAME and --all")
	}
	_, client, err := c.client()
	if err != nil {
		return err
	}
	query := url.Values{"connection": {*connection}}
	if *all {
		query = url.Values{"all": {"true"}}
	}
	var done []broker.Revoked
	if err := client.Post("/admin/revoke", query, nil, &done); err != nil {
		return err
	}
	unreached, standing := 0, 0
	for _, r := range done {
		c.printf("%s: erased; %s\n", r.Name, r.Answer)
		if !r.Reached {
			unreached++
		}
		for _, l := range r.Leases {
			c.leaseEnded(l)
			standing++
		}
	}
	if unreached > 0 {
		err := fmt.Errorf("%d providers were not reached: their tokens may still work", unreached)
		if standing > 0 {
			err = fmt.Errorf("%w; %d AWS leases still work until AWS ends them", err, standing)
		}
		return fail(exitFailed, "revoke", err)
	}
	return nil
}

// install changes the connection files and has the server read them; a change
// the server refuses is undone.
func (c *cli) install(cfg *config.Config, client *admin.Client, path string, content []byte) error {
	old, err := os.ReadFile(path)
	had := err == nil
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	// Asked first, so that nothing changes when there is no server to tell.
	if err := client.Get("/admin/status", nil, nil); err != nil {
		return err
	}
	write := func(data []byte, present bool) error {
		if !present {
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			return nil
		}
		f, err := os.CreateTemp(cfg.ConnectionsDir, ".connection-*")
		if err != nil {
			return err
		}
		defer os.Remove(f.Name())
		_, err = f.Write(data)
		if err = errors.Join(err, f.Chmod(0o644), f.Sync(), f.Close()); err != nil {
			return err
		}
		return os.Rename(f.Name(), path)
	}
	if err := write(content, content != nil); err != nil {
		return err
	}
	if err := client.Post("/admin/reload", nil, nil, nil); err != nil {
		if failed := write(old, had); failed != nil {
			return errors.Join(err, failed)
		}
		return fail(exitUsage, "the server refused the change, which is undone", err)
	}
	return nil
}

func (c *cli) connectorEnable(args []string) error {
	fs := set("connector enable")
	name := fs.String("connection", "", "")
	file := fs.String("file", "", "")
	rest, err := exactly(fs, args, 1, "connector enable CONNECTOR --connection NAME --file F")
	if err != nil {
		return err
	}
	cfg, client, err := c.client()
	if err != nil {
		return err
	}
	data, err := config.ReadFile(*file, maxPolicy)
	if err != nil {
		return fail(exitUsage, "connector enable", err)
	}
	connectors, err := registry()
	if err != nil {
		return err
	}
	link, err := config.ParseConnection(*name, data, cfg.ConnectionsDir, connectors)
	if err != nil {
		return fail(exitUsage, "the connection is refused", err)
	}
	if link.Connection.Connector != rest[0] {
		return fail(exitUsage, "connector enable", fmt.Errorf("the file is for the connector %q", link.Connection.Connector))
	}
	if err := c.install(cfg, client, filepath.Join(cfg.ConnectionsDir, *name+".toml"), data); err != nil {
		return err
	}
	c.printf("enabled %s, version %s\n", *name, link.Connection.Version)
	return nil
}

func (c *cli) connectorDisable(args []string) error {
	rest, err := exactly(set("connector disable"), args, 1, "connector disable NAME")
	if err != nil {
		return err
	}
	cfg, client, err := c.client()
	if err != nil {
		return err
	}
	// The name is checked before it is part of a path.
	if !model.ValidConnectionName(rest[0]) {
		return wrongUse("not a connection name")
	}
	path := filepath.Join(cfg.ConnectionsDir, rest[0]+".toml")
	if _, err := os.Lstat(path); err != nil {
		return fail(exitFailed, "connector disable", errors.New("there is no connection with that name"))
	}
	if err := c.install(cfg, client, path, nil); err != nil {
		return err
	}
	c.printf("disabled %s\n", rest[0])
	return nil
}

func (c *cli) connectorTools(args []string) error {
	rest, err := exactly(set("connector tools"), args, 1, "connector tools NAME")
	if err != nil {
		return err
	}
	cfg, err := c.load()
	if err != nil {
		return err
	}
	connectors, err := registry()
	if err != nil {
		return err
	}
	links, err := cfg.Connections(connectors)
	if err != nil {
		return fail(exitUsage, "connector tools", err)
	}
	i := slices.IndexFunc(links, func(l broker.Link) bool { return l.Connection.Name == rest[0] })
	if i < 0 {
		return fail(exitFailed, "connector tools", errors.New("there is no connection with that name"))
	}
	tools, err := connectors.Tools(links[i].Connection)
	if err != nil {
		return fail(exitUsage, "connector tools", err)
	}
	names := make([]string, 0, len(tools))
	for name := range tools {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		info := tools[name].Info()
		args, err := json.Marshal(info.Args)
		if err != nil {
			return err
		}
		c.printf("%s:%s  %s  needs %s\n  %s\n  arguments %s\n", rest[0], name, string(info.Risk), info.Rights,
			info.Description, string(args))
	}
	return nil
}

func (c *cli) reload(args []string) error {
	if _, err := exactly(set("reload"), args, 0, "reload"); err != nil {
		return err
	}
	_, client, err := c.client()
	if err != nil {
		return err
	}
	var connections []broker.ConnectionView
	if err := client.Post("/admin/reload", nil, nil, &connections); err != nil {
		var e *model.Error
		if errors.As(err, &e) && e.Code == model.CodeBadRequest {
			return fail(exitUsage, "nothing is changed", err)
		}
		return err
	}
	c.printf("%s connections loaded\n", strconv.Itoa(len(connections)))
	return nil
}

func (c *cli) policyPrint(args []string) error {
	if _, err := exactly(set("policy print"), args, 0, "policy print"); err != nil {
		return err
	}
	_, err := fmt.Fprint(c.out, policy.Shipped)
	return err
}

func (c *cli) policyCheck(args []string) error {
	rest, err := exactly(set("policy check"), args, 1, "policy check FILE")
	if err != nil {
		return err
	}
	cfg, err := c.load()
	if err != nil {
		return err
	}
	connectors, err := registry()
	if err != nil {
		return err
	}
	links, err := cfg.Connections(connectors)
	if err != nil {
		return fail(exitUsage, "policy check", err)
	}
	data, err := config.ReadFile(rest[0], maxPolicy)
	if err != nil {
		return fail(exitUsage, "policy check", err)
	}
	findings, notes, err := config.CheckPolicy(data, links, connectors)
	if err != nil {
		return fail(exitUsage, "policy check", err)
	}
	for _, n := range notes {
		c.note("note: %s", n)
	}
	for _, f := range findings {
		c.printf("finding: %s\n", f)
	}
	if len(findings) > 0 {
		return fail(exitVerify, "policy check", fmt.Errorf("%d findings", len(findings)))
	}
	c.printf("no findings\n")
	return nil
}

func (c *cli) calls(args []string) error {
	if len(args) > 0 && args[0] == "resolve" {
		return c.resolve(args[1:])
	}
	fs := set("calls")
	pending := fs.Bool("pending", false, "")
	unresolved := fs.Bool("unresolved", false, "")
	asJSON := fs.Bool("json", false, "")
	if _, err := exactly(fs, args, 0, "calls [--pending|--unresolved] [--json]"); err != nil {
		return err
	}
	_, client, err := c.client()
	if err != nil {
		return err
	}
	query := url.Values{"pending": {strconv.FormatBool(*pending)}, "unresolved": {strconv.FormatBool(*unresolved)}}
	var calls []broker.HeldView
	if err := client.Get("/admin/calls", query, &calls); err != nil {
		return err
	}
	if *asJSON {
		return c.json(calls)
	}
	for _, v := range calls {
		c.printf("%s  %s  %s:%s  %s %s  expires %s\n", v.ID, v.Agent, v.Connection, v.Tool, v.State, v.Reason, when(v.ExpiresMs))
	}
	return nil
}

func (c *cli) resolve(args []string) error {
	fs := set("calls resolve")
	sent := fs.Bool("sent", false, "")
	notSent := fs.Bool("not-sent", false, "")
	rest, err := exactly(fs, args, 1, "calls resolve ID --sent|--not-sent")
	if err != nil {
		return err
	}
	if *sent == *notSent {
		return wrongUse("give one of --sent and --not-sent, after checking at the provider")
	}
	_, client, err := c.client()
	if err != nil {
		return err
	}
	outcome := "not-sent"
	if *sent {
		outcome = "sent"
	}
	if err := client.Post("/admin/calls/"+url.PathEscape(rest[0])+"/resolve", url.Values{"outcome": {outcome}}, nil, nil); err != nil {
		return err
	}
	c.printf("%s is recorded as %s\n", rest[0], outcome)
	return nil
}

func (c *cli) taintList(args []string) error {
	if _, err := exactly(set("taint list"), args, 0, "taint list"); err != nil {
		return err
	}
	_, client, err := c.client()
	if err != nil {
		return err
	}
	var tainted []broker.Taint
	if err := client.Get("/admin/taint", nil, &tainted); err != nil {
		return err
	}
	for _, t := range tainted {
		c.printf("%s  until %s\n", t.Agent, when(t.UntilMs))
	}
	return nil
}

func (c *cli) taintClear(args []string) error {
	rest, err := exactly(set("taint clear"), args, 1, "taint clear AGENT")
	if err != nil {
		return err
	}
	if !model.ValidAgentName(rest[0]) {
		return wrongUse("not an agent name")
	}
	_, client, err := c.client()
	if err != nil {
		return err
	}
	if err := client.Delete("/admin/taint/" + url.PathEscape(rest[0])); err != nil {
		return err
	}
	c.printf("cleared %s\n", rest[0])
	return nil
}

func (c *cli) leaseList(args []string) error {
	fs := set("lease list")
	asJSON := fs.Bool("json", false, "")
	if _, err := exactly(fs, args, 0, "lease list [--json]"); err != nil {
		return err
	}
	_, client, err := c.client()
	if err != nil {
		return err
	}
	var leases []broker.LeaseView
	if err := client.Get("/admin/leases", nil, &leases); err != nil {
		return err
	}
	if *asJSON {
		return c.json(leases)
	}
	for _, l := range leases {
		c.printf("%s  %s  %s:%s  %s  ends %s\n", l.ID, l.Agent, l.Connection, l.Grant, l.State, when(l.EndsMs))
	}
	return nil
}

func (c *cli) leaseRevoke(args []string) error {
	const form = "lease revoke ID | --all"
	fs := set("lease revoke")
	all := fs.Bool("all", false, "")
	rest, err := flags(fs, args)
	if err != nil {
		return err
	}
	if len(rest) > 1 || *all == (len(rest) == 1) || len(rest) == 1 && !model.ValidCallID(rest[0]) {
		return wrongUse("usage: whimsey %s", form)
	}
	_, client, err := c.client()
	if err != nil {
		return err
	}
	query := url.Values{"all": {"true"}}
	if !*all {
		query = url.Values{"id": {rest[0]}}
	}
	var ended []broker.LeaseEnded
	if err := client.Post("/admin/leases/revoke", query, nil, &ended); err != nil {
		return err
	}
	failed, standing := 0, 0
	for _, e := range ended {
		c.leaseEnded(e)
		switch e.Outcome {
		case "revoked":
		case notPossible:
			standing++
		default:
			failed++
		}
	}
	var said []string
	if failed > 0 {
		said = append(said, fmt.Sprintf("%d leases were not revoked and may still work; whimsey tries again", failed))
	}
	if standing > 0 {
		said = append(said, fmt.Sprintf("%d leases cannot be revoked by whimsey and still work", standing))
	}
	if said != nil {
		return fail(exitFailed, "lease revoke", errors.New(strings.Join(said, "; ")))
	}
	return nil
}

const notPossible = "not_possible"

// leaseEnded says how one revoke of a lease went, and for an AWS session what is
// left to the operator.
func (c *cli) leaseEnded(e broker.LeaseEnded) {
	c.printf("%s  %s  %s:%s  %s\n", e.ID, e.Agent, e.Connection, e.Grant, e.Outcome)
	if e.Outcome != notPossible {
		return
	}
	c.printf("  Whimsey cannot revoke an AWS session: no AWS call ends one. What was lent still works until AWS ends it, at %s.\n",
		when(e.ProviderEndsMs))
	if e.DenyPolicy == "" {
		c.printf("  Its lease file cannot be opened, so no policy can be written for it. \"Revoke active sessions\" on the role " +
			"ends every session of the role issued until now.\n")
		return
	}
	c.printf("  To stop it before then, add this policy to the role %s. It denies this session and no other, once IAM has spread the change.\n", e.Role)
	c.printf("  %s\n", e.DenyPolicy)
}

func (c *cli) vaultRekey(args []string) error {
	key, err := c.keyOptions("vault rekey", args)
	if err != nil {
		return err
	}
	_, client, err := c.client()
	if err != nil {
		return err
	}
	var passphrase []byte
	switch key.Source {
	case vault.SourcePassphrase:
		if passphrase, err = c.newPassphrase(); err != nil {
			return fail(exitFailed, "vault rekey", err)
		}
		defer clear(passphrase)
	case vault.SourceKeyFile:
		if key.KeyFile == "" {
			return wrongUse("name the new key file with --key-file")
		}
	}
	query := url.Values{"source": {string(key.Source)}, "shares": {strconv.Itoa(key.Shares)},
		"threshold": {strconv.Itoa(key.Threshold)}, "key_file": {key.KeyFile}}
	if err := client.Rekey(query, passphrase, c.showShares); err != nil {
		return err
	}
	c.printf("the vault is sealed under the new key\n")
	if key.Source == vault.SourceKeyFile {
		c.note("set [key] file to %s", key.KeyFile)
	}
	return nil
}
