//go:build unix

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"slices"
	"time"

	"github.com/Vasant18/whimsey/internal/admin"
	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/mint"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/signin"
	"github.com/Vasant18/whimsey/internal/sys"
	"github.com/Vasant18/whimsey/internal/vault"
)

// How long a person has to sign in and allow the app.
const signInTime = 5 * time.Minute

// signInFlags are those of cred add and cred rotate for an oauth-refresh
// credential.
type signInFlags struct {
	scopes                    list
	account, caFile           string
	provider, tenant, cloudID string
	port                      int
	paste                     bool
}

func (f *signInFlags) register(fs *flag.FlagSet) {
	fs.Var(&f.scopes, "scope", "")
	fs.StringVar(&f.account, "account", "", "")
	fs.StringVar(&f.caFile, "ca-file", "", "")
	fs.IntVar(&f.port, "redirect-port", 0, "")
	fs.BoolVar(&f.paste, "paste", false, "")
	fs.StringVar(&f.provider, "provider", "", "")
	fs.StringVar(&f.tenant, "tenant", "", "")
	fs.StringVar(&f.cloudID, "cloud-id", "", "")
}

func (f signInFlags) given() bool {
	return f.scopes != nil || f.account != "" || f.caFile != "" || f.port != 0 || f.paste || f.provider != "" || f.tenant != "" || f.cloudID != ""
}

// appFile reads the OAuth client file, from a file or a pipe.
func (c *cli) appFile(file string) ([]byte, error) {
	switch {
	case file != "":
		return readBounded(file)
	case sys.IsTerminal(c.stdin.Fd()):
		return nil, errors.New("give the OAuth client file with --file")
	}
	return io.ReadAll(io.LimitReader(c.stdin, maxSecret+1))
}

// signIn connects an account: it shows the address to open, takes the one
// redirect, and hands the code to the server. The command never sees the
// refresh token.
func (c *cli) signIn(name string, renew bool, origins, private []string, file string, f signInFlags) error {
	what := "cred add"
	if renew {
		what = "cred rotate"
	}
	cfg, client, err := c.client()
	if err != nil {
		return err
	}
	account, err := connector.Address(f.account)
	if err != nil {
		return wrongUse("give the address of the account to connect with --account")
	}
	microsoft, atlassian := f.provider == "microsoft", f.provider == "atlassian"
	switch {
	case f.provider != "" && f.provider != "google" && !microsoft && !atlassian:
		return wrongUse("--provider is google, microsoft or atlassian")
	case microsoft != (f.tenant != ""):
		return wrongUse("--tenant is the directory ID of a Microsoft sign-in, and only of one")
	case atlassian != (f.cloudID != ""):
		return wrongUse("--cloud-id is the site's ID, and goes with --provider atlassian")
	}
	scopes, err := signin.Scopes(f.scopes)
	switch {
	case microsoft:
		scopes, err = signin.MicrosoftScopes(f.scopes)
	case atlassian:
		scopes, err = signin.AtlassianScopes(f.scopes)
	}
	if err != nil {
		return wrongUse("%v", err)
	}
	if f.paste && file == "" {
		return wrongUse("--paste reads the address from standard input, so give the client file with --file")
	}
	if !renew && len(origins) == 0 && !atlassian {
		return wrongUse("an oauth-refresh credential needs --origin for the APIs and for the token URL")
	}
	// What the server would refuse is refused before a person signs in.
	var status admin.Status
	if err := client.Get("/admin/status", nil, &status); err != nil {
		return err
	}
	if status.Sealed {
		return &model.Error{Code: model.CodeSealed, Message: "the vault is sealed"}
	}
	entries, err := vault.List(cfg.DataDir)
	if err != nil {
		return fail(exitUsage, what, err)
	}
	exists := slices.ContainsFunc(entries, func(e vault.Info) bool { return e.Name == name })
	if exists && !renew {
		return fail(exitUsage, what, errors.New("a credential with that name exists already"))
	}

	data, err := c.appFile(file)
	if err != nil {
		return fail(exitFailed, what, err)
	}
	defer clear(data)
	app, err := signin.ReadApp(data)
	switch {
	case microsoft:
		app, err = signin.ReadMicrosoftApp(data, f.tenant)
	case atlassian:
		app, err = signin.ReadAtlassianApp(data)
	}
	if err != nil {
		return fail(exitUsage, what, err)
	}
	defer clear(app.ClientSecret)
	if atlassian && !renew && len(origins) == 0 {
		origins = app.Origins()
	}
	var ca []byte
	if f.caFile != "" {
		if ca, err = readBounded(f.caFile); err != nil {
			return fail(exitUsage, what, err)
		}
	}
	flow, err := signin.Start(app, scopes, account, f.port, !f.paste)
	if err != nil {
		return fail(exitFailed, what, err)
	}
	defer flow.Close()
	// Printable ASCII: the client file was checked and the rest is encoded.
	fmt.Fprintf(c.err, "Open this address in a browser and sign in as %s:\n\n  %s\n\n", account, flow.URL())

	var code []byte
	if f.paste {
		c.note("the browser will not load the last page; copy its address from the address bar")
		line, err := c.secretLine("Paste the address")
		if err != nil {
			return fail(exitFailed, what, err)
		}
		code, err = flow.Pasted(string(line))
		clear(line)
		if err != nil {
			return fail(exitFailed, what, err)
		}
	} else {
		c.note("waiting for the browser to come back to %s", flow.RedirectURI())
		ctx, stop := until(c.ctx)
		defer stop()
		ctx, cancel := context.WithTimeout(ctx, signInTime)
		defer cancel()
		if code, err = flow.Wait(ctx); err != nil {
			return fail(exitFailed, what, err)
		}
	}
	defer clear(code)

	in := mint.SignIn{
		ClientID: app.ClientID, ClientSecret: app.ClientSecret, TokenURL: app.TokenURL, RevokeURL: app.RevokeURL,
		Code: code, Verifier: flow.Verifier(), RedirectURI: flow.RedirectURI(), Scopes: scopes, Account: account, CA: ca,
		Microsoft: app.Microsoft, Tenant: app.Tenant, GraphURL: app.GraphURL, NoRevoke: app.Microsoft,
	}
	if atlassian {
		in.BodyFormat, in.NoPKCE, in.NoRevoke = "json", true, true
		in.Atlassian = &mint.AtlassianSite{CloudID: f.cloudID, APIBase: app.APIBase}
	}
	body, err := json.Marshal(in)
	if err != nil {
		return fail(exitFailed, what, err)
	}
	defer clear(body)
	query := url.Values{"name": {name}, "origin": origins, "allow_private": private}
	if renew {
		query.Set("renew", "true")
	}
	var got admin.Credential
	if err := client.Post("/admin/oauth/exchange", query, body, &got); err != nil {
		return err
	}
	if renew {
		c.printf("connected %s: %s is now version %d; run cred rotate %s --confirm once a call has worked\n",
			account, got.Name, got.Version, got.Name)
		return nil
	}
	c.printf("connected %s: added %s version %d, sealed to %s\n", account, got.Name, got.Version, got.Origins)
	return nil
}
