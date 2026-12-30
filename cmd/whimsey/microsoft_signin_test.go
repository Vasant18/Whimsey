//go:build unix

package main

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"log"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/clock"
	"github.com/Vasant18/whimsey/internal/fakemicrosoft"
)

const msTenant = "00000000-0000-4000-8000-0000000000ab"

var msApp = fakemicrosoft.App{
	ClientID: "11111111-2222-4333-8444-555555555555", ClientSecret: "cs-" + strings.Repeat("Qw8k", 6),
	Tenant: msTenant, Account: "support@acme.example",
}

func startMicrosoft(t *testing.T, e *env) (google, *fakemicrosoft.Server) {
	t.Helper()
	fake := fakemicrosoft.New(msApp, clock.System{})
	s := httptest.NewUnstartedServer(fake)
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.StartTLS()
	t.Cleanup(s.Close)
	certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw})
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(certificate)
	client, err := json.Marshal(map[string]any{
		"client_id": msApp.ClientID, "client_secret": msApp.ClientSecret, "authority": s.URL, "graph": s.URL,
	})
	if err != nil {
		t.Fatal(err)
	}
	return google{s.URL, e.write("ms-client.json", string(client)), e.write("ms-ca.pem", string(certificate)), roots}, fake
}

func TestAMicrosoftAccountIsConnected(t *testing.T) {
	e := setup(t)
	e.ok("", "init", "--key", "keyfile")
	m, fake := startMicrosoft(t, e)
	add := []string{"cred", "add", "ms", "--kind", "oauth-refresh", "--origin", m.url, "--allow-private", "127.0.0.1/32",
		"--provider", "microsoft", "--tenant", msTenant, "--account", msApp.Account, "--scope", "Mail.Read", "--scope", "Calendars.Read",
		"--file", m.client, "--ca-file", m.ca}
	stop, log := e.serve()
	browser := func(address string) string { m.browse(t, address, true); return "" }
	code, out, errs := e.signing(browser, add...)
	if code != 0 || !strings.Contains(out, "connected support@acme.example: added ms version 1") {
		t.Fatal(code, out, errs)
	}
	everything := out + errs
	if !strings.Contains(errs, "/"+msTenant+"/oauth2/v2.0/authorize?") {
		t.Error("the address is not the tenant's:", errs)
	}

	// A sign-in to another tenant, or as another account, connects nothing.
	fake.OtherTenant("00000000-0000-4000-8000-0000000000cd")
	other := append([]string{}, add...)
	other[2] = "other"
	code, out, errs = e.signing(browser, other...)
	if code != 1 || !strings.Contains(errs, "not to the tenant named") {
		t.Fatal(code, out, errs)
	}
	fake.OtherTenant("")
	other = changed(other, "--account", "someone@acme.example")
	code, out, errs = e.signing(browser, other...)
	if code != 1 || !strings.Contains(errs, "not the one named") {
		t.Fatal(code, out, errs)
	}
	listed := e.ok("", "cred", "list")
	if !strings.Contains(listed, "ms  oauth-refresh  version 1 current") || strings.Contains(listed, "other") {
		t.Fatal(listed)
	}

	for name, args := range map[string][]string{
		"no tenant":               without(add, "--tenant"),
		"a tenant for Google":     {"cred", "add", "x", "--kind", "oauth-refresh", "--origin", m.url, "--account", msApp.Account, "--scope", "gmail.send", "--file", m.client, "--tenant", msTenant},
		"another provider":        changed(add, "--provider", "yahoo"),
		"a Google scope":          changed(add, "--scope", "gmail.send"),
		"a tenant that is a word": changed(add, "--tenant", "common"),
		"a provider for a key":    {"cred", "add", "x", "--kind", "api-key", "--origin", m.url, "--provider", "microsoft"},
		"a tenant for a key":      {"cred", "add", "x", "--kind", "api-key", "--origin", m.url, "--tenant", msTenant},
	} {
		if code, out, errs := e.run("", args...); code != 2 {
			t.Errorf("%s: exit %d: %s%s", name, code, out, errs)
		}
	}
	stop()
	for _, secret := range []string{msApp.ClientSecret, "eyJ0eXAiOiJKV1Qi.", "0.A"} {
		if strings.Contains(everything+log.String()+listed, secret) {
			t.Error("a secret was printed: ", secret)
		}
	}
}

func indexOf(list []string, s string) int {
	for i, v := range list {
		if v == s {
			return i
		}
	}
	return -1
}

// without is the arguments with a flag and its value dropped.
func without(list []string, flag string) []string {
	out := append([]string{}, list...)
	if i := indexOf(out, flag); i >= 0 {
		return append(out[:i], out[i+2:]...)
	}
	return out
}

// changed is the arguments with the value of the first of a flag replaced.
func changed(list []string, flag, value string) []string {
	out := append([]string{}, list...)
	out[indexOf(out, flag)+1] = value
	return out
}
