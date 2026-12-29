//go:build unix

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/whimsey/internal/clock"
	"github.com/Vasant18/whimsey/internal/fakegoogle"
)

var googleApp = fakegoogle.App{ClientID: "1-abc.apps.example", ClientSecret: "cs-" + strings.Repeat("Qw8k", 6), Account: "support@acme.example"}

type google struct {
	url, client, ca string
	roots           *x509.CertPool
}

func startGoogle(t *testing.T, e *env) google {
	t.Helper()
	s := httptest.NewUnstartedServer(fakegoogle.New(googleApp, clock.System{}))
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.StartTLS()
	t.Cleanup(s.Close)
	certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw})
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(certificate)
	client, err := json.Marshal(map[string]any{"installed": map[string]any{
		"client_id": googleApp.ClientID, "client_secret": googleApp.ClientSecret,
		"auth_uri": s.URL + "/o/oauth2/v2/auth", "token_uri": s.URL + "/token",
	}})
	if err != nil {
		t.Fatal(err)
	}
	return google{s.URL, e.write("client.json", string(client)), e.write("google-ca.pem", string(certificate)), roots}
}

// browse opens an address and returns where it was sent, following there if
// follow is set.
func (g google) browse(t *testing.T, address string, follow bool) string {
	t.Helper()
	client := &http.Client{Timeout: 10 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: g.roots}, DisableKeepAlives: true}}
	if !follow {
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	}
	response, err := client.Get(address)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	return response.Header.Get("Location")
}

var printed = regexp.MustCompile(`(?m)^  (https://\S+)$`)

// signing runs a sign-in command, hands the printed address to consent, and
// returns what the command did. What consent returns is typed to it.
func (e *env) signing(consent func(address string) string, args ...string) (int, string, string) {
	e.t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		e.t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	out, errs := &buffer{}, &buffer{}
	done := make(chan int, 1)
	go func() {
		done <- run(context.Background(), append([]string{"--config", e.config}, args...), r, out, errs)
	}()
	deadline := time.Now().Add(20 * time.Second)
	for {
		if m := printed.FindStringSubmatch(errs.String()); m != nil {
			io.WriteString(w, consent(m[1]))
			break
		}
		select {
		case code := <-done:
			return code, out.String(), errs.String()
		default:
		}
		if time.Now().After(deadline) {
			e.t.Fatal("no address was printed: ", errs)
		}
		time.Sleep(5 * time.Millisecond)
	}
	select {
	case code := <-done:
		return code, out.String(), errs.String()
	case <-time.After(30 * time.Second):
		e.t.Fatal("the command did not end: ", errs)
		return 0, "", ""
	}
}

func TestAGoogleAccountIsConnected(t *testing.T) {
	e := setup(t)
	e.ok("", "init", "--key", "keyfile")
	g := startGoogle(t, e)
	add := []string{"cred", "add", "google", "--kind", "oauth-refresh", "--origin", g.url, "--allow-private", "127.0.0.1/32",
		"--account", googleApp.Account, "--scope", "gmail.readonly", "--scope", "calendar.events", "--file", g.client, "--ca-file", g.ca}
	e.exit(4, "", add...) // no server
	stop, log := e.serve()

	browser := func(address string) string { g.browse(t, address, true); return "" }
	code, out, errs := e.signing(browser, add...)
	if code != 0 || !strings.Contains(out, "connected support@acme.example: added google version 1") {
		t.Fatal(code, out, errs)
	}
	everything := out + errs
	e.exit(2, "", add...) // the name is taken: refused before anyone signs in

	// A renewal, with the redirected address pasted.
	paste := func(address string) string { return g.browse(t, address, false) + "\n" }
	renew := []string{"cred", "rotate", "google", "--account", googleApp.Account, "--scope", "gmail.readonly",
		"--file", g.client, "--ca-file", g.ca, "--paste"}
	code, out, errs = e.signing(paste, renew...)
	if code != 0 || !strings.Contains(out, "google is now version 2") {
		t.Fatal(code, out, errs)
	}
	everything += out + errs
	e.ok("", "cred", "rotate", "google", "--confirm")

	// What a stranger types is refused, and a refused sign-in changes nothing.
	code, out, errs = e.signing(func(string) string { return "http://127.0.0.1:1/callback?code=x&state=y\n" }, renew...)
	if code != 1 {
		t.Fatal(code, out, errs)
	}
	other := append([]string{}, add...)
	other[2] = "other"
	other[10] = "someone@acme.example"
	code, out, errs = e.signing(browser, other...)
	if code != 1 || !strings.Contains(errs, "not the one named") {
		t.Fatal(code, out, errs)
	}
	listed := e.ok("", "cred", "list")
	if !strings.Contains(listed, "google  oauth-refresh  version 2 current") || strings.Contains(listed, "other") {
		t.Fatal(listed)
	}

	for name, args := range map[string][]string{
		"no account":           {"cred", "add", "x", "--kind", "oauth-refresh", "--origin", g.url, "--scope", "gmail.send", "--file", g.client},
		"no scope":             {"cred", "add", "x", "--kind", "oauth-refresh", "--origin", g.url, "--account", googleApp.Account, "--file", g.client},
		"a wide scope":         {"cred", "add", "x", "--kind", "oauth-refresh", "--origin", g.url, "--account", googleApp.Account, "--file", g.client, "--scope", "https://mail.google.com/"},
		"no origin":            {"cred", "add", "x", "--kind", "oauth-refresh", "--account", googleApp.Account, "--file", g.client, "--scope", "gmail.send"},
		"a paste with no file": {"cred", "add", "x", "--kind", "oauth-refresh", "--origin", g.url, "--account", googleApp.Account, "--scope", "gmail.send", "--paste"},
		"a scope for a key":    {"cred", "add", "x", "--kind", "api-key", "--origin", g.url, "--scope", "gmail.send"},
		"an account for a key": {"cred", "add", "x", "--kind", "api-key", "--origin", g.url, "--account", googleApp.Account},
		"a sign-in to confirm": {"cred", "rotate", "google", "--confirm", "--paste"},
	} {
		if code, out, errs := e.run("", args...); code != 2 {
			t.Errorf("%s: exit %d: %s%s", name, code, out, errs)
		}
	}
	e.ok("", "seal")
	e.exit(4, "", other...)

	stop()
	for _, secret := range []string{googleApp.ClientSecret, "ya29.", "1//", "4/0"} {
		if strings.Contains(everything+log.String()+listed, secret) {
			t.Error("a secret was printed: ", secret)
		}
	}
}
