//go:build unix

// Command fakesaas serves fake providers with a request ledger, for tests and
// the demo. It holds no real account and is not part of the broker.
package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Vasant18/whimsey/internal/clock"
	"github.com/Vasant18/whimsey/internal/fakegithub"
)

// The app and installation the fake knows.
const (
	appID          = 123456
	installationID = 7654321
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, out io.Writer) int {
	fs := flag.NewFlagSet("fakesaas", flag.ContinueOnError)
	fs.SetOutput(out)
	address := fs.String("listen-base", "", "address of the first fake, such as 127.0.0.1:18101")
	only := fs.String("only", "github", "the fake to serve")
	cert := fs.String("tls-cert", "", "TLS certificate file")
	key := fs.String("tls-key", "", "TLS key file")
	appKeyOut := fs.String("app-key-out", "", "where to write the fake GitHub App's private key")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	switch {
	case *only != "github":
		fmt.Fprintln(out, "fakesaas: github is the only fake built")
		return 2
	case *address == "" || *cert == "" || *key == "" || *appKeyOut == "" || fs.NArg() != 0:
		fmt.Fprintln(out, "fakesaas: --listen-base, --tls-cert, --tls-key and --app-key-out are needed")
		return 2
	}
	handler, err := github(*appKeyOut)
	if err != nil {
		fmt.Fprintln(out, "fakesaas:", err)
		return 2
	}
	listener, err := net.Listen("tcp", *address)
	if err != nil {
		fmt.Fprintln(out, "fakesaas:", err)
		return 2
	}
	server := &http.Server{Handler: handler, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		wait, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(wait)
	}()
	fmt.Fprintf(out, "fakesaas: github on %s; its ledger is at /_ledger\n", listener.Addr())
	if err := server.ServeTLS(listener, *cert, *key); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintln(out, "fakesaas:", err)
		return 2
	}
	return 0
}

// github is a fake with one app, two repositories and an issue in each.
func github(appKeyOut string) (http.Handler, error) {
	private, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	encoded := pem.EncodeToMemory(&pem.Block{Type: "RSA " + "PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(private)})
	f, err := os.OpenFile(appKeyOut, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	_, err = f.Write(encoded)
	if err = errors.Join(err, f.Close()); err != nil {
		return nil, err
	}
	fake := fakegithub.New(fakegithub.App{
		ID: appID, InstallationID: installationID, Key: &private.PublicKey, Account: "acme",
		Permissions: map[string]string{"issues": "write", "contents": "read", "pull_requests": "write"},
	}, clock.System{})
	for _, repo := range []struct {
		name   string
		public bool
	}{{"support", false}, {"docs", true}} {
		fake.Add(repo.name, fakegithub.Repo{Public: repo.public, Branches: []string{"main"}, Issues: []fakegithub.Issue{
			{Number: 1, Title: "Login fails", Body: "The page says no.", State: "open", Author: "pat"},
		}})
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /_ledger", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(fake.Ledger())
	})
	mux.Handle("/", fake)
	return mux, nil
}
