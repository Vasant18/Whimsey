//go:build unix

// Command whimsey-login is the helper that logs an MCP client in to Whimsey
// with an agent key, so the client never holds the key or a token.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"github.com/Vasant18/whimsey/internal/clock"
	"github.com/Vasant18/whimsey/internal/login"
	"github.com/Vasant18/whimsey/internal/safeout"
)

var (
	version = "0.2.0"
	commit  = ""
	date    = ""
)

func versionLine() string {
	c, d := commit, date
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, s := range info.Settings {
			switch {
			case s.Key == "vcs.revision" && c == "" && len(s.Value) >= 12:
				c = s.Value[:12]
			case s.Key == "vcs.time" && d == "":
				d = s.Value
			}
		}
	}
	if c == "" {
		c = "unknown"
	}
	if d == "" {
		d = "unknown"
	}
	return fmt.Sprintf("whimsey-login v%s (%s, %s)", version, c, d)
}

const usage = `usage: whimsey-login <command> --config FILE

  serve    listen on 127.0.0.1 and serve /mcp
  stdio    serve one JSON-RPC message a line on standard input and output
  pair     write a new pairing secret to client_secret_file and print it once
  check    log in once and list Whimsey's tools

  whimsey-login --version
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

// run is the program: its arguments, its three streams, and its exit code.
func run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fail := func(code int, err error) int {
		fmt.Fprintf(stderr, "whimsey-login: %s\n", safeout.Line(err.Error()))
		return code
	}
	if len(args) == 1 && (args[0] == "--version" || args[0] == "-version") {
		fmt.Fprintln(stdout, versionLine())
		return 0
	}
	if len(args) != 3 || args[1] != "--config" || args[2] == "" || strings.HasPrefix(args[2], "-") {
		fmt.Fprint(stderr, usage)
		return login.ExitUsage
	}
	command, path := args[0], args[2]
	cfg, err := login.LoadConfig(path)
	if err != nil {
		return fail(login.ExitCode(err), err)
	}
	if command == "pair" {
		if cfg.ClientSecretFile == "" {
			return fail(login.ExitUsage, errors.New("pair needs client_secret_file"))
		}
		secret, err := login.Pair(cfg.ClientSecretFile)
		if err != nil {
			return fail(login.ExitCode(err), err)
		}
		fmt.Fprintln(stdout, secret)
		return 0
	}
	switch command {
	case "serve", "stdio", "check":
	default:
		fmt.Fprint(stderr, usage)
		return login.ExitUsage
	}
	h, err := login.New(login.Options{Config: cfg, Clock: clock.System{}})
	if err != nil {
		return fail(login.ExitCode(err), err)
	}
	defer h.Close()
	switch command {
	case "serve":
		ln, err := h.Listen()
		if err != nil {
			return fail(login.ExitCode(err), err)
		}
		err = h.Serve(ctx, ln)
	case "stdio":
		err = h.Stdio(ctx, stdin, stdout)
	case "check":
		var got login.CheckResult
		if got, err = h.Check(ctx); err == nil {
			fmt.Fprintf(stdout, "Whimsey lists %d tools\ntoken %s\nscopes %s\nends %s\n", got.Tools,
				safeout.Line(got.TokenID), safeout.Line(strings.Join(got.Scopes, " ")),
				got.Expires.UTC().Format(time.RFC3339))
		}
	}
	if err != nil {
		return fail(login.ExitCode(err), err)
	}
	return 0
}
