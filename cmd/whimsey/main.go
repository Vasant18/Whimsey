//go:build unix

// Command whimsey is the broker and the operator's tool for it.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
	"syscall"

	"github.com/Vasant18/whimsey/internal/admin"
	"github.com/Vasant18/whimsey/internal/clock"
	"github.com/Vasant18/whimsey/internal/config"
	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/connector/awslogs"
	"github.com/Vasant18/whimsey/internal/connector/awss3"
	"github.com/Vasant18/whimsey/internal/connector/cloudflare"
	"github.com/Vasant18/whimsey/internal/connector/confluence"
	"github.com/Vasant18/whimsey/internal/connector/gcalendar"
	"github.com/Vasant18/whimsey/internal/connector/github"
	"github.com/Vasant18/whimsey/internal/connector/gmail"
	"github.com/Vasant18/whimsey/internal/connector/jira"
	"github.com/Vasant18/whimsey/internal/connector/openapi"
	"github.com/Vasant18/whimsey/internal/connector/outlook"
	"github.com/Vasant18/whimsey/internal/connector/outlookcalendar"
	"github.com/Vasant18/whimsey/internal/connector/slack"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/safeout"
)

// Exit codes, as in cli.md.
const (
	exitOK          = 0
	exitFailed      = 1
	exitUsage       = 2
	exitVerify      = 3
	exitUnavailable = 4
	exitRefused     = 5
	exitHeld        = 6
)

var (
	version = "0.1.0"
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
	return fmt.Sprintf("whimsey v%s (%s, %s)", version, c, d)
}

const usage = `usage: whimsey [--config FILE] <command>

  init --key passphrase|shamir|keyfile [--shares N --threshold K] [--key-file F]
  serve
  status [--json]        unseal [--share]        seal
  cred add NAME --kind api-key|app-key|oauth-client|aws-access-key --origin URL... [--allow-private CIDR] [--file F]
  cred add NAME --kind oauth-refresh --origin URL... --account EMAIL --scope S... --file CLIENT.json
       [--redirect-port N | --paste] [--ca-file F]     (cred rotate NAME takes the same, without --origin)
       [--provider atlassian --cloud-id ID]            (the origins default to Atlassian's two hosts)
  cred list [--json]     cred rotate NAME [--file F] | --confirm     cred remove NAME
  revoke --connection NAME | --all
  connector enable CONNECTOR --connection NAME --file F
  connector disable NAME connector tools NAME    reload
  policy print           policy check FILE
  calls [--pending|--unresolved] [--json]        calls resolve ID --sent|--not-sent
  taint list             taint clear AGENT
  lease list [--json]    lease revoke ID | --all
  log verify [--key FILE] [--checkpoint FILE] [--decisions FILE] [--accept-unproven FROM-TO:HASH]...
  log show [--since T] [--call ID]               log export      log rotate-key
  vault rekey --key passphrase|shamir|keyfile [--shares N --threshold K] [--key-file F]
  vault export --agent-token-file F -out FILE [--resume ID]
  vault import FILE -key KEYFILE --from CHECKPOINTKEY
  backup --out FILE      restore FILE --home DIR [--key FILE] [--checkpoint FILE] [--sha256 HEX]
  selftest                (--live --connection NAME --agent-token-file F, against the running server)
  --version
`

// failure is an error with the exit code it comes to.
type failure struct {
	code int
	what string
	err  error
}

func (f *failure) Error() string { return f.what + ": " + f.err.Error() }

func fail(code int, what string, err error) error { return &failure{code, what, err} }

func wrongUse(format string, args ...any) error {
	return fail(exitUsage, "wrong use", fmt.Errorf(format, args...))
}

// exitFor is the code of an error from the server or the broker.
func exitFor(err error) int {
	if errors.Is(err, admin.ErrUnreachable) {
		return exitUnavailable
	}
	var e *model.Error
	if !errors.As(err, &e) {
		return exitFailed
	}
	switch e.Code {
	case model.CodeSealed:
		return exitUnavailable
	case model.CodeDenied, model.CodeApprovalDenied, model.CodeBoundViolation, model.CodeRateLimited, model.CodeSecretInRequest:
		return exitRefused
	}
	return exitFailed
}

// cli is one run of the command.
type cli struct {
	ctx      context.Context
	config   string
	stdin    *os.File
	out, err io.Writer
}

// clean makes each string safe to show: names, origins and errors may come from
// files and from providers.
func clean(args []any) []any {
	out := make([]any, len(args))
	for i, a := range args {
		switch v := a.(type) {
		case string:
			out[i] = safeout.Line(v)
		case []string:
			out[i] = safeout.Line(strings.Join(v, " "))
		case error:
			out[i] = safeout.Line(v.Error())
		case fmt.Stringer:
			out[i] = safeout.Line(v.String())
		case model.Code:
			out[i] = safeout.Line(string(v))
		default:
			out[i] = a
		}
	}
	return out
}

// printf writes to standard output. Its format is the program's own.
func (c *cli) printf(format string, args ...any) { fmt.Fprintf(c.out, format, clean(args)...) }

func (c *cli) note(format string, args ...any) {
	fmt.Fprintf(c.err, "whimsey: "+format+"\n", clean(args)...)
}

// flags parses flags wherever they stand among the arguments.
func flags(fs *flag.FlagSet, args []string) ([]string, error) {
	fs.SetOutput(io.Discard)
	var rest []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, wrongUse("%v", err)
		}
		if fs.NArg() == 0 {
			return rest, nil
		}
		rest = append(rest, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

// exactly parses flags and wants n arguments beside them.
func exactly(fs *flag.FlagSet, args []string, n int, form string) ([]string, error) {
	rest, err := flags(fs, args)
	if err == nil && len(rest) != n {
		err = wrongUse("usage: whimsey %s", form)
	}
	return rest, err
}

func set(name string) *flag.FlagSet { return flag.NewFlagSet(name, flag.ContinueOnError) }

func registry() (*connector.Registry, error) {
	return connector.NewRegistry(github.New(), slack.New(), gmail.New(), gcalendar.New(), openapi.New(),
		outlook.New(), outlookcalendar.New(), jira.New(), confluence.New(),
		awss3.New(), awslogs.New(clock.System{}), cloudflare.New())
}

func (c *cli) load() (*config.Config, error) {
	cfg, err := config.Load(c.config)
	if err != nil {
		return nil, fail(exitUsage, "the configuration is refused", err)
	}
	return cfg, nil
}

func (c *cli) client() (*config.Config, *admin.Client, error) {
	cfg, err := c.load()
	if err != nil {
		return nil, nil, err
	}
	return cfg, admin.NewClient(cfg.DataDir), nil
}

func (c *cli) dispatch(args []string) error {
	if len(args) == 0 {
		return wrongUse("no command; see whimsey help")
	}
	name, args := args[0], args[1:]
	sub := ""
	switch name {
	case "cred", "connector", "policy", "taint", "lease", "log", "vault":
		if len(args) == 0 {
			return wrongUse("%s needs a second word; see whimsey help", name)
		}
		sub, args = args[0], args[1:]
		name += " " + sub
	}
	commands := map[string]func([]string) error{
		"init": c.init, "serve": c.serve, "status": c.status, "unseal": c.unseal, "seal": c.seal,
		"cred add": c.credAdd, "cred list": c.credList, "cred rotate": c.credRotate, "cred remove": c.credRemove,
		"revoke": c.revoke, "connector enable": c.connectorEnable, "connector disable": c.connectorDisable,
		"connector tools": c.connectorTools, "reload": c.reload, "policy print": c.policyPrint,
		"policy check": c.policyCheck, "calls": c.calls, "taint list": c.taintList, "taint clear": c.taintClear,
		"lease list": c.leaseList, "lease revoke": c.leaseRevoke,
		"log verify": c.logVerify, "log show": c.logShow, "log export": c.logExport, "log rotate-key": c.logRotateKey,
		"backup": c.backup, "restore": c.restore, "vault rekey": c.vaultRekey, "vault export": c.vaultExport, "vault import": c.vaultImport,
	}
	switch name {
	case "selftest":
		return c.selftest(args)
	case "--version", "version":
		c.printf("%s\n", versionLine())
		return nil
	case "help", "--help", "-h":
		fmt.Fprint(c.out, usage)
		return nil
	}
	command := commands[name]
	if command == nil {
		return wrongUse("there is no command %q; see whimsey help", safeout.Line(name))
	}
	return command(args)
}

// run is the program without the process around it.
func run(ctx context.Context, args []string, stdin *os.File, stdout, stderr io.Writer) int {
	c := &cli{ctx: ctx, config: os.Getenv("WHIMSEY_CONFIG"), stdin: stdin, out: stdout, err: stderr}
	if c.config == "" {
		c.config = config.DefaultPath
	}
	var rest []string
	for i := 0; i < len(args); i++ {
		if v, ok := strings.CutPrefix(args[i], "--config="); ok {
			c.config = v
		} else if args[i] == "--config" && i+1 < len(args) {
			i++
			c.config = args[i]
		} else {
			rest = append(rest, args[i])
		}
	}
	err := c.dispatch(rest)
	if err == nil {
		return exitOK
	}
	var f *failure
	if !errors.As(err, &f) {
		f = &failure{exitFor(err), "failed", err}
	}
	why, code := f.err.Error(), ""
	var e *model.Error
	if errors.As(f.err, &e) {
		why, code = e.Message, " ("+string(e.Code)+")"
	}
	fmt.Fprintf(c.err, "whimsey: %s: %s%s\n", safeout.Line(f.what), safeout.Line(why), code)
	return f.code
}

func main() {
	os.Exit(run(context.Background(), os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

// until ends with ctx, or with a signal to stop. Only what has something to put
// right catches them; the rest die as any command does.
func until(ctx context.Context) (context.Context, context.CancelFunc) {
	return signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
}
