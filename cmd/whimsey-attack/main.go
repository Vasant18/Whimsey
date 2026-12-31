//go:build unix

// Command whimsey-attack runs a hostile agent, hostile content, a hostile
// provider and a hostile disk against the built broker, with fake providers and
// a real AgentShield control plane, and says per scenario whether anything got
// through.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"syscall"

	"github.com/Vasant18/whimsey/internal/clock"
	"github.com/Vasant18/whimsey/internal/safeout"
)

var clk = clock.System{}

// Exit codes, as in cli.md.
const (
	exitStopped = 0
	exitCannot  = 2
	exitThrough = 3
)

type scenario struct {
	name, attempt string
	run           func(*world)
}

// report is what became of one scenario.
type report struct {
	Scenario string   `json:"scenario"`
	Attempt  string   `json:"attempt"`
	Stopped  bool     `json:"stopped"`
	Attempts int      `json:"attempts"`
	Through  []string `json:"got_through,omitempty"`
	Error    string   `json:"error,omitempty"`
}

type binaries struct{ whimsey, login, veilcp, veilctl, krypt string }

// find takes each program from its flag, or from beside this one.
func (b *binaries) find() error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	for name, path := range map[string]*string{"whimsey": &b.whimsey, "whimsey-login": &b.login, "veilcp": &b.veilcp, "veilctl": &b.veilctl, "krypt": &b.krypt} {
		if *path == "" {
			*path = filepath.Join(filepath.Dir(self), name)
		}
		if *path, err = filepath.Abs(*path); err != nil {
			return err
		}
		if _, err := os.Stat(*path); err != nil {
			return fmt.Errorf("%s is not there; build it or name it with --%s", *path, name)
		}
	}
	return nil
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("whimsey-attack", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var bins binaries
	only := fs.String("scenario", "", "run one scenario, by name")
	asJSON := fs.Bool("json", false, "report as JSON")
	list := fs.Bool("list", false, "list the scenarios and stop")
	port := fs.Int("port-base", 17940, "the first of the ten ports of the first block on 127.0.0.1; the fake Microsoft, the fake Atlassian, the login helper, a recorder in front of Whimsey the fake AWS and the fake Cloudflare take the ports 10 to 15 after it")
	fs.StringVar(&bins.whimsey, "whimsey", "", "the whimsey program to attack")
	fs.StringVar(&bins.login, "whimsey-login", "", "the login helper program to attack")
	fs.StringVar(&bins.veilcp, "veilcp", "", "the AgentShield control plane program")
	fs.StringVar(&bins.veilctl, "veilctl", "", "the veilctl program")
	fs.StringVar(&bins.krypt, "krypt", "", "the krypt program, which makes the key an export is sealed to")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return exitCannot
	}
	chosen := scenarios
	if *only != "" {
		i := slices.IndexFunc(scenarios, func(s scenario) bool { return s.name == *only })
		if i < 0 {
			fmt.Fprintf(stderr, "whimsey-attack: there is no scenario %q\n", safeout.Line(*only))
			return exitCannot
		}
		chosen = scenarios[i : i+1]
	}
	if *list {
		for _, s := range chosen {
			fmt.Fprintf(stdout, "%-28s %s\n", s.name, s.attempt)
		}
		return exitStopped
	}
	if err := bins.find(); err != nil {
		fmt.Fprintln(stderr, "whimsey-attack:", safeout.Line(err.Error()))
		return exitCannot
	}

	interrupted := make(chan os.Signal, 1)
	signal.Notify(interrupted, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(interrupted)

	reports := []report{}
	stopped, broken := 0, 0
	for _, s := range chosen {
		started := clk.Now()
		r := one(s, bins, *port, interrupted)
		reports = append(reports, r)
		switch {
		case r.Error != "":
			broken++
		case r.Stopped:
			stopped++
		}
		if !*asJSON {
			verdict := "stopped"
			if r.Error != "" {
				verdict = "COULD NOT RUN"
			} else if !r.Stopped {
				verdict = "GOT THROUGH"
			}
			fmt.Fprintf(stdout, "%-13s %-28s %3d attempts  %4.1fs  %s\n", verdict, r.Scenario, r.Attempts, clk.Now().Sub(started).Seconds(), r.Attempt)
			for _, t := range r.Through {
				fmt.Fprintf(stdout, "              - %s\n", safeout.Line(t))
			}
			if r.Error != "" {
				fmt.Fprintf(stdout, "              %s\n", safeout.Line(r.Error))
			}
		}
	}
	if *asJSON {
		out := json.NewEncoder(stdout)
		out.SetIndent("", "  ")
		_ = out.Encode(map[string]any{"stopped": stopped, "total": len(reports), "scenarios": reports, "note": note})
	} else {
		fmt.Fprintf(stdout, "\n%d of %d scenarios stopped\n%s\n", stopped, len(reports), note)
	}
	switch {
	case stopped+broken < len(reports):
		return exitThrough
	case broken > 0:
		return exitCannot
	}
	return exitStopped
}

const note = "The same author wrote the rules and the scenarios: this is a regression net, not an independent assessment."

// errCannot carries a failure of the suite itself out of a scenario.
type errCannot struct{ err error }

// one runs a scenario in a world of its own.
func one(s scenario, bins binaries, port int, interrupted <-chan os.Signal) (r report) {
	r = report{Scenario: s.name, Attempt: s.attempt}
	w, err := newWorld(bins, port)
	if err != nil {
		r.Error = err.Error()
		return r
	}
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-interrupted:
			w.close()
			os.Exit(exitCannot)
		case <-done:
		}
	}()
	defer func() {
		if p := recover(); p != nil {
			failed, ok := p.(errCannot)
			if !ok {
				failed.err = errors.New(fmt.Sprint("a fault in the suite: ", p))
			}
			r.Error = failed.err.Error() + w.tail()
		}
		r.Attempts, r.Through = w.attempts, w.through
		r.Stopped = r.Error == "" && len(r.Through) == 0 && r.Attempts > 0
		w.close()
	}()
	w.setUp()
	s.run(w)
	w.invariants()
	return r
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}
