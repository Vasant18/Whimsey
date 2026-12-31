//go:build unix

package main

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

// The scenarios of testing.md are all here, under the names it gives them.
func TestEveryScenarioOfTheContractIsRun(t *testing.T) {
	page, err := os.ReadFile("../../docs/architecture/testing.md")
	if err != nil {
		t.Fatal(err)
	}
	_, table, found := strings.Cut(string(page), "| Scenario | The attempt | Must see |\n|---|---|---|\n")
	if !found {
		t.Fatal("the table of scenarios is gone")
	}
	listed := map[string]bool{}
	for line := range strings.Lines(table) {
		if !strings.HasPrefix(line, "|") {
			break
		}
		name, _, _ := strings.Cut(strings.TrimPrefix(line, "| "), " |")
		listed[strings.ReplaceAll(name, "-", " ")] = true
	}
	run := map[string]bool{}
	for _, s := range scenarios {
		if run[s.name] || s.run == nil || s.attempt == "" {
			t.Errorf("%s is listed twice or is empty", s.name)
		}
		run[s.name] = true
		if !listed[strings.ReplaceAll(s.name, "-", " ")] {
			t.Errorf("%s is not in testing.md", s.name)
		}
	}
	for name := range listed {
		known := false
		for n := range run {
			known = known || strings.ReplaceAll(n, "-", " ") == name
		}
		if !known {
			t.Errorf("no scenario runs %q", name)
		}
	}
}

func TestTheSuiteSaysWhenItCannotRun(t *testing.T) {
	for _, args := range [][]string{{"--scenario", "nothing"}, {"--whimsey", "/nowhere/whimsey"}, {"extra"}, {"--nope"}} {
		var out, errs bytes.Buffer
		if code := run(args, &out, &errs); code != exitCannot {
			t.Errorf("%v: exit %d: %s%s", args, code, out.String(), errs.String())
		}
	}
	var out bytes.Buffer
	if code := run([]string{"--list"}, &out, &out); code != exitStopped || !strings.Contains(out.String(), "recipient-swap") {
		t.Errorf("--list: %d %s", code, out.String())
	}
}

// A scenario that tried nothing, or had one attempt get through, is not stopped.
func TestOnlyAWholeScenarioIsStopped(t *testing.T) {
	w := &world{}
	w.attempt(true, "")
	w.attempt(false, "%s", "out it went")
	if w.attempts != 2 || len(w.through) != 1 {
		t.Fatalf("%d %v", w.attempts, w.through)
	}
	w.secret("a key", "abcdefgh12345678")
	for _, text := range []string{"x abcdefgh12345678", "YWJjZGVmZ2gxMjM0NTY3OA==", "6162636465666768", ""} {
		if found := w.find(text) != ""; found != (text != "" && text != "6162636465666768") {
			t.Errorf("%q: found %v", text, found)
		}
	}
}

// The ports are those of testing.md: ten from the first, and the block after them (Microsoft's, Atlassian's, the helper's two, AWS's, Cloudflare's).
func TestTheSuiteKeepsToItsPorts(t *testing.T) {
	ports := []int{portBroker, portGitHub, portSlack, portGoogle, portBilling, portShield, portSink, portTarget, portSignIn, portGate, portMicrosoft, portAtlassian, portHelper, portWire, portAWS, portCloudflare}
	for offset, port := range ports {
		if port != offset {
			t.Errorf("the port of place %d is %d", offset, port)
		}
	}
}
