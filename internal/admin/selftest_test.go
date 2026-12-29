//go:build unix

package admin

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/testkit"
)

func TestALiveSelfTestRunsReadsAndShowsNoContent(t *testing.T) {
	e := setup(t)
	before := e.w.Writes()
	got, err := e.c.Selftest(e.w.Issuer.Token(t, testkit.Agent), "github")
	if code(err) != "" || err != nil {
		t.Fatal(err)
	}
	ran := map[string]string{}
	for _, c := range got.Checks {
		ran[c.Tool] = c.Outcome
		if strings.Contains(c.Tool, "create") || strings.Contains(c.Tool, "comment") {
			t.Errorf("a write was tried: %s", c.Tool)
		}
	}
	// The connection names no target, so a tool that needs one says so.
	if ran["list_issues"] != "skipped" || ran["get_issue"] != "skipped" {
		t.Errorf("%v", got.Checks)
	}
	if e.w.Writes() != before || len(e.w.GitHub.Ledger()) != 0 {
		t.Error("the provider was asked")
	}

	links := e.w.Links
	links[0].Connection.Selftest.Target = "acme/support"
	if err := e.w.Broker.SetConnections(links); err != nil {
		t.Fatal(err)
	}
	got, err = e.c.Selftest(e.w.Issuer.Token(t, testkit.Agent), "github")
	if err != nil {
		t.Fatal(err)
	}
	worked := false
	for _, c := range got.Checks {
		worked = worked || c.Tool == "list_issues" && c.Outcome == "ok"
	}
	shown, _ := json.Marshal(got)
	if !worked || strings.Contains(string(shown), "Login fails") || strings.Contains(string(shown), "It says no.") {
		t.Errorf("%s", shown)
	}
	if e.w.Writes() != before {
		t.Error("something was written")
	}

	for name, c := range map[string]struct {
		token, connection string
		want              model.Code
	}{
		"no token":      {"", "github", model.CodeUnauthenticated},
		"a bad token":   {"v1.a.b", "github", model.CodeUnauthenticated},
		"no connection": {e.w.Issuer.Token(t, testkit.Agent), "nothing", model.CodeNotFound},
	} {
		if _, err := e.c.Selftest(c.token, c.connection); code(err) != c.want {
			t.Errorf("%s: %v", name, err)
		}
	}
}
