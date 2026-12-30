//go:build unix

package login

import (
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/whimsey/internal/testkit/loginworld"
)

func listAnswer(n int) func(http.ResponseWriter, *loginworld.Received) bool {
	return func(rw http.ResponseWriter, r *loginworld.Received) bool {
		tools := make([]string, n)
		for i := range tools {
			tools[i] = `{"name":"github.tool` + strings.Repeat("x", i) + `"}`
		}
		rw.Header().Set("Content-Type", "application/json")
		rw.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[` + strings.Join(tools, ",") + `]}}`))
		return true
	}
}

func TestCheckLogsInOnceAndKeepsNothing(t *testing.T) {
	w := newWorld(t)
	w.whimsey.Reply = listAnswer(3)
	h := w.helper()
	got, err := h.Check(ctx())
	if err != nil {
		t.Fatal(err)
	}
	if got.Tools != 3 || got.TokenID == "" || !slices.Equal(got.Scopes, w.cfg.Scopes) || !got.Expires.Equal(epoch.Add(300*time.Second)) ||
		got.KeyID != loginworld.KeyID(w.key.Public) {
		t.Errorf("%+v", got)
	}
	if w.logins() != 1 || len(w.whimsey.Requests()) != 1 {
		t.Errorf("%d logins, %d requests", w.logins(), len(w.whimsey.Requests()))
	}
	r := w.whimsey.Requests()[0]
	if !strings.Contains(string(r.Body), `"tools/list"`) || r.Header.Get("Mcp-Method") != "tools/list" || r.Bearer == "" {
		t.Errorf("%s %v", r.Body, r.Header)
	}
	entries, _ := os.ReadDir(w.cfg.StateDir)
	for _, e := range entries {
		if e.Name() != "journal.jsonl" && e.Name() != "lock" {
			t.Errorf("check kept %s", e.Name())
		}
	}
	validJournal(t, w.journal())
	// Nothing is listening: check is not a server.
	if _, err := http.Get("http://" + w.cfg.Listen + "/mcp"); err == nil && w.cfg.Listen != "127.0.0.1:0" {
		t.Error("check opened a port")
	}
}

func TestCheckSaysWhatIsWrongWithExitCodes(t *testing.T) {
	exit := func(w *world) (int, error) {
		h, err := New(w.options())
		if err != nil {
			return ExitCode(err), err
		}
		defer h.Close()
		_, err = h.Check(ctx())
		return ExitCode(err), err
	}
	cases := map[string]struct {
		set  func(*world)
		want int
	}{
		"a refused login":                 {func(w *world) { w.shield.RemoveKey(loginworld.Agent, w.key.Public) }, 3},
		"a token for another agent":       {func(w *world) { w.shield.Mutate = func(c map[string]any) { c["sub"] = "x" } }, 3},
		"a wrong clock":                   {func(w *world) { w.shield.Clock = clockAt(epoch.Add(time.Hour)) }, 3},
		"AgentShield is down":             {func(w *world) { w.shield.Close() }, 4},
		"AgentShield fails":               {func(w *world) { down(w) }, 4},
		"Whimsey is gone":                 {func(w *world) { w.whimsey.Close() }, 4},
		"Whimsey does not take the token": {func(w *world) { w.whimsey.Reject = 3 }, 3},
		"Whimsey answers with an error": {func(w *world) {
			w.whimsey.Reply = func(rw http.ResponseWriter, _ *loginworld.Received) bool { rw.WriteHeader(500); return true }
		}, 1},
		"Whimsey does not list tools": {func(w *world) {
			w.whimsey.Reply = func(rw http.ResponseWriter, _ *loginworld.Received) bool {
				rw.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":"none"}}`))
				return true
			}
		}, 1},
		"a key file others can read": {func(w *world) { os.Chmod(w.key.File, 0o644) }, 2},
		"a shared pairing secret":    {func(w *world) { os.Chmod(w.cfg.ClientSecretFile, 0o644) }, 2},
	}
	for name, tc := range cases {
		w := newWorld(t)
		tc.set(w)
		if code, err := exit(w); code != tc.want {
			t.Errorf("%s: exit %d, want %d: %v", name, code, tc.want, err)
		}
	}
	w := newWorld(t)
	w.whimsey.Reply = listAnswer(0)
	if code, err := exit(w); code != 0 || err != nil {
		t.Errorf("no tools: %d %v", code, err)
	}
}

func TestAPortThatIsTakenIsAFailureNotAWrongUse(t *testing.T) {
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	w := newWorld(t, func(c *Config) { c.Listen = taken.Addr().String() })
	h := w.helper()
	if _, err := h.Listen(); err == nil || ExitCode(err) != 1 {
		t.Errorf("exit %d: %v", ExitCode(err), err)
	}
	// And a configuration that is refused is a wrong use.
	if _, err := ParseConfig([]byte("{")); ExitCode(err) != 2 {
		t.Errorf("exit %d", ExitCode(err))
	}
	if ExitCode(nil) != 0 {
		t.Error("no error is exit 0")
	}
	_ = filepath.Join
}
