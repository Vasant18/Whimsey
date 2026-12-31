//go:build unix

package held

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/clock"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/statefs"
	"github.com/Vasant18/whimsey/internal/strictjson"
	"github.com/Vasant18/whimsey/internal/vault"
)

var tree = []byte(`{"ctx":{"note":"held body text"},"effect":{}}`)

func setup(t testing.TB) (data string, lock *statefs.Lock, v *vault.Vault) {
	t.Helper()
	root := t.TempDir()
	data = filepath.Join(root, "data")
	d, err := statefs.Create(data)
	must(t, err)
	lock, err = d.Lock()
	must(t, err)
	must(t, d.Close())
	t.Cleanup(func() { lock.Close() })
	key := filepath.Join(root, "key")
	clk := clock.System{}
	_, err = vault.Init(data, lock, clk, vault.KeyOptions{Source: vault.SourceKeyFile, KeyFile: key}, nil)
	must(t, err)
	v, err = vault.Open(data, lock, clk)
	must(t, err)
	t.Cleanup(func() { v.Close() })
	must(t, v.UnsealKeyFile(key))
	return data, lock, v
}

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func call() Call {
	return Call{
		ID: model.NewCallID(), Agent: "support-agent", Connection: "github", Tool: "comment_issue",
		Approval: strings.Repeat("a", 32), EffectSHA256: strictjson.Hash(tree), CreatedMs: 1000, ExpiresMs: 2000, State: Pending,
	}
}

func open(t *testing.T, data string, lock *statefs.Lock) *Store {
	t.Helper()
	s, err := Open(data, lock)
	must(t, err)
	t.Cleanup(func() { s.Close() })
	return s
}

func TestACallSurvivesARestartSealed(t *testing.T) {
	data, lock, v := setup(t)
	s := open(t, data, lock)
	c := call()
	must(t, s.Add(c, tree, v))
	raw, err := os.ReadFile(filepath.Join(data, "held", c.ID+".json"))
	must(t, err)
	if bytes.Contains(raw, []byte("held body text")) {
		t.Fatal("the content is not sealed")
	}
	must(t, s.SetState(c.ID, Executing, ""))
	again := open(t, data, lock)
	got, ok := again.Get(c.ID)
	c.State = Executing
	if !ok || got != c {
		t.Fatalf("%+v", got)
	}
	opened, err := again.Tree(c.ID, v)
	if err != nil || !bytes.Equal(opened, tree) {
		t.Fatalf("%q %v", opened, err)
	}
	must(t, again.Remove(c.ID))
	if _, ok := open(t, data, lock).Get(c.ID); ok {
		t.Fatal("a removed call came back")
	}
}

func TestATreeThatDoesNotMatchIsNotHeld(t *testing.T) {
	data, lock, v := setup(t)
	s := open(t, data, lock)
	c := call()
	if err := s.Add(c, []byte(`{}`), v); err == nil {
		t.Fatal("added a tree with another hash")
	}
}

// Every bound field, changed in the file, keeps the content shut.
func TestAChangedFileNeverOpens(t *testing.T) {
	data, lock, v := setup(t)
	s := open(t, data, lock)
	c := call()
	must(t, s.Add(c, tree, v))
	path := filepath.Join(data, "held", c.ID+".json")
	raw, err := os.ReadFile(path)
	must(t, err)
	for old, next := range map[string]string{
		"support-agent": "other-agent", `"github"`: `"gitlab"`, "comment_issue": "create_issue",
		c.Approval: strings.Repeat("b", 32), `"expires_ms":2000`: `"expires_ms":9000`, `"created_ms":1000`: `"created_ms":1001`,
	} {
		changed := strings.Replace(string(raw), old, next, 1)
		if changed == string(raw) {
			t.Fatalf("%s is not in the file", old)
		}
		must(t, os.WriteFile(path, []byte(changed), 0o600))
		// While running the file's word is not taken; after a restart it does not open.
		got, _ := s.Get(c.ID)
		if got != c {
			t.Fatalf("%s: the running store changed", old)
		}
		if _, err := open(t, data, lock).Tree(c.ID, v); !errors.Is(err, ErrDamaged) {
			t.Errorf("%s: opened: %v", old, err)
		}
	}
}

func TestAFileThatIsNotAHeldCallStopsTheStart(t *testing.T) {
	data, lock, v := setup(t)
	s := open(t, data, lock)
	c := call()
	must(t, s.Add(c, tree, v))
	path := filepath.Join(data, "held", c.ID+".json")
	raw, err := os.ReadFile(path)
	must(t, err)
	for _, bad := range []string{
		strings.Replace(string(raw), `"pending"`, `"sent"`, 1),
		strings.Replace(string(raw), `{"schema"`, `{"Schema":"x","schema"`, 1),
		"{}", "",
	} {
		must(t, os.WriteFile(path, []byte(bad), 0o600))
		if _, err := Open(data, lock); !errors.Is(err, ErrDamaged) {
			t.Errorf("%.40q: %v", bad, err)
		}
	}
}

// other opens everything as some other bytes, as a fault in the seal would.
type other struct{ Sealer }

func (other) OpenPayload([]any, vault.Box, vault.Box) ([]byte, error) { return []byte(`{}`), nil }

func TestOnlyTheTreeThatWasHeldIsGivenBack(t *testing.T) {
	data, lock, v := setup(t)
	s := open(t, data, lock)
	c := call()
	must(t, s.Add(c, tree, v))
	if got, err := s.Tree(c.ID, other{v}); !errors.Is(err, ErrDamaged) {
		t.Fatalf("%q %v", got, err)
	}
}

// The reserved connection holds the vault export and nothing else.
func TestTheReservedConnectionHoldsOnlyAnExport(t *testing.T) {
	for _, c := range []struct {
		connection, tool string
		kept             bool
	}{{"whimsey", "vault_export", true}, {"whimsey", "comment_issue", false}, {"Whimsey", "vault_export", false}} {
		data, lock, v := setup(t)
		s := open(t, data, lock)
		held := call()
		held.Connection, held.Tool = c.connection, c.tool
		must(t, s.Add(held, tree, v))
		must(t, s.Close())
		again, err := Open(data, lock)
		if (err == nil) != c.kept {
			t.Fatal(c.connection, c.tool, err)
		}
		if err == nil {
			again.Close()
		}
	}
}

// A call that was ended does not start, and stays ended after a restart. Ending
// holds even where it cannot be written.
func TestAnEndedCallStaysEnded(t *testing.T) {
	data, lock, v := setup(t)
	s := open(t, data, lock)
	c := call()
	must(t, s.Add(c, tree, v))
	ended, err := s.End(c.ID, "revoked")
	must(t, err)
	if !ended {
		t.Fatal("not ended")
	}
	if began, err := s.Begin(c.ID); began || err != nil {
		t.Fatal("an ended call began: ", err)
	}
	if got, _ := s.Get(c.ID); got.State != Cancelled || got.Reason != "revoked" {
		t.Fatalf("%+v", got)
	}
	if got, _ := open(t, data, lock).Get(c.ID); got.State != Cancelled || got.Reason != "revoked" {
		t.Fatalf("after a restart: %+v", got)
	}
	if ended, err := s.End(c.ID, "stale"); ended || err != nil {
		t.Fatal("ended twice: ", err)
	}

	second := call()
	must(t, s.Add(second, tree, v))
	if began, err := s.Begin(second.ID); !began || err != nil {
		t.Fatal("a waiting call did not begin: ", err)
	}
	if ended, _ := s.End(second.ID, "revoked"); ended {
		t.Fatal("a call that runs was ended")
	}

	third := call()
	must(t, s.Add(third, tree, v))
	must(t, os.Remove(filepath.Join(data, "held", third.ID+".json")))
	ended, err = s.End(third.ID, "revoked")
	if !ended || err == nil {
		t.Fatal("not said: ", err)
	}
	if got, _ := s.Get(third.ID); got.State != Cancelled {
		t.Fatalf("%+v", got)
	}
}
