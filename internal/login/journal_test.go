//go:build unix

package login

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/whimsey/internal/agentkey"
	"github.com/Vasant18/whimsey/internal/testkit/loginworld"
)

var (
	hex16 = regexp.MustCompile(`^[0-9a-f]{16}$`)
	idRe  = regexp.MustCompile(`^[A-Za-z0-9_-]{8,64}$`)
)

// fields are the members of each kind of record and the words they may hold, as
// the schema of the journal has them.
var fields = map[string]map[string][]string{
	"helper.start":              {"mode": {"serve", "stdio", "check"}, "agent": nil, "key_id": nil, "scopes": nil, "all_scopes": nil, "ttl_s": nil, "plane": nil, "listen": nil},
	"helper.stop":               {"reason": {"signal", "stdin_closed", "error"}},
	"login.ok":                  {"jti": nil, "iat": nil, "exp": nil, "key_id": nil},
	"login.failed":              {"reason": {"unreachable", "refused", "clock", "rate", "unreadable_answer"}, "consecutive": nil},
	"token.refused":             {"reason": {"unpinned_issuer", "bad_signature", "other_agent", "other_key", "other_plane", "too_long", "expired", "broader_than_asked", "unreadable"}},
	"request.refused.summary":   {"reason": {"no_secret", "wrong_secret", "origin", "host", "method", "path", "too_large", "not_json", "busy", "header", "own_authorization", "login_unavailable", "upstream_error"}, "count": nil, "since_ms": nil},
	"request.forwarded.summary": {"count": nil, "since_ms": nil, "bytes_in": nil, "bytes_out": nil, "retried_after_401": nil},
	"key.refused":               {"reason": {"not_regular", "link", "others_can_read", "wrong_size", "wrong_encoding", "unreadable", "memory"}},
}

// validJournal holds every line to the schema of the journal.
func validJournal(t testing.TB, records []record) {
	t.Helper()
	for i, r := range records {
		if r.Seq != i+1 || r.TimeMs < 0 {
			t.Errorf("record %d: seq %d time %d", i+1, r.Seq, r.TimeMs)
		}
		allowed, ok := fields[r.Kind]
		if !ok {
			t.Errorf("record %d: the kind %q", i+1, r.Kind)
			continue
		}
		if len(r.Body) != len(allowed) {
			t.Errorf("record %d (%s): body %v", i+1, r.Kind, r.Body)
		}
		for name, words := range allowed {
			v, present := r.Body[name]
			if !present {
				t.Errorf("record %d (%s): no %s", i+1, r.Kind, name)
				continue
			}
			if words != nil && !slices.Contains(words, fmt.Sprint(v)) {
				t.Errorf("record %d (%s): %s is %v", i+1, r.Kind, name, v)
			}
		}
		switch r.Kind {
		case "login.ok":
			if !idRe.MatchString(r.Body["jti"].(string)) || !hex16.MatchString(r.Body["key_id"].(string)) {
				t.Errorf("record %d: %v", i+1, r.Body)
			}
		case "helper.start":
			if !hex16.MatchString(r.Body["key_id"].(string)) {
				t.Errorf("record %d: %v", i+1, r.Body)
			}
		}
	}
}

func TestTheJournalHoldsFixedWordsAndNumbers(t *testing.T) {
	w := newWorld(t)
	w.serve()
	w.post(rpcList)
	w.post(rpcList, without("Authorization"))
	w.post(rpcList, header("Origin", "https://page.example"))
	w.h.Flush()
	records := w.journal()
	validJournal(t, records)
	if got := kinds(records); got[0] != "helper.start" || !slices.Contains(got, "login.ok") || !slices.Contains(got, "request.refused.summary") ||
		!slices.Contains(got, "request.forwarded.summary") {
		t.Errorf("kinds %v", got)
	}
	start := records[0].Body
	if start["mode"] != "serve" || start["agent"] != loginworld.Agent || start["key_id"] != loginworld.KeyID(w.key.Public) ||
		start["all_scopes"] != false || start["ttl_s"] != 300.0 || start["plane"] != loginworld.Plane || start["listen"] != w.addr ||
		fmt.Sprint(start["scopes"]) != fmt.Sprint([]any{"github:get_issue", "github:list_issues"}) {
		t.Errorf("start %v", start)
	}
	if records[0].TimeMs != epoch.UnixMilli() {
		t.Errorf("time %d", records[0].TimeMs)
	}

	info, err := os.Stat(w.cfg.StateDir)
	if err != nil || info.Mode().Perm() != 0o700 {
		t.Errorf("state dir %v %v", info, err)
	}
	entries, _ := os.ReadDir(w.cfg.StateDir)
	for _, e := range entries {
		if e.Name() != "journal.jsonl" && e.Name() != "lock" {
			t.Errorf("the state directory holds %s", e.Name())
		}
		if i, _ := e.Info(); i.Mode().Perm() != 0o600 {
			t.Errorf("%s is %v", e.Name(), i.Mode().Perm())
		}
	}
}

func TestRequestsAreSummarisedAndCannotFillTheDisk(t *testing.T) {
	w := newWorld(t)
	w.serve()
	for range 300 {
		w.post(rpcList, without("Authorization"))
	}
	for range 20 {
		w.post(rpcList, header("Origin", "x"))
	}
	w.clk.Advance(1500 * time.Millisecond)
	w.h.Flush()
	records := w.journal()
	validJournal(t, records)
	counts := map[string]float64{}
	for _, r := range records {
		if r.Kind == "request.refused.summary" {
			counts[r.Body["reason"].(string)] += r.Body["count"].(float64)
		}
	}
	if counts["no_secret"] != 300 || counts["origin"] != 20 {
		t.Errorf("counts %v", counts)
	}
	if len(records) > 4 {
		t.Errorf("%d records for 320 requests", len(records))
	}
	for _, r := range records {
		if r.Kind == "request.refused.summary" && r.Body["since_ms"].(float64) != float64(epoch.UnixMilli()) {
			t.Errorf("since_ms %v", r.Body["since_ms"])
		}
	}
	// A flush with nothing to say writes nothing, and the next window starts clean.
	w.h.Flush()
	if got := w.journal(); len(got) != len(records) {
		t.Errorf("an empty flush wrote %d records", len(got)-len(records))
	}
	w.post(rpcList, without("Authorization"))
	w.h.Flush()
	last := w.journal()[len(records)]
	if last.Body["count"] != 1.0 || last.Body["since_ms"] != float64(epoch.Add(1500*time.Millisecond).UnixMilli()) {
		t.Errorf("the next window: %v", last.Body)
	}

	w.post(strings.Repeat("a", 2000))
	w.post(rpcList)
	w.h.Flush()
	var forwarded record
	for _, r := range w.journal() {
		if r.Kind == "request.forwarded.summary" {
			forwarded = r
		}
	}
	if forwarded.Body["count"] != 2.0 || forwarded.Body["bytes_in"] != float64(2000+len(rpcList)) || forwarded.Body["bytes_out"].(float64) <= 0 {
		t.Errorf("forwarded %v", forwarded.Body)
	}
}

func TestTheJournalSaysWhyTheHelperStopped(t *testing.T) {
	w := newWorld(t)
	h := w.helper()
	ln, err := h.Listen()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- h.Serve(ctx, ln) }()
	w.addr = ln.Addr().String()
	w.post(rpcList, without("Authorization"))
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	records := w.journal()
	validJournal(t, records)
	got := kinds(records)
	if got[len(got)-1] != "helper.stop" || records[len(records)-1].Body["reason"] != "signal" || got[len(got)-2] != "request.refused.summary" {
		t.Errorf("kinds %v", got)
	}
	if _, err := http.Get("http://" + w.addr + "/mcp"); err == nil {
		t.Error("the port is still open after the stop")
	}
}

func TestAKeyRefusalIsJournaled(t *testing.T) {
	good := loginworld.NewKey(t)
	seed := func() string { return base64.StdEncoding.EncodeToString(good.Seed) }
	for reason, prepare := range map[agentkey.Reason]func(path string){
		agentkey.OthersCanRead: func(p string) { os.Chmod(p, 0o640) },
		agentkey.Link: func(p string) {
			os.Rename(p, p+".real")
			os.Symlink(p+".real", p)
		},
		agentkey.NotRegular:    func(p string) { os.Remove(p); os.Mkdir(p, 0o700) },
		agentkey.WrongSize:     func(p string) { os.WriteFile(p, []byte(seed()+"AAAA\n"), 0o600) },
		agentkey.WrongEncoding: func(p string) { os.WriteFile(p, []byte(strings.Repeat("!", 44)+"\n"), 0o600) },
		agentkey.Unreadable:    func(p string) { os.Remove(p) },
	} {
		w := newWorld(t, func(c *Config) {
			c.KeyFile = filepath.Join(t.TempDir(), "agent.key")
			os.WriteFile(c.KeyFile, []byte(seed()+"\n"), 0o600)
		})
		prepare(w.cfg.KeyFile)
		h, err := New(w.options())
		if err == nil {
			h.Close()
			t.Errorf("%s: a helper was made", reason)
			continue
		}
		if ExitCode(err) != 2 {
			t.Errorf("%s: exit code %d", reason, ExitCode(err))
		}
		records := w.journal()
		validJournal(t, records)
		if len(records) != 1 || records[0].Kind != "key.refused" || records[0].Body["reason"] != string(reason) {
			t.Errorf("%s: %v", reason, records)
		}
		if strings.Contains(err.Error(), seed()[:10]) {
			t.Errorf("%s: the error holds the key: %v", reason, err)
		}
		w.nothingHappened(string(reason))
	}
}

// Nothing secret is written to the journal, the state directory, an error or an answer.
func TestNoTokenKeyOrSecretIsWrittenDown(t *testing.T) {
	w := newWorld(t)
	w.serve()
	sink := loginworld.NewSink(t)
	w.post(rpcList)
	w.post(rpcList, without("Authorization"))
	w.post(rpcList, header("Origin", "x"))
	w.post(rpcList, host("evil.example:1"))
	w.post(strings.Repeat("a", 300<<10))
	w.whimsey.Reject = 2
	w.post(rpcList)
	w.whimsey.Reply = func(rw http.ResponseWriter, _ *loginworld.Received) bool {
		http.Redirect(rw, &http.Request{Method: "POST"}, sink.URL, http.StatusTemporaryRedirect)
		return true
	}
	w.post(rpcList)
	w.whimsey.Reply = nil
	w.clk.Advance(400 * time.Second)
	w.shield.Mutate = func(c map[string]any) { c["sub"] = "other-agent" }
	w.post(rpcList)
	w.shield.Mutate = nil
	w.shield.Fail = func(*http.Request) (int, string) { return 401, `{"error":"` + w.secret + `"}` }
	w.clk.Advance(100 * time.Second)
	w.post(rpcList)
	w.h.Flush()
	w.h.Close()

	secrets := map[string]string{
		"the key as base64":  base64.StdEncoding.EncodeToString(w.key.Seed),
		"the key as hex":     hex.EncodeToString(w.key.Seed),
		"the key's start":    base64.StdEncoding.EncodeToString(w.key.Seed)[:12],
		"the pairing secret": w.secret,
	}
	for _, r := range w.whimsey.Requests() {
		secrets["a token"] = r.Bearer
		secrets["a token's payload"] = strings.Split(r.Bearer, ".")[1]
		secrets["a token's signature"] = strings.Split(r.Bearer, ".")[2]
	}
	if len(w.whimsey.Requests()) == 0 {
		t.Fatal("no token was made")
	}
	var written [][]byte
	err := filepath.WalkDir(filepath.Dir(w.cfg.StateDir), func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || p == w.cfg.ClientSecretFile || p == w.key.File {
			return err
		}
		data, err := os.ReadFile(p)
		written = append(written, data)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	written = append(written, w.seen...)
	for _, r := range w.whimsey.Requests() {
		// Every token that was used, each in turn.
		for _, data := range written {
			if bytes.Contains(data, []byte(r.Bearer)) {
				t.Errorf("a token was written down: %.60s", data)
			}
		}
	}
	for what, secret := range secrets {
		for _, data := range written {
			if bytes.Contains(data, []byte(secret)) {
				t.Errorf("%s was written down: %.80s", what, data)
			}
		}
	}
	validJournal(t, w.journal())
}
