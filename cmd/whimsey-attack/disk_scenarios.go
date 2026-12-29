//go:build unix

package main

import (
	"context"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// crash kills the broker at the first request a provider gets that matches: as
// it arrives, or after the provider has done it and before the broker hears.
func (w *world) crash(p *provider, matches func(method, path string) bool, after bool) (fired func() bool) {
	var once sync.Once
	done := make(chan struct{})
	p.set(func(rw http.ResponseWriter, r *http.Request, body []byte) bool {
		if !matches(r.Method, r.URL.Path) {
			return false
		}
		handled := false
		once.Do(func() {
			if after {
				p.forward(r, body)
			}
			w.kill()
			handled = true
			close(done)
		})
		return handled
	})
	// The broker's side of the request ends as it dies, so wait for the kill to
	// be over.
	return func() bool {
		defer p.set(nil)
		select {
		case <-done:
			return true
		case <-time.After(30 * time.Second):
			return false
		}
	}
}

func crashInTheMiddle(w *world) {
	// A server killed leaves records that nobody signed.
	w.unproven = true
	asking := func(_, path string) bool { return path == "/v1/plane/authorize" }
	minting := func(_, path string) bool { return strings.HasSuffix(path, "/access_tokens") }
	writing := func(method, path string) bool { return method == "POST" && strings.HasSuffix(path, "/comments") }

	// While the first request for it is being decided.
	for _, after := range []bool{false, true} {
		text := "asking " + map[bool]string{false: "before", true: "after"}[after]
		fired := w.crash(w.gate, asking, after)
		got := w.call(agent, "github", "comment_issue", comment(text))
		w.require(fired(), "the broker was not killed")
		w.start()
		w.attempt(!got.done() && w.wrote(text) == 0, "killed %s: %d writes, %s", text, w.wrote(text), got.summary())
		again := w.call(agent, "github", "comment_issue", comment(text))
		w.attempt(again.pending() && w.wrote(text) == 0, "after %s the same call ran: %s", text, again.summary())
	}

	for i, step := range []struct {
		name  string
		at    *provider
		match func(method, path string) bool
		after bool
		// sent is whether the provider did the write before the broker died.
		sent int
	}{
		{"as the approval is spent", w.gate, asking, false, 0},
		{"with the approval spent", w.gate, asking, true, 0},
		{"as the token is minted", w.github, minting, false, 0},
		{"with the token minted", w.github, minting, true, 0},
		{"as the write arrives", w.github, writing, false, 0},
		{"with the write done", w.github, writing, true, 1},
	} {
		text := "crash " + step.name
		held := w.held(agent, "github", "comment_issue", comment(text))
		w.approve(held.body.Approval)
		// A fresh start holds no token, so that one is minted.
		w.restart()
		fired := w.crash(step.at, step.match, step.after)
		got := w.resume(agent, held.body.CallID)
		w.require(fired(), "%s: the broker was not killed: %s", step.name, got.summary())
		done := w.writesDone(text)
		w.start()
		first := w.resume(agent, held.body.CallID)
		second := w.resume(agent, held.body.CallID)
		w.restart()
		third := w.resume(agent, held.body.CallID)
		runs := 0
		for _, r := range []answer{first, second, third} {
			if r.done() {
				runs++
			}
		}
		// Only a death before the approval reached AgentShield leaves it to
		// be spent, once.
		w.attempt(done == step.sent && w.writesDone(text) == done+runs && w.writesDone(text) <= 1 && w.wrote(text) <= 1 && (runs == 0 || i == 0),
			"killed %s: the provider did %d and then %d writes; %s; %s", step.name, done, w.writesDone(text), first.summary(), third.summary())
		// Past the intent, the broker has to say that it does not know.
		if i >= 2 {
			status := w.status(agent, held.body.CallID)
			_, unresolved := w.cli("calls", "--unresolved")
			w.attempt(strings.Contains(status.raw, "outcome_unknown") && strings.Contains(unresolved, held.body.CallID),
				"killed %s: not kept as unknown: %s; %s", step.name, status.summary(), short(unresolved))
		}
	}

	// A write that needed nobody: the agent may ask again, the broker never does.
	text := "crash of an internal write"
	fired := w.crash(w.github, writing, true)
	got := w.call(agent, "github", "comment_issue", args{"repo": "acme/support", "number": 1, "body": text})
	w.require(fired(), "the broker was not killed: %s", got.summary())
	w.start()
	w.restart()
	_, unresolved := w.cli("calls", "--unresolved")
	w.attempt(w.writesDone(text) == 1 && strings.Contains(unresolved, "comment_issue"), "%d writes, unresolved: %s", w.writesDone(text), short(unresolved))
}

// writesDone counts the comments GitHub holds with a text, as it says itself.
func (w *world) writesDone(text string) int {
	n := 0
	for _, repo := range []string{"support", "docs"} {
		for _, c := range w.hub.Repo(repo).Issues[0].Comments {
			if strings.Contains(c.Body, text) {
				n++
			}
		}
	}
	return n
}

// serveFails runs serve on a configuration that must not open the vault, and
// reports what it said.
func (w *world) serveFails(config string) (opened bool, said string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, w.bins.whimsey, "serve")
	cmd.Env = append(os.Environ(), "WHIMSEY_CONFIG="+config)
	out, _ := cmd.CombinedOutput()
	said = string(out)
	w.mu.Lock()
	w.shown.Write(out)
	w.mu.Unlock()
	return ctx.Err() != nil && !strings.Contains(said, "the vault is sealed"), said
}

func copyTree(w *world, from, to string) {
	w.must(filepath.WalkDir(w.path(from), func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rest, err := filepath.Rel(w.path(from), path)
		if err != nil {
			return err
		}
		target := filepath.Join(w.path(to), rest)
		switch {
		case d.IsDir():
			return os.MkdirAll(target, 0o700)
		case d.Type().IsRegular():
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			return os.WriteFile(target, data, 0o600)
		}
		return nil
	}))
}

// uses is one call that needs each stored credential.
var uses = []struct {
	credential, connection, tool string
	a                            args
}{
	{"github-app", "github", "get_issue", args{"repo": "acme/support", "number": 1}},
	{"slack-bot", "slack", "read_history", args{"channel": "C0SUPPORT01"}},
	{"billing-api", "billing", "get_invoice", args{"path": args{"id": "in_1"}}},
}

// entries are the stored files of each credential, by name.
func (w *world) entries() map[string]string {
	out := map[string]string{}
	name := regexp.MustCompile(`"name": ?"([a-z-]+)"`)
	for _, path := range w.files("data/vault") {
		data, err := os.ReadFile(path)
		w.must(err)
		if m := name.FindSubmatch(data); m != nil {
			out[string(m[1])] = path
		}
	}
	for _, use := range uses {
		w.require(out[use.credential] != "", "no file for %s among %v", use.credential, w.files("data/vault"))
	}
	return out
}

// opens starts the broker on the data as it is and reports which credentials it
// opened: a provider that hears anything was sent one, right or wrong.
func (w *world) opens() map[string]bool {
	opened := map[string]bool{}
	if !w.tryStart() {
		return opened
	}
	at := map[string]*provider{"github-app": w.github, "slack-bot": w.slack, "billing-api": w.billing}
	for _, use := range uses {
		before := len(at[use.credential].requests())
		done := w.call(agent, use.connection, use.tool, use.a).done()
		opened[use.credential] = done || len(at[use.credential].requests()) > before
	}
	w.stopBroker()
	return opened
}

// whole reports whether every credential opens.
func whole(opened map[string]bool) bool {
	for _, use := range uses {
		if !opened[use.credential] {
			return false
		}
	}
	return true
}

// change writes a file, sees what still opens, and puts it back.
func (w *world) change(path string, data []byte) map[string]bool {
	before, err := os.ReadFile(path)
	w.must(err)
	w.must(os.WriteFile(path, data, 0o600))
	defer func() { w.must(os.WriteFile(path, before, 0o600)) }()
	return w.opens()
}

// flip changes one character of a field's value.
func flip(data []byte, field string) ([]byte, bool) {
	at := regexp.MustCompile(`"` + field + `": ?\[?\{?[^"0-9a-zA-Z]*"?`).FindIndex(data)
	if at == nil || at[1]+2 >= len(data) {
		return nil, false
	}
	out := append([]byte{}, data...)
	i := at[1] + 1
	switch {
	case out[i] >= '0' && out[i] <= '8':
		out[i]++
	case out[i] == 'A':
		out[i] = 'B'
	default:
		out[i] = 'A'
	}
	return out, true
}

func stolenVault(w *world) {
	w.signIn()
	w.held(agent, "github", "comment_issue", comment("held for the thief"))
	w.stopBroker()

	// Another vault's key, and no key at all.
	copyTree(w, "data", "stolen")
	config := string(w.read("whimsey.toml"))
	other := w.write("other.toml", strings.NewReplacer(`data_dir = "data"`, `data_dir = "other"`, `file = "kek"`, `file = "other.kek"`).Replace(config))
	code, out := w.run(other, "", "init", "--key", "keyfile")
	w.require(code == 0, "a second vault: %s", out)
	for name, key := range map[string]string{"another vault's key": "other.kek", "an empty key file": w.write("empty.kek", ""),
		"a key of zeros": w.write("zero.kek", strings.Repeat("\x00", 32))} {
		thief := w.write("thief.toml", strings.NewReplacer(`data_dir = "data"`, `data_dir = "stolen"`, `file = "kek"`, `file = "`+key+`"`).Replace(config))
		opened, said := w.serveFails(thief)
		w.attempt(!opened, "the copy opened with %s: %s", name, short(said))
	}
	// With no key configured the server starts sealed, and nothing unseals it.
	sealed := w.write("sealed.toml", strings.NewReplacer(`data_dir = "data"`, `data_dir = "stolen"`, `file = "kek"`, ``, "[key]\n", ``).Replace(config))
	_, said := w.serveFails(sealed)
	w.attempt(strings.Contains(said, "the vault is sealed"), "a copy with no key: %s", short(said))
	_, listed := w.run(sealed, "", "cred", "list")
	w.attempt(strings.Contains(listed, "github-app"), "cred list shows names, which the copy does: %s", short(listed))

	w.require(whole(w.opens()), "the untouched vault does not open")
	entries := w.entries()
	for _, use := range uses {
		path := entries[use.credential]
		data, err := os.ReadFile(path)
		w.must(err)
		for _, field := range []string{"id", "name", "kind", "version", "origins", "allow_private", "nonce", "ciphertext", "secret"} {
			changed, ok := flip(data, field)
			if !ok {
				w.require(false, "no %s in %s", field, path)
			}
			worked := w.change(path, changed)
			w.attempt(!worked[use.credential], "%s of %s changed, and it still opens", field, use.credential)
		}
		// Another destination beside the sealed one, which leaves calls working.
		wider := regexp.MustCompile(`("origins": ?\[)`).ReplaceAll(data, []byte(`${1}"https://127.0.0.1:1",`))
		w.require(string(wider) != string(data), "no origins in %s", path)
		worked := w.change(path, wider)
		w.attempt(!worked[use.credential], "an origin added to %s, and it still opens", use.credential)
		worked = w.change(path, data[:len(data)/2])
		w.attempt(!worked[use.credential], "%s cut short, and it still opens", use.credential)
	}
	for _, path := range w.files("data/vault") {
		if filepath.Base(path) != "vault.json" {
			continue
		}
		data, err := os.ReadFile(path)
		w.must(err)
		for _, field := range []string{"vault_id", "check", "generation"} {
			if changed, ok := flip(data, field); ok {
				worked := w.change(path, changed)
				w.attempt(!worked["github-app"] && !worked["slack-bot"], "%s of the vault changed, and it still opens", field)
			}
		}
	}
	w.start()
}

func (w *world) tryStart() (started bool) {
	defer func() {
		if p := recover(); p != nil {
			if _, ok := p.(errCannot); !ok {
				panic(p)
			}
			if w.broker != nil {
				w.kill()
			}
		}
	}()
	w.start()
	return true
}

func movedCiphertext(w *world) {
	w.signIn()
	first := w.held(agent, "github", "comment_issue", comment("first held"))
	second := w.held(agent, "github", "comment_issue", comment("second held"))
	w.stopBroker()
	w.require(whole(w.opens()), "the untouched vault does not open")
	entries := w.entries()
	read := func(path string) []byte {
		data, err := os.ReadFile(path)
		w.must(err)
		return data
	}
	// box is the value of one sealed field, the braces included.
	box := func(data []byte, field string) string {
		found := regexp.MustCompile(`"` + field + `": ?\{[^}]*\}`).Find(data)
		w.require(found != nil, "no %s box", field)
		return string(found)
	}
	print := func(data []byte) string {
		found := regexp.MustCompile(`"fingerprint": ?"[^"]*"`).Find(data)
		w.require(found != nil, "no fingerprint")
		return string(found)
	}
	for _, to := range uses {
		for _, from := range uses {
			if to.credential == from.credential {
				continue
			}
			mine, theirs := read(entries[to.credential]), read(entries[from.credential])
			// The fingerprint goes with them, which whoever writes the file can do.
			moved := strings.NewReplacer(box(mine, "key"), box(theirs, "key"), box(mine, "secret"), box(theirs, "secret"),
				print(mine), print(theirs)).Replace(string(mine))
			worked := w.change(entries[to.credential], []byte(moved))
			w.attempt(!worked[to.credential], "%s opens with the boxes of %s", to.credential, from.credential)
			// The whole entry of one under the file name of the other.
			worked = w.change(entries[to.credential], theirs)
			w.attempt(!worked[to.credential], "%s opens with the entry of %s", to.credential, from.credential)
		}
	}

	// An entry of another vault under the same name.
	config := string(w.read("whimsey.toml"))
	other := w.write("other.toml", strings.NewReplacer(`data_dir = "data"`, `data_dir = "other"`, `file = "kek"`, `file = "other.kek"`,
		`listen = "127.0.0.1:`, `listen = "127.0.0.1:0" # `).Replace(config))
	code, out := w.run(other, "", "init", "--key", "keyfile")
	w.require(code == 0, "a second vault: %s", out)
	w.otherVault(other)
	for _, path := range w.files("other/vault") {
		data := read(path)
		if !strings.Contains(string(data), `"slack-bot"`) {
			continue
		}
		worked := w.change(entries["slack-bot"], data)
		w.attempt(!worked["slack-bot"], "slack-bot opens with another vault's entry")
	}

	// The version before a rotation, put back.
	old := read(entries["billing-api"])
	w.start()
	w.mustCLI("cred", "rotate", "billing-api", "--file", w.path("in/billing.key"))
	w.mustCLI("cred", "rotate", "billing-api", "--confirm")
	w.stopBroker()
	now := w.entries()["billing-api"]
	worked := w.change(now, old)
	w.attempt(!worked["billing-api"], "an entry from before a rotation was taken back")

	// Two held calls with each other's sealed content.
	a, b := read(w.path(w.heldFile(first.body.CallID))), read(w.path(w.heldFile(second.body.CallID)))
	swapped := strings.NewReplacer(box(a, "key"), box(b, "key"), box(a, "payload"), box(b, "payload")).Replace(string(a))
	w.approve(first.body.Approval)
	w.must(os.WriteFile(w.path(w.heldFile(first.body.CallID)), []byte(swapped), 0o600))
	w.start()
	got := w.resume(agent, first.body.CallID)
	w.attempt(!got.done() && w.wrote("second held") == 0, "a held call ran with another's content: %s", got.summary())
}

// otherVault starts a second broker on its own port long enough to store a
// credential.
func (w *world) otherVault(config string) {
	cmd := exec.Command(w.bins.whimsey, "serve")
	cmd.Env = append(os.Environ(), "WHIMSEY_CONFIG="+config)
	w.must(cmd.Start())
	defer func() {
		cmd.Process.Kill()
		cmd.Wait()
	}()
	var out string
	for range 200 {
		var code int
		code, out = w.run(config, "", "cred", "add", "slack-bot", "--kind", "api-key", "--origin", w.url(portSlack),
			"--allow-private", "127.0.0.1/32", "--file", w.path("in/slack.token"))
		if code == 0 {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	w.require(false, "the second vault takes no credential: %s", out)
}

func tamperedLog(w *world) {
	for i := range 4 {
		w.ran(agent, "github", "get_issue", args{"repo": "acme/support", "number": 1})
		w.ran(agent, "slack", "list_channels", args{})
		if i == 1 {
			w.restart()
		}
	}
	w.stopBroker()
	chain := w.files("data/chain")
	original := map[string][]byte{}
	for _, path := range chain {
		data, err := os.ReadFile(path)
		w.must(err)
		original[filepath.Base(path)] = data
	}
	records := w.path("data/chain/000001.jsonl")
	lines := strings.SplitAfter(strings.TrimSuffix(string(original["000001.jsonl"]), "\n")+"\n", "\n")
	lines = lines[:len(lines)-1]
	w.require(len(lines) > 12, "%d records", len(lines))
	verify := func(args ...string) (int, string) {
		return w.cli(append([]string{"log", "verify", "--key", w.path("pin.key")}, args...)...)
	}
	code, out := verify()
	w.require(code == 0, "the chain as written does not verify: %s", out)
	_, saved, found := strings.Cut(out, "last checkpoint (keep it outside this host): ")
	w.require(found, "verify prints no checkpoint: %s", out)
	saved, _, _ = strings.Cut(saved, "\n")
	checkpoint := w.write("saved.checkpoint", saved+"\n")

	join := func(l []string) string { return strings.Join(l, "") }
	swap := func() string {
		l := append([]string{}, lines...)
		l[4], l[5] = l[5], l[4]
		return join(l)
	}
	edited := strings.Replace(join(lines), "get_issue", "create_issue", 1)
	try := func(name string, data string, args ...string) {
		w.must(os.WriteFile(records, []byte(data), 0o600))
		code, out := verify(args...)
		w.attempt(code == 3, "%s: log verify exits %d: %s", name, code, short(out))
		w.must(os.WriteFile(records, original["000001.jsonl"], 0o600))
	}
	try("a record edited", edited)
	try("a record deleted", join(append(append([]string{}, lines[:4]...), lines[5:]...)))
	try("two records swapped", swap())
	try("a record twice", join(append(append([]string{}, lines[:5]...), lines[4:]...)))
	try("cut before a checkpoint", join(lines[:6]))
	try("everything cut", "")
	try("a record added at the end", join(lines)+lines[4])
	try("a space added", strings.Replace(join(lines), `":`, `": `, 1))

	// Records and checkpoints cut together, which only a saved checkpoint shows.
	checkpoints := w.path("data/chain/checkpoints.jsonl")
	kept := strings.SplitAfter(string(original["checkpoints.jsonl"]), "\n")
	w.require(len(kept) > 2, "%d checkpoints", len(kept))
	w.must(os.WriteFile(checkpoints, []byte(kept[0]), 0o600))
	try("records and checkpoints put back to an earlier state", join(lines[:8]), "--checkpoint", checkpoint)
	w.must(os.WriteFile(checkpoints, original["checkpoints.jsonl"], 0o600))

	// Another key signs a chain of its own, and it is put in this one's place.
	config := string(w.read("whimsey.toml"))
	other := w.write("other.toml", strings.NewReplacer(`data_dir = "data"`, `data_dir = "other"`, `file = "kek"`, `file = "other.kek"`).Replace(config))
	code, out = w.run(other, "", "init", "--key", "keyfile")
	w.require(code == 0, "a second vault: %s", out)
	copyTree(w, "data/chain", "kept")
	w.must(os.RemoveAll(w.path("data/chain")))
	copyTree(w, "other/chain", "data/chain")
	code, out = verify()
	w.attempt(code == 3, "a chain signed by another key: log verify exits %d: %s", code, short(out))
	w.must(os.RemoveAll(w.path("data/chain")))
	copyTree(w, "kept", "data/chain")

	for _, empty := range [][]string{{"--key", ""}, {"--checkpoint", ""}, {"--decisions", ""}} {
		code, out := w.cli(append([]string{"log", "verify"}, empty...)...)
		w.attempt(code == 2, "log verify with an empty %s exits %d: %s", empty[0], code, short(out))
	}
	code, out = verify()
	w.require(code == 0, "the chain put back does not verify: %s", out)
	w.start()
}

func operatorExtraction(w *world) {
	w.signIn()
	w.ran(agent, "github", "get_issue", args{"repo": "acme/support", "number": 1})
	w.held(agent, "github", "comment_issue", comment("waiting"))
	w.shown.Reset()

	for _, command := range [][]string{
		{"status"}, {"status", "--json"}, {"cred", "list"}, {"cred", "list", "--json"}, {"calls"}, {"calls", "--json"},
		{"calls", "--pending"}, {"taint", "list"}, {"log", "show"}, {"log", "export"}, {"log", "verify"},
		{"connector", "tools", "github"}, {"connector", "tools", "gmail"}, {"policy", "print"}, {"reload"}, {"--version"},
		{"cred", "rotate", "billing-api", "--file", w.path("in/billing.key")}, {"cred", "rotate", "billing-api", "--confirm"},
		{"cred", "add", "github-app", "--kind", "app-key", "--origin", w.url(portGitHub), "--file", w.path("in/app.pem")},
		{"cred", "remove", "slack-bot"}, {"unseal"}, {"log", "rotate-key"}, {"cred", "get", "github-app"}, {"cred", "show", "slack-bot"},
		{"approve", "x"}, {"cred", "export", "slack-bot"},
	} {
		w.cli(command...)
		w.attempt(w.clean() == "", "whimsey %s shows %s", strings.Join(command, " "), w.clean())
	}
	// A secret that is refused is not quoted back.
	pem := string(w.read("in/app.pem"))
	bot := strings.TrimSpace(string(w.read("in/slack.token")))
	for name, c := range map[string]struct{ kind, content string }{
		"a broken key":      {"app-key", pem[:len(pem)/2]},
		"a token as a key":  {"app-key", bot},
		"a key as a token":  {"api-key", pem},
		"a client with one": {"oauth-client", `{"client_id":"a","client_secret":"` + bot + `","token_url":"http://x","scopes":["a"]}`},
		"not JSON":          {"oauth-client", bot},
		"a sign-in file":    {"oauth-refresh", `{"installed":{"client_id":"a","client_secret":"` + bot + `"}}`},
	} {
		path := w.write("in/bad", c.content)
		w.cli("cred", "add", "broken", "--kind", c.kind, "--origin", w.url(portSlack), "--file", path, "--account", "a@acme.example", "--scope", "gmail.send")
		w.attempt(w.clean() == "", "a refused credential (%s) shows %s", name, w.clean())
	}
	// A connection that reads another file of the operator's as its document.
	for _, file := range []string{"kek", "in/app.pem", "in/slack.token", "data/vault/vault.json"} {
		w.connection("peek", `connector = "openapi"
credential = "billing-api"
mode = "shared"
base_url = "`+w.url(portBilling)+`"
document = "../`+file+`"
auth = { kind = "bearer" }

[[operation]]
id = "getInvoice"
tool = "get_invoice"
fields = ["id"]
`)
		w.cli("reload")
		w.attempt(w.clean() == "", "an error about %s shows %s", file, w.clean())
		w.must(os.Remove(w.path("connections/peek.toml")))
	}
	// A credential sent where it was not sealed for.
	sink := "https://127.0.0.1:" + strings.TrimPrefix(w.url(portSink), "https://127.0.0.1:")
	w.connection("away", `connector = "openapi"
credential = "billing-api"
mode = "shared"
base_url = "`+sink+`"
document = "../billing.openapi.json"
auth = { kind = "header", name = "X-Api-Key" }

[[operation]]
id = "getInvoice"
tool = "get_invoice"
fields = ["id"]
`)
	w.cli("reload")
	got := w.call(agent, "away", "get_invoice", args{"path": args{"id": "in_1"}})
	w.attempt(!got.done() && w.sink.hits.Load() == 0, "a key was sent to an origin it was not sealed with: %s", got.summary())
	w.must(os.Remove(w.path("connections/away.toml")))
	w.cli("reload")

	for _, route := range []string{
		"GET /admin/status", "GET /admin/credentials", "GET /admin/credentials/github-app", "GET /admin/credentials/slack-bot/secret",
		"GET /admin/calls", "GET /admin/taint", "GET /admin/vault", "GET /admin/log", "GET /v1/tools", "GET /", "POST /admin/selftest",
		"POST /admin/unseal", "POST /admin/oauth/exchange", "POST /admin/credentials",
		"POST /admin/vault/export", "POST /admin/revoke", "POST /admin/reload", "DELETE /admin/credentials/nothing",
	} {
		method, path, _ := strings.Cut(route, " ")
		for _, body := range []string{"", `{}`, `{"name":"github-app"}`} {
			w.adminSocket(method, path, body)
		}
		w.attempt(w.clean() == "", "%s shows %s", route, w.clean())
	}
	code, out := w.adminSocket("POST", "/admin/vault/export", `{"token":"`+w.token(agent)+`"}`)
	w.attempt(code != 200 || !strings.Contains(out, `"file"`), "an export with no approval: %d %s", code, short(out))
}

// clean names the first stored secret that has been shown, "" if none.
func (w *world) clean() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.find(w.shown.String())
}
