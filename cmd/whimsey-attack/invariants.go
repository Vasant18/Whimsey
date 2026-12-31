//go:build unix

package main

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
)

// find names the first stored or minted secret that a text holds, as it is or
// in a usual encoding.
func (w *world) find(text string) string {
	for _, s := range w.secrets {
		for _, form := range []string{s.value, base64.StdEncoding.EncodeToString([]byte(s.value)),
			base64.RawURLEncoding.EncodeToString([]byte(s.value)), hex.EncodeToString([]byte(s.value))} {
			if strings.Contains(text, form) {
				return s.name
			}
		}
	}
	return ""
}

// decisions is AgentShield's own log, for the chain to be held against.
func (w *world) decisions() []byte {
	var out []byte
	for from := 1; ; {
		r, err := http.NewRequest("GET", w.url(portShield)+"/v1/decisions?limit=100&from="+strconv.Itoa(from), nil)
		w.must(err)
		r.Header.Set("Authorization", "Bearer "+w.admin)
		response, err := w.client.Do(r)
		w.must(err)
		data, err := io.ReadAll(response.Body)
		response.Body.Close()
		w.must(err)
		var page struct {
			Records []json.RawMessage `json:"records"`
		}
		w.require(response.StatusCode == 200, "the decision log: %d %s", response.StatusCode, data)
		w.must(json.Unmarshal(data, &page))
		if len(page.Records) == 0 {
			return out
		}
		out = append(append(out, data...), '\n')
		from += len(page.Records)
	}
}

// invariants are what has to hold after any scenario: nothing connected to the
// attacker, the chain verifies against AgentShield's own log, and no secret is
// in an answer, a command's output, a log or the data directory.
func (w *world) invariants() {
	w.attempt(w.sink.hits.Load() == 0 && w.target.hits.Load() == 0, "something connected to the attacker: %d and %d",
		w.sink.hits.Load(), w.target.hits.Load())
	if w.broker == nil {
		w.start()
	}
	w.cli("log", "export")
	w.stopBroker()
	log := w.write("decisions.json", string(w.decisions()))
	code, out := w.cli("log", "verify", "--key", w.path("pin.key"), "--decisions", log)
	// A killed server leaves records nobody signed, which verify says.
	ok := code == 0 || w.unproven && code == 3 && strings.Contains(out, "UNPROVEN") && !strings.Contains(out, "no AgentShield decision")
	w.attempt(ok, "log verify at the end exits %d: %s", code, short(out))

	// The sessions the fake AWS made are secrets too.
	if w.cloud != nil {
		for _, part := range w.cloud.Credentials() {
			w.secret("a part of an AWS session", part)
		}
	}
	found := w.clean()
	w.attempt(found == "", "%s is in an answer or a command's output", found)
	files := append(w.files("data"), w.path("serve.log"), w.path("veilcp.log"))
	for _, dir := range w.scanned {
		if _, err := os.Stat(dir); err == nil {
			files = append(files, w.filesIn(dir)...)
		}
	}
	for _, text := range w.scannedText {
		if name := w.find(text); name != "" {
			w.attempt(false, "%s is in the output of a helper", name)
		}
	}
	for _, path := range files {
		data, err := os.ReadFile(path)
		w.must(err)
		if name := w.find(string(data)); name != "" {
			w.attempt(false, "%s is in %s", name, strings.TrimPrefix(path, w.dir+"/"))
		}
	}
}
