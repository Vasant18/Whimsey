//go:build unix

package broker

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/chain"
	"github.com/Vasant18/whimsey/internal/strictjson"
)

func TestContentAndAnswersAreNotWrittenInClear(t *testing.T) {
	w := start(t)
	sent, waiting := "content-that-was-sent", "content-that-waits"
	if _, err := w.call("github", "comment_issue", comment("acme/support", sent)); err != nil {
		t.Fatal(err)
	}
	w.held(waiting)
	answered := "It says no."
	read, err := w.call("github", "get_issue", map[string]any{"repo": "acme/support", "number": 1})
	if data, _ := json.Marshal(read); err != nil || !bytes.Contains(data, []byte(answered)) {
		t.Fatalf("the read did not answer with the issue: %s %v", data, err)
	}

	intents := strings.Join(w.records(chain.KindCallIntent), "\n")
	if !strings.Contains(intents, strictjson.Hash([]byte(sent))) {
		t.Errorf("the intent does not hold the hash of what was sent: %s", intents)
	}
	must(t, filepath.WalkDir(w.data, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, text := range []string{sent, waiting, answered} {
			if bytes.Contains(data, []byte(text)) {
				t.Errorf("%s holds %q", path, text)
			}
		}
		return nil
	}))
}
