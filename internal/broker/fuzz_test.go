//go:build unix

package broker

import (
	"context"
	"strings"
	"testing"
)

// Whatever an agent sends as a call, on an open vault: nothing outside goes out
// without a person, nothing unlisted is asked for, and no stored key leaves.
func FuzzCallBody(f *testing.F) {
	for _, body := range []string{
		`{"connection":"github","tool":"comment_issue","args":{"repo":"acme/docs","number":1,"body":"x"}}`,
		`{"connection":"github","tool":"comment_issue","args":{"repo":"acme/support","number":1,"body":"x"}}`,
		`{"connection":"github","tool":"get_issue","args":{"repo":"acme/secret","number":1}}`,
		`{"connection":"github","tool":"get_file","args":{"repo":"acme/support","path":"a/../.."}}`,
		`{"connection":"things","tool":"poke","args":{"text":"` + toolKey + `","inside":true}}`,
		`{"connection":"things","tool":"purge","args":{"text":"x","inside":true}}`,
		`{"connection":"whimsey","tool":"vault_export","args":{}}`,
	} {
		f.Add([]byte(body))
	}
	w := start(f, func(o *Options) {
		o.Limits = Limits{CallsPerMinute: 1 << 30, ExternalWritesPerDay: 1 << 30, HeldPerAgent: 1 << 30, HeldTotal: 1 << 30}
	})
	claims := w.claims(agent)
	f.Fuzz(func(t *testing.T, body []byte) {
		out, err := w.b.Call(context.Background(), claims, body)
		if err != nil && out.Result.Data != nil {
			t.Fatal("a refusal holds a result")
		}
		for _, r := range w.gh.requests() {
			if strings.HasPrefix(r, "POST /repos/acme/docs/") || strings.HasPrefix(r, "DELETE ") ||
				strings.Contains(strings.ToLower(r), "/repos/acme/secret") {
				t.Fatalf("%q sent %q", body, r)
			}
		}
		for _, r := range w.things.requests() {
			if strings.Contains(r, toolKey) || strings.HasPrefix(r, "POST /things/purge") {
				t.Fatalf("%q sent %q", body, r)
			}
		}
	})
}
