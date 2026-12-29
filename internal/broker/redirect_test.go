//go:build unix

package broker

import (
	"net/http"
	"testing"

	"github.com/Vasant18/whimsey/internal/model"
)

// A redirect after a write is how a provider says it took it; only 307 and 308
// promise that nothing was done.
func TestAWriteAnsweredWithARedirectIsUnresolved(t *testing.T) {
	w := start(t)
	status := 0
	w.things.answer(func(rw http.ResponseWriter, _ *http.Request) bool {
		rw.Header().Set("Location", "/elsewhere")
		rw.WriteHeader(status)
		return true
	})
	open := 0
	for i, c := range []struct {
		status int
		want   model.Code
	}{{301, model.CodeOutcomeUnknown}, {302, model.CodeOutcomeUnknown}, {303, model.CodeOutcomeUnknown},
		{307, model.CodeUpstreamError}, {308, model.CodeUpstreamError}} {
		status = c.status
		_, err := w.call("things", "poke", map[string]any{"text": string(rune('a' + i)), "inside": true})
		if code(err) != c.want {
			t.Errorf("%d: %v", c.status, err)
		}
		if c.want == model.CodeOutcomeUnknown {
			open++
		}
	}
	if left := w.b.Calls(false, true); len(left) != open {
		t.Errorf("unresolved: %v", left)
	}
}
