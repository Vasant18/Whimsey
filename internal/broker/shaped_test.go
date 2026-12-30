//go:build unix

package broker

import (
	"testing"

	"github.com/Vasant18/whimsey/internal/shield"
)

// A tool that shapes its answer by the effect is given the effect of the call,
// on the first call and on a resume.
func TestAShapedToolIsGivenTheEffectOfItsCall(t *testing.T) {
	w := guarded(t, &annotate{shaped: true})
	lives(w, "listed", nil)

	out, err := w.call("things", "annotate", annotateArgs(true))
	must(t, err)
	if got := out.Result.Data.(map[string]any)["approved"]; got != "a note" {
		t.Errorf("the tool was given %v, not the effect of the call", got)
	}

	held, err := w.call("things", "annotate", map[string]any{"text": "after a wait", "inside": false})
	must(t, err)
	w.plane.set(t, held.Approval, shield.Approved)
	done, err := w.resume(held.CallID)
	must(t, err)
	if got := done.Result.Data.(map[string]any)["approved"]; got != "after a wait" {
		t.Errorf("after a resume the tool was given %v", got)
	}
}
