package respond

import (
	"testing"

	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/model"
)

// shaped is a tool whose result depends on the call's effect.
type shaped struct {
	tool
	seen *model.Effect
}

func (s shaped) FilterFor(r model.Response, e model.Effect) (connector.Result, error) {
	*s.seen = e
	return connector.Result{Data: map[string]any{"a": e.Fields["n"]}}, nil
}

// A tool that asks for the effect is given the one the call ran with, and no
// other tool is.
func TestAShapedToolIsGivenTheEffectOfItsCall(t *testing.T) {
	var seen model.Effect
	tl := shaped{reads("a"), &seen}
	effect := model.Effect{Tool: "get_thing", ToolVersion: 1, Risk: model.RiskRead, Fields: map[string]any{"n": int64(3)}}
	a := answer(200, `{"a":"from the answer"}`)
	a.Effect = effect
	r, err := Process(tl, a, known(t))
	if err != nil {
		t.Fatal(err)
	}
	if got := r.Data.(map[string]any)["a"]; got != int64(3) {
		t.Errorf("the result is %v: the tool was not given the effect", got)
	}
	if seen.Tool != "get_thing" {
		t.Errorf("seen %+v", seen)
	}

	plain, err := Process(reads("a"), a, known(t))
	if err != nil {
		t.Fatal(err)
	}
	if got := plain.Data.(map[string]any)["a"]; got != "from the answer" {
		t.Errorf("a plain tool gave %v", got)
	}
}
