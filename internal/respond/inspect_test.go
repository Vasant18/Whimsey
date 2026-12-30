package respond

import (
	"testing"

	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/scan"
)

// An answer that is judged and never shown is searched for held secrets as
// closely as one that is.
func TestAnAnswerThatIsNotShownIsStillSearched(t *testing.T) {
	for name, c := range map[string]struct {
		a    Answer
		want []Leak
	}{
		"clean":             {body(map[string]any{"home": "listed"}), nil},
		"a stored secret":   {body(map[string]any{"echo": stored}), []Leak{{"api", "plain"}}},
		"a minted token":    {body(map[string]any{"x": []any{minted}}), []Leak{{"app", "plain"}}},
		"in the media type": {Answer{Response: model.Response{Status: 200, ContentType: "text/plain; note=" + stored, Body: []byte("{}")}}, []Leak{{"api", "plain"}}},
		"taken out already": {Answer{Response: model.Response{Status: 200, Body: []byte("{}")}, Echoed: true}, []Leak{{"", "echo"}}},
	} {
		got, err := Inspect(c.a, known(t))
		if err != nil || len(got) != len(c.want) {
			t.Errorf("%s: %v %v", name, got, err)
			continue
		}
		for i := range got {
			if got[i] != c.want[i] {
				t.Errorf("%s: %v, want %v", name, got, c.want)
			}
		}
	}
	// With no way to search, nothing is found and so nothing may be said clean.
	sealed := known(t)
	sealed.Close()
	for name, s := range map[string]*scan.Set{"sealed": sealed, "none": nil} {
		if _, err := Inspect(body(map[string]any{"a": "x"}), s); err == nil {
			t.Errorf("%s: an answer was called clean", name)
		}
	}
}
