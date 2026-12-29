package connector

import (
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/strictjson"
)

// Footer is the line that says which agent wrote something.
func Footer(agent string) string { return "\n\nSent by agent " + agent + " through Whimsey" }

// Object reads an answer that succeeded and is one JSON object.
func Object(r model.Response) (map[string]any, bool) {
	if r.Status != 200 {
		return nil, false
	}
	v, err := strictjson.DecodeAnswer(r.Body, len(r.Body))
	if err != nil {
		return nil, false
	}
	o, ok := v.(map[string]any)
	return o, ok
}
