package gcalendar

import (
	"errors"

	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/model"
)

var errAnswer = errors.New("gcalendar: the answer is not what this tool reads")

// Filter reads an answer. Where a write's answer does not say what happened, it
// is not called a failure: the agent would invite again.
func (t tool) Filter(r model.Response) (connector.Result, error) {
	if answer, ok := connector.Object(r); ok {
		if result, ok := t.kind.filter(answer); ok {
			return result, nil
		}
	}
	if t.kind.risk == model.RiskRead {
		return connector.Result{}, errAnswer
	}
	return connector.Result{}, &model.Error{Code: model.CodeOutcomeUnknown,
		Message: "Google's answer does not say whether the event was created: check the calendar before trying again"}
}

// shown keeps what a result lists of one event.
func shown(m map[string]any) (map[string]any, bool) {
	id, _ := m["id"].(string)
	if !validID(id) {
		return nil, false
	}
	out := map[string]any{"id": id}
	text := func(as string, v any) {
		if s, ok := v.(string); ok {
			out[as] = s
		}
	}
	text("title", m["summary"])
	text("description", m["description"])
	text("location", m["location"])
	for _, name := range []string{"start", "end"} {
		at, _ := m[name].(map[string]any)
		text(name, at["date"])
		text(name, at["dateTime"])
	}
	if list, ok := m["attendees"].([]any); ok {
		emails := []any{}
		for _, x := range list {
			a, _ := x.(map[string]any)
			if email, ok := a["email"].(string); ok {
				emails = append(emails, email)
			}
		}
		out["attendees"] = emails
	}
	return out, true
}

func eventAnswer(answer map[string]any) (connector.Result, bool) {
	out, ok := shown(answer)
	return connector.Result{Data: out}, ok
}

func listAnswer(answer map[string]any) (connector.Result, bool) {
	var list []any
	switch v := answer["items"].(type) {
	case []any:
		list = v
	case nil:
	default:
		return connector.Result{}, false
	}
	out, skipped := []any{}, false
	for _, x := range list {
		m, _ := x.(map[string]any)
		e, ok := shown(m)
		if !ok {
			skipped = true
			continue
		}
		// The text of an event is read one at a time.
		delete(e, "description")
		delete(e, "location")
		out = append(out, e)
	}
	data := map[string]any{"events": out}
	result := connector.Result{Data: data}
	if skipped {
		result.Notes = []string{"some entries have no event ID that can be used and are left out"}
	}
	if next := answer["nextPageToken"]; next != nil && next != "" {
		if s, ok := next.(string); ok && validCursor(s) {
			data["next_cursor"] = s
		} else {
			result.Notes = append(result.Notes, "there are more events, and Google gave no page cursor that can be used")
		}
	}
	return result, true
}

func createdAnswer(answer map[string]any) (connector.Result, bool) {
	id, _ := answer["id"].(string)
	return connector.Result{Data: map[string]any{"id": id}}, validID(id)
}
