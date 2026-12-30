package outlookcalendar

import (
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/graph"
	"github.com/Vasant18/whimsey/internal/model"
)

const maxShown = 100

// listAnswer is the events of one calendar, which the path chose. The next link
// is never read: that there is one is all that is said of it.
func listAnswer(r model.Response, _ graph.Settings) (connector.Result, bool) {
	answer, ok := connector.Object(r)
	if !ok {
		return connector.Result{}, false
	}
	items, ok := answer["value"].([]any)
	if !ok {
		return connector.Result{}, false
	}
	out, unusable := []any{}, 0
	result := connector.Result{}
	for _, x := range items {
		m, _ := x.(map[string]any)
		id, _ := m["id"].(string)
		if !graph.ValidID(id) {
			unusable++
			continue
		}
		shown, cut := summary(m, id)
		if cut {
			result.Notes = append(result.Notes, "an event has more than "+strconv.Itoa(maxShown)+" attendees, and only the first are shown")
		}
		out = append(out, shown)
	}
	data := map[string]any{"events": out}
	result.Data = data
	if unusable > 0 {
		result.Notes = append(result.Notes, strconv.Itoa(unusable)+" events have no ID that can be used and are left out")
	}
	if next, _ := answer["@odata.nextLink"].(string); next != "" {
		data["more"] = true
		result.Notes = append(result.Notes, "there are more events: ask again with from set to the start of the last one; events that start with it are shown again")
	}
	return result, true
}

// summary is the listed fields of an event; a value of the wrong kind is left
// out, never shown as something else.
func summary(m map[string]any, id string) (map[string]any, bool) {
	out := map[string]any{"id": id}
	if s, ok := m["subject"].(string); ok {
		out["title"] = s
	}
	for _, key := range []string{"start", "end"} {
		if at, ok := when(m[key]); ok {
			out[key] = at
		}
	}
	if who, ok := graph.AddressOf(m["organizer"]); ok {
		out["organizer"] = who
	}
	invited, cut := attendees(m["attendees"])
	if len(invited) > 0 {
		out["attendees"] = invited
	}
	return out, cut
}

// when reads a time Graph gives with its zone, which is UTC unless a header
// asks otherwise and none is sent: a time of another zone is not shown.
func when(v any) (string, bool) {
	m, _ := v.(map[string]any)
	s, _ := m["dateTime"].(string)
	zone, _ := m["timeZone"].(string)
	if !strings.EqualFold(zone, "UTC") {
		return "", false
	}
	at, err := time.Parse("2006-01-02T15:04:05.9999999", s)
	if err != nil || at.Year() < 1970 || at.Year() > 2200 {
		return "", false
	}
	return graph.Stamp(at), true
}

func attendees(v any) (out []any, cut bool) {
	items, _ := v.([]any)
	for _, x := range items {
		m, _ := x.(map[string]any)
		a, ok := graph.AddressOf(m)
		if !ok {
			continue
		}
		if len(out) == maxShown {
			return out, true
		}
		out = append(out, a)
	}
	return out, false
}

// eventAnswer shows an event only if the calendar it says it is in may be
// read, so that an event of another calendar is not shown whatever the path.
func eventAnswer(r model.Response, on graph.Settings) (connector.Result, bool) {
	answer, ok := connector.Object(r)
	if !ok {
		return connector.Result{}, false
	}
	id, _ := answer["id"].(string)
	in, _ := answer["calendar"].(map[string]any)
	calendar, _ := in["id"].(string)
	if !graph.ValidID(id) || calendar == "" || !slices.Contains(on.Calendars, calendar) {
		return connector.Result{}, false
	}
	out, cut := summary(answer, id)
	result := connector.Result{Data: out}
	if cut {
		result.Notes = append(result.Notes, "the event has more than "+strconv.Itoa(maxShown)+" attendees, and only the first are shown")
	}
	if l, ok := answer["location"].(map[string]any); ok {
		if name, ok := l["displayName"].(string); ok && name != "" {
			out["location"] = name
		}
	}
	b, _ := answer["body"].(map[string]any)
	kind, _ := b["contentType"].(string)
	content, given := b["content"].(string)
	switch preview, _ := answer["bodyPreview"].(string); {
	case strings.EqualFold(kind, "text") && given:
		out["description"] = content
	case preview != "":
		out["description"] = preview
		result.Notes = append(result.Notes, "the description is not text, so it is not shown; the preview is")
	}
	return result, true
}

// createdAnswer: Graph answers 201 and the event; only its ID is read.
func createdAnswer(r model.Response, _ graph.Settings) (connector.Result, bool) {
	if r.Status != 201 {
		return connector.Result{}, false
	}
	answer, ok := connector.Object(model.Response{Status: 200, ContentType: r.ContentType, Body: r.Body})
	if !ok {
		return connector.Result{}, false
	}
	id, _ := answer["id"].(string)
	if !graph.ValidID(id) {
		return connector.Result{}, false
	}
	return connector.Result{Data: map[string]any{"id": id}}, true
}
