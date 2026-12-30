package outlook

import (
	"slices"
	"strconv"
	"strings"

	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/graph"
	"github.com/Vasant18/whimsey/internal/model"
)

const maxShown = 100

// listAnswer keeps the messages of the folders that may be read. The next link
// is never read: that there is one is all that is said of it.
func listAnswer(r model.Response, on graph.Settings) (connector.Result, bool) {
	answer, ok := connector.Object(r)
	if !ok {
		return connector.Result{}, false
	}
	var items []any
	switch v := answer["value"].(type) {
	case []any:
		items = v
	default:
		return connector.Result{}, false
	}
	out, outside, unusable := []any{}, 0, 0
	for _, x := range items {
		m, _ := x.(map[string]any)
		id, _ := m["id"].(string)
		folder, _ := m["parentFolderId"].(string)
		switch {
		case !slices.Contains(on.Folders, folder) || folder == "":
			outside++
		case !graph.ValidID(id):
			unusable++
		default:
			out = append(out, summary(m, id))
		}
	}
	data := map[string]any{"messages": out}
	result := connector.Result{Data: data}
	if outside > 0 {
		result.Notes = append(result.Notes, countNote(outside, "answered by Graph for a folder that is not allowed and left out"))
	}
	if unusable > 0 {
		result.Notes = append(result.Notes, countNote(unusable, "have no ID that can be used and are left out"))
	}
	if next, _ := answer["@odata.nextLink"].(string); next != "" {
		data["more"] = true
		result.Notes = append(result.Notes, "there are more messages: ask again with received_before set to the received of the last one; messages that share its millisecond can be missed")
	}
	return result, true
}

func countNote(n int, what string) string { return strconv.Itoa(n) + " messages " + what }

// summary is the listed fields of a message; a value of the wrong kind is left
// out, never shown as something else.
func summary(m map[string]any, id string) map[string]any {
	out := map[string]any{"id": id}
	if from, ok := sender(m["from"]); ok {
		out["from"] = from
	}
	if s, ok := m["subject"].(string); ok {
		out["subject"] = s
	}
	if s, ok := m["bodyPreview"].(string); ok {
		out["preview"] = s
	}
	if s, ok := m["receivedDateTime"].(string); ok {
		if at, valid := graph.Moment(s); valid {
			out["received"] = graph.Stamp(at)
		}
	}
	if b, ok := m["hasAttachments"].(bool); ok {
		out["has_attachments"] = b
	}
	return out
}

func sender(v any) (string, bool) { return graph.AddressOf(v) }

// messageAnswer shows a message only if its folder is one that may be read. A
// body that is not text is not shown: the preview, which is text, is.
func messageAnswer(r model.Response, on graph.Settings) (connector.Result, bool) {
	answer, ok := connector.Object(r)
	if !ok {
		return connector.Result{}, false
	}
	id, _ := answer["id"].(string)
	folder, _ := answer["parentFolderId"].(string)
	if folder == "" || !slices.Contains(on.Folders, folder) || !graph.ValidID(id) {
		return connector.Result{}, false
	}
	out := summary(answer, id)
	result := connector.Result{Data: out}
	for _, l := range [][2]string{{"to", "toRecipients"}, {"cc", "ccRecipients"}} {
		addresses, cut := recipients(answer[l[1]])
		if len(addresses) > 0 {
			out[l[0]] = addresses
		}
		if cut {
			result.Notes = append(result.Notes, "the message has more than "+strconv.Itoa(maxShown)+" addresses in "+l[0]+", and only the first are shown")
		}
	}
	b, _ := answer["body"].(map[string]any)
	kind, _ := b["contentType"].(string)
	content, given := b["content"].(string)
	if strings.EqualFold(kind, "text") && given {
		out["text"] = content
		delete(out, "preview")
		return result, true
	}
	result.Notes = append(result.Notes, "the body is not text, so it is not shown; the preview is")
	return result, true
}

func recipients(v any) (out []any, cut bool) {
	items, _ := v.([]any)
	for _, x := range items {
		m, _ := x.(map[string]any)
		a, ok := sender(m)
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

// idAnswer reads the answer to a write that says what it made.
func idAnswer(r model.Response, status int) (connector.Result, bool) {
	if r.Status != status {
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

func draftAnswer(r model.Response, _ graph.Settings) (connector.Result, bool) {
	return idAnswer(r, 201)
}

// sentAnswer: Graph answers 202 with no body. That is acceptance, not delivery.
func sentAnswer(r model.Response, _ graph.Settings) (connector.Result, bool) {
	if r.Status != 202 {
		return connector.Result{}, false
	}
	return connector.Result{Data: map[string]any{"accepted": true},
		Notes: []string{"Graph accepted the message; it is delivered later"}}, true
}
