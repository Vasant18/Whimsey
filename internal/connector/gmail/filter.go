package gmail

import (
	"encoding/base64"
	"errors"
	"mime"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/model"
)

const (
	maxParts = 100
	maxDepth = 10
)

var errAnswer = errors.New("gmail: the answer is not what this tool reads")

// Filter reads an answer. Where a write's answer does not say what happened, it
// is not called a failure: the agent would send again.
func (t tool) Filter(r model.Response) (connector.Result, error) {
	answer, ok := connector.Object(r)
	if ok {
		var result connector.Result
		if result, ok = t.kind.filter(answer, t.on); ok {
			return result, nil
		}
		// The same words as for a message that is not there, so that neither
		// tells the other apart.
		if t.kind.name == "get_message" {
			return connector.Result{}, &model.Error{Code: model.CodeUpstreamNotFound, Message: "the provider has no such thing"}
		}
	}
	if t.kind.risk == model.RiskRead {
		return connector.Result{}, errAnswer
	}
	return connector.Result{}, &model.Error{Code: model.CodeOutcomeUnknown,
		Message: "Gmail's answer does not say whether it was done: check the mailbox before trying again"}
}

func searchAnswer(answer map[string]any, _ settings) (connector.Result, bool) {
	var list []any
	switch v := answer["messages"].(type) {
	case []any:
		list = v
	case nil:
	default:
		return connector.Result{}, false
	}
	out, skipped := []any{}, false
	for _, x := range list {
		m, _ := x.(map[string]any)
		if id, _ := m["id"].(string); messageID.MatchString(id) {
			out = append(out, map[string]any{"id": id})
		} else {
			skipped = true
		}
	}
	data := map[string]any{"messages": out}
	result := connector.Result{Data: data}
	if skipped {
		result.Notes = []string{"some entries have no message ID that can be used and are left out"}
	}
	switch next := answer["nextPageToken"].(type) {
	case nil:
	case string:
		if cursorOf.MatchString(next) && next != "" {
			data["next_cursor"] = next
			break
		}
		if next != "" {
			result.Notes = append(result.Notes, "there are more messages, and Gmail gave no page cursor that can be used")
		}
	default:
		result.Notes = append(result.Notes, "there are more messages, and Gmail gave no page cursor that can be used")
	}
	return result, true
}

// messageAnswer shows a message only if it carries a label that may be read.
func messageAnswer(answer map[string]any, on settings) (connector.Result, bool) {
	labels, _ := answer["labelIds"].([]any)
	allowed := slices.ContainsFunc(labels, func(x any) bool {
		id, ok := x.(string)
		return ok && slices.Contains(on.readable, id)
	})
	id, _ := answer["id"].(string)
	payload, _ := answer["payload"].(map[string]any)
	if !allowed || !messageID.MatchString(id) || payload == nil {
		return connector.Result{}, false
	}
	out := map[string]any{"id": id}
	headers(payload, out)
	w := &walk{attachments: []any{}}
	w.part(payload, 0)
	if len(w.texts) > 0 {
		out["body"] = strings.Join(w.texts, "\n")
	}
	if len(w.attachments) > 0 {
		out["attachments"] = w.attachments
	}
	result := connector.Result{Data: out}
	note := func(set bool, text string) {
		if set {
			result.Notes = append(result.Notes, text)
		}
	}
	note(w.html && len(w.texts) == 0, "the message has only an HTML body, which is not read")
	note(w.unread, "part of the text could not be read")
	note(w.cut, "the message has too many parts, and only the first are read")
	note(len(w.texts) == 0 && !w.html && !w.unread && !w.cut, "the message has no plain text")
	return result, true
}

var shownHeaders = []string{"from", "to", "cc", "bcc", "date", "subject"}

// headers copies the headers a reader sees first, decoded so that the secret
// search sees their characters. A header given twice is shown twice.
func headers(payload, out map[string]any) {
	list, _ := payload["headers"].([]any)
	found := map[string][]string{}
	decoder := new(mime.WordDecoder)
	for _, x := range list {
		h, _ := x.(map[string]any)
		name, _ := h["name"].(string)
		value, ok := h["value"].(string)
		name = strings.ToLower(name)
		if !ok || !slices.Contains(shownHeaders, name) {
			continue
		}
		if decoded, err := decoder.DecodeHeader(value); err == nil && utf8.ValidString(decoded) {
			value = decoded
		}
		found[name] = append(found[name], value)
	}
	for name, values := range found {
		out[name] = strings.Join(values, ", ")
	}
}

// walk gathers the plain text and the attachment names of a message.
type walk struct {
	parts             int
	texts             []string
	attachments       []any
	html, unread, cut bool
}

func (w *walk) part(v any, depth int) {
	if depth > maxDepth || w.parts >= maxParts {
		w.cut = true
		return
	}
	w.parts++
	p, _ := v.(map[string]any)
	body, _ := p["body"].(map[string]any)
	// An attachment is named and measured, and never opened.
	if name, _ := p["filename"].(string); name != "" {
		size, _ := body["size"].(int64)
		w.attachments = append(w.attachments, map[string]any{"name": name, "size": size})
		return
	}
	media, _ := p["mimeType"].(string)
	switch strings.ToLower(media) {
	case "text/html":
		w.html = true
	case "text/plain":
		data, given := body["data"].(string)
		apart, _ := body["attachmentId"].(string)
		if !given {
			w.unread = w.unread || apart != ""
			break
		}
		decoded, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(data, "="))
		if err != nil || !utf8.Valid(decoded) {
			w.unread = true
			break
		}
		if len(decoded) > 0 {
			w.texts = append(w.texts, string(decoded))
		}
	}
	children, _ := p["parts"].([]any)
	for _, child := range children {
		if w.cut {
			return
		}
		w.part(child, depth+1)
	}
}

func idAnswer(answer map[string]any, form func(string) bool) (connector.Result, bool) {
	id, _ := answer["id"].(string)
	if !form(id) {
		return connector.Result{}, false
	}
	return connector.Result{Data: map[string]any{"id": id}}, true
}

func sentAnswer(answer map[string]any, _ settings) (connector.Result, bool) {
	return idAnswer(answer, messageID.MatchString)
}

func draftAnswer(answer map[string]any, _ settings) (connector.Result, bool) {
	return idAnswer(answer, draftID.MatchString)
}

// modifiedAnswer keeps the labels of the message that the connection names.
func modifiedAnswer(answer map[string]any, on settings) (connector.Result, bool) {
	if id, _ := answer["id"].(string); !messageID.MatchString(id) {
		return connector.Result{}, false
	}
	list, _ := answer["labelIds"].([]any)
	out := []any{}
	for _, x := range list {
		if id, ok := x.(string); ok && (slices.Contains(on.changeable, id) || slices.Contains(on.readable, id)) {
			out = append(out, id)
		}
	}
	return connector.Result{Data: map[string]any{"labels": out}}, true
}
