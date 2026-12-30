package confluence

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/Vasant18/whimsey/internal/adf"
	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/strictjson"
)

const maxAnswer = 8 << 20

var (
	errAnswer = errors.New("confluence: the answer is not what this tool reads")
	digits    = regexp.MustCompile(`^[0-9]{1,19}$`)
)

// Filter reads an answer of any success status. Links in it, to a next page or
// anywhere else, are never followed, and only the cursor of a next link is kept.
func (t tool) Filter(r model.Response) (connector.Result, error) {
	unsure := func() (connector.Result, error) {
		if t.kind.risk == model.RiskRead {
			return connector.Result{}, errAnswer
		}
		return connector.Result{}, &model.Error{Code: model.CodeOutcomeUnknown,
			Message: "Confluence's answer does not say whether it was written: check the space before trying again"}
	}
	if r.Status < 200 || r.Status > 299 {
		return connector.Result{}, errAnswer
	}
	decoded, err := strictjson.DecodeAnswer(r.Body, maxAnswer)
	answer, ok := decoded.(map[string]any)
	if err != nil || !ok {
		return unsure()
	}
	out, err := t.kind.filter(answer, t.on)
	var mine *model.Error
	switch {
	case errors.As(err, &mine):
		return connector.Result{}, err
	case err != nil:
		return unsure()
	}
	return out, nil
}

func object(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func notFound() error {
	return &model.Error{Code: model.CodeUpstreamNotFound, Message: "Confluence has no such current page in an allowed space"}
}

// cursorOfLink is the cursor of a next link and nothing else of it.
func cursorOfLink(link string) (string, bool) {
	_, query, found := strings.Cut(link, "?")
	if !found {
		return "", false
	}
	q, err := url.ParseQuery(query)
	c := q["cursor"]
	if err != nil || len(c) != 1 || !cursorOf.MatchString(c[0]) {
		return "", false
	}
	return c[0], true
}

func listAnswer(answer map[string]any, on settings) (connector.Result, error) {
	list, ok := answer["results"].([]any)
	if !ok {
		return connector.Result{}, errAnswer
	}
	out, left := []any{}, 0
	for _, x := range list {
		m := object(x)
		id, _ := m["id"].(string)
		space, _ := m["spaceId"].(string)
		_, listed := on.keyOf(space)
		if !digitsOnly(id) || !listed || m["status"] != "current" {
			left++
			continue
		}
		item := map[string]any{"id": id}
		for as, v := range map[string]any{"title": m["title"], "status": m["status"], "parent_id": m["parentId"], "version": object(m["version"])["number"]} {
			if v != nil {
				item[as] = v
			}
		}
		out = append(out, item)
	}
	data := map[string]any{"pages": out}
	result := connector.Result{Data: data}
	if left > 0 {
		result.Notes = append(result.Notes, fmt.Sprintf("%d %s left out: not current, or not in an allowed space", left, plural(left, "page was", "pages were")))
	}
	if next, present := object(answer["_links"])["next"]; present && next != nil && next != "" {
		link, _ := next.(string)
		if c, ok := cursorOfLink(link); ok {
			data["next_cursor"] = c
		} else {
			result.Notes = append(result.Notes, "there are more pages, and Confluence gave no page cursor that can be used")
		}
	}
	return result, nil
}

func searchAnswer(answer map[string]any, on settings) (connector.Result, error) {
	list, ok := answer["results"].([]any)
	if !ok {
		return connector.Result{}, errAnswer
	}
	out, left := []any{}, 0
	for _, x := range list {
		m := object(x)
		content := object(m["content"])
		id, _ := content["id"].(string)
		key, _ := object(content["space"])["key"].(string)
		if _, listed := on.spaces[key]; !listed || !digitsOnly(id) || content["type"] != "page" {
			left++
			continue
		}
		item := map[string]any{"id": id, "space": key}
		title := m["title"]
		if title == nil {
			title = content["title"]
		}
		for as, v := range map[string]any{"title": title, "excerpt": m["excerpt"]} {
			if v != nil {
				item[as] = v
			}
		}
		out = append(out, item)
	}
	result := connector.Result{Data: map[string]any{"pages": out}}
	if left > 0 {
		result.Notes = append(result.Notes, fmt.Sprintf("%d %s left out: not a page, or not in an allowed space", left, plural(left, "result was", "results were")))
	}
	return result, nil
}

func pageAnswer(answer map[string]any, on settings) (connector.Result, error) {
	id, _ := answer["id"].(string)
	space, _ := answer["spaceId"].(string)
	key, listed := on.keyOf(space)
	if !digitsOnly(id) || !listed || answer["status"] != "current" {
		return connector.Result{}, notFound()
	}
	out := map[string]any{"id": id, "space": key}
	for as, v := range map[string]any{
		"title": answer["title"], "version": object(answer["version"])["number"], "created": answer["createdAt"],
		"updated": object(answer["version"])["createdAt"],
	} {
		if v != nil {
			out[as] = v
		}
	}
	var notes []string
	text := ""
	switch value := object(object(answer["body"])["atlas_doc_format"])["value"].(type) {
	case string:
		r, err := adf.ReadJSON([]byte(value))
		if err != nil {
			var limit *adf.LimitError
			if errors.As(err, &limit) {
				return connector.Result{}, &model.Error{Code: model.CodeUpstreamError, Message: "the page holds a document that is too large to read: " + limit.Error()}
			}
			return connector.Result{}, errAnswer
		}
		text, notes = r.Text, r.Notes()
	case nil:
		notes = []string{"the answer holds no body"}
	default:
		notes = []string{"the body of the answer is not a document in text form, and is not shown"}
	}
	out["text"] = text
	return connector.Result{Data: out, Notes: notes}, nil
}

func createdAnswer(answer map[string]any, _ settings) (connector.Result, error) {
	return identifier(answer)
}

func commentedAnswer(answer map[string]any, _ settings) (connector.Result, error) {
	return identifier(answer)
}

func identifier(answer map[string]any) (connector.Result, error) {
	id, _ := answer["id"].(string)
	if !digitsOnly(id) {
		return connector.Result{}, errAnswer
	}
	return connector.Result{Data: map[string]any{"id": id}}, nil
}

func digitsOnly(s string) bool { return digits.MatchString(s) }

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
