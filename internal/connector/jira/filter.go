package jira

import (
	"errors"
	"fmt"
	"regexp"
	"slices"

	"github.com/Vasant18/whimsey/internal/adf"
	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/strictjson"
)

const maxAnswer = 8 << 20

var (
	errAnswer = errors.New("jira: the answer is not what this tool reads")
	digits    = regexp.MustCompile(`^[0-9]{1,19}$`)
)

// reading is get_issue, which shows as many comments as the call asked for.
type reading struct{ tool }

// FilterFor reads the answer with the number of comments the effect names.
func (t reading) FilterFor(r model.Response, e model.Effect) (connector.Result, error) {
	shown := int64(defaultShown)
	if n, ok := e.Fields["max_comments"].(int64); ok && n >= 0 && n <= mostShown {
		shown = n
	}
	return t.filterShown(r, int(shown))
}

// Filter reads an answer of any success status. Links in it are never among
// what is kept.
func (t tool) Filter(r model.Response) (connector.Result, error) {
	return t.filterShown(r, defaultShown)
}

// filterShown: where a write's answer does not say what happened, it is not
// called a failure, because the agent would write again.
func (t tool) filterShown(r model.Response, shown int) (connector.Result, error) {
	unsure := func() (connector.Result, error) {
		if t.kind.risk == model.RiskRead {
			return connector.Result{}, errAnswer
		}
		return connector.Result{}, &model.Error{Code: model.CodeOutcomeUnknown,
			Message: "Jira's answer does not say whether it was written: check the project before trying again"}
	}
	if r.Status < 200 || r.Status > 299 {
		return connector.Result{}, errAnswer
	}
	decoded, err := strictjson.DecodeAnswerDeep(r.Body, maxAnswer, adf.AnswerDepth)
	answer, ok := decoded.(map[string]any)
	var bad *strictjson.Error
	if errors.As(err, &bad) && bad.Reason == strictjson.ReasonDepth && t.kind.risk == model.RiskRead {
		return connector.Result{}, &model.Error{Code: model.CodeUpstreamError, Message: fmt.Sprintf("an answer holds a document that is too large to read: nested more than %d levels", bad.Limit)}
	}
	if err != nil || !ok {
		return unsure()
	}
	out, err := t.kind.filter(answer, t.on, shown)
	var mine *model.Error
	switch {
	case errors.As(err, &mine):
		return connector.Result{}, err
	case err != nil:
		return unsure()
	}
	return out, nil
}

func notFound() error {
	return &model.Error{Code: model.CodeUpstreamNotFound, Message: "Jira has no such issue in an allowed project"}
}

func object(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

// listed reports an issue that is in a project of the connection: its key says
// which, and the project the answer names is the same one.
func (s settings) listed(key string, fields map[string]any) (project string, ok bool) {
	pkey, _ := object(fields["project"])["key"].(string)
	k, _ := fieldKey(key)
	return pkey, k != "" && pkey == projectOf(k) && slices.Contains(s.projects, pkey)
}

func fieldKey(v any) (string, bool) {
	k, ok := v.(string)
	return k, ok && issueKey.MatchString(k)
}

func searchAnswer(answer map[string]any, on settings, _ int) (connector.Result, error) {
	list, ok := answer["issues"].([]any)
	if !ok {
		return connector.Result{}, errAnswer
	}
	out, left := []any{}, 0
	for _, x := range list {
		m := object(x)
		key, _ := m["key"].(string)
		fields := object(m["fields"])
		project, ok := on.listed(key, fields)
		if !ok {
			left++
			continue
		}
		item := map[string]any{"key": key, "project": project}
		for as, v := range map[string]any{
			"summary": fields["summary"], "status": object(fields["status"])["name"],
			"issue_type": object(fields["issuetype"])["name"], "updated": fields["updated"],
		} {
			if v != nil {
				item[as] = v
			}
		}
		out = append(out, item)
	}
	data := map[string]any{"issues": out}
	result := connector.Result{Data: data}
	if left > 0 {
		result.Notes = append(result.Notes, fmt.Sprintf("%d %s left out: not in an allowed project, or not under its own key", left, plural(left, "issue was", "issues were")))
	}
	if last, _ := answer["isLast"].(bool); !last {
		if next, present := answer["nextPageToken"]; present && next != nil && next != "" {
			if c, ok := next.(string); ok && cursorOf.MatchString(c) {
				data["next_cursor"] = c
			} else {
				result.Notes = append(result.Notes, "there are more issues, and Jira gave no page cursor that can be used")
			}
		}
	}
	return result, nil
}

// text reads a document of the answer as text, and adds what it did not show
// to the counts.
func text(v any, counts *adf.Reading) (string, error) {
	switch t := v.(type) {
	case nil:
		return "", nil
	case string:
		// A document is a tree: a string is read as text, and said to be one.
		counts.WrongKind++
		return t, nil
	case map[string]any:
		r, err := adf.Read(t)
		if err != nil {
			var limit *adf.LimitError
			if errors.As(err, &limit) {
				return "", &model.Error{Code: model.CodeUpstreamError, Message: "an answer holds a document that is too large to read: " + limit.Error()}
			}
			return "", errAnswer
		}
		counts.Add(r)
		return r.Text, nil
	}
	counts.WrongKind++
	return "", nil
}

func issueAnswer(answer map[string]any, on settings, shown int) (connector.Result, error) {
	key, _ := answer["key"].(string)
	fields := object(answer["fields"])
	project, ok := on.listed(key, fields)
	if !ok {
		return connector.Result{}, notFound()
	}
	var counts adf.Reading
	out := map[string]any{"key": key, "project": project}
	for as, v := range map[string]any{
		"summary": fields["summary"], "status": object(fields["status"])["name"], "issue_type": object(fields["issuetype"])["name"],
		"reporter": object(fields["reporter"])["displayName"], "created": fields["created"], "updated": fields["updated"],
	} {
		if v != nil {
			out[as] = v
		}
	}
	description, err := text(fields["description"], &counts)
	if err != nil {
		return connector.Result{}, err
	}
	out["description"] = description

	var notes []string
	container := object(fields["comment"])
	list, _ := container["comments"].([]any)
	total := int64(len(list))
	if n, ok := container["total"].(int64); ok && n > total {
		total = n
		notes = append(notes, fmt.Sprintf("the answer holds %d of the %d comments, and the latest of those are shown", len(list), n))
	}
	first := max(0, len(list)-shown)
	if first > 0 || shown < len(list) {
		notes = append(notes, fmt.Sprintf("%d of the %d comments are shown, the latest", min(shown, len(list)), total))
	}
	comments := []any{}
	for _, x := range list[first:] {
		c := object(x)
		body, err := text(c["body"], &counts)
		if err != nil {
			return connector.Result{}, err
		}
		item := map[string]any{"body": body}
		if v := object(c["author"])["displayName"]; v != nil {
			item["author"] = v
		}
		if v := c["created"]; v != nil {
			item["created"] = v
		}
		comments = append(comments, item)
	}
	out["comments"], out["comment_count"] = comments, total
	return connector.Result{Data: out, Notes: append(counts.Notes(), notes...)}, nil
}

func createdAnswer(answer map[string]any, on settings, _ int) (connector.Result, error) {
	key, _ := fieldKey(answer["key"])
	if key == "" || !slices.Contains(on.projects, projectOf(key)) {
		return connector.Result{}, errAnswer
	}
	return connector.Result{Data: map[string]any{"key": key}}, nil
}

func commentedAnswer(answer map[string]any, _ settings, _ int) (connector.Result, error) {
	id, _ := answer["id"].(string)
	if !digits.MatchString(id) {
		return connector.Result{}, errAnswer
	}
	return connector.Result{Data: map[string]any{"id": id}}, nil
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
