package github

import (
	"encoding/base64"
	"errors"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/strictjson"
)

const maxAnswer = 8 << 20

var errAnswer = errors.New("github: the answer is not what this tool reads")

// Filter reads an answer of the expected status. Links in it, to a next page or
// anywhere else, are never among what is kept.
func (t tool) Filter(r model.Response) (connector.Result, error) {
	want := 200
	if t.kind.risk != model.RiskRead {
		want = 201
	}
	if r.Status != want {
		return connector.Result{}, errAnswer
	}
	answer, err := strictjson.DecodeAnswer(r.Body, maxAnswer)
	if err != nil {
		return connector.Result{}, errAnswer
	}
	return t.kind.filter(answer)
}

func refusal(code model.Code, message string) error {
	return &model.Error{Code: code, Message: message}
}

// pick copies values under the names a result uses. A kind that does not belong
// is left for the projection to count.
func pick(from map[string]any, names ...string) map[string]any {
	out := map[string]any{}
	for _, name := range names {
		if v, ok := from[name]; ok {
			out[name] = v
		}
	}
	return out
}

// inside copies from[outer][inner] to out[as]. An outer value that is neither
// an object nor null becomes an empty object, which a plain field does not take.
func inside(out map[string]any, as string, from map[string]any, outer, inner string) {
	switch t := from[outer].(type) {
	case map[string]any:
		if v, ok := t[inner]; ok {
			out[as] = v
		}
	case nil:
	default:
		out[as] = map[string]any{}
	}
}

func fileAnswer(answer any) (connector.Result, error) {
	none := func(err error) (connector.Result, error) { return connector.Result{}, err }
	m, ok := answer.(map[string]any)
	if _, list := answer.([]any); list {
		return none(refusal(model.CodeUpstreamNotFound, "the path is a directory, not a file"))
	}
	if !ok {
		return none(errAnswer)
	}
	// A symlink to somewhere else and a submodule are not files.
	if m["type"] != "file" {
		return none(refusal(model.CodeUpstreamNotFound, "there is no file at this path"))
	}
	if m["encoding"] == "none" {
		return none(refusal(model.CodeTooLarge, "the file is too large for GitHub to give"))
	}
	content, ok := m["content"].(string)
	size, sized := m["size"].(int64)
	if m["encoding"] != "base64" || !ok || !sized {
		return none(errAnswer)
	}
	data, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(content, "\n", ""))
	// A part of a file must not pass for all of it.
	if err != nil || int64(len(data)) != size {
		return none(errAnswer)
	}
	if !utf8.Valid(data) || strings.IndexByte(string(data), 0) >= 0 {
		return none(refusal(model.CodeUpstreamError, "the file is not UTF-8 text"))
	}
	out := pick(m, "path", "size")
	out["text"] = string(data)
	return connector.Result{Data: out}, nil
}

func listAnswer(answer any) (connector.Result, error) {
	list, ok := answer.([]any)
	if !ok {
		return connector.Result{}, errAnswer
	}
	out, pulls := []any{}, 0
	for _, x := range list {
		m, ok := x.(map[string]any)
		if !ok {
			// Counted and left out by the projection, with nothing inside it
			// read.
			out = append(out, false)
			continue
		}
		// GitHub lists pull requests among issues, and this tool has no right
		// to show them.
		if _, pull := m["pull_request"]; pull {
			pulls++
			continue
		}
		item := pick(m, "number", "title", "state")
		inside(item, "author", m, "user", "login")
		if v, ok := m["updated_at"]; ok {
			item["updated"] = v
		}
		out = append(out, item)
	}
	result := connector.Result{Data: out}
	if pulls > 0 {
		result.Notes = append(result.Notes, strconv.Itoa(pulls)+" pull requests in this page were left out")
	}
	if len(list) >= perPage {
		result.Notes = append(result.Notes, "the page is full, so there may be another one")
	}
	return result, nil
}

func issueAnswer(answer any) (connector.Result, error) {
	m, ok := answer.(map[string]any)
	if !ok {
		return connector.Result{}, errAnswer
	}
	if _, pull := m["pull_request"]; pull {
		return connector.Result{}, refusal(model.CodeUpstreamNotFound, "that number is a pull request, not an issue")
	}
	out := pick(m, "number", "title", "body", "state", "comments")
	inside(out, "author", m, "user", "login")
	return connector.Result{Data: out}, nil
}

func pullAnswer(answer any) (connector.Result, error) {
	m, ok := answer.(map[string]any)
	if !ok {
		return connector.Result{}, errAnswer
	}
	out := pick(m, "title", "body", "state")
	// The label of the head names the owner too, so a fork is seen as one.
	inside(out, "head", m, "head", "label")
	inside(out, "base", m, "base", "ref")
	inside(out, "author", m, "user", "login")
	return connector.Result{Data: out}, nil
}

// madeAnswer keeps the number of what a write made. Nothing but a number is let
// through, because the result of a write is not marked as someone else's text.
func madeAnswer(name string) func(any) (connector.Result, error) {
	return func(answer any) (connector.Result, error) {
		m, _ := answer.(map[string]any)
		n, ok := m[name].(int64)
		if !ok || n < 1 {
			return connector.Result{}, errAnswer
		}
		return connector.Result{Data: map[string]any{name: n}}, nil
	}
}
