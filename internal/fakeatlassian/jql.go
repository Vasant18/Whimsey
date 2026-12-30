package fakeatlassian

import (
	"errors"
	"strconv"
	"strings"
)

// query is the part of JQL and CQL the fake understands: a project or space
// list, words that must occur, an issue type and an age. Anything else is an
// error, as a query Atlassian cannot parse is.
type query struct {
	scope    []string
	words    []string
	issueTyp string
	days     int
	sinceSet bool
	pageOnly bool
}

var errQuery = errors.New("the query is not one the fake can read")

type tokens struct {
	list []string
	at   int
}

func (t *tokens) peek() string {
	if t.at >= len(t.list) {
		return ""
	}
	return t.list[t.at]
}

func (t *tokens) take() string {
	v := t.peek()
	t.at++
	return v
}

func (t *tokens) word(w string) bool {
	if strings.EqualFold(t.peek(), w) {
		t.at++
		return true
	}
	return false
}

// tokenize splits a query into words, quoted strings (kept with their quotes)
// and the symbols ( ) , = ~ >=.
func tokenize(q string) ([]string, error) {
	var out []string
	for i := 0; i < len(q); {
		c := q[i]
		switch {
		case c == ' ':
			i++
		case c == '"':
			var b strings.Builder
			i++
			for ; ; i++ {
				if i >= len(q) {
					return nil, errQuery
				}
				if q[i] == '"' {
					break
				}
				if q[i] == '\\' {
					i++
					if i >= len(q) || (q[i] != '"' && q[i] != '\\') {
						return nil, errQuery
					}
				}
				if q[i] < ' ' {
					return nil, errQuery
				}
				b.WriteByte(q[i])
			}
			i++
			out = append(out, "\""+b.String())
		case strings.IndexByte("(),=~", c) >= 0:
			out = append(out, string(c))
			i++
		case c == '>' && i+1 < len(q) && q[i+1] == '=':
			out = append(out, ">=")
			i += 2
		case c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_':
			j := i
			for j < len(q) && (q[j] >= 'a' && q[j] <= 'z' || q[j] >= 'A' && q[j] <= 'Z' || q[j] >= '0' && q[j] <= '9' || q[j] == '-' || q[j] == '_') {
				j++
			}
			out = append(out, q[i:j])
			i = j
		default:
			return nil, errQuery
		}
	}
	return out, nil
}

func (t *tokens) quoted() (string, bool) {
	v := t.take()
	if !strings.HasPrefix(v, "\"") {
		return "", false
	}
	return v[1:], true
}

func (t *tokens) values() ([]string, bool) {
	if t.word("=") {
		v, ok := t.quoted()
		return []string{v}, ok
	}
	if !t.word("in") || !t.word("(") {
		return nil, false
	}
	var out []string
	for {
		v, ok := t.quoted()
		if !ok {
			return nil, false
		}
		out = append(out, v)
		if t.word(")") {
			return out, true
		}
		if !t.word(",") {
			return nil, false
		}
	}
}

// parse reads clauses joined by AND. field names the clause that holds the
// scope: project for Jira, space for Confluence.
func parse(q, field string, jira bool) (query, error) {
	list, err := tokenize(q)
	if err != nil {
		return query{}, err
	}
	t := &tokens{list: list}
	var out query
	for {
		name := strings.ToLower(t.take())
		switch {
		case name == field:
			if out.scope != nil {
				return query{}, errQuery
			}
			vs, ok := t.values()
			if !ok || len(vs) == 0 {
				return query{}, errQuery
			}
			out.scope = vs
		case name == "text":
			if !t.word("~") {
				return query{}, errQuery
			}
			v, ok := t.quoted()
			if !ok || v == "" {
				return query{}, errQuery
			}
			out.words = append(out.words, v)
		case name == "type" && !jira:
			if !t.word("=") || !t.word("page") || out.pageOnly {
				return query{}, errQuery
			}
			out.pageOnly = true
		case name == "issuetype" && jira:
			if !t.word("=") || out.issueTyp != "" {
				return query{}, errQuery
			}
			v, ok := t.quoted()
			if !ok || v == "" {
				return query{}, errQuery
			}
			out.issueTyp = v
		case name == "updated" && jira:
			v := t.take()
			if v != ">=" || out.sinceSet {
				return query{}, errQuery
			}
			age := t.take()
			n, err := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(age, "-"), "d"))
			if !strings.HasPrefix(age, "-") || !strings.HasSuffix(age, "d") || err != nil || n < 0 {
				return query{}, errQuery
			}
			out.days, out.sinceSet = n, true
		default:
			return query{}, errQuery
		}
		switch {
		case t.word("and"):
			continue
		case t.peek() == "":
			return finish(out, jira)
		case jira && t.word("order"):
			if !t.word("by") || !t.word("updated") || !t.word("desc") || t.peek() != "" {
				return query{}, errQuery
			}
			return finish(out, jira)
		}
		return query{}, errQuery
	}
}

func finish(q query, jira bool) (query, error) {
	if q.scope == nil || (!jira && !q.pageOnly) {
		return query{}, errQuery
	}
	return q, nil
}

func (q query) hasWords(text string) bool {
	text = strings.ToLower(text)
	for _, w := range q.words {
		if !strings.Contains(text, strings.ToLower(w)) {
			return false
		}
	}
	return true
}
