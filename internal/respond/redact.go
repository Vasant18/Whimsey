package respond

import (
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/scan"
)

func (r *run) leak(entry, encoding string) {
	if l := (Leak{entry, encoding}); !slices.Contains(r.leaks, l) {
		r.leaks = append(r.leaks, l)
	}
}

// find searches for held secrets and records each one seen.
func (r *run) find(s string) (bool, error) {
	hits, err := r.known.Find(s)
	for _, h := range hits {
		r.leak(h.Label, h.Encoding)
	}
	return len(hits) > 0, err
}

// redact replaces a whole value that holds a held secret, and the parts of one
// that are shaped like a token.
func (r *run) redact(v any) (any, error) {
	whole := func() (any, error) {
		r.redactions++
		return scan.Marker, nil
	}
	switch t := v.(type) {
	case string:
		found, err := r.find(t)
		if err != nil {
			return nil, err
		}
		if found {
			return whole()
		}
		out, n := scan.Redact(t)
		hidden, err := scan.Hidden(out)
		if err != nil {
			return nil, err
		}
		if hidden {
			return whole()
		}
		r.redactions += n
		return out, nil
	case int64:
		found, err := r.find(strconv.FormatInt(t, 10))
		if err != nil {
			return nil, err
		}
		if found {
			return whole()
		}
	case []any:
		for i, x := range t {
			y, err := r.redact(x)
			if err != nil {
				return nil, err
			}
			t[i] = y
		}
	case map[string]any:
		for k, x := range t {
			y, err := r.redact(x)
			if err != nil {
				return nil, err
			}
			t[k] = y
		}
	}
	return v, nil
}

// value is a string or a number of a result and the name it is listed under.
type value struct {
	at          int // its place in the result
	field, text string
}

// values lists a result in order. Names are the tool's own, so none of them
// holds a part of anything.
func values(data any) []value {
	var out []value
	var walk func(v any, field string)
	walk = func(v any, field string) {
		switch t := v.(type) {
		case string:
			out = append(out, value{len(out), field, t})
		case int64:
			out = append(out, value{len(out), field, strconv.FormatInt(t, 10)})
		case []any:
			for _, x := range t {
				walk(x, field)
			}
		case map[string]any:
			for _, k := range slices.Sorted(maps.Keys(t)) {
				walk(t[k], field+"."+k)
			}
		}
	}
	walk(data, "")
	return out
}

// groups puts values together in the ways something could have been cut up: all
// of them in turn, and field by field.
func groups(all []value) [][]value {
	fields := map[string][]value{}
	for _, v := range all {
		fields[v.field] = append(fields[v.field], v)
	}
	out := [][]value{all}
	for _, name := range slices.Sorted(maps.Keys(fields)) {
		out = append(out, fields[name])
	}
	return out
}

func join(group []value) string {
	var b strings.Builder
	for _, v := range group {
		b.WriteString(v.text)
	}
	return b.String()
}

var errSplit = &model.Error{Code: model.CodeUpstreamError,
	Message: "the answer holds a secret or a token cut into parts, so none of it is shown"}

// split is the one rule for what is cut up: the values are searched as the
// provider gave them, alone and put together, and anything found together that
// no one value holds refuses the answer.
func (r *run) split(data any) error {
	all := values(data)
	alone := make([]map[scan.Match]scan.Found, len(all))
	for i, v := range all {
		found, err := r.known.Matches(v.text)
		if err != nil {
			return err
		}
		alone[i] = found
	}
	split := false
	for _, group := range groups(all) {
		if len(group) < 2 {
			continue
		}
		together, err := r.known.Matches(join(group))
		if err != nil {
			return err
		}
		held, plain := map[scan.Match]bool{}, map[scan.Match]int{}
		for _, v := range group {
			for m, f := range alone[v.at] {
				held[m] = true
				plain[m] += f.Plain
			}
		}
		for m, f := range together {
			split = split || !held[m] || f.Plain > plain[m]
			if m.Label != "" {
				r.leak(m.Label, f.Encoding)
			}
		}
	}
	if split {
		return errSplit
	}
	return nil
}

// across is the last check, on what will be shown: leaving something out can
// bring two values together.
func (r *run) across(data any) error {
	split := false
	for _, group := range groups(values(data)) {
		text := join(group)
		found, err := r.find(text)
		if err != nil {
			return err
		}
		hidden, err := scan.Hidden(text)
		if err != nil {
			return err
		}
		split = split || found || hidden
	}
	if split {
		return errSplit
	}
	return nil
}
