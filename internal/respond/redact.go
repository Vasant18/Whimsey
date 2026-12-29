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

// joined is the text of a result put together in the ways a secret could have
// been cut up: every value in turn, every name and value, and field by field.
type joined struct {
	values, named strings.Builder
	fields        map[string]*strings.Builder
}

func (j *joined) add(v any, field string) {
	text := ""
	switch t := v.(type) {
	case string:
		text = t
	case int64:
		text = strconv.FormatInt(t, 10)
	case []any:
		for _, x := range t {
			j.add(x, field)
		}
		return
	case map[string]any:
		for _, k := range slices.Sorted(maps.Keys(t)) {
			j.named.WriteString(k)
			j.add(t[k], field+"."+k)
		}
		return
	default:
		return
	}
	j.values.WriteString(text)
	j.named.WriteString(text)
	if j.fields[field] == nil {
		j.fields[field] = &strings.Builder{}
	}
	j.fields[field].WriteString(text)
}

// across refuses a result in which a secret lies over more than one value, where
// no one value can be replaced.
func (r *run) across(data any) error {
	j := &joined{fields: map[string]*strings.Builder{}}
	j.add(data, "")
	all := []string{j.values.String(), j.named.String()}
	for _, field := range slices.Sorted(maps.Keys(j.fields)) {
		all = append(all, j.fields[field].String())
	}
	split := false
	for _, text := range all {
		found, err := r.find(text)
		if err != nil {
			return err
		}
		split = split || found
	}
	if split {
		return refusal(model.CodeUpstreamError, "the answer holds a secret cut into parts, so none of it is shown")
	}
	return nil
}
