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

// value is a string or a number of a result as the provider gave it, the name it
// is listed under, and what of it is replaced.
type value struct {
	field, text string
	covered     [][2]int
}

// redact replaces a whole value that holds a held secret, and the parts of one
// that are shaped like a token. It notes each value in the order of the result.
func (r *run) redact(v any, field string) (any, error) {
	all := func(text string) [][2]int { return [][2]int{{0, len(text)}} }
	note := func(text string, covered [][2]int) { r.values = append(r.values, value{field, text, covered}) }
	whole := func(text string) (any, error) {
		note(text, all(text))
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
			return whole(t)
		}
		out, n := scan.Redact(t)
		hidden, err := scan.Hidden(out)
		if err != nil {
			return nil, err
		}
		if hidden {
			return whole(t)
		}
		note(t, scan.Shapes(t))
		r.redactions += n
		return out, nil
	case int64:
		text := strconv.FormatInt(t, 10)
		found, err := r.find(text)
		if err != nil {
			return nil, err
		}
		if found {
			return whole(text)
		}
		note(text, nil)
	case []any:
		for i, x := range t {
			y, err := r.redact(x, field)
			if err != nil {
				return nil, err
			}
			t[i] = y
		}
	case map[string]any:
		for _, k := range slices.Sorted(maps.Keys(t)) {
			y, err := r.redact(t[k], field+"."+k)
			if err != nil {
				return nil, err
			}
			t[k] = y
		}
	}
	return v, nil
}

// groups puts values together in the ways a secret or a token could have been
// cut up: all of them in turn, and field by field. Names are the tool's own, so
// none of them holds a part.
func groups(values []value) [][]value {
	fields := map[string][]value{}
	for _, v := range values {
		fields[v.field] = append(fields[v.field], v)
	}
	out := [][]value{values}
	for _, name := range slices.Sorted(maps.Keys(fields)) {
		out = append(out, fields[name])
	}
	return out
}

func join(values []value) string {
	var b strings.Builder
	for _, v := range values {
		b.WriteString(v.text)
	}
	return b.String()
}

// spills reports a token shape that lies over values and is not wholly inside
// what was replaced in each of them.
func spills(values []value) bool {
	var covered [][2]int
	at := 0
	for _, v := range values {
		for _, c := range v.covered {
			start, end := at+c[0], at+c[1]
			if last := len(covered) - 1; last >= 0 && start <= covered[last][1] {
				covered[last][1] = end
			} else {
				covered = append(covered, [2]int{start, end})
			}
		}
		at += len(v.text)
	}
	return slices.ContainsFunc(scan.Shapes(join(values)), func(shape [2]int) bool {
		return !slices.ContainsFunc(covered, func(c [2]int) bool { return c[0] <= shape[0] && shape[1] <= c[1] })
	})
}

var errSplit = &model.Error{Code: model.CodeUpstreamError,
	Message: "the answer holds a secret or a token cut into parts, so none of it is shown"}

// across refuses what will be shown if a secret or a token lies over more than
// one value of it, where no one value can be replaced. It sees what the cut
// brought together.
func (r *run) across(data any) error {
	shown := &run{known: r.known}
	shown.gather(data, "")
	split := false
	for _, group := range groups(shown.values) {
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

// gather notes the values of a result without replacing anything.
func (r *run) gather(v any, field string) {
	switch t := v.(type) {
	case string:
		r.values = append(r.values, value{field: field, text: t})
	case int64:
		r.values = append(r.values, value{field: field, text: strconv.FormatInt(t, 10)})
	case []any:
		for _, x := range t {
			r.gather(x, field)
		}
	case map[string]any:
		for _, k := range slices.Sorted(maps.Keys(t)) {
			r.gather(t[k], field+"."+k)
		}
	}
}
