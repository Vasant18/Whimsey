//go:build unix

package broker

import (
	"errors"
	"maps"
	"slices"

	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/scan"
)

// texts are all the strings of a tree, keys too, in one order.
func texts(v any, out []string) []string {
	switch t := v.(type) {
	case string:
		return append(out, t)
	case []any:
		for _, x := range t {
			out = texts(x, out)
		}
	case map[string]any:
		for _, k := range slices.Sorted(maps.Keys(t)) {
			out = texts(t[k], append(out, k))
		}
	}
	return out
}

// values are the strings of a tree without the keys, which would stand between
// two halves of a secret.
func values(v any, out []string) []string {
	switch t := v.(type) {
	case string:
		return append(out, t)
	case []any:
		for _, x := range t {
			out = values(x, out)
		}
	case map[string]any:
		for _, k := range slices.Sorted(maps.Keys(t)) {
			out = values(t[k], out)
		}
	}
	return out
}

// holdsSecret searches what would leave for a stored or minted secret: the
// effect, one value at a time and end to end, and the request built from it.
func (b *Broker) holdsSecret(e model.Effect, content []string, r model.Request) ([]scan.Hit, error) {
	known := b.vault.Known()
	var hits []scan.Hit
	add := func(found []scan.Hit) {
		for _, h := range found {
			if !slices.Contains(hits, h) {
				hits = append(hits, h)
			}
		}
	}
	all := texts(e.Fields, nil)
	all = append(all, string(r.Body))
	var path []string
	for _, s := range r.Path {
		path = append(path, s.Text())
	}
	all = append(all, path...)
	for _, k := range slices.Sorted(maps.Keys(r.Query)) {
		all = append(append(all, k), r.Query[k]...)
	}
	for _, k := range slices.Sorted(maps.Keys(r.Header)) {
		all = append(all, r.Header[k])
	}
	for _, text := range all {
		found, err := known.Find(text)
		if err != nil {
			return nil, unsearchable(err)
		}
		add(found)
	}
	// A title and a body are read one after the other, wherever their keys sort.
	var written []string
	for _, key := range content {
		written = values(e.Fields[key], written)
	}
	backwards := slices.Clone(written)
	slices.Reverse(backwards)
	for _, parts := range [][]string{values(e.Fields, nil), written, backwards, path} {
		found, _, err := known.Crossing(parts)
		if err != nil {
			return nil, unsearchable(err)
		}
		add(found)
	}
	return hits, nil
}

func unsearchable(err error) error {
	switch {
	case errors.Is(err, scan.ErrClosed):
		return refuse(model.CodeSealed, "the vault is sealed")
	case errors.Is(err, scan.ErrTooMuch):
		return refuse(model.CodeBadRequest, "the content takes too much decoding to be searched for secrets")
	}
	return err
}
