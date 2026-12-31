package awss3

import (
	"errors"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Vasant18/whimsey/internal/awsxml"
	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/strictjson"
)

var errAnswer = errors.New("awss3: the answer is not one of this call")

// listing is list_objects, whose answer is held to the bucket and prefix asked
// for.
type listing struct{ tool }

func (l listing) FilterFor(r model.Response, e model.Effect) (connector.Result, error) {
	bucket, _ := e.Fields["bucket"].(string)
	prefix, ok := e.Fields["prefix"].(string)
	if !ok {
		return connector.Result{}, errAnswer
	}
	return l.list(r, func(b, p string) bool { return b == bucket && p == prefix })
}

// Filter holds the answer to the bounds, where the call is not known.
func (l listing) Filter(r model.Response) (connector.Result, error) {
	return l.list(r, func(string, string) bool { return true })
}

// optional returns the text of a child that may be absent. A child that is
// there twice refuses the answer.
func optional(e *awsxml.Element, name string) (string, bool, error) {
	text, err := e.Text(name)
	if errors.Is(err, awsxml.ErrMissing) {
		return "", false, nil
	}
	return string(text), err == nil, err
}

func (l listing) list(r model.Response, asked func(bucket, prefix string) bool) (connector.Result, error) {
	fail := func() (connector.Result, error) { return connector.Result{}, errAnswer }
	if r.Status != 200 {
		return fail()
	}
	root, err := awsxml.Parse(r.Body)
	if err != nil || root.Name() != "ListBucketResult" || len(root.All("EncodingType")) > 0 {
		return fail()
	}
	bucket, err := root.Text("Name")
	if err != nil {
		return fail()
	}
	prefix, _, err := optional(root, "Prefix")
	if err != nil {
		return fail()
	}
	truncated, err := root.Text("IsTruncated")
	if err != nil || string(truncated) != "true" && string(truncated) != "false" {
		return fail()
	}
	if !asked(string(bucket), prefix) || !under(l.on.read, string(bucket), prefix) {
		return fail()
	}
	contents, commons := root.All("Contents"), root.All("CommonPrefixes")
	if len(contents)+len(commons) > maxListed {
		return fail()
	}
	keys, prefixes := []any{}, []any{}
	skipped, wrong := int64(0), 0
	for _, c := range contents {
		key, there, err := optional(c, "Key")
		if err != nil {
			return fail()
		}
		if !there || !validKey(key) || !strings.HasPrefix(key, prefix) {
			skipped++
			continue
		}
		one := map[string]any{"key": key}
		size, there, err := optional(c, "Size")
		if err != nil {
			return fail()
		}
		if there {
			if n, err := strconv.ParseInt(size, 10, 64); err == nil && n >= 0 {
				one["size"] = n
			} else {
				wrong++
			}
		}
		modified, there, err := optional(c, "LastModified")
		if err != nil {
			return fail()
		}
		if there {
			if at, err := time.Parse(time.RFC3339, modified); err == nil {
				one["modified"] = at.UTC().Format(time.RFC3339)
			} else {
				wrong++
			}
		}
		keys = append(keys, one)
	}
	for _, c := range commons {
		sub, there, err := optional(c, "Prefix")
		if err != nil {
			return fail()
		}
		rest, slash := strings.CutSuffix(sub, "/")
		if !there || !slash || !validKey(rest) || !strings.HasPrefix(sub, prefix) || len(sub) == len(prefix) {
			skipped++
			continue
		}
		prefixes = append(prefixes, sub)
	}
	out := connector.Result{Data: map[string]any{
		"keys": keys, "prefixes": prefixes, "more": string(truncated) == "true", "skipped": skipped,
	}}
	if wrong > 0 {
		out.Notes = []string{strconv.Itoa(wrong) + " sizes or times that could not be read were left out"}
	}
	return out, nil
}

// Filter of get_object shows an object whole, as text, or not at all.
func (t tool) Filter(r model.Response) (connector.Result, error) {
	no := func(code model.Code, message string) (connector.Result, error) {
		return connector.Result{}, &model.Error{Code: code, Message: message}
	}
	const large = "the object is over 256 KiB, so none of it is shown"
	switch {
	case r.Status != 200:
		return connector.Result{}, errAnswer
	case len(r.Body) > connector.DefaultMaxResult:
		return no(model.CodeTooLarge, large)
	case !utf8.Valid(r.Body) || strings.IndexByte(string(r.Body), 0) >= 0:
		return no(model.CodeUpstreamError, "the object is not text, so it is not shown")
	}
	data := map[string]any{"size": int64(len(r.Body)), "text": string(r.Body)}
	// Written down it may be longer, and a result over the limit would be cut.
	written, err := strictjson.CanonicalAnswer(data)
	if err != nil {
		return connector.Result{}, errAnswer
	}
	if len(written) > connector.DefaultMaxResult {
		return no(model.CodeTooLarge, large)
	}
	return connector.Result{Data: data}, nil
}

// putting is put_object, whose result names the key that was asked for.
type putting struct{ tool }

func (p putting) Filter(r model.Response) (connector.Result, error) {
	if r.Status != 200 {
		return connector.Result{}, errAnswer
	}
	data := map[string]any{}
	if tag := strings.Trim(r.ETag, `"`); tag != "" {
		data["etag"] = tag
	}
	return connector.Result{Data: data}, nil
}

func (p putting) FilterFor(r model.Response, e model.Effect) (connector.Result, error) {
	out, err := p.Filter(r)
	if err != nil {
		return out, err
	}
	out.Data.(map[string]any)["key"], _ = e.Fields["key"].(string)
	return out, nil
}
