// Package awss3 is the connector for Amazon S3: list, read and create objects
// under the listed prefixes. Addresses are path-style, nothing is replaced or
// deleted, and no address is ever signed for someone else to use.
package awss3

import (
	"errors"
	"maps"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/schema"
)

const (
	connectorName = "awss3"
	version       = 1

	maxKey      = 1024
	maxSegments = 20
	maxWritten  = 64 << 10
	maxListed   = 100

	textPlain = "text/plain; charset=utf-8"
)

var segment = regexp.MustCompile(`^[A-Za-z0-9._=-]+$`)

// New returns the connector.
func New() connector.Connector { return awss3{} }

type awss3 struct{}

func (awss3) Name() string { return connectorName }
func (awss3) Version() int { return version }

// Tools returns the tools of a connection: with nothing to read there is no
// list_objects or get_object, and with nothing to write no put_object.
func (awss3) Tools(c connector.Connection) ([]connector.Tool, error) {
	s, err := read(c)
	if err != nil {
		return nil, err
	}
	var tools []connector.Tool
	for _, k := range kinds {
		if len(s.listed(k.name)) == 0 {
			continue
		}
		t, err := k.tool(s)
		if err != nil {
			return nil, err
		}
		tools = append(tools, t)
	}
	return tools, nil
}

// entry is one listed bucket and prefix; an empty prefix is the whole bucket.
type entry struct{ bucket, prefix string }

type settings struct{ read, write []entry }

// listed are the entries a tool is held to.
func (s settings) listed(tool string) []entry {
	if tool == "put_object" {
		return s.write
	}
	return s.read
}

func read(c connector.Connection) (settings, error) {
	b := c.Bounds
	fail := func(what string) (settings, error) { return settings{}, errors.New(what) }
	if err := b.Only("s3_read", "s3_write"); err != nil {
		return settings{}, err
	}
	switch {
	case c.Connector != connectorName:
		return fail("the connection is for another connector")
	case c.AppID != 0 || c.InstallationID != 0 || c.Document != "" || c.Operations != nil || c.NamesASite():
		return fail("an awss3 connection takes no app, installation, document, operation, tenant, mailbox or cloud_id")
	case c.Auth != (connector.Auth{}):
		return fail("an awss3 connection takes no auth")
	case len(b.S3Read)+len(b.S3Write) == 0:
		return fail("s3_read or s3_write lists what may be reached, as \"bucket/\" or \"bucket/prefix/\"")
	}
	if err := c.Check(); err != nil {
		return settings{}, err
	}
	entries := func(list []string) (out []entry) {
		for _, e := range list {
			bucket, prefix, _ := strings.Cut(e, "/")
			out = append(out, entry{bucket, prefix})
		}
		return out
	}
	return settings{entries(b.S3Read), entries(b.S3Write)}, nil
}

// bucketListed reports a bucket that a tool may name.
func bucketListed(list []entry, bucket string) bool {
	return slices.ContainsFunc(list, func(e entry) bool { return e.bucket == bucket })
}

// under reports whether a key or prefix begins with a listed prefix of its
// bucket.
func under(list []entry, bucket, s string) bool {
	return slices.ContainsFunc(list, func(e entry) bool { return e.bucket == bucket && strings.HasPrefix(s, e.prefix) })
}

func validSegment(s string) bool { return s != "." && s != ".." && segment.MatchString(s) }

// validKey holds a key to segments that no server can read as another key.
func validKey(key string) bool {
	parts := strings.Split(key, "/")
	return len(key) <= maxKey && len(parts) <= maxSegments &&
		!slices.ContainsFunc(parts, func(p string) bool { return !validSegment(p) })
}

// validPrefix is validKey for the start of a key, which may end in "/" or part
// way through a segment.
func validPrefix(prefix string) bool {
	if prefix == "" {
		return true
	}
	rest := strings.TrimSuffix(prefix, "/")
	return len(prefix) <= maxKey && validKey(rest)
}

type kind struct {
	name, description string
	risk              model.Risk
	rights            []string
	args              map[string]*schema.Schema
	required          []string
	effect, content   []string
	result, types     []string
}

// textTypes are the content types an object is read as. S3 gives an object
// that was stored with none "binary/octet-stream"; what is shown is checked to
// be text whatever it says.
var textTypes = []string{
	"text/plain", "text/csv", "text/markdown", "text/html", "text/xml", "text/css", "text/tab-separated-values",
	"text/yaml", "text/x-yaml", "text/x-log", "text/javascript", "application/json", "application/xml",
	"application/x-ndjson", "application/yaml", "application/x-yaml", "application/csv", "application/toml",
	"application/sql", "application/javascript", "application/octet-stream", "binary/octet-stream",
}

func bucketArg() *schema.Schema {
	return &schema.Schema{Type: schema.String, Description: "a bucket the connection lists", MaxLength: new(63),
		Pattern: `[a-z0-9][a-z0-9-]{1,61}[a-z0-9]`}
}

func keyArg(description string) *schema.Schema {
	return &schema.Schema{Type: schema.String, Description: description, MinLength: new(1), MaxLength: new(maxKey),
		Pattern: `[A-Za-z0-9._=/-]+`}
}

var kinds = []*kind{
	{
		name: "list_objects", risk: model.RiskRead, rights: []string{"s3:ListBucket"},
		description: "List the objects and sub-prefixes directly under a prefix the connection allows, at most 100",
		args: map[string]*schema.Schema{
			"bucket": bucketArg(),
			"prefix": {Type: schema.String, Description: "the start of the keys, beginning with a listed prefix of the bucket; empty only where the whole bucket is listed",
				MaxLength: new(maxKey), Pattern: `[A-Za-z0-9._=/-]*`},
		},
		required: []string{"bucket", "prefix"},
		effect:   []string{"bucket", "prefix"},
		result:   []string{"keys.key", "keys.size", "keys.modified", "prefixes", "more", "skipped"},
		types:    []string{"application/xml", "text/xml"},
	},
	{
		name: "get_object", risk: model.RiskRead, rights: []string{"s3:GetObject"},
		description: "Read one object as text, at most 256 KiB",
		args:        map[string]*schema.Schema{"bucket": bucketArg(), "key": keyArg("a key under a listed prefix of the bucket")},
		required:    []string{"bucket", "key"},
		effect:      []string{"bucket", "key"},
		result:      []string{"size", "text"},
		types:       textTypes,
	},
	{
		name: "put_object", risk: model.RiskWrite, rights: []string{"s3:PutObject"},
		description: "Create a text object. An object that exists is never replaced",
		args: map[string]*schema.Schema{
			"bucket": bucketArg(),
			"key":    keyArg("a new key under a listed prefix of the bucket"),
			"text":   {Type: schema.String, Description: "at most 64 KiB", MaxLength: new(maxWritten)},
		},
		required: []string{"bucket", "key", "text"},
		effect:   []string{"bucket", "key", "text"},
		content:  []string{"text"},
		result:   []string{"key", "etag"},
		types:    []string{"application/xml", "text/xml"},
	},
}

func (k *kind) tool(on settings) (connector.Tool, error) {
	args, err := schema.Compile(schema.Schema{Type: schema.Object, Properties: maps.Clone(k.args), Required: k.required})
	t := tool{k, args, on}
	switch k.name {
	case "list_objects":
		return listing{t}, err
	case "put_object":
		return putting{t}, err
	}
	return t, err
}

type tool struct {
	kind *kind
	args *schema.Compiled
	// The connection the tool was made for, which a request and an answer are
	// held to.
	on settings
}

// Info returns a copy, so no caller can change what the next one is told.
func (t tool) Info() connector.Info {
	k := t.kind
	return connector.Info{
		Name: k.name, Version: version, Risk: k.risk, Description: k.description, Args: t.args,
		Rights: slices.Clone(k.rights), EffectKeys: slices.Clone(k.effect), ContentKeys: slices.Clone(k.content),
		ResultFields: slices.Clone(k.result), ContentTypes: slices.Clone(k.types),
		// A write answers with the key that was asked for and a tag.
		TrustedResult: k.risk != model.RiskRead,
	}
}

// admits says which field of an effect the bounds do not allow, or nothing.
func (s settings) admits(name string, fields map[string]any) (field, why string) {
	list := s.listed(name)
	bucket, ok := fields["bucket"].(string)
	if !ok || !bucketListed(list, bucket) {
		return "bucket", "the bucket is not one this connection lists for this tool"
	}
	at, form, field := "", validKey, "key"
	if name == "list_objects" {
		form, field = validPrefix, "prefix"
	}
	at, ok = fields[field].(string)
	switch {
	case !ok || !form(at):
		return field, "it is at most 1024 bytes and 20 segments of letters, digits, \".\", \"_\", \"=\" and \"-\", none of them \".\" or \"..\""
	case !under(list, bucket, at):
		return field, "it does not begin with a prefix this connection lists for the bucket"
	}
	if name == "put_object" {
		text, ok := fields["text"].(string)
		switch {
		case !ok || len(text) > maxWritten:
			return "text", "the text is over 64 KiB"
		case connector.CheckText(text) != nil:
			return "text", "the text holds a character that cannot be seen"
		}
	}
	return "", ""
}

// Render checks the arguments against the connection's bounds and returns the
// effect.
func (t tool) Render(args schema.Value, c connector.Connection) (model.Effect, error) {
	s, err := read(c)
	if err != nil {
		return model.Effect{}, bound("", "the connection cannot be enforced")
	}
	fields := map[string]any{}
	for _, name := range t.kind.effect {
		fields[name], _ = args.Get(name).Text()
	}
	if field, why := s.admits(t.kind.name, fields); why != "" {
		return model.Effect{}, bound(field, why)
	}
	// A bucket may be public, or read by something that acts on what it finds.
	e := model.Effect{Tool: t.kind.name, ToolVersion: version, Risk: t.kind.risk, External: t.kind.risk != model.RiskRead, Fields: fields}
	if err := connector.CheckEffect(t.Info(), e); err != nil {
		return model.Effect{}, &model.Error{Code: model.CodeInternal, Message: "the effect cannot be shown"}
	}
	return e, nil
}

// Check renders the effect's fields again on the connection as it is now and
// accepts only the same effect.
func (t tool) Check(e model.Effect, c connector.Connection) error {
	stale := bound("", "the effect is not one this connection allows")
	value, err := t.args.Validate(maps.Clone(e.Fields))
	if err != nil {
		return stale
	}
	again, err := t.Render(value, c)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(e, again) {
		return stale
	}
	return nil
}

// fieldsOf holds an effect to the tool and the bounds.
func (t tool) fieldsOf(e model.Effect) (map[string]any, bool) {
	if e.Tool != t.kind.name || e.ToolVersion != version || e.Risk != t.kind.risk || len(e.Fields) != len(t.kind.effect) {
		return nil, false
	}
	_, why := t.on.admits(t.kind.name, e.Fields)
	return e.Fields, why == ""
}

// Build makes the request from the effect alone.
func (t tool) Build(e model.Effect) (model.Request, error) {
	bad := errors.New("awss3: the effect is not one of this tool")
	f, ok := t.fieldsOf(e)
	if !ok {
		return model.Request{}, bad
	}
	bucket, _ := f["bucket"].(string)
	r := model.Request{Method: "GET", ReadOnly: true, Path: []model.Segment{model.Arg(bucket)}}
	if t.kind.name == "list_objects" {
		prefix, _ := f["prefix"].(string)
		r.Query = map[string][]string{"list-type": {"2"}, "prefix": {prefix}, "delimiter": {"/"}, "max-keys": {"100"}}
	} else {
		key, _ := f["key"].(string)
		for _, part := range strings.Split(key, "/") {
			r.Path = append(r.Path, model.Arg(part))
		}
	}
	if t.kind.name == "put_object" {
		text, _ := f["text"].(string)
		r.Method, r.ReadOnly, r.Body = "PUT", false, []byte(text)
		// The object is made only if there is none under the key.
		r.Header = map[string]string{"Content-Type": textPlain, "If-None-Match": "*"}
	}
	if err := r.Check(); err != nil {
		return model.Request{}, bad
	}
	return r, nil
}

// Explain is AWS's word for a failed call.
func (t tool) Explain(r model.Response) (model.Code, string) { return connector.ExplainAWS(r) }

func bound(field, message string) error {
	return &model.Error{Code: model.CodeBoundViolation, Field: field, Message: message}
}
