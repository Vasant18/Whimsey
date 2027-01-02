// Package cloudflare is the connector for Cloudflare: read the DNS records of
// the listed zones and purge their cache. It changes no record.
package cloudflare

import (
	"encoding/json"
	"errors"
	"maps"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/schema"
)

const (
	connectorName = "cloudflare"
	version       = 1

	listRecords     = "list_records"
	purgeURLs       = "purge_urls"
	purgeEverything = "purge_everything"

	apex       = "@"
	perPage    = "100"
	mostPaths  = 30
	mostPath   = 1024
	mostName   = 253
	jsonType   = "application/json"
	everyLabel = `(\.` + label + `)*`
	label      = `[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?`
	// A record's name may also hold underscores, as in _dmarc.
	recordLabel = `[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?`
)

var (
	zoneName   = regexp.MustCompile(`^` + label + `(\.` + label + `)+$`)
	zoneID     = regexp.MustCompile(`^[0-9a-f]{32}$`)
	hostName   = regexp.MustCompile(`^` + label + everyLabel + `$`)
	recordName = regexp.MustCompile(`^` + recordLabel + `(\.` + recordLabel + `)*$`)
)

var recordTypes = []any{"A", "AAAA", "CAA", "CERT", "CNAME", "DNSKEY", "DS", "HTTPS", "LOC", "MX", "NAPTR", "NS",
	"OPENPGPKEY", "PTR", "SMIMEA", "SRV", "SSHFP", "SVCB", "TLSA", "TXT", "URI"}

// New returns the connector.
func New() connector.Connector { return cloudflare{} }

type cloudflare struct{}

func (cloudflare) Name() string { return connectorName }
func (cloudflare) Version() int { return version }

// zones are the ID of each listed zone, by the zone's name.
type zones map[string]string

func read(c connector.Connection) (zones, error) {
	fail := func(what string) (zones, error) { return nil, errors.New(what) }
	if err := c.Bounds.Only("zones"); err != nil {
		return nil, err
	}
	switch {
	case c.Connector != connectorName:
		return fail("the connection is for another connector")
	case c.AppID != 0 || c.InstallationID != 0 || c.Document != "" || c.Operations != nil || c.NamesASite():
		return fail("a cloudflare connection takes no app, installation, document, operation, tenant, mailbox or cloud_id")
	case c.Auth != (connector.Auth{}):
		return fail("a cloudflare connection takes no auth")
	case len(c.Bounds.Zones) == 0:
		return fail(`zones lists the zones that may be used, each as "name=id"`)
	}
	listed, ids := zones{}, map[string]bool{}
	for _, entry := range c.Bounds.Zones {
		name, id, ok := strings.Cut(entry, "=")
		switch {
		case !ok || len(name) > mostName || !zoneName.MatchString(name) || !zoneID.MatchString(id):
			return fail(`a zone is "name=id": a lower-case DNS name of two labels or more, and 32 hex digits`)
		case listed[name] != "" || ids[id]:
			return fail("zones lists a name or an ID twice")
		}
		listed[name], ids[id] = id, true
	}
	if err := c.Check(); err != nil {
		return nil, err
	}
	return listed, nil
}

// full is the name that the part before a zone's name stands for.
func full(part, zone string) string {
	if part == apex {
		return zone
	}
	return part + "." + zone
}

// validPart is a host or a record's name, written without the zone's name.
func validPart(part, zone string, form *regexp.Regexp) bool {
	return part == apex || form.MatchString(part) && len(full(part, zone)) <= mostName
}

// validPath is the path of an address without its first slash: names joined by
// slashes, as a repository path, which may end in one.
func validPath(path string) bool {
	if path == "" {
		return true
	}
	if len(path) > mostPath || strings.ContainsAny(path, "?#") {
		return false
	}
	for _, segment := range strings.Split(strings.TrimSuffix(path, "/"), "/") {
		if model.Arg(segment).Check() != nil {
			return false
		}
	}
	return true
}

// encodePath percent-encodes what a browser does in a path.
func encodePath(path string) string {
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	for _, c := range []byte(path) {
		if c <= ' ' || c >= 0x7f || strings.IndexByte("\"#%<>?\\^`{}", c) >= 0 {
			b.Write([]byte{'%', hex[c>>4], hex[c&15]})
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

type kind struct {
	name, description, right string
	risk                     model.Risk
	args                     map[string]*schema.Schema
	required, effect, result []string
	longest                  map[string]int
}

func zoneArg() *schema.Schema {
	return &schema.Schema{Type: schema.String, Description: "the name of a zone the connection lists", MaxLength: new(mostName)}
}

var kinds = []*kind{
	{
		name: listRecords, risk: model.RiskRead, right: "DNS Read",
		description: "List the DNS records of one allowed zone, at most 100",
		args: map[string]*schema.Schema{
			"zone": zoneArg(),
			"name": {Type: schema.String, Description: "only this name, written without the zone's name: @ for the zone itself, or labels such as www",
				MinLength: new(1), MaxLength: new(mostName)},
			"type": {Type: schema.String, Description: "only records of this type", Enum: recordTypes},
		},
		required: []string{"zone"},
		effect:   []string{"zone", "name", "type"},
		result:   []string{"records.name", "records.type", "records.content", "records.ttl", "records.proxied", "more", "cut"},
		longest:  map[string]int{"records.content": mostContent},
	},
	{
		name: purgeURLs, risk: model.RiskWrite, right: "Cache Purge",
		description: "Remove the cached copies of up to 30 addresses of one host of an allowed zone",
		args: map[string]*schema.Schema{
			"zone": zoneArg(),
			"host": {Type: schema.String, Description: "written without the zone's name: @ for the zone itself, or labels such as www or api.eu",
				MinLength: new(1), MaxLength: new(mostName)},
			"paths": {Type: schema.Array, Description: `each without the leading slash, such as css/site.css; "" is the front page; no query string`,
				Items: &schema.Schema{Type: schema.String, MaxLength: new(mostPath)}, MinItems: new(1), MaxItems: new(mostPaths)},
		},
		required: []string{"zone", "host", "paths"},
		effect:   []string{"zone", "host", "paths"},
		result:   []string{"id", "count"},
	},
	{
		name: purgeEverything, risk: model.RiskWrite, right: "Cache Purge",
		description: "Remove every cached copy of one allowed zone, which sends all its requests to the origin",
		args:        map[string]*schema.Schema{"zone": zoneArg()},
		required:    []string{"zone"},
		effect:      []string{"zone"},
		result:      []string{"id"},
	},
}

func (cloudflare) Tools(c connector.Connection) ([]connector.Tool, error) {
	listed, err := read(c)
	if err != nil {
		return nil, err
	}
	var tools []connector.Tool
	for _, k := range kinds {
		args, err := schema.Compile(schema.Schema{Type: schema.Object, Required: k.required, Properties: k.args})
		if err != nil {
			return nil, err
		}
		tools = append(tools, tool{k, args, listed})
	}
	return tools, nil
}

type tool struct {
	kind *kind
	args *schema.Compiled
	// The zones of the connection the tool was made for.
	zones zones
}

func (t tool) Info() connector.Info {
	return connector.Info{
		Name: t.kind.name, Version: version, Risk: t.kind.risk, Args: t.args, Description: t.kind.description,
		Rights: []string{t.kind.right}, EffectKeys: slices.Clone(t.kind.effect), ResultFields: slices.Clone(t.kind.result),
		Longest:      maps.Clone(t.kind.longest),
		ContentTypes: []string{jsonType},
	}
}

// admits says which field the bounds and the rules do not allow, or nothing.
func (t tool) admits(listed zones, f map[string]any) (field, why string) {
	zone, ok := f["zone"].(string)
	if !ok || listed[zone] == "" {
		return "zone", "the zone is not one this connection lists"
	}
	switch t.kind.name {
	case listRecords:
		name, ok := f["name"].(string)
		if !ok || name != "" && !validPart(name, zone, recordName) {
			return "name", "name is @ or DNS labels in lower case, without the zone's name"
		}
		if kind, ok := f["type"].(string); !ok || kind != "" && !slices.Contains(recordTypes, any(kind)) {
			return "type", "type is a type of DNS record"
		}
	case purgeURLs:
		host, ok := f["host"].(string)
		if !ok || !validPart(host, zone, hostName) {
			return "host", "host is @ or DNS labels in lower case, without the zone's name"
		}
		paths, ok := f["paths"].([]any)
		if !ok || len(paths) < 1 || len(paths) > mostPaths {
			return "paths", "paths is from 1 to 30 paths"
		}
		for _, x := range paths {
			if path, ok := x.(string); !ok || !validPath(path) {
				return "paths", `a path is names joined by /, without the leading /; none is empty, . or .., and none holds \, %, ?, # or unseen characters`
			}
		}
	}
	return "", ""
}

func (t tool) effect(fields map[string]any) model.Effect {
	return model.Effect{Tool: t.kind.name, ToolVersion: version, Risk: t.kind.risk,
		External: t.kind.risk != model.RiskRead, Fields: fields}
}

func (t tool) Render(args schema.Value, c connector.Connection) (model.Effect, error) {
	listed, err := read(c)
	if err != nil {
		return model.Effect{}, bound("", "the connection cannot be enforced")
	}
	fields := map[string]any{}
	for _, key := range t.kind.effect {
		if key == "paths" {
			paths := []any{}
			for _, x := range args.Get(key).Items() {
				path, _ := x.Text()
				paths = append(paths, path)
			}
			fields[key] = paths
			continue
		}
		fields[key], _ = args.Get(key).Text()
	}
	if field, why := t.admits(listed, fields); why != "" {
		return model.Effect{}, bound(field, why)
	}
	e := t.effect(fields)
	if err := connector.CheckEffect(t.Info(), e); err != nil {
		return model.Effect{}, &model.Error{Code: model.CodeInternal, Message: "the effect cannot be shown"}
	}
	return e, nil
}

func (t tool) Check(e model.Effect, c connector.Connection) error {
	stale := bound("", "the effect is not one this connection allows")
	args := maps.Clone(e.Fields)
	for _, optional := range []string{"name", "type"} {
		if t.kind.name == listRecords && args[optional] == "" {
			delete(args, optional)
		}
	}
	value, err := t.args.Validate(args)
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

func (t tool) Build(e model.Effect) (model.Request, error) {
	bad := errors.New("cloudflare: the effect is not one of this tool")
	if e.Tool != t.kind.name || e.ToolVersion != version || e.Risk != t.kind.risk || len(e.Fields) != len(t.kind.effect) {
		return model.Request{}, bad
	}
	if _, why := t.admits(t.zones, e.Fields); why != "" {
		return model.Request{}, bad
	}
	zone, _ := e.Fields["zone"].(string)
	last := "purge_cache"
	if t.kind.name == listRecords {
		last = "dns_records"
	}
	r := model.Request{Method: "POST", Path: []model.Segment{
		model.Lit("client"), model.Lit("v4"), model.Lit("zones"), model.Arg(t.zones[zone]), model.Lit(last),
	}}
	var body any
	switch t.kind.name {
	case listRecords:
		r.Method, r.ReadOnly = "GET", true
		r.Query = url.Values{"per_page": {perPage}}
		if name, _ := e.Fields["name"].(string); name != "" {
			r.Query.Set("name.exact", full(name, zone))
		}
		if kind, _ := e.Fields["type"].(string); kind != "" {
			r.Query.Set("type", kind)
		}
	case purgeURLs:
		host, _ := e.Fields["host"].(string)
		paths, _ := e.Fields["paths"].([]any)
		files := []string{}
		for _, x := range paths {
			path, _ := x.(string)
			files = append(files, "https://"+full(host, zone)+"/"+encodePath(path))
		}
		body = struct {
			Files []string `json:"files"`
		}{files}
	default:
		body = struct {
			PurgeEverything bool `json:"purge_everything"`
		}{true}
	}
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return model.Request{}, bad
		}
		r.Body, r.Header = encoded, map[string]string{"Content-Type": jsonType}
	}
	if err := r.Check(); err != nil {
		return model.Request{}, bad
	}
	return r, nil
}

func bound(field, message string) error {
	return &model.Error{Code: model.CodeBoundViolation, Field: field, Message: message}
}
