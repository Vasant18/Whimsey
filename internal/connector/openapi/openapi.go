// Package openapi is the generic connector: the operations of an OpenAPI
// document that a connection lists, each as a tool. The document and the
// arguments are hostile. Nothing in the document chooses a host or a header,
// and what cannot be held to a closed shape is refused.
package openapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"reflect"
	"slices"
	"strings"

	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/schema"
	"github.com/Vasant18/whimsey/internal/strictjson"
)

const (
	connectorName = "openapi"
	version       = 1

	maxOperations = 128
	maxNamed      = 20 // refusals named in one error
	maxAnswer     = 8 << 20
)

// New returns the connector.
func New() connector.Connector { return openapi{} }

type openapi struct{}

func (openapi) Name() string { return connectorName }
func (openapi) Version() int { return version }

// Tools makes a tool of each listed operation. One that cannot be enforced
// stops the connection, and the error names every such operation.
func (openapi) Tools(c connector.Connection) ([]connector.Tool, error) {
	if err := check(c); err != nil {
		return nil, err
	}
	root, err := parse(c.DocumentData)
	if err != nil {
		return nil, err
	}
	paths, _ := root["paths"].(map[string]any)
	found := index(paths)
	said, err := mark(c)
	if err != nil {
		return nil, errors.New("the operations cannot be written in one form")
	}
	var tools []connector.Tool
	var refused []string
	patterns := 0
	seen := map[string]bool{}
	for _, o := range c.Operations {
		im := &importer{reader: reader{root: root}, patterns: &patterns}
		t, err := im.tool(o, paths, found[o.ID])
		if err == nil && seen[o.Tool] {
			err = errors.New("the tool name is listed twice")
		}
		seen[o.Tool] = true
		if err != nil {
			refused = append(refused, fmt.Sprintf("operation %s (tool %s): %v", quote(o.ID), quote(o.Tool), err))
			continue
		}
		t.mark, t.document = said, c.DocumentData
		tools = append(tools, t)
	}
	if len(refused) > 0 {
		if more := len(refused) - maxNamed; more > 0 {
			refused = append(refused[:maxNamed], fmt.Sprintf("and %d more", more))
		}
		return nil, errors.New(strings.Join(refused, "; "))
	}
	return tools, nil
}

// check holds a connection to what this connector can enforce.
func check(c connector.Connection) error {
	if err := c.Bounds.Only(); err != nil {
		return err
	}
	switch {
	case c.Connector != connectorName:
		return errors.New("the connection is for another connector")
	case c.AppID != 0 || c.InstallationID != 0 || c.NamesASite():
		return errors.New("an openapi connection takes no app, installation, tenant, mailbox or cloud_id")
	case c.Document == "" || len(c.DocumentData) == 0:
		return errors.New("the connection names no document, or it was not read")
	case len(c.Operations) == 0:
		return errors.New("the connection lists no operation")
	case len(c.Operations) > maxOperations:
		return fmt.Errorf("the connection lists %d operations, over the limit of %d", len(c.Operations), maxOperations)
	}
	u, err := url.Parse(c.BaseURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || strings.ContainsAny(c.BaseURL, "?#") {
		return errors.New("base_url is needed: an https URL with no user, query or fragment")
	}
	a := c.Auth
	ok := false
	switch a.Kind {
	case "header":
		ok = a.Username == "" && model.ValidAuthHeader(a.Name)
	case "bearer", "client-credentials":
		ok = a.Name == "" && a.Username == ""
	case "basic":
		ok = a.Name == "" && a.Username != "" && model.ValidBasicUser(a.Username)
	}
	if !ok {
		return errors.New("auth is bearer, header with a name, basic with a username, or client-credentials")
	}
	return nil
}

// mark is what a connection says, beside its document, that shapes its tools.
func mark(c connector.Connection) (string, error) {
	said, err := json.Marshal([]any{c.Connector, c.BaseURL, c.Auth, c.Operations})
	return string(said), err
}

// same reports whether a connection still says what the tool was made from.
func (t tool) same(c connector.Connection) bool {
	said, err := mark(c)
	return err == nil && said == t.mark && bytes.Equal(c.DocumentData, t.document)
}

var rank = map[model.Risk]int{model.RiskRead: 1, model.RiskWrite: 2, model.RiskIrreversible: 3}

var natural = map[string]model.Risk{
	"get": model.RiskRead, "head": model.RiskRead, "post": model.RiskWrite, "put": model.RiskWrite,
	"patch": model.RiskWrite, "delete": model.RiskIrreversible,
}

type tool struct {
	*imported
	id, name    string
	risk        model.Risk
	external    bool
	args        *schema.Compiled
	description string
	effect      []string
	result      []string
	// What the connection said when the tool was made.
	mark     string
	document []byte
}

func (im *importer) tool(o connector.Operation, paths map[string]any, at []place) (tool, error) {
	none := tool{}
	switch {
	case !model.ValidToolName(o.Tool):
		return none, errors.New("it is not a tool name")
	case o.Fields == nil:
		return none, errors.New("fields is not set: list the result fields the agent may see")
	case len(at) == 0 || connector.CheckLine(o.ID) != nil:
		return none, errors.New("no operation in the document has this ID; a path given by $ref is not read")
	case len(at) > 1:
		return none, errors.New("two operations in the document have this ID")
	}
	got, err := im.operation(paths, at[0])
	if err != nil {
		return none, err
	}
	t := tool{imported: got, id: o.ID, name: o.Tool, risk: natural[at[0].method], result: slices.Clone(o.Fields)}
	if o.Risk == "" && t.risk == model.RiskRead && readsAsChange(o.ID, t.segments) {
		return none, fmt.Errorf("this %s reads as a change: set risk = \"read\" if it only reads, or raise the risk", t.method)
	}
	if o.Risk != "" {
		if !o.Risk.Valid() {
			return none, errors.New("the risk is read, write or irreversible")
		}
		if rank[o.Risk] < rank[t.risk] {
			return none, fmt.Errorf("the risk of a %s is %s and may only be raised", t.method, t.risk)
		}
		t.risk = o.Risk
	}
	if t.risk == model.RiskRead && o.External != nil {
		return none, errors.New("external says nothing about a read")
	}
	// A write is external unless the connection says otherwise.
	t.external = t.risk != model.RiskRead && (o.External == nil || *o.External)
	for _, key := range slices.Sorted(maps.Keys(o.Limits)) {
		s := argument(t.root, key)
		if s == nil {
			return none, fmt.Errorf("limit %s: there is no such argument", quote(key))
		}
		if err := im.tighten(s, o.Limits[key]); err != nil {
			return none, fmt.Errorf("limit %s: %w", quote(key), err)
		}
		// What is left out takes the provider's default, which no limit holds.
		if l := o.Limits[key]; l.Maximum != nil || l.Minimum != nil || l.Pattern != nil || l.Enum != nil {
			require(t.root, key)
		}
	}
	if t.args, err = schema.Compile(*t.root); err != nil {
		return none, err
	}
	t.effect = []string{"operation", "endpoint"}
	keys(t.root, &t.effect)
	t.description = t.endpoint()
	if t.summary != "" {
		t.description += ": " + t.summary
	}
	return t, nil
}

// keys collects every name an effect of this schema may use.
func keys(s *schema.Schema, out *[]string) {
	for _, name := range slices.Sorted(maps.Keys(s.Properties)) {
		if !slices.Contains(*out, name) {
			*out = append(*out, name)
		}
		keys(s.Properties[name], out)
	}
	if s.Items != nil {
		keys(s.Items, out)
	}
}

// Info returns copies, so no caller can change what the next one is told.
func (t tool) Info() connector.Info {
	var content []string
	for _, group := range []string{"query", "body"} {
		if t.root.Properties[group] != nil {
			content = append(content, group)
		}
	}
	return connector.Info{
		Name: t.name, Version: version, Risk: t.risk, Description: t.description, Args: t.args,
		EffectKeys: slices.Clone(t.effect), ContentKeys: content,
		ResultFields: slices.Clone(t.result), ContentTypes: slices.Clone(t.accept),
		// Any answer of an unknown API may hold what someone else wrote.
		TrustedResult: false,
	}
}

var errChanged = bound("", "the connection has changed since this tool was made")

// Render returns the effect: the operation and every value that will be sent.
func (t tool) Render(args schema.Value, c connector.Connection) (model.Effect, error) {
	if !t.same(c) {
		return model.Effect{}, errChanged
	}
	fields, err := t.fields(args)
	if err != nil {
		return model.Effect{}, err
	}
	e := model.Effect{Tool: t.name, ToolVersion: version, Risk: t.risk, External: t.external, Fields: fields}
	if err := connector.CheckEffect(t.Info(), e); err != nil {
		return model.Effect{}, &model.Error{Code: model.CodeInternal, Message: "the effect cannot be shown"}
	}
	return e, nil
}

// Check accepts an effect only on the connection the tool was made from, and
// only if it is one the tool could have rendered.
func (t tool) Check(e model.Effect, c connector.Connection) error {
	if !t.same(c) {
		return errChanged
	}
	if _, err := t.Build(e); err != nil {
		return bound("", "the effect is not one this connection allows")
	}
	return nil
}

var errEffect = errors.New("openapi: the effect is not one of this tool")

// Build makes the request from the effect. The effect must be, value for value,
// what its own values render to.
func (t tool) Build(e model.Effect) (model.Request, error) {
	none := model.Request{}
	if e.Tool != t.name || e.ToolVersion != version || e.Risk != t.risk || e.External != t.external {
		return none, errEffect
	}
	args := maps.Clone(e.Fields)
	delete(args, "operation")
	delete(args, "endpoint")
	value, err := t.args.Validate(args)
	if err != nil {
		return none, errEffect
	}
	again, err := t.fields(value)
	if err != nil || !reflect.DeepEqual(again, e.Fields) {
		return none, errEffect
	}
	r := model.Request{
		Method: t.method, ReadOnly: t.method == "GET" || t.method == "HEAD",
		Header: map[string]string{"Accept": "application/json"},
	}
	path, _ := e.Fields["path"].(map[string]any)
	for _, s := range t.segments {
		if m := placeholder.FindStringSubmatch(s); m != nil {
			r.Path = append(r.Path, model.Arg(text(path[m[1]])))
		} else {
			r.Path = append(r.Path, model.Lit(s))
		}
	}
	if query, ok := e.Fields["query"].(map[string]any); ok {
		r.Query = url.Values{}
		for name, v := range query {
			list, isList := v.([]any)
			if !isList {
				r.Query.Set(name, text(v))
				continue
			}
			var each []string
			for _, x := range list {
				each = append(each, text(x))
			}
			if t.joined["query."+name] {
				each = []string{strings.Join(each, ",")}
			}
			r.Query[name] = each
		}
	}
	if body, has := e.Fields["body"]; has {
		if r.Body, err = strictjson.Canonical(body); err != nil {
			return none, errEffect
		}
		r.Header["Content-Type"] = "application/json"
	}
	if err := r.Check(); err != nil {
		return none, errEffect
	}
	return r, nil
}

// Filter decodes an answer; which of it is shown is the tool's list of fields.
func (t tool) Filter(r model.Response) (connector.Result, error) {
	unreadable := errors.New("openapi: the answer cannot be read")
	if r.Status < 200 || r.Status > 299 {
		return connector.Result{}, unreadable
	}
	if len(r.Body) == 0 {
		return connector.Result{Notes: []string{"the provider answered with no content"}}, nil
	}
	data, err := strictjson.DecodeAnswer(r.Body, maxAnswer)
	if err != nil {
		return connector.Result{}, unreadable
	}
	return connector.Result{Data: data}, nil
}
