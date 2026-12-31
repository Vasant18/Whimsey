// Package awslogs is the connector for CloudWatch Logs: read the events of the
// listed log groups over a window that ends now. It never asks for masked data
// to be shown.
package awslogs

import (
	"encoding/json"
	"errors"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/Vasant18/whimsey/internal/clock"
	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/schema"
)

const (
	connectorName = "awslogs"
	version       = 1
	toolName      = "filter_events"

	mostMinutes  = 24 * 60
	mostEvents   = 100
	defaultLimit = 50
	mostFilter   = 200
	mostMessage  = 4 << 10

	target   = "Logs_20140328.FilterLogEvents"
	jsonType = "application/x-amz-json-1.1"
)

// New returns the connector. The clock gives the end of a search's window.
func New(clk clock.Clock) connector.Connector { return awslogs{clk} }

type awslogs struct{ clock clock.Clock }

func (awslogs) Name() string { return connectorName }
func (awslogs) Version() int { return version }

func (a awslogs) Tools(c connector.Connection) ([]connector.Tool, error) {
	groups, err := read(c)
	if err != nil {
		return nil, err
	}
	args, err := schema.Compile(schema.Schema{
		Type: schema.Object, Required: []string{"log_group", "minutes"},
		Properties: map[string]*schema.Schema{
			"log_group": {Type: schema.String, Description: "a log group the connection lists", MaxLength: new(512)},
			"minutes":   {Type: schema.Integer, Description: "how far back from now", Minimum: new(int64(1)), Maximum: new(int64(mostMinutes))},
			"filter":    {Type: schema.String, Description: "a CloudWatch Logs filter pattern for the events of this group", MaxLength: new(mostFilter)},
			"limit":     {Type: schema.Integer, Description: "50 if not given", Minimum: new(int64(1)), Maximum: new(int64(mostEvents))},
		},
	})
	if err != nil {
		return nil, err
	}
	return []connector.Tool{tool{a.clock, args, groups}}, nil
}

func read(c connector.Connection) ([]string, error) {
	b := c.Bounds
	fail := func(what string) ([]string, error) { return nil, errors.New(what) }
	if err := b.Only("log_groups"); err != nil {
		return nil, err
	}
	switch {
	case c.Connector != connectorName:
		return fail("the connection is for another connector")
	case c.AppID != 0 || c.InstallationID != 0 || c.Document != "" || c.Operations != nil || c.NamesASite():
		return fail("an awslogs connection takes no app, installation, document, operation, tenant, mailbox or cloud_id")
	case c.Auth != (connector.Auth{}):
		return fail("an awslogs connection takes no auth")
	case len(b.LogGroups) == 0:
		return fail("log_groups lists the log groups that may be read")
	}
	if err := c.Check(); err != nil {
		return nil, err
	}
	return slices.Clone(b.LogGroups), nil
}

type tool struct {
	clock clock.Clock
	args  *schema.Compiled
	// The groups of the connection the tool was made for.
	groups []string
}

func (t tool) Info() connector.Info {
	return connector.Info{
		Name: toolName, Version: version, Risk: model.RiskRead, Args: t.args,
		Description:  "Read the events of one allowed log group in the last minutes, oldest first, at most 100",
		Rights:       []string{"logs:FilterLogEvents"},
		EffectKeys:   []string{"log_group", "minutes", "filter", "limit"},
		ResultFields: []string{"events.time", "events.stream", "events.message", "more", "cut"},
		ContentTypes: []string{jsonType, "application/json"},
	}
}

// admits says which field the bounds do not allow, or nothing.
func admits(groups []string, f map[string]any) (field, why string) {
	group, ok := f["log_group"].(string)
	if !ok || !slices.Contains(groups, group) {
		return "log_group", "the log group is not one this connection lists"
	}
	if n, ok := f["minutes"].(int64); !ok || n < 1 || n > mostMinutes {
		return "minutes", "minutes is from 1 to 1440"
	}
	if n, ok := f["limit"].(int64); !ok || n < 1 || n > mostEvents {
		return "limit", "limit is from 1 to 100"
	}
	filter, ok := f["filter"].(string)
	if !ok || utf8.RuneCountInString(filter) > mostFilter || connector.CheckLine(filter) != nil {
		return "filter", "a filter is one line of at most 200 characters that can be seen"
	}
	return "", ""
}

func (t tool) Render(args schema.Value, c connector.Connection) (model.Effect, error) {
	groups, err := read(c)
	if err != nil {
		return model.Effect{}, bound("", "the connection cannot be enforced")
	}
	fields := map[string]any{}
	fields["log_group"], _ = args.Get("log_group").Text()
	fields["minutes"], _ = args.Get("minutes").Int()
	fields["filter"], _ = args.Get("filter").Text()
	limit := int64(defaultLimit)
	if n, ok := args.Get("limit").Int(); ok {
		limit = n
	}
	fields["limit"] = limit
	if field, why := admits(groups, fields); why != "" {
		return model.Effect{}, bound(field, why)
	}
	e := model.Effect{Tool: toolName, ToolVersion: version, Risk: model.RiskRead, Fields: fields}
	if err := connector.CheckEffect(t.Info(), e); err != nil {
		return model.Effect{}, &model.Error{Code: model.CodeInternal, Message: "the effect cannot be shown"}
	}
	return e, nil
}

func (t tool) Check(e model.Effect, c connector.Connection) error {
	stale := bound("", "the effect is not one this connection allows")
	args := maps.Clone(e.Fields)
	if args["filter"] == "" {
		delete(args, "filter")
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

// Build makes the request from the effect, with the window ending now.
func (t tool) Build(e model.Effect) (model.Request, error) {
	bad := errors.New("awslogs: the effect is not one of this tool")
	if e.Tool != toolName || e.ToolVersion != version || e.Risk != model.RiskRead || len(e.Fields) != 4 || t.clock == nil {
		return model.Request{}, bad
	}
	if _, why := admits(t.groups, e.Fields); why != "" {
		return model.Request{}, bad
	}
	group, _ := e.Fields["log_group"].(string)
	minutes, _ := e.Fields["minutes"].(int64)
	limit, _ := e.Fields["limit"].(int64)
	filter, _ := e.Fields["filter"].(string)
	now := t.clock.Now()
	body, err := json.Marshal(struct {
		LogGroupName  string `json:"logGroupName"`
		StartTime     int64  `json:"startTime"`
		EndTime       int64  `json:"endTime"`
		Limit         int64  `json:"limit"`
		FilterPattern string `json:"filterPattern,omitempty"`
	}{group, now.Add(-time.Duration(minutes) * time.Minute).UnixMilli(), now.UnixMilli(), limit, filter})
	if err != nil {
		return model.Request{}, bad
	}
	// The protocol of the service takes every call at "/".
	r := model.Request{Method: "POST", Root: true, Body: body,
		Header: map[string]string{"Content-Type": jsonType, "X-Amz-Target": target}}
	if err := r.Check(); err != nil {
		return model.Request{}, bad
	}
	return r, nil
}

// Filter keeps the time, stream and message of each event.
func (t tool) Filter(r model.Response) (connector.Result, error) {
	return filter(r, mostEvents)
}

// FilterFor also holds the answer to the number that was asked for.
func (t tool) FilterFor(r model.Response, e model.Effect) (connector.Result, error) {
	limit, ok := e.Fields["limit"].(int64)
	if !ok {
		return connector.Result{}, errAnswer
	}
	return filter(r, limit)
}

// Explain is AWS's word for a failed call.
func (t tool) Explain(r model.Response) (model.Code, string) { return connector.ExplainAWS(r) }

var errAnswer = errors.New("awslogs: the answer is not one of this call")

// Year 9999 in milliseconds, past which a time cannot be written.
const mostTime = 253402300799999

func filter(r model.Response, limit int64) (connector.Result, error) {
	fail := func() (connector.Result, error) { return connector.Result{}, errAnswer }
	if r.Status != 200 {
		return fail()
	}
	answer, ok := connector.Object(r)
	if !ok {
		return fail()
	}
	list, ok := answer["events"].([]any)
	if !ok || int64(len(list)) > limit {
		return fail()
	}
	more := false
	if token, there := answer["nextToken"]; there && token != nil {
		s, ok := token.(string)
		if !ok {
			return fail()
		}
		more = s != ""
	}
	events := []any{}
	cut, wrong := int64(0), 0
	for _, x := range list {
		in, ok := x.(map[string]any)
		if !ok {
			wrong++
			continue
		}
		one := map[string]any{}
		if v, there := in["timestamp"]; there {
			if ms, ok := v.(int64); ok && ms >= 0 && ms <= mostTime {
				one["time"] = time.UnixMilli(ms).UTC().Format("2006-01-02T15:04:05.000Z")
			} else {
				wrong++
			}
		}
		if v, there := in["logStreamName"]; there {
			if s, ok := v.(string); ok {
				one["stream"] = s
			} else {
				wrong++
			}
		}
		if v, there := in["message"]; there {
			if s, ok := v.(string); ok {
				if len(s) > mostMessage {
					end := mostMessage
					for end > 0 && !utf8.RuneStart(s[end]) {
						end--
					}
					s, cut = s[:end], cut+1
				}
				one["message"] = s
			} else {
				wrong++
			}
		}
		events = append(events, one)
	}
	out := connector.Result{Data: map[string]any{"events": events, "more": more, "cut": cut}}
	if wrong > 0 {
		out.Notes = []string{strconv.Itoa(wrong) + " values of the wrong kind were left out"}
	}
	return out, nil
}

func bound(field, message string) error {
	return &model.Error{Code: model.CodeBoundViolation, Field: field, Message: message}
}
