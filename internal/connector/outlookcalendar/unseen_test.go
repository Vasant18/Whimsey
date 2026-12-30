package outlookcalendar

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/model"
)

func shown(e model.Effect) []string {
	var all []string
	for key, v := range e.Fields {
		// A count Whimsey made, which is sent nowhere; the mailbox is the path.
		if key == "external_attendees" {
			continue
		}
		switch x := v.(type) {
		case string:
			all = append(all, x)
		case int64:
			all = append(all, strconv.FormatInt(x, 10))
		case []any:
			for _, y := range x {
				all = append(all, y.(string))
			}
		}
	}
	return all
}

// values is every value of a request that the connector does not fix.
func values(t *testing.T, tool string, r model.Request) []string {
	t.Helper()
	var all []string
	for _, s := range r.Path {
		if !s.Literal() {
			all = append(all, s.Text())
		}
	}
	for name, v := range r.Query {
		if len(v) != 1 {
			t.Errorf("%s: %s is %q", tool, name, v)
		}
		switch name {
		case "$select":
			if v[0] != listFields && v[0] != readFields {
				t.Errorf("%s: $select is %q", tool, v[0])
			}
		case "$orderby":
			if v[0] != "start/dateTime" {
				t.Errorf("%s: $orderby is %q", tool, v[0])
			}
		case "$expand":
			if v[0] != inCalendar {
				t.Errorf("%s: $expand is %q", tool, v[0])
			}
		case "$top", "startDateTime", "endDateTime":
			all = append(all, v[0])
		default:
			t.Errorf("%s: a parameter %s", tool, name)
		}
	}
	if len(r.Header) > 3 {
		t.Errorf("%s: header %v", tool, r.Header)
	}
	if len(r.Body) > 0 {
		e := sent(t, r)
		all = append(all, e.Subject, strings.TrimSuffix(e.Start.DateTime, "")+"Z", e.End.DateTime+"Z")
		if e.Body != nil {
			all = append(all, e.Body.Content)
		}
		if e.Where != nil {
			all = append(all, e.Where.DisplayName)
		}
		for _, a := range e.Attendees {
			all = append(all, a.EmailAddress.Address)
		}
	}
	return all
}

func changedField(key string, v any) any {
	switch key {
	case "calendar":
		if v == team {
			return mine
		}
		return team
	case "id":
		return evID + "x"
	case "limit":
		return v.(int64) + 1
	case "attendees":
		return append(slices.Clone(v.([]any)), "extra@acme.example")
	case "from", "start":
		return "2027-01-01T00:00:00Z"
	case "to", "end":
		return "2027-01-20T00:00:00Z"
	}
	return v.(string) + "1"
}

// Nothing goes to Graph that the approver did not read, and nothing the
// approver reads is left out of what is sent.
func TestRequestHasNothingUnseen(t *testing.T) {
	for _, g := range golden() {
		e := rendered(t, g.tool, g.args, g.c)
		r := built(t, e, g.c)
		first := wire(r)
		visible := shown(e)
		for _, v := range values(t, g.tool, r) {
			if !slices.Contains(visible, v) {
				t.Errorf("%s: %q is sent and not in the effect %q", g.name, v, visible)
			}
		}
		for key, value := range e.Fields {
			if key == "external_attendees" {
				continue
			}
			changed := clone(e)
			for k, v := range e.Fields {
				changed.Fields[k] = v
			}
			changed.Fields[key] = changedField(key, value)
			if key == "mailbox" {
				changed.Fields[key] = "kim@acme.example"
			}
			// An empty text is sent as nothing, and a field not sent is not shown.
			if value == "" {
				changed.Fields[key] = "x"
			}
			r, err := tools(t, g.c)[g.tool].Build(changed)
			if err != nil {
				t.Errorf("%s: %s: %v", g.name, key, err)
			} else if wire(r) == first {
				t.Errorf("%s: %q is shown and changes nothing that is sent", g.name, key)
			}
		}
	}
}

func TestBuildTakesOnlyItsOwnFields(t *testing.T) {
	for _, name := range names {
		e := rendered(t, name, sample[name], conn())
		build := tools(t, conn())[name].Build
		try := func(what string, change func(map[string]any, *model.Effect)) {
			bad := clone(e)
			bad.Tool, bad.ToolVersion, bad.Risk, bad.External = e.Tool, e.ToolVersion, e.Risk, e.External
			for k, v := range e.Fields {
				bad.Fields[k] = v
			}
			change(bad.Fields, &bad)
			if _, err := build(bad); err == nil {
				t.Errorf("%s: built with %s", name, what)
			}
		}
		try("an extra field", func(f map[string]any, _ *model.Effect) { f["attachments"] = "x" })
		try("another tool", func(_ map[string]any, e *model.Effect) { e.Tool = "other" })
		try("another version", func(_ map[string]any, e *model.Effect) { e.ToolVersion = 2 })
		try("another risk", func(_ map[string]any, e *model.Effect) { e.Risk = model.RiskIrreversible })
		for key := range e.Fields {
			try("no "+key, func(f map[string]any, _ *model.Effect) { delete(f, key) })
			try(key+" swapped for another field", func(f map[string]any, _ *model.Effect) { delete(f, key); f["extra"] = "x" })
			try(key+" of another kind", func(f map[string]any, _ *model.Effect) { f[key] = true })
		}
		bad := map[string][]any{
			"id":       {"", "a/b", "..", "a?alt=x", "a b", strings.Repeat("a", 513), "a%2fb"},
			"calendar": {"", "calendar", "primary", "a/b", "AAAA-example-calendar-id/x", "short", mine + "?x=1"},
			"mailbox":  {"", "Me", "users/x", "a b", "x@evil.example/y", "ME"},
			"attendees": {[]any{"Pat <e@evil.example>"}, []any{"a@acme.example, e@evil.example"}, []any{"a@acme.example\r\nBcc: e@evil.example"},
				[]any{"a@ACME.example"}, []any{int64(1)}, "a@acme.example", []any(nil)},
			"title":       {"", "a\r\nBcc: e@evil.example", "=?utf-8?q?x?=", " a", strings.Repeat("a", 256), "a\xff", "<b>x</b>"},
			"description": {"a\rb", "a\x00b", "a‮b", "<script>", "&lt;"},
			"location":    {"a\nb", strings.Repeat("a", 256), "<i>"},
			"start":       {"2027-01-04", "2027-01-04T10:00:00+05:30", "x", "2027-01-04T10:00:00Z' or 1 eq 1"},
			"end":         {"2027-01-04", "2027-01-04T10:00:00+05:30", "x", "2027-01-04T04:00:00Z"},
			"from":        {"2027-01-04", "2027-01-04T10:00:00+05:30", "x"},
			"to":          {"2027-01-04", "2027-01-04T10:00:00+05:30", "x", "2026-01-04T04:00:00Z", "2029-01-04T04:00:00Z"},
			"limit":       {int64(0), int64(51), "7"},
		}
		for key, values := range bad {
			if _, ok := e.Fields[key]; !ok {
				continue
			}
			for _, v := range values {
				try(fmt.Sprintf("%s %q", key, v), func(f map[string]any, _ *model.Effect) { f[key] = v })
			}
		}
	}
}
