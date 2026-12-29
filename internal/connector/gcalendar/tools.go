package gcalendar

import (
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/schema"
)

const (
	listPage  = "50"
	longest   = 366 * 24 * time.Hour
	maxInvite = 100
)

var errTimes = errors.New("gcalendar: the times are not a span")

type call struct {
	settings
	agent string
}

type fields map[string]any

func (f fields) text(key string) string { s, _ := f[key].(string); return s }

// kind is one tool. effect names all that render leaves, and defaulted those
// written as empty when not given.
type kind struct {
	name, description string
	risk              model.Risk
	args              map[string]*schema.Schema
	required          []string
	effect, content   []string
	defaulted         []string
	result            []string

	render  func(args schema.Value, c call, f map[string]any) (external bool, err error)
	request func(f fields) (model.Request, error)
	filter  func(answer map[string]any) (connector.Result, bool)
}

func (k *kind) tool(on settings) (tool, error) {
	properties := map[string]*schema.Schema{}
	for name, p := range k.args {
		properties[name] = p
	}
	args, err := schema.Compile(schema.Schema{Type: schema.Object, Properties: properties, Required: k.required})
	return tool{k, args, on}, err
}

func text(description string, most int) *schema.Schema {
	return &schema.Schema{Type: schema.String, Description: description, MaxLength: new(most)}
}

func calendarArg() *schema.Schema {
	return text(`the ID of a calendar the connection allows; the user's own is "primary"`, 254)
}

func events(calendar string, rest ...model.Segment) []model.Segment {
	return append([]model.Segment{
		model.Lit("calendar"), model.Lit("v3"), model.Lit("calendars"), model.Arg(calendar), model.Lit("events"),
	}, rest...)
}

func get(path []model.Segment, query url.Values) model.Request {
	return model.Request{Method: "GET", ReadOnly: true, Path: path, Query: query, Header: map[string]string{"Accept": "application/json"}}
}

var kinds = []*kind{
	{
		name: "list_events", risk: model.RiskRead,
		description: "List the events of an allowed calendar between two times, earliest first",
		args: map[string]*schema.Schema{
			"calendar":    calendarArg(),
			"from":        text("such as 2027-01-04T00:00:00Z", 25),
			"to":          text("at most a year after from", 25),
			"page_cursor": text("next_cursor of an earlier result", 1024),
		},
		required: []string{"calendar", "from", "to"}, effect: []string{"calendar", "from", "to", "page_cursor"},
		defaulted: []string{"page_cursor"},
		result:    []string{"events.id", "events.title", "events.start", "events.end", "events.attendees", "next_cursor"},
		render:    renderList,
		request: func(f fields) (model.Request, error) {
			if !ordered(f.text("from"), f.text("to")) {
				return model.Request{}, errTimes
			}
			q := url.Values{
				"timeMin": {f.text("from")}, "timeMax": {f.text("to")},
				"singleEvents": {"true"}, "orderBy": {"startTime"}, "maxResults": {listPage},
			}
			if cursor := f.text("page_cursor"); cursor != "" {
				q.Set("pageToken", cursor)
			}
			return get(events(f.text("calendar")), q), nil
		},
		filter: listAnswer,
	},
	{
		name: "get_event", risk: model.RiskRead,
		description: "Read one event of an allowed calendar",
		args:        map[string]*schema.Schema{"calendar": calendarArg(), "id": text("the ID of an event", 1024)},
		required:    []string{"calendar", "id"}, effect: []string{"calendar", "id"},
		result: []string{"id", "title", "start", "end", "attendees", "description", "location"},
		render: func(args schema.Value, _ call, f map[string]any) (bool, error) {
			id, _ := args.Get("id").Text()
			if !validID(id) {
				return false, bound("id", "the ID is not one a result gave")
			}
			f["id"] = id
			return false, nil
		},
		request: func(f fields) (model.Request, error) {
			return get(events(f.text("calendar"), model.Arg(f.text("id"))), nil), nil
		},
		filter: eventAnswer,
	},
	{
		name: "create_event", risk: model.RiskWrite,
		description: "Create an event. Attendees are invited, whether or not Google mails them (notify)",
		args: map[string]*schema.Schema{
			"calendar":    calendarArg(),
			"title":       text("one line of plain text", mostTitle),
			"start":       text("a date, or a time such as 2027-01-04T10:00:00+05:30", 25),
			"end":         text("after start; the day after the last, for dates", 25),
			"description": text("plain text", mostBody),
			"location":    text("one line of plain text", maxLocation),
			"attendees": {Type: schema.Array, Description: "email addresses, each as local@domain with no name",
				MaxItems: new(maxInvite), Items: text("an email address", 254)},
			"notify": {Type: schema.Boolean, Description: "ask Google to mail the attendees; false if not given"},
		},
		required:  []string{"calendar", "title", "start", "end"},
		effect:    []string{"calendar", "title", "start", "end", "description", "location", "attendees", "notify", "external_attendees"},
		content:   []string{"title", "description", "location"},
		defaulted: []string{"description", "location"},
		result:    []string{"id"},
		render:    renderEvent,
		request:   insertRequest,
		filter:    createdAnswer,
	},
}

func renderList(args schema.Value, _ call, f map[string]any) (bool, error) {
	from, _ := args.Get("from").Text()
	to, _ := args.Get("to").Text()
	start, startDay, ok := moment(from)
	if !ok || startDay {
		return false, bound("from", "from is a time with its offset, such as 2027-01-04T00:00:00Z")
	}
	end, endDay, ok := moment(to)
	if !ok || endDay || !end.After(start) || end.Sub(start) > longest {
		return false, bound("to", "to is a time after from, and at most a year after")
	}
	cursor, _ := args.Get("page_cursor").Text()
	if !validCursor(cursor) {
		return false, bound("page_cursor", "the cursor is not one a result gave")
	}
	f["from"], f["to"], f["page_cursor"] = from, to, cursor
	return false, nil
}

// renderEvent writes into the effect everything an attendee is shown and
// everyone who is invited, footer included.
func renderEvent(args schema.Value, c call, f map[string]any) (bool, error) {
	var texts [3]string
	for i, check := range []struct {
		name  string
		most  int
		check func(string) error
	}{{"title", c.title, title}, {"description", c.settings.body, plain}, {"location", maxLocation, line}} {
		s, given := args.Get(check.name).Text()
		if given || check.name == "title" {
			if err := check.check(s); err != nil {
				return false, bound(check.name, err.Error())
			}
		}
		if n := utf8.RuneCountInString(s); n > check.most {
			return false, bound(check.name, "the text has "+strconv.Itoa(n)+" characters, over the limit of "+strconv.Itoa(check.most))
		}
		texts[i] = s
	}
	description := texts[1]
	if c.footer {
		if !model.ValidAgentName(c.agent) {
			return false, bound("description", "the footer needs the name of the agent")
		}
		footer := connector.Footer(c.agent)
		if description == "" {
			footer = footer[2:]
		}
		description += footer
	}
	start, _ := args.Get("start").Text()
	end, _ := args.Get("end").Text()
	first, firstDay, ok := moment(start)
	if !ok {
		return false, bound("start", "start is a date, or a time with its offset from UTC")
	}
	last, lastDay, ok := moment(end)
	if !ok || lastDay != firstDay || !last.After(first) {
		return false, bound("end", "end is after start and of the same kind")
	}
	invited, external := []any{}, 0
	var asked []string
	for _, x := range args.Get("attendees").Items() {
		s, _ := x.Text()
		asked = append(asked, s)
	}
	if len(asked) > 0 {
		lists, outside, err := c.recipients.Check([]string{"attendees"}, [][]string{asked})
		if err != nil {
			return false, err
		}
		for _, a := range lists[0] {
			invited = append(invited, a)
		}
		external = outside
	}
	notify, _ := args.Get("notify").Bool()
	f["title"], f["start"], f["end"] = texts[0], start, end
	f["description"], f["location"] = description, texts[2]
	f["attendees"], f["notify"], f["external_attendees"] = invited, notify, int64(external)
	return external > 0, nil
}

// valid reports whether a field of an effect has the form that may be sent.
func valid(key string, v any) bool {
	switch key {
	case "notify":
		_, ok := v.(bool)
		return ok
	case "external_attendees":
		n, ok := v.(int64)
		return ok && n >= 0 && n <= maxInvite
	case "attendees":
		items, ok := v.([]any)
		return ok && items != nil && len(items) <= maxInvite && !slices.ContainsFunc(items, func(x any) bool {
			s, _ := x.(string)
			a, err := connector.Address(s)
			return err != nil || a != s
		})
	}
	s, ok := v.(string)
	if !ok {
		return false
	}
	switch key {
	case "calendar":
		return validCalendar(s)
	case "id":
		return validID(s)
	case "page_cursor":
		return validCursor(s)
	case "title":
		return title(s) == nil && utf8.RuneCountInString(s) <= mostTitle
	case "description":
		return plain(s) == nil && len(s) <= 4*mostBody+1024
	case "location":
		return line(s) == nil && utf8.RuneCountInString(s) <= maxLocation
	case "from", "to":
		_, day, ok := moment(s)
		return ok && !day
	case "start", "end":
		_, _, ok := moment(s)
		return ok
	}
	return false
}

type when struct {
	Date     string `json:"date,omitempty"`
	DateTime string `json:"dateTime,omitempty"`
}

func whenOf(s string) when {
	if date.MatchString(s) {
		return when{Date: s}
	}
	return when{DateTime: s}
}

type attendee struct {
	Email string `json:"email"`
}

// event is all that events.insert is given. Guests may not invite others,
// change the event or add themselves: who is invited is who was approved.
type event struct {
	Summary               string     `json:"summary"`
	Description           string     `json:"description,omitempty"`
	Location              string     `json:"location,omitempty"`
	Start                 when       `json:"start"`
	End                   when       `json:"end"`
	Attendees             []attendee `json:"attendees,omitempty"`
	GuestsCanInviteOthers bool       `json:"guestsCanInviteOthers"`
	GuestsCanModify       bool       `json:"guestsCanModify"`
	AnyoneCanAddSelf      bool       `json:"anyoneCanAddSelf"`
}

// ordered reports whether two values are of one kind, the second later.
func ordered(a, b string) bool {
	first, firstDay, ok := moment(a)
	last, lastDay, also := moment(b)
	return ok && also && firstDay == lastDay && last.After(first)
}

func insertRequest(f fields) (model.Request, error) {
	if !ordered(f.text("start"), f.text("end")) {
		return model.Request{}, errTimes
	}
	ev := event{
		Summary: f.text("title"), Description: f.text("description"), Location: f.text("location"),
		Start: whenOf(f.text("start")), End: whenOf(f.text("end")),
	}
	items, _ := f["attendees"].([]any)
	for _, x := range items {
		email, _ := x.(string)
		ev.Attendees = append(ev.Attendees, attendee{email})
	}
	data, err := json.Marshal(ev)
	if err != nil {
		return model.Request{}, err
	}
	// Always said, so that nothing is left to Google's default.
	updates := "none"
	if notify, _ := f["notify"].(bool); notify {
		updates = "all"
	}
	return model.Request{
		Method: "POST", Path: events(f.text("calendar")), Query: url.Values{"sendUpdates": {updates}}, Body: data,
		Header: map[string]string{"Accept": "application/json", "Content-Type": "application/json; charset=utf-8"},
	}, nil
}
