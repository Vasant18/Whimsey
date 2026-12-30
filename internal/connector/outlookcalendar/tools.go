package outlookcalendar

import (
	"errors"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/graph"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/schema"
)

const (
	defaultLimit = 20
	mostLimit    = 50
	longest      = 366 * 24 * time.Hour
	listFields   = "id,subject,start,end,attendees,organizer"
	readFields   = "id,subject,start,end,attendees,organizer,body,bodyPreview,location"
	// The calendar an event is in, which a path alone does not prove.
	inCalendar = "calendar($select=id)"
	textBody   = `outlook.body-content-type="text"`
)

var errSpan = errors.New("outlookcalendar: the times are not a span")

var (
	text = graph.Text
	get  = graph.Get
)

func calendarArg() *schema.Schema {
	return text("the ID of a calendar the connection allows, as Graph gives it", 512)
}

func events(calendar string, rest ...model.Segment) []model.Segment {
	return append([]model.Segment{model.Lit("calendars"), model.Arg(calendar)}, rest...)
}

func allowed(args schema.Value, c graph.Call) (string, error) {
	calendar, _ := args.Get("calendar").Text()
	if !slices.Contains(c.Calendars, calendar) {
		return "", graph.Bound("calendar", "the calendar is not one this connection allows")
	}
	return calendar, nil
}

var kinds = []*graph.Kind{
	{
		Name: "list_events", Right: "Calendars.Read", Risk: model.RiskRead,
		Description: "List the events of an allowed calendar between two times, earliest first. Page with from",
		Args: map[string]*schema.Schema{
			"calendar": calendarArg(),
			"from":     text("a time with its offset, such as 2027-01-04T00:00:00Z", 25),
			"to":       text("a time at most a year after from", 25),
			"limit":    {Type: schema.Integer, Description: "how many, 1 to 50; 20 if not given", Minimum: new(int64(1)), Maximum: new(int64(mostLimit))},
		},
		Required: []string{"calendar", "from", "to"}, Effect: []string{"calendar", "from", "to", "limit"},
		Result: []string{"events.id", "events.title", "events.start", "events.end", "events.attendees", "events.organizer", "more"},
		Render: renderList, Valid: validList, Filter: listAnswer,
		Request: func(f graph.Fields) (model.Request, error) {
			if !ordered(f.Text("from"), f.Text("to")) {
				return model.Request{}, errSpan
			}
			q := url.Values{
				"startDateTime": {f.Text("from")}, "endDateTime": {f.Text("to")}, "$select": {listFields},
				"$orderby": {"start/dateTime"}, "$top": {strconv.FormatInt(f.Number("limit"), 10)},
			}
			return get(f.Text("mailbox"), q, nil, events(f.Text("calendar"), model.Lit("calendarView"))...), nil
		},
	},
	{
		Name: "get_event", Right: "Calendars.Read", Risk: model.RiskRead, Missing: true,
		Description: "Read one event of an allowed calendar",
		Args:        map[string]*schema.Schema{"calendar": calendarArg(), "id": text("the ID of an event", 512)},
		Required:    []string{"calendar", "id"}, Effect: []string{"calendar", "id"},
		Result: []string{"id", "title", "start", "end", "attendees", "organizer", "description", "location"},
		Render: func(args schema.Value, c graph.Call, f map[string]any) (bool, error) {
			calendar, err := allowed(args, c)
			if err != nil {
				return false, err
			}
			id, _ := args.Get("id").Text()
			if !graph.ValidID(id) {
				return false, graph.Bound("id", "the ID is not one a result gave")
			}
			f["calendar"], f["id"] = calendar, id
			return false, nil
		},
		Valid: func(key string, v any) bool {
			s, _ := v.(string)
			return key == "calendar" && graph.ValidContainer(s) || key == "id" && graph.ValidID(s)
		},
		Request: func(f graph.Fields) (model.Request, error) {
			q := url.Values{"$select": {readFields}, "$expand": {inCalendar}}
			prefer := map[string]string{"Prefer": textBody}
			return get(f.Text("mailbox"), q, prefer, events(f.Text("calendar"), model.Lit("events"), model.Arg(f.Text("id")))...), nil
		},
		Filter: eventAnswer,
	},
	{
		Name: "create_event", Right: "Calendars.ReadWrite", Risk: model.RiskWrite,
		Description: "Create an event. Every attendee is mailed an invitation by Microsoft, which cannot be turned off",
		Args: map[string]*schema.Schema{
			"calendar":    calendarArg(),
			"title":       text("one line of plain text", graph.MostSubject),
			"start":       text("a time with its offset, such as 2027-01-04T10:00:00+05:30", 25),
			"end":         text("a time after start", 25),
			"description": text("plain text", graph.MostBody),
			"location":    text("one line of plain text", maxLocation),
			"attendees": graph.List("email addresses, each as local@domain with no name", graph.MaxList,
				text("an email address", 254)),
		},
		Required:   []string{"calendar", "title", "start", "end"},
		Effect:     []string{"calendar", "title", "start", "end", "description", "location", "attendees", "external_attendees"},
		Content:    []string{"title", "description", "location"},
		Defaulted:  []string{"description", "location"},
		Derived:    []string{"external_attendees"},
		FooterKeys: []string{"description"},
		Result:     []string{"id"},
		Render:     renderEvent, Valid: validEvent, Request: createRequest, Filter: createdAnswer,
	},
}

func renderList(args schema.Value, c graph.Call, f map[string]any) (bool, error) {
	calendar, err := allowed(args, c)
	if err != nil {
		return false, err
	}
	from, _ := args.Get("from").Text()
	to, _ := args.Get("to").Text()
	start, ok := graph.Moment(from)
	if !ok {
		return false, graph.Bound("from", "from is a time with its offset, such as 2027-01-04T00:00:00Z")
	}
	end, ok := graph.Moment(to)
	if !ok || !end.After(start) || end.Sub(start) > longest {
		return false, graph.Bound("to", "to is a time after from, and at most a year after")
	}
	limit, given := args.Get("limit").Int()
	if !given {
		limit = defaultLimit
	}
	f["calendar"], f["from"], f["to"], f["limit"] = calendar, graph.Stamp(start), graph.Stamp(end), limit
	return false, nil
}

// ordered reports whether two stamps are a span of at most a year.
func ordered(a, b string) bool {
	first, ok := graph.Moment(a)
	last, also := graph.Moment(b)
	return ok && also && last.After(first) && last.Sub(first) <= longest
}

func validList(key string, v any) bool {
	if key == "limit" {
		n, ok := v.(int64)
		return ok && n >= 1 && n <= mostLimit
	}
	s, ok := v.(string)
	switch key {
	case "calendar":
		return ok && graph.ValidContainer(s)
	case "from", "to":
		return ok && graph.Stamped(s)
	}
	return false
}

// title is one line a mail program shows as it is: the invitation's subject.
func title(s string) error {
	switch {
	case s == "" || strings.TrimSpace(s) != s:
		return errors.New("the title is empty, or has space at an end")
	case strings.Contains(s, "=?"):
		return errors.New(`the title cannot hold "=?", which mail programs decode`)
	}
	return line(s)
}

func line(s string) error {
	if err := connector.CheckLine(s); err != nil {
		return err
	}
	return graph.NoMarkup(s)
}

func plain(s string) error {
	if err := connector.CheckText(s); err != nil {
		return err
	}
	return graph.NoMarkup(s)
}

// renderEvent writes into the effect everything an attendee is shown and
// everyone who is invited, footer included. An event is always external: an ID
// does not say whether a calendar is the user's own, and an invitation goes out
// of the mailbox either way.
func renderEvent(args schema.Value, c graph.Call, f map[string]any) (bool, error) {
	calendar, err := allowed(args, c)
	if err != nil {
		return false, err
	}
	var texts [3]string
	for i, check := range []struct {
		name  string
		most  int
		check func(string) error
	}{{"title", c.Title, title}, {"description", c.Body, plain}, {"location", maxLocation, line}} {
		s, given := args.Get(check.name).Text()
		if given || check.name == "title" {
			if err := check.check(s); err != nil {
				return false, graph.Bound(check.name, err.Error())
			}
		}
		if n := utf8.RuneCountInString(s); n > check.most {
			return false, graph.Bound(check.name, "the text has "+strconv.Itoa(n)+" characters, over the limit of "+strconv.Itoa(check.most))
		}
		texts[i] = s
	}
	description := texts[1]
	if c.Footer {
		if !model.ValidAgentName(c.Agent) {
			return false, graph.Bound("description", "the footer needs the name of the agent")
		}
		footer := connector.Footer(c.Agent)
		if description == "" {
			footer = strings.TrimSpace(footer)
		}
		description += footer
	}
	start, _ := args.Get("start").Text()
	end, _ := args.Get("end").Text()
	first, ok := graph.Moment(start)
	if !ok {
		return false, graph.Bound("start", "start is a time with its offset from UTC")
	}
	last, ok := graph.Moment(end)
	if !ok || !last.After(first) || last.Sub(first) > longest {
		return false, graph.Bound("end", "end is after start, and at most a year after")
	}
	invited, external := []string{}, 0
	if asked := graph.Texts(args.Get("attendees")); len(asked) > 0 {
		lists, outside, err := c.Recipients.Check([]string{"attendees"}, [][]string{asked})
		if err != nil {
			return false, err
		}
		invited, external = lists[0], outside
	}
	f["calendar"], f["title"], f["start"], f["end"] = calendar, texts[0], graph.Stamp(first), graph.Stamp(last)
	f["description"], f["location"] = description, texts[2]
	f["attendees"], f["external_attendees"] = graph.AnyList(invited), int64(external)
	return true, nil
}

func validEvent(key string, v any) bool {
	switch key {
	case "external_attendees":
		n, ok := v.(int64)
		return ok && n >= 0 && n <= graph.MaxList
	case "attendees":
		return graph.Each(v, graph.Address)
	}
	s, ok := v.(string)
	if !ok {
		return false
	}
	switch key {
	case "calendar":
		return graph.ValidContainer(s)
	case "title":
		return title(s) == nil && utf8.RuneCountInString(s) <= graph.MostSubject
	case "description":
		return plain(s) == nil && len(s) <= 4*graph.MostBody+1024
	case "location":
		return line(s) == nil && utf8.RuneCountInString(s) <= maxLocation
	case "start", "end":
		return graph.Stamped(s)
	}
	return false
}

type moment struct {
	DateTime string `json:"dateTime"`
	TimeZone string `json:"timeZone"`
}

// utc writes a stamp as Graph reads a time with a zone named: UTC, no "Z".
func utc(stamp string) moment { return moment{strings.TrimSuffix(stamp, "Z"), "UTC"} }

type attendee struct {
	EmailAddress struct {
		Address string `json:"address"`
	} `json:"emailAddress"`
	Type string `json:"type"`
}

type body struct {
	ContentType string `json:"contentType"`
	Content     string `json:"content"`
}

type place struct {
	DisplayName string `json:"displayName"`
}

// event is all that is given to Graph of an event: no recurrence, online
// meeting, attachment or reminder, and no right for a guest to propose a time.
type event struct {
	Subject               string     `json:"subject"`
	Body                  *body      `json:"body,omitempty"`
	Start                 moment     `json:"start"`
	End                   moment     `json:"end"`
	Location              *place     `json:"location,omitempty"`
	Attendees             []attendee `json:"attendees"`
	AllowNewTimeProposals bool       `json:"allowNewTimeProposals"`
	IsOnlineMeeting       bool       `json:"isOnlineMeeting"`
	IsReminderOn          bool       `json:"isReminderOn"`
}

func createRequest(f graph.Fields) (model.Request, error) {
	if !ordered(f.Text("start"), f.Text("end")) {
		return model.Request{}, errSpan
	}
	ev := event{
		Subject: f.Text("title"), Start: utc(f.Text("start")), End: utc(f.Text("end")), Attendees: []attendee{},
	}
	if d := f.Text("description"); d != "" {
		ev.Body = &body{"Text", d}
	}
	if l := f.Text("location"); l != "" {
		ev.Location = &place{l}
	}
	for _, a := range f.List("attendees") {
		x := attendee{Type: "required"}
		x.EmailAddress.Address = a
		ev.Attendees = append(ev.Attendees, x)
	}
	return graph.Post(f.Text("mailbox"), ev, events(f.Text("calendar"), model.Lit("events"))...)
}
