package fakemicrosoft

import (
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Event is one event of a calendar. Start and End are UTC.
type Event struct {
	ID, Title, Body, Location, Organizer string
	Start, End                           time.Time
	Attendees                            []string
}

// Invitation is a mail that Microsoft sent for an event, to one attendee.
type Invitation struct{ Calendar, Event, From, To, Subject string }

type calendar struct {
	id     string
	events []*Event
}

// AddCalendar makes a calendar of a mailbox and returns its ID.
func (s *Server) AddCalendar(address, name string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.mailbox(address)
	id := folderID(m.address, "calendar-"+name)
	m.calendar[id] = &calendar{id: id}
	return id
}

// AddEvent puts an event in a calendar made by AddCalendar and returns its ID.
func (s *Server) AddEvent(address, calendarID string, e Event) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e.ID == "" {
		e.ID = s.next()
	}
	if c := s.mailbox(address).calendar[calendarID]; c != nil {
		c.events = append(c.events, &e)
	}
	return e.ID
}

// Invitations is every invitation Microsoft sent.
func (s *Server) Invitations() []Invitation {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.invitations)
}

var eventFields = []string{"id", "subject", "start", "end", "attendees", "organizer", "body", "bodyPreview", "location"}

func moment(t time.Time) map[string]any {
	return map[string]any{"dateTime": t.UTC().Format("2006-01-02T15:04:05.0000000"), "timeZone": "UTC"}
}

func (s *Server) eventWire(m *mailbox, c *calendar, e *Event, r *http.Request) map[string]any {
	body := map[string]any{"contentType": "text", "content": e.Body}
	if s.ignorePrefer || !strings.Contains(r.Header.Get("Prefer"), `outlook.body-content-type="text"`) {
		body = map[string]any{"contentType": "html", "content": "<html><body>" + e.Body + "</body></html>"}
	}
	preview := e.Body
	if len(preview) > 255 {
		preview = preview[:255]
	}
	attendees := []any{}
	for _, a := range e.Attendees {
		x := address(a)
		x["type"] = "required"
		attendees = append(attendees, x)
	}
	return map[string]any{
		"id": e.ID, "subject": e.Title, "start": moment(e.Start), "end": moment(e.End), "attendees": attendees,
		"organizer": address(e.Organizer), "body": body, "bodyPreview": preview, "location": map[string]any{"displayName": e.Location},
	}
}

func (m *mailbox) calendarOf(id string) *calendar { return m.calendar[id] }

func (s *Server) view(r *http.Request, who, id string) answer {
	m, a, is := s.open(r, who, "Calendars.Read", "Calendars.ReadWrite")
	if !is {
		return a
	}
	q := r.URL.Query()
	if !known(q, "startDateTime", "endDateTime", "$select", "$orderby", "$top") {
		return failed(400, "BadRequest", "Invalid parameter")
	}
	start, err1 := time.Parse(time.RFC3339, q.Get("startDateTime"))
	end, err2 := time.Parse(time.RFC3339, q.Get("endDateTime"))
	top, err3 := strconv.Atoi(q.Get("$top"))
	if err1 != nil || err2 != nil || !end.After(start) || err3 != nil || top < 1 || top > 1000 ||
		(q.Get("$orderby") != "" && q.Get("$orderby") != "start/dateTime") {
		return failed(400, "ErrorInvalidRequest", "Invalid request")
	}
	c := m.calendarOf(id)
	if c == nil {
		return failed(404, "ErrorItemNotFound", "The specified object was not found in the store.")
	}
	var found []*Event
	for _, e := range c.events {
		if e.Start.Before(end) && e.End.After(start) {
			found = append(found, e)
		}
	}
	slices.SortStableFunc(found, func(a, b *Event) int { return a.Start.Compare(b.Start) })
	var items []any
	for _, e := range found[:min(top, len(found))] {
		item, valid := project(s.eventWire(m, c, e, r), q.Get("$select"), eventFields)
		if !valid {
			return failed(400, "BadRequest", "Could not find a property named in $select.")
		}
		items = append(items, item)
	}
	if items == nil {
		items = []any{}
	}
	out := map[string]any{"value": items}
	if len(found) > top {
		out["@odata.nextLink"] = "https://graph.microsoft.com" + r.URL.EscapedPath() + "?" + url.Values{"$skip": {strconv.Itoa(top)}}.Encode()
	}
	return ok(out)
}

func (s *Server) event(r *http.Request, who, calendarID, id string) answer {
	m, a, is := s.open(r, who, "Calendars.Read", "Calendars.ReadWrite")
	if !is {
		return a
	}
	q := r.URL.Query()
	if !known(q, "$select", "$expand") || (q.Get("$expand") != "" && q.Get("$expand") != "calendar($select=id)") {
		return failed(400, "BadRequest", "Invalid parameter")
	}
	var found *calendar
	var event *Event
	for _, c := range m.calendar {
		for _, e := range c.events {
			if e.ID == id && (c.id == calendarID || s.loose) {
				found, event = c, e
			}
		}
	}
	if m.calendarOf(calendarID) == nil || event == nil {
		return failed(404, "ErrorItemNotFound", "The specified object was not found in the store.")
	}
	item, valid := project(s.eventWire(m, found, event, r), q.Get("$select"), eventFields)
	if !valid {
		return failed(400, "BadRequest", "Could not find a property named in $select.")
	}
	if q.Get("$expand") != "" {
		item["calendar"] = map[string]any{"id": found.id}
	}
	return ok(item)
}

type wireTime struct {
	DateTime string `json:"dateTime"`
	TimeZone string `json:"timeZone"`
}

func (w wireTime) parse() (time.Time, bool) {
	t, err := time.Parse("2006-01-02T15:04:05", w.DateTime)
	return t, err == nil && w.TimeZone == "UTC"
}

func (s *Server) create(r *http.Request, who, calendarID string, body []byte) answer {
	m, a, is := s.open(r, who, "Calendars.ReadWrite")
	if !is {
		return a
	}
	var in struct {
		Subject string `json:"subject"`
		Body    *struct {
			ContentType string `json:"contentType"`
			Content     string `json:"content"`
		} `json:"body"`
		Start    wireTime `json:"start"`
		End      wireTime `json:"end"`
		Location *struct {
			DisplayName string `json:"displayName"`
		} `json:"location"`
		Attendees []struct {
			EmailAddress struct {
				Address string `json:"address"`
				Name    string `json:"name"`
			} `json:"emailAddress"`
			Type string `json:"type"`
		} `json:"attendees"`
		AllowNewTimeProposals bool `json:"allowNewTimeProposals"`
		IsOnlineMeeting       bool `json:"isOnlineMeeting"`
		IsReminderOn          bool `json:"isReminderOn"`
	}
	if r.URL.RawQuery != "" || !strict(r, body, &in) {
		return failed(400, "ErrorInvalidRequest", "Invalid request")
	}
	start, ok1 := in.Start.parse()
	end, ok2 := in.End.parse()
	c := m.calendarOf(calendarID)
	switch {
	case c == nil:
		return failed(404, "ErrorItemNotFound", "The specified object was not found in the store.")
	case !ok1 || !ok2 || !end.After(start) || in.Subject == "":
		return failed(400, "ErrorInvalidRequest", "Invalid event")
	}
	e := &Event{ID: s.next(), Title: in.Subject, Start: start, End: end, Organizer: m.address}
	if in.Body != nil {
		e.Body = in.Body.Content
	}
	if in.Location != nil {
		e.Location = in.Location.DisplayName
	}
	for _, x := range in.Attendees {
		if !strings.Contains(x.EmailAddress.Address, "@") {
			return failed(400, "ErrorInvalidRecipients", "At least one attendee is not valid.")
		}
		e.Attendees = append(e.Attendees, x.EmailAddress.Address)
	}
	c.events = append(c.events, e)
	// Microsoft mails an invitation to every attendee, and this cannot be turned off.
	for _, to := range e.Attendees {
		s.invitations = append(s.invitations, Invitation{Calendar: calendarID, Event: e.ID, From: m.address, To: to, Subject: e.Title})
	}
	return answer{201, map[string]any{"id": e.ID, "subject": e.Title}}
}
