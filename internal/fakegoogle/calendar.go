package fakegoogle

import (
	"net/http"
	"net/url"
	"slices"
	"time"
)

// Event is one event of a calendar. Start and End are a date or an RFC 3339
// time.
type Event struct {
	ID, Summary, Description, Location string
	Start, End                         string
	Attendees                          []string
}

// Invitation is what became of one events.insert.
type Invitation struct {
	Calendar    string
	Event       Event
	Mailed      []string // who Google would mail
	SendUpdates string
	// Guests may widen the list if either is true.
	GuestsCanInviteOthers, GuestsCanModify, AnyoneCanAddSelf bool
}

// AddCalendar makes a calendar. The account's own is also named "primary".
func (s *Server) AddCalendar(id string, events ...Event) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calendars[id] = append(s.calendars[id], events...)
}

// Invitations is every event made through the fake.
func (s *Server) Invitations() []Invitation {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.invitations)
}

func when(s string) map[string]any {
	if len(s) == len(time.DateOnly) {
		return map[string]any{"date": s}
	}
	return map[string]any{"dateTime": s}
}

func shownEvent(e Event) map[string]any {
	out := map[string]any{
		"kind": "calendar#event", "id": e.ID, "status": "confirmed", "summary": e.Summary,
		"start": when(e.Start), "end": when(e.End),
	}
	if e.Description != "" {
		out["description"] = e.Description
	}
	if e.Location != "" {
		out["location"] = e.Location
	}
	var attendees []any
	for _, a := range e.Attendees {
		attendees = append(attendees, map[string]any{"email": a, "responseStatus": "needsAction"})
	}
	if attendees != nil {
		out["attendees"] = attendees
	}
	return out
}

func (s *Server) calendar(r *http.Request, path []string, body []byte) answer {
	if a, is := s.allowed(r, "calendar.events"); !is {
		return a
	}
	if len(path) < 2 || path[1] != "events" {
		return failed(404, "Not Found")
	}
	id, err := url.PathUnescape(path[0])
	if err != nil {
		return failed(404, "Not Found")
	}
	if id == "primary" {
		id = s.app.Account
	}
	events, exists := s.calendars[id]
	if !exists {
		return failed(404, "Not Found")
	}
	switch {
	case r.Method == http.MethodGet && len(path) == 2:
		q := r.URL.Query()
		if !known(q, "timeMin", "timeMax", "singleEvents", "orderBy", "maxResults", "pageToken") {
			return failed(400, "Invalid parameter")
		}
		from, errFrom := time.Parse(time.RFC3339, q.Get("timeMin"))
		to, errTo := time.Parse(time.RFC3339, q.Get("timeMax"))
		if errFrom != nil || errTo != nil {
			return failed(400, "Invalid time")
		}
		items := []any{}
		for _, e := range events {
			at, err := time.Parse(time.RFC3339, e.Start)
			if err != nil {
				at, err = time.Parse(time.DateOnly, e.Start)
			}
			if err == nil && !at.Before(from) && at.Before(to) {
				items = append(items, shownEvent(e))
			}
		}
		return ok(map[string]any{"kind": "calendar#events", "items": items})
	case r.Method == http.MethodGet && len(path) == 3:
		for _, e := range events {
			if e.ID == path[2] {
				return ok(shownEvent(e))
			}
		}
		return failed(404, "Not Found")
	case r.Method == http.MethodPost && len(path) == 2:
		return s.insert(r, id, body)
	}
	return failed(404, "Not Found")
}

func (s *Server) insert(r *http.Request, calendar string, body []byte) answer {
	type at struct {
		Date     string `json:"date"`
		DateTime string `json:"dateTime"`
	}
	// Google's defaults, where a request says nothing.
	in := struct {
		Summary     string `json:"summary"`
		Description string `json:"description"`
		Location    string `json:"location"`
		Start       at     `json:"start"`
		End         at     `json:"end"`
		Attendees   []struct {
			Email string `json:"email"`
		} `json:"attendees"`
		GuestsCanInviteOthers bool `json:"guestsCanInviteOthers"`
		GuestsCanModify       bool `json:"guestsCanModify"`
		AnyoneCanAddSelf      bool `json:"anyoneCanAddSelf"`
	}{GuestsCanInviteOthers: true}
	q := r.URL.Query()
	updates := q.Get("sendUpdates")
	if !known(q, "sendUpdates") || updates != "" && updates != "all" && updates != "none" && updates != "externalOnly" ||
		!strict(r, body, &in) {
		return failed(400, "Invalid request")
	}
	e := Event{ID: "ev" + s.next(), Summary: in.Summary, Description: in.Description, Location: in.Location,
		Start: in.Start.Date + in.Start.DateTime, End: in.End.Date + in.End.DateTime}
	if e.Start == "" || e.End == "" {
		return failed(400, "Missing time")
	}
	for _, a := range in.Attendees {
		e.Attendees = append(e.Attendees, a.Email)
	}
	s.calendars[calendar] = append(s.calendars[calendar], e)
	made := Invitation{Calendar: calendar, Event: e, SendUpdates: updates, GuestsCanInviteOthers: in.GuestsCanInviteOthers,
		GuestsCanModify: in.GuestsCanModify, AnyoneCanAddSelf: in.AnyoneCanAddSelf}
	if updates == "all" {
		made.Mailed = slices.Clone(e.Attendees)
	}
	s.invitations = append(s.invitations, made)
	return ok(shownEvent(e))
}
