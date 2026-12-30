// Package outlookcalendar is the Outlook calendar connector, through Microsoft
// Graph. An invitation is mail and cannot be turned off, so attendees are held
// to the recipient bounds of a connection, and every call to the calendars it
// lists.
package outlookcalendar

import (
	"errors"

	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/graph"
)

const (
	connectorName = "outlookcalendar"
	version       = 1
	defaultTitle  = 200
	defaultBody   = 16000
	maxLocation   = 255
)

// New returns the connector.
func New() connector.Connector {
	return graph.New(connectorName, version, []string{
		"internal_domains", "send_to_domains", "send_to_addresses", "max_recipients", "calendars", "max_title", "max_body", "footer",
	}, defaults, kinds)
}

func defaults(s *graph.Settings) error {
	if len(s.Calendars) == 0 {
		return errors.New("calendars lists no calendar, by the ID Graph gives it")
	}
	if s.Title > graph.MostSubject {
		return errors.New("max_title is at most 255, the length of a subject")
	}
	if s.Title == 0 {
		s.Title = defaultTitle
	}
	if s.Body == 0 {
		s.Body = defaultBody
	}
	return nil
}
