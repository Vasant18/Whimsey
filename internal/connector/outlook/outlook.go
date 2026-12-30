// Package outlook is the Outlook mail connector, through Microsoft Graph: the
// tools of one mailbox, held to the recipients and folders of a connection. No
// Microsoft permission limits who is written to or which folders are read, so
// both are kept here.
package outlook

import (
	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/graph"
)

const (
	connectorName  = "outlook"
	version        = 1
	defaultSubject = 200
	defaultBody    = 16000
)

// New returns the connector.
func New() connector.Connector {
	return graph.New(connectorName, version, []string{
		"internal_domains", "send_to_domains", "send_to_addresses", "max_recipients", "read_folders", "max_subject", "max_body", "footer",
	}, defaults, kinds)
}

func defaults(s *graph.Settings) error {
	if s.Subject == 0 {
		s.Subject = defaultSubject
	}
	if s.Body == 0 {
		s.Body = defaultBody
	}
	return nil
}
