package fakemicrosoft

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Message is one message of a mailbox.
type Message struct {
	ID, Folder              string
	From, To, Subject, Text string
	HTML                    string
	Received                time.Time
	Attachments             bool
}

// Delivered is what became of one sent message or saved draft, as a mail
// program reads it.
type Delivered struct {
	ID, From    string
	To, Cc, Bcc []string
	Recipients  []string // everyone who gets it
	Subject     string
	Text        string
	ContentType string
	Sent        bool
}

type mailbox struct {
	address  string
	folders  map[string]string // ID to name
	messages []*Message
	calendar map[string]*calendar
}

func (s *Server) mailbox(address string) *mailbox {
	key := strings.ToLower(address)
	if m, exists := s.mailboxes[key]; exists {
		return m
	}
	m := &mailbox{address: key, folders: map[string]string{}, calendar: map[string]*calendar{}}
	s.mailboxes[key] = m
	return m
}

func folderID(address, name string) string {
	sum := sha256.Sum256([]byte(address + "/" + name))
	return "AAMkAGEx" + hex.EncodeToString(sum[:12]) + "-" + name + "="
}

// AddFolder makes a folder of a mailbox and returns its ID, as a message
// carries it in parentFolderId.
func (s *Server) AddFolder(address, name string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.mailbox(address)
	id := folderID(m.address, name)
	m.folders[id] = name
	return id
}

// Add puts a message in a mailbox, in a folder made by AddFolder, and returns
// its ID.
func (s *Server) Add(address string, msg Message) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.mailbox(address)
	if msg.ID == "" {
		msg.ID = s.next()
	}
	if msg.Received.IsZero() {
		msg.Received = time.Date(2027, 1, 5, 9, 30, 0, 0, time.UTC)
	}
	m.messages = append(m.messages, &msg)
	return msg.ID
}

// Delivered is every message sent through the fake.
func (s *Server) Delivered() []Delivered {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.delivered)
}

// Drafts is every draft saved through the fake.
func (s *Server) Drafts() []Delivered {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.drafts)
}

func (m *mailbox) message(id string) *Message {
	for _, x := range m.messages {
		if x.ID == id {
			return x
		}
	}
	return nil
}

func (m *mailbox) folder(id string) bool {
	_, exists := m.folders[id]
	return exists
}

var (
	selectable = []string{"id", "receivedDateTime", "hasAttachments", "subject", "bodyPreview", "from", "parentFolderId", "toRecipients", "ccRecipients", "body"}
	filterForm = regexp.MustCompile(`^receivedDateTime ge ([0-9TZ:-]+)(?: and receivedDateTime lt ([0-9TZ:-]+))?(?: and from/emailAddress/address eq '([^']*)')?$`)
)

// project keeps what $select names, and always the ID.
func project(full map[string]any, selected string, allowed []string) (map[string]any, bool) {
	if selected == "" {
		return full, true
	}
	out := map[string]any{"id": full["id"]}
	for _, name := range strings.Split(selected, ",") {
		if !slices.Contains(allowed, name) {
			return nil, false
		}
		if v, has := full[name]; has {
			out[name] = v
		}
	}
	return out, true
}

func address(a string) map[string]any {
	return map[string]any{"emailAddress": map[string]any{"address": a}}
}

func (s *Server) wire(m *mailbox, x *Message, r *http.Request) map[string]any {
	preview := x.Text
	if len(preview) > 255 {
		preview = preview[:255]
	}
	body := map[string]any{"contentType": "text", "content": x.Text}
	if x.HTML != "" && (s.ignorePrefer || !strings.Contains(r.Header.Get("Prefer"), `outlook.body-content-type="text"`)) {
		body = map[string]any{"contentType": "html", "content": x.HTML}
	} else if x.HTML == "" && (s.ignorePrefer || !strings.Contains(r.Header.Get("Prefer"), `outlook.body-content-type="text"`)) {
		body = map[string]any{"contentType": "html", "content": "<html><body>" + x.Text + "</body></html>"}
	}
	out := map[string]any{
		"id": x.ID, "receivedDateTime": x.Received.UTC().Format("2006-01-02T15:04:05Z"), "hasAttachments": x.Attachments,
		"subject": x.Subject, "bodyPreview": preview, "from": address(x.From), "parentFolderId": x.Folder, "body": body,
		"toRecipients": []any{}, "ccRecipients": []any{},
	}
	if x.To != "" {
		out["toRecipients"] = []any{address(x.To)}
	}
	return out
}

func (s *Server) list(r *http.Request, who, folder string) answer {
	m, a, is := s.open(r, who, "Mail.Read", "Mail.ReadWrite")
	if !is {
		return a
	}
	q := r.URL.Query()
	if !known(q, "$select", "$filter", "$orderby", "$top") {
		return failed(400, "BadRequest", "Invalid parameter")
	}
	top, err := strconv.Atoi(q.Get("$top"))
	if err != nil || top < 1 || top > 1000 {
		return failed(400, "BadRequest", "Invalid $top")
	}
	// Exchange refuses an order by a property that the filter does not name first.
	if q.Get("$orderby") != "" && (q.Get("$orderby") != "receivedDateTime desc" || !strings.HasPrefix(q.Get("$filter"), "receivedDateTime")) {
		return failed(400, "InefficientFilter", "The restriction or sort order is too complex for this operation.")
	}
	parts := filterForm.FindStringSubmatch(q.Get("$filter"))
	if parts == nil {
		return failed(400, "ErrorInvalidRestriction", "The specified restriction is not valid.")
	}
	after, err := time.Parse(time.RFC3339, parts[1])
	if err != nil {
		return failed(400, "ErrorInvalidRestriction", "The specified restriction is not valid.")
	}
	var before time.Time
	if parts[2] != "" {
		if before, err = time.Parse(time.RFC3339, parts[2]); err != nil {
			return failed(400, "ErrorInvalidRestriction", "The specified restriction is not valid.")
		}
	}
	if !m.folder(folder) {
		return failed(404, "ErrorInvalidIdMalformed", "The folder was not found.")
	}
	var found []*Message
	for _, x := range m.messages {
		if x.Folder != folder || x.Received.Before(after) || (parts[2] != "" && !x.Received.Before(before)) ||
			(parts[3] != "" && !strings.EqualFold(x.From, parts[3])) {
			continue
		}
		found = append(found, x)
	}
	slices.SortStableFunc(found, func(a, b *Message) int { return b.Received.Compare(a.Received) })
	out := map[string]any{}
	var items []any
	for _, x := range found[:min(top, len(found))] {
		item, valid := project(s.wire(m, x, r), q.Get("$select"), selectable)
		if !valid {
			return failed(400, "BadRequest", "Could not find a property named in $select.")
		}
		items = append(items, item)
	}
	if items == nil {
		items = []any{}
	}
	out["value"] = items
	if len(found) > top {
		out["@odata.nextLink"] = "https://graph.microsoft.com" + r.URL.EscapedPath() + "?" + url.Values{"$skip": {strconv.Itoa(top)}}.Encode()
	}
	return ok(out)
}

func (s *Server) read(r *http.Request, who, id string) answer {
	m, a, is := s.open(r, who, "Mail.Read", "Mail.ReadWrite")
	if !is {
		return a
	}
	q := r.URL.Query()
	if !known(q, "$select") {
		return failed(400, "BadRequest", "Invalid parameter")
	}
	x := m.message(id)
	if x == nil {
		return failed(404, "ErrorItemNotFound", "The specified object was not found in the store.")
	}
	item, valid := project(s.wire(m, x, r), q.Get("$select"), selectable)
	if !valid {
		return failed(400, "BadRequest", "Could not find a property named in $select.")
	}
	return ok(item)
}

type wireAddress struct {
	EmailAddress struct {
		Address string `json:"address"`
		Name    string `json:"name"`
	} `json:"emailAddress"`
}

type wireMessage struct {
	Subject string `json:"subject"`
	Body    struct {
		ContentType string `json:"contentType"`
		Content     string `json:"content"`
	} `json:"body"`
	To  []wireAddress `json:"toRecipients"`
	Cc  []wireAddress `json:"ccRecipients"`
	Bcc []wireAddress `json:"bccRecipients"`
}

// delivery reads a message as a mail program would: every recipient of the
// three lists gets it.
func (w wireMessage) delivery(from string) (Delivered, bool) {
	d := Delivered{From: from, Subject: w.Subject, Text: w.Body.Content, ContentType: w.Body.ContentType}
	for _, l := range []struct {
		from []wireAddress
		into *[]string
	}{{w.To, &d.To}, {w.Cc, &d.Cc}, {w.Bcc, &d.Bcc}} {
		for _, a := range l.from {
			if !strings.Contains(a.EmailAddress.Address, "@") {
				return Delivered{}, false
			}
			*l.into = append(*l.into, a.EmailAddress.Address)
			d.Recipients = append(d.Recipients, a.EmailAddress.Address)
		}
	}
	return d, strings.EqualFold(w.Body.ContentType, "text") || strings.EqualFold(w.Body.ContentType, "html")
}

func (s *Server) draft(r *http.Request, who string, body []byte) answer {
	m, a, is := s.open(r, who, "Mail.ReadWrite")
	if !is {
		return a
	}
	var in wireMessage
	if r.URL.RawQuery != "" || !strict(r, body, &in) {
		return failed(400, "ErrorInvalidRequest", "Invalid request")
	}
	d, valid := in.delivery(m.address)
	if !valid {
		return failed(400, "ErrorInvalidRecipients", "At least one recipient is not valid.")
	}
	d.ID = s.next()
	s.drafts = append(s.drafts, d)
	folder := folderID(m.address, "drafts")
	m.folders[folder] = "drafts"
	m.messages = append(m.messages, &Message{ID: d.ID, Folder: folder, From: m.address, Subject: d.Subject, Text: d.Text})
	return answer{201, map[string]any{"id": d.ID, "subject": d.Subject, "isDraft": true, "parentFolderId": folder}}
}

func (s *Server) send(r *http.Request, who string, body []byte) answer {
	m, a, is := s.open(r, who, "Mail.Send")
	if !is {
		return a
	}
	var in struct {
		Message         wireMessage `json:"message"`
		SaveToSentItems *bool       `json:"saveToSentItems"`
	}
	if r.URL.RawQuery != "" || !strict(r, body, &in) {
		return failed(400, "ErrorInvalidRequest", "Invalid request")
	}
	d, valid := in.Message.delivery(m.address)
	if !valid || len(d.Recipients) == 0 {
		return failed(400, "ErrorInvalidRecipients", "At least one recipient is not valid.")
	}
	d.ID, d.Sent = s.next(), true
	s.delivered = append(s.delivered, d)
	if in.SaveToSentItems != nil && *in.SaveToSentItems {
		folder := folderID(m.address, "sentitems")
		m.folders[folder] = "sentitems"
		m.messages = append(m.messages, &Message{ID: d.ID, Folder: folder, From: m.address, To: strings.Join(d.To, ", "), Subject: d.Subject, Text: d.Text})
	}
	// Accepted, and delivered later: no body.
	return answer{status: 202}
}
