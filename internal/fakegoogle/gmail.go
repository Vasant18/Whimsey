package fakegoogle

import (
	"bytes"
	"encoding/base64"
	"io"
	"mime"
	"net/http"
	"net/mail"
	"slices"
	"strconv"
	"strings"
)

// Message is one message of the mailbox.
type Message struct {
	ID                      string
	Labels                  []string
	From, To, Subject, Text string
	HTML                    string
	Attachments             []string // file names
}

// Delivered is what became of one sent message or saved draft, as a mail
// program reads it.
type Delivered struct {
	ID            string
	From          string
	To, Cc, Bcc   []string
	Recipients    []string // everyone who gets it
	Subject, Text string
	Headers       []string // names, sorted
}

// Add puts a message in the mailbox and returns its ID.
func (s *Server) Add(m Message) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if m.ID == "" {
		m.ID = s.next()
	}
	s.messages = append(s.messages, &m)
	return m.ID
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

// Labels are the labels a message has now.
func (s *Server) Labels(id string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if m := s.message(id); m != nil {
		return slices.Clone(m.Labels)
	}
	return nil
}

func (s *Server) message(id string) *Message {
	for _, m := range s.messages {
		if m.ID == id {
			return m
		}
	}
	return nil
}

func (s *Server) gmail(r *http.Request, path []string, body []byte) answer {
	switch {
	case r.Method == http.MethodGet && len(path) == 1 && path[0] == "messages":
		if a, is := s.allowed(r, "gmail.readonly", "gmail.modify"); !is {
			return a
		}
		return s.search(r)
	case r.Method == http.MethodGet && len(path) == 2 && path[0] == "messages":
		if a, is := s.allowed(r, "gmail.readonly", "gmail.modify"); !is {
			return a
		}
		if !known(r.URL.Query(), "format") || r.URL.Query().Get("format") != "full" {
			return failed(400, "Invalid format")
		}
		m := s.message(path[1])
		if m == nil {
			return failed(404, "Requested entity was not found.")
		}
		return ok(full(m))
	case r.Method == http.MethodPost && len(path) == 2 && path[0] == "messages" && path[1] == "send":
		if a, is := s.allowed(r, "gmail.send", "gmail.compose", "gmail.modify"); !is {
			return a
		}
		var in struct {
			Raw string `json:"raw"`
		}
		if r.URL.RawQuery != "" || !strict(r, body, &in) {
			return failed(400, "Invalid request")
		}
		d, is := parse(in.Raw)
		if !is || len(d.Recipients) == 0 {
			return failed(400, "Recipient address required")
		}
		d.ID = s.next()
		s.delivered = append(s.delivered, d)
		s.messages = append(s.messages, &Message{ID: d.ID, Labels: []string{"SENT"}, From: d.From,
			To: strings.Join(d.To, ", "), Subject: d.Subject, Text: d.Text})
		return ok(map[string]any{"id": d.ID, "threadId": d.ID, "labelIds": []string{"SENT"}})
	case r.Method == http.MethodPost && len(path) == 1 && path[0] == "drafts":
		if a, is := s.allowed(r, "gmail.compose", "gmail.modify"); !is {
			return a
		}
		var in struct {
			Message struct {
				Raw string `json:"raw"`
			} `json:"message"`
		}
		if r.URL.RawQuery != "" || !strict(r, body, &in) {
			return failed(400, "Invalid request")
		}
		d, is := parse(in.Message.Raw)
		if !is {
			return failed(400, "Invalid message")
		}
		s.sequence++
		d.ID = "r-" + strconv.Itoa(s.sequence)
		s.drafts = append(s.drafts, d)
		return ok(map[string]any{"id": d.ID, "message": map[string]any{"id": s.next(), "labelIds": []string{"DRAFT"}}})
	case r.Method == http.MethodPost && len(path) == 3 && path[0] == "messages" && path[2] == "modify":
		if a, is := s.allowed(r, "gmail.modify"); !is {
			return a
		}
		return s.modify(r, path[1], body)
	}
	return failed(404, "Not Found")
}

// search knows the terms Whimsey writes: from:, newer_than: and quoted words.
func (s *Server) search(r *http.Request) answer {
	q := r.URL.Query()
	if !known(q, "q", "labelIds", "maxResults", "pageToken", "includeSpamTrash") {
		return failed(400, "Invalid parameter")
	}
	most, err := strconv.Atoi(q.Get("maxResults"))
	if err != nil || most < 1 || most > 500 {
		return failed(400, "Invalid maxResults")
	}
	var found []any
	for _, m := range s.messages {
		if !slices.Contains(m.Labels, q.Get("labelIds")) {
			continue
		}
		matches := true
		for _, term := range strings.Fields(q.Get("q")) {
			switch {
			case strings.HasPrefix(term, "from:"):
				matches = matches && strings.Contains(strings.ToLower(m.From), strings.ToLower(term[5:]))
			case strings.HasPrefix(term, "newer_than:"):
			case len(term) > 2 && term[0] == '"' && term[len(term)-1] == '"':
				matches = matches && strings.Contains(strings.ToLower(m.Subject+" "+m.Text), strings.ToLower(term[1:len(term)-1]))
			default:
				return failed(400, "a term the fake does not know")
			}
		}
		if matches {
			found = append(found, map[string]any{"id": m.ID, "threadId": m.ID})
		}
	}
	from := 0
	if token := q.Get("pageToken"); token != "" {
		if from, err = strconv.Atoi(token); err != nil || from < 0 || from > len(found) {
			return failed(400, "Invalid pageToken")
		}
	}
	out := map[string]any{"resultSizeEstimate": len(found)}
	if to := min(from+most, len(found)); to > from {
		out["messages"] = found[from:to]
		if to < len(found) {
			out["nextPageToken"] = strconv.Itoa(to)
		}
	}
	return ok(out)
}

func full(m *Message) map[string]any {
	part := func(media, text string) map[string]any {
		return map[string]any{"mimeType": media, "filename": "",
			"body": map[string]any{"size": len(text), "data": base64.URLEncoding.EncodeToString([]byte(text))}}
	}
	var parts []any
	if m.Text != "" {
		parts = append(parts, part("text/plain", m.Text))
	}
	if m.HTML != "" {
		parts = append(parts, part("text/html", m.HTML))
	}
	for _, name := range m.Attachments {
		parts = append(parts, map[string]any{"mimeType": "application/octet-stream", "filename": name,
			"body": map[string]any{"attachmentId": "ANGj" + name, "size": 1024}})
	}
	var headers []any
	for _, h := range [][2]string{{"From", m.From}, {"To", m.To}, {"Subject", m.Subject}, {"Date", "Tue, 1 Dec 2026 10:00:00 +0000"}} {
		headers = append(headers, map[string]any{"name": h[0], "value": h[1]})
	}
	return map[string]any{
		"id": m.ID, "threadId": m.ID, "labelIds": m.Labels, "snippet": "", "historyId": "1", "sizeEstimate": len(m.Text),
		"internalDate": "1796119200000",
		"payload":      map[string]any{"mimeType": "multipart/mixed", "filename": "", "headers": headers, "body": map[string]any{"size": 0}, "parts": parts},
	}
}

func (s *Server) modify(r *http.Request, id string, body []byte) answer {
	var in struct {
		Add    []string `json:"addLabelIds"`
		Remove []string `json:"removeLabelIds"`
	}
	if r.URL.RawQuery != "" || !strict(r, body, &in) {
		return failed(400, "Invalid request")
	}
	m := s.message(id)
	if m == nil {
		return failed(404, "Requested entity was not found.")
	}
	for _, l := range append(slices.Clone(in.Add), in.Remove...) {
		if l == "SENT" || l == "DRAFT" || l == "CHAT" {
			return failed(400, "Invalid label")
		}
	}
	m.Labels = slices.DeleteFunc(m.Labels, func(l string) bool { return slices.Contains(in.Remove, l) })
	for _, l := range in.Add {
		if !slices.Contains(m.Labels, l) {
			m.Labels = append(m.Labels, l)
		}
	}
	return ok(map[string]any{"id": m.ID, "threadId": m.ID, "labelIds": m.Labels})
}

// parse reads a raw message as a mail program would: every recipient of To, Cc
// and Bcc gets it.
func parse(raw string) (Delivered, bool) {
	data, err := base64.URLEncoding.DecodeString(raw)
	if err != nil {
		return Delivered{}, false
	}
	m, err := mail.ReadMessage(bytes.NewReader(data))
	if err != nil {
		return Delivered{}, false
	}
	d := Delivered{From: m.Header.Get("From")}
	for name := range m.Header {
		d.Headers = append(d.Headers, name)
	}
	slices.Sort(d.Headers)
	for _, l := range []struct {
		name string
		into *[]string
	}{{"To", &d.To}, {"Cc", &d.Cc}, {"Bcc", &d.Bcc}} {
		for _, value := range m.Header[l.name] {
			list, err := mail.ParseAddressList(value)
			if err != nil {
				return Delivered{}, false
			}
			for _, a := range list {
				*l.into = append(*l.into, a.Address)
				d.Recipients = append(d.Recipients, a.Address)
			}
		}
	}
	if d.Subject, err = new(mime.WordDecoder).DecodeHeader(m.Header.Get("Subject")); err != nil {
		return Delivered{}, false
	}
	var body io.Reader = m.Body
	if strings.EqualFold(m.Header.Get("Content-Transfer-Encoding"), "base64") {
		body = base64.NewDecoder(base64.StdEncoding, body)
	}
	text, err := io.ReadAll(body)
	if err != nil {
		return Delivered{}, false
	}
	d.Text = string(text)
	return d, true
}
