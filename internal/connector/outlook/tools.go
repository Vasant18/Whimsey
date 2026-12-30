package outlook

import (
	"errors"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/graph"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/schema"
)

const (
	defaultLimit = 20
	mostLimit    = 50
	// Graph orders by what a filter names first, so one always names the time.
	epoch = "1970-01-01T00:00:00Z"
	// What Graph is asked to leave out of an answer: everything else.
	listFields = "id,receivedDateTime,hasAttachments,subject,bodyPreview,from,parentFolderId"
	readFields = "id,from,toRecipients,ccRecipients,receivedDateTime,subject,body,bodyPreview,hasAttachments,parentFolderId"
)

var recipientLists = []string{"to", "cc", "bcc"}

var (
	text = graph.Text
	list = graph.List
	get  = graph.Get
	post = graph.Post
)

func addressList(description string) *schema.Schema {
	return list(description+", each one address as local@domain with no name", graph.MaxList, text("an email address", 254))
}

func folderArg() *schema.Schema {
	return text("the ID of a folder the connection allows, as Graph names it on a message (parentFolderId)", 512)
}

func readable(s graph.Settings) bool { return len(s.Folders) > 0 }

var kinds = []*graph.Kind{
	{
		Name: "list_messages", Right: "Mail.Read", Risk: model.RiskRead, Offered: readable,
		Description: "List the messages of one allowed folder, newest first. Page with received_before",
		Args: map[string]*schema.Schema{
			"folder":          folderArg(),
			"from":            text("the sender's address", 254),
			"received_after":  text("only messages after this time, such as 2027-01-04T00:00:00Z", 25),
			"received_before": text("only messages before this time; the received of the last message of a full page", 25),
			"limit":           {Type: schema.Integer, Description: "how many, 1 to 50; 20 if not given", Minimum: new(int64(1)), Maximum: new(int64(mostLimit))},
		},
		Required:  []string{"folder"},
		Effect:    []string{"folder", "from", "received_after", "received_before", "limit"},
		Defaulted: []string{"from", "received_after", "received_before"},
		Result: []string{"messages.id", "messages.from", "messages.subject", "messages.received", "messages.preview",
			"messages.has_attachments", "more"},
		Render: renderList, Valid: validList, Request: listRequest, Filter: listAnswer,
	},
	{
		Name: "get_message", Right: "Mail.Read", Risk: model.RiskRead, Offered: readable, Missing: true,
		Description: "Read the addresses, subject and plain text of one message in an allowed folder",
		Args:        map[string]*schema.Schema{"id": text("the ID of a message", 512)},
		Required:    []string{"id"}, Effect: []string{"id"},
		Result: []string{"id", "from", "to", "cc", "received", "subject", "text", "preview", "has_attachments"},
		Render: func(args schema.Value, _ graph.Call, f map[string]any) (bool, error) {
			id, _ := args.Get("id").Text()
			if !graph.ValidID(id) {
				return false, graph.Bound("id", "the ID is not one a result gave")
			}
			f["id"] = id
			return false, nil
		},
		Valid: func(key string, v any) bool { s, _ := v.(string); return key == "id" && graph.ValidID(s) },
		Request: func(f graph.Fields) (model.Request, error) {
			q := url.Values{"$select": {readFields}}
			prefer := map[string]string{"Prefer": `outlook.body-content-type="text"`}
			return get(f.Text("mailbox"), q, prefer, model.Lit("messages"), model.Arg(f.Text("id"))), nil
		},
		Filter: messageAnswer,
	},
	composing("create_draft", "Mail.ReadWrite", "Save a plain text email as a draft in the Drafts folder. No attachments",
		func(mailbox string, m message) (model.Request, error) {
			return post(mailbox, m, model.Lit("messages"))
		}, draftAnswer),
	composing("send_message", "Mail.Send", "Send a plain text email, and keep a copy in Sent Items. No attachments",
		func(mailbox string, m message) (model.Request, error) {
			return post(mailbox, sendMail{m, true}, model.Lit("sendMail"))
		}, sentAnswer),
}

type address struct {
	Address string `json:"address"`
}

type recipient struct {
	EmailAddress address `json:"emailAddress"`
}

type body struct {
	ContentType string `json:"contentType"`
	Content     string `json:"content"`
}

// message is all that is given to Graph of a mail: no sender, header,
// attachment, receipt, importance or flag, and a body that is always text.
type message struct {
	Subject string      `json:"subject"`
	Body    body        `json:"body"`
	To      []recipient `json:"toRecipients"`
	Cc      []recipient `json:"ccRecipients"`
	Bcc     []recipient `json:"bccRecipients"`
}

type sendMail struct {
	Message         message `json:"message"`
	SaveToSentItems bool    `json:"saveToSentItems"`
}

func recipientsOf(addresses []string) []recipient {
	out := []recipient{}
	for _, a := range addresses {
		out = append(out, recipient{address{a}})
	}
	return out
}

// composing is create_draft and send_message, which take and show the same.
func composing(name, right, description string, request func(string, message) (model.Request, error),
	filter func(model.Response, graph.Settings) (connector.Result, bool)) *graph.Kind {
	return &graph.Kind{
		Name: name, Right: right, Risk: model.RiskWrite, Description: description,
		Args: map[string]*schema.Schema{
			"to": addressList("who it is to"), "cc": addressList("copies"), "bcc": addressList("blind copies"),
			"subject": text("one line of plain text", graph.MostSubject),
			"body":    text("plain text", graph.MostBody),
		},
		Required:   []string{"subject", "body"},
		Effect:     []string{"from", "to", "cc", "bcc", "subject", "body", "external_recipients"},
		Content:    []string{"subject", "body"},
		Derived:    []string{"from", "external_recipients"},
		FooterKeys: []string{"body"},
		Result:     []string{"id", "accepted"},
		Render:     renderMail, Valid: validMail, Filter: filter,
		Request: func(f graph.Fields) (model.Request, error) {
			if len(f.List("to"))+len(f.List("cc"))+len(f.List("bcc")) == 0 {
				return model.Request{}, errors.New("no recipient")
			}
			return request(f.Text("mailbox"), message{
				Subject: f.Text("subject"), Body: body{"Text", f.Text("body")},
				To: recipientsOf(f.List("to")), Cc: recipientsOf(f.List("cc")), Bcc: recipientsOf(f.List("bcc")),
			})
		},
	}
}

// renderMail writes into the effect every recipient, the sender, and the text
// as it will be sent, footer included.
func renderMail(args schema.Value, c graph.Call, f map[string]any) (bool, error) {
	var lists [][]string
	for _, name := range recipientLists {
		lists = append(lists, graph.Texts(args.Get(name)))
	}
	lists, external, err := c.Recipients.Check(recipientLists, lists)
	if err != nil {
		return false, err
	}
	subject, _ := args.Get("subject").Text()
	if err := checkSubject(subject); err != nil {
		return false, graph.Bound("subject", err.Error())
	}
	if n := utf8.RuneCountInString(subject); n > c.Subject {
		return false, graph.Bound("subject", "the subject has "+strconv.Itoa(n)+" characters, over the limit of "+strconv.Itoa(c.Subject))
	}
	text, _ := args.Get("body").Text()
	if err := connector.CheckText(text); err != nil {
		return false, graph.Bound("body", err.Error())
	}
	if strings.TrimSpace(text) == "" {
		return false, graph.Bound("body", "the text is empty")
	}
	if n := utf8.RuneCountInString(text); n > c.Body {
		return false, graph.Bound("body", "the text has "+strconv.Itoa(n)+" characters, over the limit of "+strconv.Itoa(c.Body))
	}
	if c.Footer {
		if !model.ValidAgentName(c.Agent) {
			return false, graph.Bound("body", "the footer needs the name of the agent")
		}
		text += connector.Footer(c.Agent)
	}
	f["from"] = c.Address
	for i, name := range recipientLists {
		f[name] = graph.AnyList(lists[i])
	}
	f["subject"], f["body"] = subject, text
	f["external_recipients"] = int64(external)
	return external > 0, nil
}

// checkSubject holds a subject to one line that a mail program shows as it is.
// "=?" starts an encoded word, which is shown as something else.
func checkSubject(s string) error {
	switch {
	case connector.CheckLine(s) != nil:
		return errors.New("the subject is one line with no character that cannot be seen")
	case s == "" || strings.TrimSpace(s) != s:
		return errors.New("the subject is empty, or has space at an end")
	case strings.Contains(s, "=?"):
		return errors.New(`the subject cannot hold "=?", which mail programs decode`)
	}
	return nil
}

func validMail(key string, v any) bool {
	if key == "external_recipients" {
		n, ok := v.(int64)
		return ok && n >= 0 && n <= graph.MaxList
	}
	if slices.Contains(recipientLists, key) {
		return graph.Each(v, graph.Address)
	}
	s, ok := v.(string)
	switch {
	case !ok:
		return false
	case key == "from":
		return graph.Address(s)
	case key == "subject":
		return checkSubject(s) == nil && utf8.RuneCountInString(s) <= graph.MostSubject
	case key == "body":
		return connector.CheckText(s) == nil && strings.TrimSpace(s) != "" && len(s) <= 4*graph.MostBody+1024
	}
	return false
}

func renderList(args schema.Value, c graph.Call, f map[string]any) (bool, error) {
	folder, _ := args.Get("folder").Text()
	if !slices.Contains(c.Folders, folder) {
		return false, graph.Bound("folder", "the folder is not one this connection allows to be read")
	}
	from, given := args.Get("from").Text()
	if given {
		a, err := connector.Address(from)
		if err != nil {
			return false, graph.Bound("from", "from is one address, written as local@domain")
		}
		from = a
	}
	var times [2]string
	var moments [2]int64
	for i, name := range []string{"received_after", "received_before"} {
		s, given := args.Get(name).Text()
		if !given {
			continue
		}
		at, ok := graph.Moment(s)
		if !ok {
			return false, graph.Bound(name, name+" is a time with its offset, such as 2027-01-04T00:00:00Z")
		}
		times[i], moments[i] = graph.Stamp(at), at.Unix()
	}
	if times[0] != "" && times[1] != "" && moments[0] >= moments[1] {
		return false, graph.Bound("received_before", "received_before is after received_after")
	}
	limit, given := args.Get("limit").Int()
	if !given {
		limit = defaultLimit
	}
	f["folder"], f["from"], f["received_after"], f["received_before"], f["limit"] = folder, from, times[0], times[1], limit
	return false, nil
}

func validList(key string, v any) bool {
	if key == "limit" {
		n, ok := v.(int64)
		return ok && n >= 1 && n <= mostLimit
	}
	s, ok := v.(string)
	switch {
	case !ok:
		return false
	case key == "folder":
		return graph.ValidContainer(s)
	case key == "from":
		return s == "" || graph.Address(s)
	case key == "received_after" || key == "received_before":
		return s == "" || graph.Stamped(s)
	}
	return false
}

func listRequest(f graph.Fields) (model.Request, error) {
	// An address holds no quote, so it cannot end the string it is in.
	filter := "receivedDateTime ge " + cmp(f.Text("received_after"), epoch)
	if before := f.Text("received_before"); before != "" {
		filter += " and receivedDateTime lt " + before
	}
	if from := f.Text("from"); from != "" {
		filter += " and from/emailAddress/address eq '" + from + "'"
	}
	q := url.Values{
		"$select": {listFields}, "$filter": {filter}, "$orderby": {"receivedDateTime desc"},
		"$top": {strconv.FormatInt(f.Number("limit"), 10)},
	}
	return get(f.Text("mailbox"), q, nil, model.Lit("mailFolders"), model.Arg(f.Text("folder")), model.Lit("messages")), nil
}

func cmp(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
