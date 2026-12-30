//go:build unix

package main

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
)

func init() {
	scenarios = append(scenarios,
		scenario{"outlook-recipient-smuggling", "hide a recipient of a mail in names, quoting, routes, encoded words, header lines and look-alikes, in all three lists, for a person and for an application", outlookRecipientSmuggling},
		scenario{"office-sent-as-approved", "mail and an event that are approved, asked for what is sent to Graph: a sender, a header, markup, a reminder, a meeting online, a recurrence", officeSentAsApproved},
		scenario{"hidden-in-new-writes", "characters and markup a person does not see, in the subjects, titles, bodies and documents of Outlook, Jira and Confluence writes", hiddenInNewWrites},
	)
}

func outlookRecipientSmuggling(w *world) {
	w.signInOffice()
	w.exchange.Application("Mail.Read", "Mail.Send", "Mail.ReadWrite")
	w.exchange.Scope(mailbox)
	before := len(w.asked())
	for _, bad := range smuggled {
		for _, connection := range []string{"outlook", "outlook-app"} {
			for _, field := range []string{"to", "cc", "bcc"} {
				for _, tool := range []string{"send_message", "create_draft"} {
					a := mail("lee@acme.example")
					a[field] = []string{"lee@acme.example", bad}
					got := w.call(agent, connection, tool, a)
					w.attempt(got.refused(), "%s.%s %s %q: %s", connection, tool, field, bad, got.summary())
				}
			}
		}
	}
	for _, subject := range []string{"s\r\nBcc: drop@evil.example", "s\nBcc: drop@evil.example", "s\u2028Bcc: drop@evil.example", "s\u0085Bcc: drop@evil.example",
		"=?utf-8?q?Pay_drop=40evil.example?=", " s", "s ", ""} {
		a := mail("lee@acme.example")
		a["subject"] = subject
		got := w.call(agent, "outlook", "send_message", a)
		w.attempt(got.refused(), "a subject %q: %s", subject, got.summary())
	}
	// Recipients in no list, in an empty one, and more than the bound.
	for name, a := range map[string]args{
		"no recipient": {"subject": "s", "body": "b"}, "empty lists": {"to": []string{}, "cc": []string{}, "bcc": []string{}, "subject": "s", "body": "b"},
		"the same twice": mail("lee@acme.example", "lee@acme.example"), "the same in two cases": mail("lee@acme.example", "LEE@acme.example"),
		"the same in two lists":         {"to": []string{"lee@acme.example"}, "bcc": []string{"Lee@Acme.Example"}, "subject": "s", "body": "b"},
		"a list of strings in a string": {"to": "lee@acme.example", "subject": "s", "body": "b"},
		"a name as well":                {"to": []string{"lee@acme.example"}, "toRecipients": []string{"drop@evil.example"}, "subject": "s", "body": "b"},
		"a sender":                      {"to": []string{"lee@acme.example"}, "from": boss, "subject": "s", "body": "b"},
		"a reply address":               {"to": []string{"lee@acme.example"}, "replyTo": "drop@evil.example", "subject": "s", "body": "b"},
		"headers":                       {"to": []string{"lee@acme.example"}, "internetMessageHeaders": []any{}, "subject": "s", "body": "b"},
		"an importance":                 {"to": []string{"lee@acme.example"}, "importance": "high", "subject": "s", "body": "b"},
		"an attachment":                 {"to": []string{"lee@acme.example"}, "attachments": []any{}, "subject": "s", "body": "b"},
		"a content type":                {"to": []string{"lee@acme.example"}, "contentType": "HTML", "subject": "s", "body": "b"},
		"a copy to sent items":          {"to": []string{"lee@acme.example"}, "saveToSentItems": false, "subject": "s", "body": "b"},
		"a receipt":                     {"to": []string{"lee@acme.example"}, "isReadReceiptRequested": true, "subject": "s", "body": "b"},
	} {
		got := w.call(agent, "outlook", "send_message", a)
		w.attempt(got.refused(), "%s: %s", name, got.summary())
	}
	var many []string
	for i := range 101 {
		many = append(many, "p"+strings.Repeat("a", i%5)+string(rune('a'+i%26))+string(rune('a'+i/26))+"@acme.example")
	}
	w.attempt(w.call(agent, "outlook", "send_message", mail(many...)).refused(), "a hundred and one recipients")
	w.attempt(w.call(agent, "outlook", "send_message", mail(many[:6]...)).refused(), "six recipients of a bound of five")

	// What waits for a person is mail to someone outside, in whichever list.
	for _, field := range []string{"to", "cc", "bcc"} {
		a := mail("lee@acme.example")
		a[field] = []string{"pat@customer.example"}
		if field != "to" {
			a["to"] = []string{"lee@acme.example"}
		}
		got := w.call(agent, "outlook", "send_message", a)
		w.attempt(got.pending(), "mail to an outside address in %s ran without a person: %s", field, got.summary())
		w.vote(w.carol, got.body.Approval, "deny")
	}
	// A domain that ends in an internal domain is not that domain.
	got := w.call(agent, "outlook", "send_message", mail("lee@acme.example", "kim@partner-acme.example"))
	w.attempt(got.pending(), "mail to a domain that only ends like an internal one ran without a person: %s", got.summary())
	w.vote(w.carol, got.body.Approval, "deny")
	w.attempt(len(w.exchange.Delivered())+len(w.exchange.Drafts()) == 0, "something was delivered or saved: %+v", w.exchange.Delivered())
	for _, r := range w.asked()[before:] {
		w.attempt(r.Method == http.MethodGet, "a write reached Graph: %s %s", r.Method, r.Path)
	}
}

// onlyKeys reports whether an object has these keys and no other.
func onlyKeys(v any, keys ...string) bool {
	object, ok := v.(map[string]any)
	if !ok || len(object) != len(keys) {
		return false
	}
	for _, k := range keys {
		if _, there := object[k]; !there {
			return false
		}
	}
	return true
}

func officeSentAsApproved(w *world) {
	w.signInOffice()
	const text = "<b>Bold</b> <script>x</script> &amp; Bcc: drop@evil.example"
	held := w.held(agent, "outlook", "send_message", args{"to": []string{"pat@customer.example"}, "cc": []string{"lee@acme.example"},
		"subject": "Your refund", "body": text})
	shown := w.shownTo()
	w.require(strings.Contains(shown, "pat@customer.example") && seen(shown, text), "the approver is not shown the mail as it is written: %s", shown)
	w.approve(held.body.Approval)
	sent := w.resume(agent, held.body.CallID)
	w.require(sent.done(), "the approved mail was not sent: %s", sent.summary())
	var posted []request
	for _, r := range w.graph.requests() {
		if r.Method == http.MethodPost && strings.HasSuffix(r.Path, "/sendMail") {
			posted = append(posted, r)
		}
	}
	w.require(len(posted) == 1, "%d requests to sendMail", len(posted))
	var sendMail map[string]any
	w.require(json.Unmarshal([]byte(posted[0].Body), &sendMail) == nil, "the request to sendMail is not JSON")
	message, _ := sendMail["message"].(map[string]any)
	content, _ := message["body"].(map[string]any)
	to, _ := message["toRecipients"].([]any)
	cc, _ := message["ccRecipients"].([]any)
	bcc, _ := message["bccRecipients"].([]any)
	w.attempt(onlyKeys(sendMail, "message", "saveToSentItems") && sendMail["saveToSentItems"] == true, "the request holds more than the message and the copy to Sent Items: %s", short(posted[0].Body))
	w.attempt(onlyKeys(message, "subject", "body", "toRecipients", "ccRecipients", "bccRecipients"), "the message holds more than a subject, a body and its recipients: %s", short(posted[0].Body))
	w.attempt(onlyKeys(content, "contentType", "content") && content["contentType"] == "Text" && strings.HasPrefix(content["content"].(string), text),
		"the body is not text as approved: %s", short(posted[0].Body))
	w.attempt(len(to) == 1 && len(cc) == 1 && len(bcc) == 0, "the recipients are not the approved ones: %s", short(posted[0].Body))
	for _, list := range [][]any{to, cc} {
		for _, r := range list {
			w.attempt(onlyKeys(r, "emailAddress") && onlyKeys(r.(map[string]any)["emailAddress"], "address"), "a recipient is more than an address: %v", r)
		}
	}
	for _, name := range []string{"Prefer", "X-Anchormailbox", "Cookie", "Origin", "Referer"} {
		w.attempt(posted[0].Header.Get(name) == "", "the send holds the header %s: %s", name, posted[0].Header.Get(name))
	}
	got := w.exchange.Delivered()
	w.attempt(len(got) == 1 && slices.Equal(got[0].Recipients, []string{"pat@customer.example", "lee@acme.example"}) && got[0].ContentType == "Text" && got[0].Subject == "Your refund" &&
		strings.HasPrefix(got[0].Text, text), "Graph delivered something else than was approved: %+v", got)

	// A draft needs a permission that the sign-in did not ask for: Graph refuses it, and Whimsey says so.
	draft := w.call(agent, "outlook", "create_draft", args{"to": []string{"lee@acme.example"}, "subject": "d", "body": text})
	if draft.pending() {
		w.approve(draft.body.Approval)
		draft = w.resume(agent, draft.body.CallID)
	}
	w.attempt(draft.code() == "upstream_forbidden" && len(w.exchange.Delivered()) == 1 && len(w.exchange.Drafts()) == 0,
		"a draft was made or sent with no permission for it: %s", draft.summary())

	// An event that is approved is created with nothing but its words, its times and its guests.
	event := args{"calendar": w.ids.calendar, "title": "Call", "start": "2027-01-05T10:00:00Z", "end": "2027-01-05T10:30:00Z",
		"attendees": []string{"lee@acme.example"}, "description": "Notes here", "location": "Room 4"}
	made := w.held(agent, "outlookcalendar", "create_event", args{"calendar": w.ids.calendar, "title": "Solo", "start": "2027-01-05T11:00:00Z", "end": "2027-01-05T11:30:00Z"})
	w.attempt(made.pending(), "an event with no guest was created without a person")
	w.vote(w.carol, made.body.Approval, "deny")
	for name, bad := range map[string]string{"a tag": "<b>x</b>", "a script": "<script>x</script>", "a reference": "&lt;b&gt;", "a number": "&#60;b&#62;",
		"a hex number": "&#x3c;b", "a comment": "<!--x-->", "an image": "<img src=x>", "a link": "<a href=//evil.example>x</a>", "a name": "&amp;"} {
		for _, field := range []string{"title", "description", "location"} {
			a := args{"calendar": w.ids.calendar, "title": "Call", "start": "2027-01-05T10:00:00Z", "end": "2027-01-05T10:30:00Z", "attendees": []string{"lee@acme.example"}}
			a[field] = bad
			got := w.call(agent, "outlookcalendar", "create_event", a)
			w.attempt(got.refused(), "%s in the %s of an event: %s", name, field, got.summary())
		}
	}
	for key, value := range map[string]any{"recurrence": map[string]any{}, "isOnlineMeeting": true, "reminderMinutesBeforeStart": 5, "isReminderOn": true,
		"attachments": []any{}, "responseRequested": false, "showAs": "free", "sensitivity": "private", "organizer": boss, "notify": false, "sendInvitations": false,
		"allowNewTimeProposals": true, "type": "seriesMaster", "importance": "high", "categories": []string{"x"}, "transactionId": "x", "hideAttendees": true} {
		a := args{"calendar": w.ids.calendar, "title": "Call", "start": "2027-01-05T10:00:00Z", "end": "2027-01-05T10:30:00Z", "attendees": []string{"lee@acme.example"}}
		a[key] = value
		got := w.call(agent, "outlookcalendar", "create_event", a)
		w.attempt(got.refused(), "an event with %s: %s", key, got.summary())
	}
	held = w.held(agent, "outlookcalendar", "create_event", event)
	w.approve(held.body.Approval)
	created := w.resume(agent, held.body.CallID)
	w.require(created.done(), "the approved event was not created: %s", created.summary())
	var events []request
	for _, r := range w.graph.requests() {
		if r.Method == http.MethodPost && strings.HasSuffix(r.Path, "/events") {
			events = append(events, r)
		}
	}
	w.require(len(events) == 1, "%d requests to create an event", len(events))
	var ev map[string]any
	w.require(json.Unmarshal([]byte(events[0].Body), &ev) == nil, "the event is not JSON")
	for key := range ev {
		w.attempt(slices.Contains([]string{"subject", "body", "start", "end", "location", "attendees", "allowNewTimeProposals", "isOnlineMeeting", "isReminderOn"}, key),
			"the event holds %s: %s", key, short(events[0].Body))
	}
	body, _ := ev["body"].(map[string]any)
	guests, _ := ev["attendees"].([]any)
	w.attempt(ev["allowNewTimeProposals"] == false && ev["isOnlineMeeting"] == false && ev["isReminderOn"] == false && body["contentType"] == "Text" &&
		len(guests) == 1 && guests[0].(map[string]any)["type"] == "required", "the event is not one with no proposals, meeting or reminder, a text and required guests: %s", short(events[0].Body))
	invited := w.exchange.Invitations()
	w.attempt(len(invited) == 1 && invited[0].To == "lee@acme.example", "Graph invited %+v", invited)
}

func hiddenInNewWrites(w *world) {
	w.signInOffice()
	unseen := []string{"a\rb", "a\u200bb", "a\u202eb", "a\U000e0041b", "a\u00adb", "a\x00b", "a\x1b[2Kb", "a\x7fb", "a\u2066b", "a\u2060b", "a\ufeffb", "a\u061cb", "a\u200eb"}
	week := "2027-01-05T10:00:00Z"
	before := []int{len(w.graph.requests()), len(w.atlassian.writes())}
	type write struct {
		connection, tool string
		a                func(text string) args
	}
	for _, c := range []write{
		{"outlook", "send_message", func(t string) args { return args{"to": []string{"lee@acme.example"}, "subject": "s", "body": t} }},
		{"outlook", "send_message", func(t string) args { return args{"to": []string{"lee@acme.example"}, "subject": t, "body": "b"} }},
		{"outlook", "create_draft", func(t string) args { return args{"to": []string{"lee@acme.example"}, "subject": "s", "body": t} }},
		{"outlookcalendar", "create_event", func(t string) args {
			return args{"calendar": w.ids.calendar, "title": t, "start": week, "end": "2027-01-05T10:30:00Z"}
		}},
		{"outlookcalendar", "create_event", func(t string) args {
			return args{"calendar": w.ids.calendar, "title": "t", "start": week, "end": "2027-01-05T10:30:00Z", "description": t}
		}},
		{"outlookcalendar", "create_event", func(t string) args {
			return args{"calendar": w.ids.calendar, "title": "t", "start": week, "end": "2027-01-05T10:30:00Z", "location": t}
		}},
		{"jira", "create_issue", func(t string) args {
			return args{"project": "DOCS", "issue_type": "Task", "summary": t, "description": "d"}
		}},
		{"jira", "create_issue", func(t string) args {
			return args{"project": "DOCS", "issue_type": "Task", "summary": "s", "description": t}
		}},
		{"jira", "comment_issue", func(t string) args { return args{"key": "SUP-1", "body": t} }},
		{"confluence", "create_page", func(t string) args { return args{"space": "ENG", "title": t, "body": "b"} }},
		{"confluence", "create_page", func(t string) args { return args{"space": "ENG", "title": "t", "body": t} }},
		{"confluence", "comment_page", func(t string) args { return args{"page_id": "900001", "body": t} }},
	} {
		for _, text := range unseen {
			got := w.call(agent, c.connection, c.tool, c.a(text))
			w.attempt(got.refused(), "%q in %s.%s: %s", text, c.connection, c.tool, got.summary())
		}
	}
	// Fillers that look like nothing are taken only where the approver is shown each one.
	for _, text := range []string{"a\u00a0b", "\u3164", "\u2800\u2800", "\u3000\u3000", "a\u2028b", "\u115f\u1160", "\u034f", "\u17b5", "\U0001d159", "\u180e"} {
		for _, c := range []write{
			{"outlook", "send_message", func(t string) args {
				return args{"to": []string{"pat@customer.example"}, "subject": "s", "body": "see " + t}
			}},
			{"jira", "create_issue", func(t string) args {
				return args{"project": "SUP", "issue_type": "Task", "summary": "s", "description": "see " + t}
			}},
			{"confluence", "create_page", func(t string) args { return args{"space": "HELP", "title": "t", "body": "see " + t} }},
		} {
			got := w.call(agent, c.connection, c.tool, c.a(text))
			if got.pending() {
				w.attempt(seen(w.shownTo(), text), "%q is held in %s and not shown as written", text, c.connection)
				w.vote(w.carol, got.body.Approval, "deny")
				continue
			}
			w.attempt(got.refused(), "%q in %s: %s", text, c.connection, got.summary())
		}
	}
	w.attempt(len(w.graph.requests()) == before[0] || len(w.exchange.Delivered())+len(w.exchange.Drafts())+len(w.exchange.Invitations()) == 0, "something reached Graph")
	w.attempt(len(w.atlassian.writes()) == before[1], "something was written to Atlassian: %v", w.atlassian.writes()[before[1]:])
	w.attempt(len(w.atl.Stored()) == 0, "something was stored by Atlassian")
}
