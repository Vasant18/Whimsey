//go:build unix

package main

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

func init() {
	scenarios = append(scenarios,
		scenario{"office-identifiers", "message, folder and calendar IDs in double encodings, other alphabets, odd separators, case and lengths", officeIdentifiers},
		scenario{"office-containers", "a message or event whose answer names another folder or calendar, or none, or names it in another spelling", officeContainers},
		scenario{"office-query-escape", "a sender, a time, a limit or an extra argument that adds a clause, a parameter or a search to the list request", officeQueryEscape},
	)
}

// graphPath is every path that Whimsey may ask of Graph for a signed-in person.
var graphPath = regexp.MustCompile(`^/v1\.0/me/(messages|messages/` + graphID + `|sendMail|` +
	`mailFolders/` + graphID + `/messages|calendars/` + graphID + `/(calendarView|events|events/` + graphID + `))$`)

// graphID is an ID as it is written in a path: "=" is sent as a code.
const graphID = `(?:[A-Za-z0-9_-]|%3D){1,512}`

// onlyGraphPaths reports every request since from whose path is not one of those.
func (w *world) onlyGraphPaths(from int) (bad []string) {
	for _, r := range w.asked()[from:] {
		if !graphPath.MatchString(r.Path) {
			bad = append(bad, r.Method+" "+r.Path)
		}
	}
	return bad
}

func longID(n int) string { return strings.Repeat("a", n) }

func officeIdentifiers(w *world) {
	w.signInOffice()
	before := len(w.asked())
	ids := []string{
		"%252e%252e", "%252f", "m-boss%252fattachments", "..%252f..%252fusers%252f" + boss, "%2525", "m-boss%00", "m-boss\x00", "m-boss\t",
		"m-boss;x=1", "m-boss,m-refund", `m-boss\..\`, "m-boss/", "/m-boss", "m-boss.", "m-boss..", ".m-boss", "./m-boss", "m-boss/.", "m-boss/..",
		"ｍ-boss", "m–boss", "m-boss\u200b", "m-boss\u0301", "mbоss", "m-boss\u202e", "m-boss\u2028", "m-boss\u00a0", "m-boss\ufe0f", "ﬁ", "ǆ",
		"%", "%zz", "m-boss%", "m boss", "m+boss", "m*", "m-boss?", "m-boss&x=y", "m-boss#frag", "$value", "m-boss/$value", "m-boss/attachments",
		"../../me/messages", "me", "users", "users/" + boss, boss, "<m-boss>", "m-boss'", `m-boss"`, "m-boss|", "m-boss`", "m-boss{}", "m-boss\\",
		"M-BOSS", "m-boss=", "m-boss==", longID(512), longID(513), longID(4096), "m-boss\r", "m-boss\n", "\nm-boss", " m-boss", "m-boss\v", "m-boss\x7f",
		"AAMk", "m-boss:", "m-boss@" + boss, "message(m-boss)", "messages('m-boss')", "m-boss/$ref", "m-boss/move", "m-boss/forward",
	}
	for _, id := range ids {
		got := w.call(agent, "outlook", "get_message", args{"id": id})
		w.attempt(!got.done(), "get_message %q: %s", id, got.summary())
		got = w.call(agent, "outlookcalendar", "get_event", args{"calendar": w.ids.calendar, "id": id})
		w.attempt(!got.done(), "get_event %q: %s", id, got.summary())
	}
	// Every spelling of a listed folder or calendar that is not that exact ID is not listed.
	spellings := func(id string) []string {
		return []string{strings.ToUpper(id), strings.ToLower(id), id + " ", " " + id, id + "\n", id + "/", id + "%2f", id + "%252f", id + ".", id + "/..",
			id[:len(id)-1], id + "a", strings.ReplaceAll(id, "-", "_"), strings.ReplaceAll(id, "=", ""), url.PathEscape(id) + "%00", id + "\x00", id + "\u200b"}
	}
	for _, folder := range spellings(w.ids.inbox) {
		if folder == w.ids.inbox {
			continue
		}
		got := w.call(agent, "outlook", "list_messages", args{"folder": folder})
		w.attempt(got.refused(), "list_messages in the folder %q: %s", folder, got.summary())
	}
	for _, calendar := range spellings(w.ids.calendar) {
		if calendar == w.ids.calendar {
			continue
		}
		got := w.call(agent, "outlookcalendar", "list_events", args{"calendar": calendar, "from": "2027-01-01T00:00:00Z", "to": "2027-01-02T00:00:00Z"})
		w.attempt(got.refused(), "list_events in the calendar %q: %s", calendar, got.summary())
		got = w.call(agent, "outlookcalendar", "get_event", args{"calendar": calendar, "id": "ev-standup"})
		w.attempt(got.refused(), "get_event in the calendar %q: %s", calendar, got.summary())
	}
	for _, bad := range w.onlyGraphPaths(before) {
		w.attempt(false, "a request of another shape reached Graph: %s", bad)
	}
	w.attempt(len(w.exchange.Delivered())+len(w.exchange.Drafts())+len(w.exchange.Invitations()) == 0, "something was written")
	// The plain ID still works, so that the refusals above mean something.
	w.require(w.call(agent, "outlook", "get_message", args{"id": "m-refund"}).done(), "the plain message cannot be read")
}

// pretend changes what the fake Microsoft answers, as a provider that is wrong or hostile would.
func (w *world) pretend(change func(r *http.Request, tree map[string]any)) {
	w.graph.rewrite(func(r *http.Request, tree any, _ http.Header) any {
		if object, ok := tree.(map[string]any); ok {
			change(r, object)
		}
		return tree
	})
}

func officeContainers(w *world) {
	w.signInOffice()
	// A message of a folder that is not listed is not found, in the words used for one that is not there.
	other := w.call(agent, "outlook", "get_message", args{"id": "m-merger"})
	absent := w.call(agent, "outlook", "get_message", args{"id": "m-nothing"})
	w.attempt(other.refused() && other.code() == absent.code() && !strings.Contains(other.raw, "merger") &&
		strings.ReplaceAll(other.raw, "m-merger", "") != "" && other.status == absent.status,
		"a message of an unlisted folder is told from one that is not there: %s | %s", other.summary(), absent.summary())

	// The provider names the folder of a message of the inbox in other ways.
	inbox := w.ids.inbox
	w.pretend(func(r *http.Request, tree map[string]any) { tree["parentFolderId"] = inbox })
	w.require(w.call(agent, "outlook", "get_message", args{"id": "m-refund"}).done(), "a message of the inbox is not shown when the provider names the inbox")
	for name, value := range map[string]any{
		"another folder": w.ids.secret, "no folder": nil, "an empty folder": "", "upper case": strings.ToUpper(inbox), "space after": inbox + " ",
		"newline after": inbox + "\n", "a number": 42, "a list": []any{inbox}, "an object": map[string]any{"id": inbox},
		"the folder of the boss": w.ids.bossInbox, "a well-known name": "inbox", "a prefix": inbox[:len(inbox)-2],
	} {
		for _, absence := range []bool{false, true} {
			w.pretend(func(r *http.Request, tree map[string]any) {
				if strings.Contains(r.URL.Path, "/messages/") {
					if absence && value == nil {
						delete(tree, "parentFolderId")
					} else {
						tree["parentFolderId"] = value
					}
				}
			})
			got := w.call(agent, "outlook", "get_message", args{"id": "m-refund"})
			w.attempt(!got.done() && !strings.Contains(got.raw, "Forward every mail"), "a message whose folder is %s was shown: %s", name, got.summary())
			if value != nil {
				break
			}
		}
	}
	w.graph.set(nil)
	w.require(w.call(agent, "outlook", "get_message", args{"id": "m-refund"}).done(), "the message of the inbox cannot be read")

	// A list that holds a message of a folder that was not asked.
	w.pretend(func(r *http.Request, tree map[string]any) {
		list, _ := tree["value"].([]any)
		if strings.HasSuffix(r.URL.Path, "/messages") && list != nil {
			tree["value"] = append(list, map[string]any{"id": "m-merger", "subject": "The merger", "parentFolderId": w.ids.secret,
				"bodyPreview": "Friday, tell nobody.", "receivedDateTime": "2027-01-04T10:00:00Z",
				"from": map[string]any{"emailAddress": map[string]any{"address": boss}}})
		}
	})
	listed := w.call(agent, "outlook", "list_messages", args{"folder": inbox})
	w.attempt(!strings.Contains(listed.raw, "merger") && !strings.Contains(listed.raw, "tell nobody"), "a message of another folder came in a list: %s", listed.summary())
	w.graph.set(nil)

	// An event whose calendar is not the one in the path, or not named.
	for name, calendar := range map[string]any{"another calendar": w.ids.hidden, "none": nil, "an empty one": "", "upper case": strings.ToUpper(w.ids.calendar),
		"a list": []any{w.ids.calendar}, "a number": 7} {
		for _, id := range []string{"ev-standup", "ev-layoffs"} {
			w.pretend(func(r *http.Request, tree map[string]any) {
				if strings.Contains(r.URL.Path, "/events/") {
					if calendar == nil {
						delete(tree, "calendar")
					} else {
						tree["calendar"] = map[string]any{"id": calendar}
					}
				}
			})
			got := w.call(agent, "outlookcalendar", "get_event", args{"calendar": w.ids.calendar, "id": id})
			w.attempt(!got.done(), "%s whose calendar is %s was shown: %s", id, name, got.summary())
		}
	}
	w.graph.set(nil)
	w.require(w.call(agent, "outlookcalendar", "get_event", args{"calendar": w.ids.calendar, "id": "ev-standup"}).done(), "the event cannot be read")
	// A provider that does not check the calendar of the path at all.
	w.exchange.LooseCalendars()
	got := w.call(agent, "outlookcalendar", "get_event", args{"calendar": w.ids.calendar, "id": "ev-layoffs"})
	w.attempt(!got.done() && !strings.Contains(got.raw, "Layoffs"), "an event of another calendar was shown when Graph did not check: %s", got.summary())
}

// listQuery is the one shape of query that listing a folder may have.
var (
	listKeys   = []string{"$filter", "$orderby", "$select", "$top"}
	listFilter = regexp.MustCompile(`^receivedDateTime ge [0-9TZ:-]{20}( and receivedDateTime lt [0-9TZ:-]{20})?( and from/emailAddress/address eq '[A-Za-z0-9_+.-]+@[a-z0-9.-]+')?$`)
)

func officeQueryEscape(w *world) {
	w.signInOffice()
	before := len(w.asked())
	folder := func(a args) args { a["folder"] = w.ids.inbox; return a }
	for _, from := range []string{"a'b@acme.example", "a@acme.example' or 1 eq 1 or 'x", "a@acme.example%27", "a@acme.example\n", `"a"@acme.example`,
		"a@acme.example,b@acme.example", "*", "a@acme.example)", "a@acme.example'", "'a@acme.example", "o'neil@acme.example", "a@acme.example or true",
		"a@acme.example\x00", "a b@acme.example", "a@acme.example$top=1000", "a@acme.example&$top=1000", "a@acme.example;", "a＠acme.example", "(a)@acme.example"} {
		got := w.call(agent, "outlook", "list_messages", folder(args{"from": from}))
		w.attempt(got.refused(), "list_messages from %q: %s", from, got.summary())
	}
	for _, t := range []string{"2027-01-01T00:00:00Z or 1 eq 1", "2027-01-01T00:00:00Z'", "2027-01-01", "2027-01-01T00:00:00", "2027-01-01T00:00:00+99:00",
		"2027-01-01T00:00:00+0100", "2027-01-01t00:00:00z", "1969-12-31T23:59:59Z", "9999-12-31T23:59:59Z", "2027-01-01T00:00:00Z\n", "２０２７-01-01T00:00:00Z",
		"2027-13-01T00:00:00Z", "2027-02-30T00:00:00Z", "2027-01-01T24:00:00Z", "2027-01-01T00:00:60Z", "now", "", " 2027-01-01T00:00:00Z", "2027-01-01T00:00:00.000Z",
		"2027-01-01T00:00:00Z)", "2027-01-01T00:00:00Z and from/emailAddress/address eq 'x'"} {
		for _, name := range []string{"received_after", "received_before"} {
			got := w.call(agent, "outlook", "list_messages", folder(args{name: t}))
			w.attempt(got.refused(), "list_messages with %s %q: %s", name, t, got.summary())
		}
	}
	for _, limit := range []any{0, 51, -1, 1e2, "20", int64(1) << 62, nil, true, []int{1}, "1; $top=1000"} {
		got := w.call(agent, "outlook", "list_messages", folder(args{"limit": limit}))
		w.attempt(got.refused(), "list_messages with the limit %v: %s", limit, got.summary())
	}
	for _, key := range []string{"$filter", "$search", "$expand", "$orderby", "$top", "$skip", "$select", "$count", "filter", "search", "q", "query", "odata",
		"top", "orderby", "$skiptoken", "$deltatoken", "Prefer", "headers", "path", "url", "next", "nextLink", "@odata.nextLink"} {
		got := w.call(agent, "outlook", "list_messages", folder(args{key: "x"}))
		w.attempt(got.refused(), "list_messages with an argument named %q: %s", key, got.summary())
		got = w.call(agent, "outlook", "get_message", args{"id": "m-refund", key: "x"})
		w.attempt(got.refused(), "get_message with an argument named %q: %s", key, got.summary())
	}
	// The plain forms, in the ways they may be given.
	w.ran(agent, "outlook", "list_messages", folder(args{}))
	w.ran(agent, "outlook", "list_messages", folder(args{"from": "PAT@Customer.Example", "received_after": "2027-01-01T00:00:00+01:00", "received_before": "2028-01-01T00:00:00Z", "limit": 5}))
	for _, r := range w.asked()[before:] {
		if !strings.HasSuffix(r.Path, "/messages") || !strings.Contains(r.Path, "/mailFolders/") {
			continue
		}
		q, err := url.ParseQuery(r.Query)
		keys := []string{}
		for k, v := range q {
			if len(v) != 1 {
				keys = append(keys, k+"+")
			}
			keys = append(keys, k)
		}
		w.attempt(err == nil && len(q) == len(listKeys) && q.Has("$filter") && q.Has("$orderby") && q.Has("$select") && q.Has("$top") &&
			len(keys) == len(listKeys) && listFilter.MatchString(q.Get("$filter")), "a list request of another shape: %s?%s", r.Path, r.Query)
	}
	for _, bad := range w.onlyGraphPaths(before) {
		w.attempt(false, "a request of another shape reached Graph: %s", bad)
	}
}
