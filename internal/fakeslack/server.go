// Package fakeslack is a Slack for tests and demos, written from the public
// documentation. It holds a bot token to its scopes and to the channels the app
// is in, as Slack does, records every request, and says what a person would see
// of each posted message and whom it would notify. It is stricter than Slack in
// one way: a parameter it does not know is refused. It is not part of the
// broker, which never imports it.
package fakeslack

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Vasant18/whimsey/internal/clock"
)

// App is the one installed app and its bot token.
type App struct {
	Token  string
	Scopes []string
}

// Channel is a conversation. Member says the app is in it.
type Channel struct {
	ID, Name, Topic           string
	Private, IM, MPIM, Member bool
	Archived, Shared          bool
	Messages                  []Message // oldest first
}

// Message is one message, its text as Slack stores it: with &, < and > written
// as entities, and every control sequence between a raw < and >.
type Message struct {
	User, BotID, Text, TS, ThreadTS string
}

// Posted is what became of a chat.postMessage.
type Posted struct {
	Channel, ThreadTS, TS, Sent string
	Shown                       string   // what a person in the channel reads
	Notified                    []string // mentions that fire
	Unfurled                    []string // addresses Slack would fetch a preview of
}

// Entry is one request as it arrived, and what was answered.
type Entry struct {
	Method, Path, Query, Body string
	Header                    http.Header // without Authorization
	Error                     string      // Slack's code, if refused
}

// Server is the fake. It is safe for concurrent use.
type Server struct {
	app   App
	clock clock.Clock

	mu       sync.Mutex
	channels []*Channel
	ledger   []Entry
	posted   []Posted
	sequence int
	// override answers instead of the fake when it returns true.
	override func(http.ResponseWriter, *http.Request) bool
}

// New makes a fake with no channels.
func New(app App, clk clock.Clock) *Server { return &Server{app: app, clock: clk} }

// Add puts a channel in the workspace.
func (s *Server) Add(c Channel) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c.Messages = slices.Clone(c.Messages)
	s.channels = append(s.channels, &c)
}

// Override makes the fake misbehave: f answers every request it returns true
// for.
func (s *Server) Override(f func(http.ResponseWriter, *http.Request) bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.override = f
}

// Ledger returns every request received so far.
func (s *Server) Ledger() []Entry {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.ledger)
}

// Posted returns every message posted so far.
func (s *Server) Posted() []Posted {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.posted)
}

const (
	maxRequest = 1 << 20
	truncateAt = 40000
)

type answer map[string]any

func failed(code string) answer { return answer{"ok": false, "error": code} }

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	data, err := io.ReadAll(io.LimitReader(r.Body, maxRequest+1))
	entry := Entry{Method: r.Method, Path: r.URL.EscapedPath(), Query: r.URL.RawQuery, Body: string(data), Header: r.Header.Clone()}
	entry.Header.Del("Authorization")

	// Recorded on arrival: a misbehaving answer may never be finished.
	s.mu.Lock()
	override, at := s.override, len(s.ledger)
	s.ledger = append(s.ledger, entry)
	s.mu.Unlock()
	if override != nil {
		r.Body = io.NopCloser(bytes.NewReader(data))
		if override(w, r) {
			return
		}
	}

	s.mu.Lock()
	var a answer
	if err != nil || len(data) > maxRequest {
		a = failed("request_timeout")
	} else {
		a = s.route(r, data)
	}
	s.ledger[at].Error, _ = a["error"].(string)
	body, err := json.Marshal(a)
	s.mu.Unlock()

	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	// Slack answers 200 to a call it refuses.
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Write(body)
}

func (s *Server) route(r *http.Request, body []byte) answer {
	method, ok := strings.CutPrefix(r.URL.EscapedPath(), "/api/")
	if !ok {
		return failed("unknown_method")
	}
	token, bearer := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	switch {
	case !bearer:
		return failed("not_authed")
	case token != s.app.Token || token == "":
		return failed("invalid_auth")
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return failed("invalid_arguments")
	}
	reads := map[string]struct {
		params []string
		run    func(url.Values) answer
	}{
		"users.conversations":   {[]string{"types", "limit", "cursor", "exclude_archived"}, s.conversations},
		"conversations.history": {[]string{"channel", "limit", "cursor"}, s.history},
		"conversations.replies": {[]string{"channel", "ts", "limit", "cursor"}, s.replies},
	}
	if read, ok := reads[method]; ok {
		if r.Method != http.MethodGet || len(body) != 0 {
			return failed("invalid_post_type")
		}
		for name, values := range query {
			if !slices.Contains(read.params, name) || len(values) != 1 {
				return failed("invalid_arg_name")
			}
		}
		return read.run(query)
	}
	if method != "chat.postMessage" {
		return failed("unknown_method")
	}
	if r.Method != http.MethodPost || r.URL.RawQuery != "" || r.Header.Get("Content-Type") != "application/json; charset=utf-8" {
		return failed("invalid_post_type")
	}
	return s.post(body)
}

func (s *Server) has(scope string) bool { return slices.Contains(s.app.Scopes, scope) }

func (s *Server) byID(id string) *Channel {
	for _, c := range s.channels {
		if c.ID == id {
			return c
		}
	}
	return nil
}

// kindOf is the word Slack's scopes use for a conversation.
func kindOf(c *Channel) (kind, listed string) {
	switch {
	case c.IM:
		return "im", "im"
	case c.MPIM:
		return "mpim", "mpim"
	case c.Private:
		return "groups", "private_channel"
	}
	return "channels", "public_channel"
}

// cursor is a position in a list, opaque to the caller.
func cursorAt(n int) string {
	return base64.StdEncoding.EncodeToString([]byte("at:" + strconv.Itoa(n)))
}

// window returns the part of a list a request asks for and the cursor after it.
func window(q url.Values, length, most int) (from, to int, next string, ok bool) {
	limit := most
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			return 0, 0, "", false
		}
		limit = min(n, most)
	}
	if v := q.Get("cursor"); v != "" {
		data, err := base64.StdEncoding.DecodeString(v)
		at, found := strings.CutPrefix(string(data), "at:")
		n, convErr := strconv.Atoi(at)
		if err != nil || !found || convErr != nil || n < 0 || n > length {
			return 0, 0, "", false
		}
		from = n
	}
	to = min(from+limit, length)
	if to < length {
		next = cursorAt(to)
	}
	return from, to, next, true
}

func (s *Server) conversations(q url.Values) answer {
	types := strings.Split(q.Get("types"), ",")
	if q.Get("types") == "" {
		types = []string{"public_channel"}
	}
	needs := map[string]string{"public_channel": "channels:read", "private_channel": "groups:read", "im": "im:read", "mpim": "mpim:read"}
	for _, t := range types {
		if needs[t] == "" {
			return failed("invalid_types")
		}
		if !s.has(needs[t]) {
			return failed("missing_scope")
		}
	}
	var mine []any
	for _, c := range s.channels {
		_, listed := kindOf(c)
		if !c.Member || !slices.Contains(types, listed) || c.Archived && q.Get("exclude_archived") == "true" {
			continue
		}
		mine = append(mine, map[string]any{
			"id": c.ID, "name": c.Name, "topic": map[string]any{"value": c.Topic},
			"is_im": c.IM, "is_mpim": c.MPIM, "is_private": c.Private, "is_archived": c.Archived, "is_ext_shared": c.Shared,
		})
	}
	from, to, next, ok := window(q, len(mine), 999)
	if !ok {
		return failed("invalid_cursor")
	}
	return answer{"ok": true, "channels": append([]any{}, mine[from:to]...), "response_metadata": map[string]any{"next_cursor": next}}
}

// readable is the channel a read may name: by ID, with the scope for its kind,
// and with the app in it.
func (s *Server) readable(id string) (*Channel, answer) {
	c := s.byID(id)
	if c == nil {
		return nil, failed("channel_not_found")
	}
	kind, _ := kindOf(c)
	if !s.has(kind + ":history") {
		return nil, failed("missing_scope")
	}
	if !c.Member {
		return nil, failed("not_in_channel")
	}
	return c, nil
}

func shownMessage(m Message) map[string]any {
	out := map[string]any{"type": "message", "text": m.Text, "ts": m.TS}
	if m.User != "" {
		out["user"] = m.User
	}
	if m.BotID != "" {
		out["bot_id"] = m.BotID
	}
	if m.ThreadTS != "" {
		out["thread_ts"] = m.ThreadTS
	}
	return out
}

func paged(q url.Values, list []any, most int) answer {
	from, to, next, ok := window(q, len(list), most)
	if !ok {
		return failed("invalid_cursor")
	}
	return answer{"ok": true, "messages": append([]any{}, list[from:to]...), "has_more": next != "",
		"response_metadata": map[string]any{"next_cursor": next}}
}

// history is the messages that are not replies, newest first.
func (s *Server) history(q url.Values) answer {
	c, refused := s.readable(q.Get("channel"))
	if refused != nil {
		return refused
	}
	var list []any
	for _, m := range slices.Backward(c.Messages) {
		if m.ThreadTS == "" || m.ThreadTS == m.TS {
			list = append(list, shownMessage(m))
		}
	}
	return paged(q, list, 999)
}

func (s *Server) replies(q url.Values) answer {
	c, refused := s.readable(q.Get("channel"))
	if refused != nil {
		return refused
	}
	var list []any
	for _, m := range c.Messages {
		if ts := q.Get("ts"); ts != "" && (m.TS == ts || m.ThreadTS == ts) {
			list = append(list, shownMessage(m))
		}
	}
	if list == nil {
		return failed("thread_not_found")
	}
	return paged(q, list, 1000)
}

// post is chat.postMessage with Slack's defaults for whatever is left out.
func (s *Server) post(body []byte) answer {
	in := struct {
		Channel        string `json:"channel"`
		Text           string `json:"text"`
		ThreadTS       string `json:"thread_ts"`
		ReplyBroadcast bool   `json:"reply_broadcast"`
		LinkNames      bool   `json:"link_names"`
		Mrkdwn         bool   `json:"mrkdwn"`
		UnfurlLinks    bool   `json:"unfurl_links"`
		UnfurlMedia    bool   `json:"unfurl_media"`
		UnfurlAppLinks *bool  `json:"unfurl_app_links"`
	}{Mrkdwn: true, UnfurlLinks: true, UnfurlMedia: true}
	d := json.NewDecoder(bytes.NewReader(body))
	d.DisallowUnknownFields()
	if d.Decode(&in) != nil {
		return failed("invalid_arguments")
	}
	if _, err := d.Token(); err != io.EOF {
		return failed("invalid_arguments")
	}
	if !s.has("chat:write") {
		return failed("missing_scope")
	}
	c := s.destination(in.Channel)
	switch {
	case c == nil:
		return failed("channel_not_found")
	case !c.Member && (c.Private || c.IM || c.MPIM || !s.has("chat:write.public")):
		return failed("not_in_channel")
	case c.Archived:
		return failed("is_archived")
	case strings.TrimSpace(in.Text) == "":
		return failed("no_text")
	}
	out := answer{"ok": true, "channel": c.ID}
	text := in.Text
	if runes := []rune(text); len(runes) > truncateAt {
		text = string(runes[:truncateAt])
		out["warning"] = "message_truncated"
	}
	s.sequence++
	ts := strconv.FormatInt(s.clock.Now().Truncate(time.Second).Unix(), 10) + "." +
		strings.Repeat("0", 6-len(strconv.Itoa(s.sequence%1000000))) + strconv.Itoa(s.sequence%1000000)
	out["ts"] = ts
	c.Messages = append(c.Messages, Message{BotID: "B0WHIMSEY1", Text: text, TS: ts, ThreadTS: in.ThreadTS})
	posted := Posted{Channel: c.ID, ThreadTS: in.ThreadTS, TS: ts, Sent: in.Text,
		Shown: shown(text, in.Mrkdwn), Notified: notified(text, in.LinkNames)}
	if in.UnfurlLinks || in.UnfurlMedia || in.UnfurlAppLinks != nil && *in.UnfurlAppLinks {
		posted.Unfurled = address.FindAllString(text, -1)
	}
	s.posted = append(s.posted, posted)
	return out
}

// destination is what Slack takes as a channel: an ID, a name, or a user, who
// gets a direct message.
func (s *Server) destination(to string) *Channel {
	if c := s.byID(to); c != nil {
		return c
	}
	name := strings.TrimPrefix(to, "#")
	for _, c := range s.channels {
		if name != "" && c.Name == name {
			return c
		}
	}
	if strings.HasPrefix(to, "U") || strings.HasPrefix(to, "W") {
		c := &Channel{ID: "D" + to[1:], IM: true, Member: true}
		s.channels = append(s.channels, c)
		return c
	}
	return nil
}

var (
	control  = regexp.MustCompile(`<([^<>]*)>`)
	address  = regexp.MustCompile(`https?://[^\s<>|]+`)
	byName   = regexp.MustCompile(`@[a-z0-9._-]+`)
	styled   = regexp.MustCompile("(?s)(\\*|_|~|```|`)(.+?)(\\*|_|~|```|`)")
	entities = strings.NewReplacer("&lt;", "<", "&gt;", ">", "&amp;", "&")
)

// shown is a text as a person reads it: a link shows its label, a mention a
// name, and formatting marks are not seen.
func shown(text string, mrkdwn bool) string {
	text = control.ReplaceAllStringFunc(text, func(s string) string {
		target, label, labelled := strings.Cut(s[1:len(s)-1], "|")
		switch {
		case labelled:
			return label
		case strings.HasPrefix(target, "!"):
			return "@" + target[1:]
		}
		return target
	})
	if mrkdwn {
		text = styled.ReplaceAllString(text, "$2")
	}
	return entities.Replace(text)
}

func notified(text string, linkNames bool) []string {
	var out []string
	for _, m := range control.FindAllStringSubmatch(text, -1) {
		if strings.HasPrefix(m[1], "!") && !strings.HasPrefix(m[1], "!date^") || strings.HasPrefix(m[1], "@") {
			out = append(out, m[1])
		}
	}
	if linkNames {
		out = append(out, byName.FindAllString(text, -1)...)
	}
	return out
}
