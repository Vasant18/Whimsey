package fakemicrosoft

import (
	"net/http"
	"slices"
	"strings"
)

// profile is what GET /me says, which the broker reads to learn who signed in.
func (s *Server) profile(r *http.Request) answer {
	q := r.URL.Query()
	if !known(q, "$select") || (q.Has("$select") && q.Get("$select") != "userPrincipalName") {
		return failed(400, "BadRequest", "Invalid parameter")
	}
	if _, a, is := s.open(r, "", "User.Read"); !is {
		return a
	}
	if q.Has("$select") {
		return ok(map[string]any{"userPrincipalName": s.app.Account})
	}
	return ok(map[string]any{"id": "00000000-0000-4000-8000-0000000000aa", "userPrincipalName": s.app.Account,
		"mail": s.app.Account, "displayName": "Support"})
}

// open finds the mailbox a request is for, if its token may reach it: a
// delegated token only its own, through /me (who is empty), and an application only a
// mailbox of its role assignment, through /users.
func (s *Server) open(r *http.Request, who string, permissions ...string) (*mailbox, answer, bool) {
	token, found := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	a, issued := s.tokens[token]
	if !found || !issued || !s.clock.Now().Before(a.expires) {
		return nil, failed(401, "InvalidAuthenticationToken", "Access token is empty, expired or not valid."), false
	}
	denied := failed(403, "ErrorAccessDenied", "Access is denied. Check credentials and try again.")
	has := slices.ContainsFunc(permissions, func(p string) bool { return slices.Contains(a.grant.scopes, p) })
	switch {
	case who == "" && a.grant.app:
		return nil, failed(400, "BadRequest", "/me request is only valid with delegated authentication flow."), false
	case who == "":
		if !has {
			return nil, denied, false
		}
		return s.mailbox(s.app.Account), answer{}, true
	case !a.grant.app || !has:
		return nil, denied, false
	}
	now := s.clock.Now()
	var current reach
	for _, c := range s.reach {
		if !c.from.After(now) {
			current = c
		}
	}
	address := strings.ToLower(who)
	if current.mailboxes != nil && !slices.Contains(current.mailboxes, address) {
		return nil, denied, false
	}
	m, exists := s.mailboxes[address]
	if !exists {
		return nil, failed(404, "ErrorInvalidUser", "The requested user is invalid."), false
	}
	return m, answer{}, true
}

func (s *Server) graph(r *http.Request, parts []string, body []byte) answer {
	if len(parts) == 1 && parts[0] == "me" && r.Method == http.MethodGet {
		return s.profile(r)
	}
	var who string
	var rest []string
	switch {
	case parts[0] == "me":
		who, rest = "", parts[1:]
	case parts[0] == "users" && len(parts) >= 3:
		who, rest = parts[1], parts[2:]
	default:
		return failed(404, "ErrorInvalidRequest", "Resource not found for the segment.")
	}
	get, post := r.Method == http.MethodGet, r.Method == http.MethodPost
	switch {
	case get && len(rest) == 3 && rest[0] == "mailFolders" && rest[2] == "messages":
		return s.list(r, who, rest[1])
	case get && len(rest) == 2 && rest[0] == "messages":
		return s.read(r, who, rest[1])
	case post && len(rest) == 1 && rest[0] == "messages":
		return s.draft(r, who, body)
	case post && len(rest) == 1 && rest[0] == "sendMail":
		return s.send(r, who, body)
	case get && len(rest) == 3 && rest[0] == "calendars" && rest[2] == "calendarView":
		return s.view(r, who, rest[1])
	case get && len(rest) == 4 && rest[0] == "calendars" && rest[2] == "events":
		return s.event(r, who, rest[1], rest[3])
	case post && len(rest) == 3 && rest[0] == "calendars" && rest[2] == "events":
		return s.create(r, who, rest[1], body)
	}
	return failed(404, "ErrorInvalidRequest", "Resource not found for the segment.")
}
