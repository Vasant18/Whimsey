package fakeatlassian

import (
	"encoding/base64"
	"net/http"
	"net/url"
	"slices"
	"strconv"
)

// call is one request at the gateway, with the account it is made as.
type call struct {
	s     *Server
	r     *http.Request
	body  []byte
	cloud string
	st    *site
	acct  *Account
	reach Reach
	p     principal
	rest  string
	q     url.Values
}

func (s *Server) gateway(r *http.Request, body []byte, product, cloud, rest string) (int, []byte, string, string) {
	p, ok := s.who(r)
	if !ok {
		return unauthorized("Unauthorized")
	}
	st, acct := s.sites[cloud], s.accounts[p.email]
	if st == nil || acct == nil || (p.sites != nil && !slices.Contains(p.sites, cloud)) {
		return unauthorized("Unauthorized")
	}
	reach, has := acct.Sites[cloud]
	if !has {
		return unauthorized("Unauthorized")
	}
	c := &call{s: s, r: r, body: body, cloud: cloud, st: st, acct: acct, reach: reach, p: p, rest: rest, q: r.URL.Query()}
	var status int
	var out []byte
	var loc string
	if product == "jira" {
		status, out, loc, _ = c.jira()
	} else {
		status, out, loc, _ = c.confluence()
	}
	return status, out, loc, p.email
}

// scoped reports whether the token holds every scope of one of the lists.
func (c *call) scoped(alternatives ...[]string) bool {
	for _, need := range alternatives {
		ok := true
		for _, scope := range need {
			ok = ok && slices.Contains(c.p.scopes, scope)
		}
		if ok {
			return true
		}
	}
	return false
}

func lacking() (int, []byte, string, string) {
	return unauthorized("Unauthorized; scope does not match")
}

func (c *call) sees(project string) bool {
	_, exists := c.st.projects[project]
	return exists && slices.Contains(c.reach.Projects, project)
}

func (c *call) seesSpace(key string) bool {
	_, exists := c.st.spaces[key]
	return exists && slices.Contains(c.reach.Spaces, key)
}

func (c *call) link(path string) string {
	base := c.s.sink
	if base == "" {
		base = "https://api.atlassian.com"
	}
	return base + path
}

func (st *site) issue(key string) *issue {
	for _, i := range st.issues {
		if i.Key == key || slices.Contains(i.earlier, key) {
			return i
		}
	}
	return nil
}

func (st *site) spaceByID(id string) (Space, bool) {
	for _, sp := range st.spaces {
		if sp.ID == id {
			return sp, true
		}
	}
	return Space{}, false
}

func (st *site) page(id string) *Page {
	for _, p := range st.pages {
		if p.ID == id {
			return p
		}
	}
	return nil
}

// window reads limit and a position, and returns the part of a list of n
// items they name.
func window(limit, position string, def, most, n int) (from, to int, ok bool) {
	size := def
	if limit != "" {
		v, err := strconv.Atoi(limit)
		if err != nil || v < 1 || v > most {
			return 0, 0, false
		}
		size = v
	}
	if position != "" {
		data, err := base64.RawURLEncoding.DecodeString(position)
		v, convErr := strconv.Atoi(string(data))
		if err != nil || convErr != nil || v < 0 || v > n {
			return 0, 0, false
		}
		from = v
	}
	return from, min(from+size, n), true
}

func position(n int) string { return base64.RawURLEncoding.EncodeToString([]byte(strconv.Itoa(n))) }
