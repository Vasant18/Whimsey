package fakeatlassian

import (
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

func confFailed(status int, title string) (int, []byte, string, string) {
	return reply(status, map[string]any{"errors": []map[string]any{{"status": status, "code": "BAD_REQUEST_ERROR", "title": title}}})
}

var (
	readPage     = [][]string{{"read:page:confluence"}, {"read:confluence-content.all"}}
	readSpace    = [][]string{{"read:space:confluence"}, {"read:confluence-space.summary"}}
	searchPages  = [][]string{{"search:confluence"}, {"read:confluence-content.all"}}
	writePage    = [][]string{{"write:page:confluence"}, {"write:confluence-content"}}
	writeComment = [][]string{{"write:comment:confluence"}, {"write:confluence-content"}}
	deletePage   = [][]string{{"delete:page:confluence"}, {"write:confluence-content"}}
)

func (c *call) confluence() (int, []byte, string, string) {
	rest, ok := strings.CutPrefix(c.rest, "/wiki/")
	if !ok {
		return confFailed(404, "not found")
	}
	method := c.r.Method
	switch {
	case rest == "rest/api/search" && method == http.MethodGet:
		return c.searchPages()
	case rest == "api/v2/pages" && method == http.MethodPost:
		return c.createPage()
	case rest == "api/v2/footer-comments" && method == http.MethodPost:
		return c.footerComment()
	}
	if tail, ok := strings.CutPrefix(rest, "api/v2/pages/"); ok && pathID.MatchString(tail) {
		switch method {
		case http.MethodGet:
			return c.getPage(tail)
		case http.MethodDelete:
			return c.trashPage(tail)
		}
	}
	if tail, ok := strings.CutPrefix(rest, "api/v2/spaces/"); ok {
		id, sub, _ := strings.Cut(tail, "/")
		if pathID.MatchString(id) && method == http.MethodGet {
			switch sub {
			case "":
				return c.getSpace(id)
			case "pages":
				return c.listPages(id)
			}
		}
	}
	return confFailed(404, "not found")
}

func (c *call) getSpace(id string) (int, []byte, string, string) {
	if !c.scoped(readSpace...) {
		return lacking()
	}
	if !only(c.q) {
		return confFailed(400, "unknown parameter")
	}
	sp, ok := c.st.spaceByID(id)
	if !ok || !c.seesSpace(sp.Key) {
		return confFailed(404, "Space not found")
	}
	return reply(200, map[string]any{"id": sp.ID, "key": sp.Key, "name": sp.Name, "type": "global", "status": "current"})
}

func (c *call) pageBody(p *Page, withBody bool) map[string]any {
	out := map[string]any{
		"id": p.ID, "status": p.Status, "title": p.Title, "spaceId": p.SpaceID, "authorId": c.acct.ID,
		"createdAt": c.s.clock.Now().Format("2006-01-02T15:04:05.000Z"),
		"version":   map[string]any{"number": 1, "createdAt": c.s.clock.Now().Format("2006-01-02T15:04:05.000Z")},
		"_links":    map[string]any{"webui": "/spaces/" + p.SpaceID + "/pages/" + p.ID},
	}
	if p.ParentID != "" {
		out["parentId"], out["parentType"] = p.ParentID, "page"
	}
	if withBody {
		value, _ := json.Marshal(p.Body)
		out["body"] = map[string]any{"atlas_doc_format": map[string]any{"representation": "atlas_doc_format", "value": string(value)}}
	}
	return out
}

func (c *call) visiblePage(id string) *Page {
	p := c.st.page(id)
	if p == nil {
		return nil
	}
	sp, ok := c.st.spaceByID(p.SpaceID)
	if !ok || !c.seesSpace(sp.Key) {
		return nil
	}
	return p
}

func (c *call) getPage(id string) (int, []byte, string, string) {
	if !c.scoped(readPage...) {
		return lacking()
	}
	if !only(c.q, "body-format") || (c.q.Has("body-format") && c.q.Get("body-format") != "atlas_doc_format") {
		return confFailed(400, "unknown parameter")
	}
	p := c.visiblePage(id)
	if p == nil {
		return confFailed(404, "Page not found")
	}
	return reply(200, c.pageBody(p, c.q.Has("body-format")))
}

func (c *call) listPages(spaceID string) (int, []byte, string, string) {
	if !c.scoped(readPage...) {
		return lacking()
	}
	if !only(c.q, "limit", "cursor", "status", "body-format") || (c.q.Has("body-format") && c.q.Get("body-format") != "atlas_doc_format") ||
		(c.q.Has("status") && !slices.Contains([]string{"current", "archived", "trashed", "draft"}, c.q.Get("status"))) {
		return confFailed(400, "unknown parameter")
	}
	sp, ok := c.st.spaceByID(spaceID)
	if !ok || !c.seesSpace(sp.Key) {
		return confFailed(404, "Space not found")
	}
	var found []*Page
	for _, p := range c.st.pages {
		if p.SpaceID == spaceID && (!c.q.Has("status") || p.Status == c.q.Get("status")) {
			found = append(found, p)
		}
	}
	from, to, ok := window(c.q.Get("limit"), c.q.Get("cursor"), 25, 250, len(found))
	if !ok {
		return confFailed(400, "bad paging")
	}
	list := []map[string]any{}
	for _, p := range found[from:to] {
		list = append(list, c.pageBody(p, c.q.Has("body-format")))
	}
	out := map[string]any{"results": list, "_links": map[string]any{"base": c.link("/wiki")}}
	if to < len(found) {
		next := url.Values{"cursor": {position(to)}}
		if c.q.Has("limit") {
			next.Set("limit", c.q.Get("limit"))
		}
		out["_links"].(map[string]any)["next"] = c.linkPath("/wiki/api/v2/spaces/" + spaceID + "/pages?" + next.Encode())
	}
	return reply(200, out)
}

// linkPath is a relative link, or an absolute one when a sink is set.
func (c *call) linkPath(p string) string {
	if c.s.sink != "" {
		return c.s.sink + p
	}
	return p
}

func (c *call) searchPages() (int, []byte, string, string) {
	if !c.scoped(searchPages...) {
		return lacking()
	}
	if !only(c.q, "cql", "limit", "start", "expand") || (c.q.Has("expand") && c.q.Get("expand") != "content.space") {
		return confFailed(400, "unknown parameter")
	}
	q, err := parse(c.q.Get("cql"), "space", false)
	if err != nil {
		return confFailed(400, "Could not parse cql: "+err.Error())
	}
	start, limit := 0, 25
	if v := c.q.Get("start"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return confFailed(400, "bad start")
		}
		start = n
	}
	if v := c.q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 200 {
			return confFailed(400, "bad limit")
		}
		limit = n
	}
	found := []map[string]any{}
	for _, p := range c.st.pages {
		sp, _ := c.st.spaceByID(p.SpaceID)
		if p.Status != "current" || !slices.Contains(q.scope, sp.Key) || !c.seesSpace(sp.Key) || !q.hasWords(p.Title+"\n"+textOf(p.Body)) {
			continue
		}
		content := map[string]any{"id": p.ID, "type": "page", "status": "current", "title": p.Title}
		if c.q.Has("expand") {
			content["space"] = map[string]any{"key": sp.Key, "name": sp.Name, "type": "global"}
		}
		excerpt := textOf(p.Body)
		found = append(found, map[string]any{"content": content, "title": p.Title, "excerpt": strings.TrimSpace(excerpt)[:min(len(strings.TrimSpace(excerpt)), 80)], "url": "/spaces/" + sp.Key + "/pages/" + p.ID})
	}
	from := min(start, len(found))
	page := found[from:min(from+limit, len(found))]
	return reply(200, map[string]any{"results": page, "start": start, "limit": limit, "size": len(page), "totalSize": len(found), "_links": map[string]any{"base": c.link("/wiki")}})
}

// embeddedDocument reads a body of the form {representation, value} and
// returns the document.
func embeddedDocument(v any) (any, seen, bool) {
	b := object(v)
	value, _ := b["value"].(string)
	if len(b) != 2 || b["representation"] != "atlas_doc_format" {
		return nil, seen{}, false
	}
	var doc any
	if err := json.Unmarshal([]byte(value), &doc); err != nil {
		return nil, seen{}, false
	}
	s, ok := readDocument(doc)
	return doc, s, ok
}

func (c *call) createPage() (int, []byte, string, string) {
	if !c.scoped(writePage...) {
		return lacking()
	}
	if !only(c.q, "embedded", "private", "root-level") {
		return confFailed(400, "unknown parameter")
	}
	var in map[string]any
	if err := json.Unmarshal(c.body, &in); err != nil {
		return confFailed(400, "the body is not an object")
	}
	for name := range in {
		if !slices.Contains([]string{"spaceId", "status", "title", "parentId", "body"}, name) {
			return confFailed(400, "Field '"+name+"' is not known")
		}
	}
	spaceID, _ := in["spaceId"].(string)
	sp, ok := c.st.spaceByID(spaceID)
	if !ok || !c.seesSpace(sp.Key) {
		return confFailed(400, "Provided value for 'spaceId' is not a space you can write in")
	}
	title, _ := in["title"].(string)
	if title == "" || len(title) > 255 || in["status"] != "current" {
		return confFailed(400, "title and status are needed")
	}
	for _, p := range c.st.pages {
		if p.SpaceID == spaceID && p.Status == "current" && p.Title == title {
			return confFailed(400, "A page with this title already exists: A page already exists with the same title in this space")
		}
	}
	parent := ""
	if v, present := in["parentId"]; present {
		parent, _ = v.(string)
		if p := c.visiblePage(parent); p == nil || p.SpaceID != spaceID {
			return confFailed(400, "The parent page is not in this space")
		}
	}
	doc, shown, ok := embeddedDocument(in["body"])
	if !ok {
		return confFailed(400, "The body is not a valid Atlassian document")
	}
	c.st.count++
	p := &Page{ID: itoa(900000 + c.st.count), SpaceID: spaceID, Title: title, Status: "current", ParentID: parent, Body: doc}
	c.st.pages = append(c.st.pages, p)
	c.s.stored = append(c.s.stored, Stored{Kind: "page", Site: c.cloud, Target: p.ID, Space: sp.Key, Title: title,
		Shown: title + "\n" + shown.shown.String(), Raw: string(c.body), Notified: shown.notified, Linked: shown.linked})
	return reply(200, c.pageBody(p, true))
}

func (c *call) footerComment() (int, []byte, string, string) {
	if !c.scoped(writeComment...) {
		return lacking()
	}
	if !only(c.q) {
		return confFailed(400, "unknown parameter")
	}
	var in map[string]any
	if err := json.Unmarshal(c.body, &in); err != nil || len(in) != 2 {
		return confFailed(400, "the body is not a comment")
	}
	pageID, _ := in["pageId"].(string)
	p := c.visiblePage(pageID)
	if p == nil || p.Status != "current" {
		return confFailed(404, "Page not found")
	}
	doc, shown, ok := embeddedDocument(in["body"])
	if !ok {
		return confFailed(400, "The body is not a valid Atlassian document")
	}
	c.st.count++
	id := itoa(700000 + c.st.count)
	p.Comments = append(p.Comments, Comment{ID: id, Author: c.acct.Name, Body: doc})
	sp, _ := c.st.spaceByID(p.SpaceID)
	c.s.stored = append(c.s.stored, Stored{Kind: "page comment", Site: c.cloud, Target: p.ID, Space: sp.Key,
		Shown: shown.shown.String(), Raw: string(c.body), Notified: shown.notified, Linked: shown.linked})
	return reply(200, map[string]any{"id": id, "status": "current", "pageId": p.ID})
}

func (c *call) trashPage(id string) (int, []byte, string, string) {
	if !c.scoped(deletePage...) {
		return lacking()
	}
	p := c.visiblePage(id)
	if p == nil {
		return confFailed(404, "Page not found")
	}
	p.Status = "trashed"
	return 204, nil, "", ""
}
