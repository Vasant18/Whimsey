package fakegithub

import (
	"encoding/base64"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// Repo is one repository's content. The first branch is the default one.
type Repo struct {
	Public   bool
	Branches []string
	Files    map[string]string // path to content, the same on every branch
	Issues   []Issue           // pull requests too, as GitHub counts them
}

// Issue is an issue, or a pull request if Head is set.
type Issue struct {
	Number      int64
	Title, Body string
	State       string
	Author      string
	Head, Base  string // Head is "owner:branch"
	Comments    []Comment
}

// Comment is a comment on an issue.
type Comment struct {
	ID           int64
	Author, Body string
}

// largest is the file size over which GitHub gives no content.
const largest = 1 << 20

func unescape(s string) (string, error) { return url.PathUnescape(s) }

// Add puts a repository of the account into the installation.
func (s *Server) Add(name string, r Repo) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.repos[strings.ToLower(name)] = copied(r)
}

// Repo returns a copy of a repository as it is now.
func (s *Server) Repo(name string) Repo {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.repos[strings.ToLower(name)]
	if r == nil {
		return Repo{}
	}
	return *copied(*r)
}

func copied(r Repo) *Repo {
	r.Branches, r.Files, r.Issues = slices.Clone(r.Branches), maps.Clone(r.Files), slices.Clone(r.Issues)
	for i := range r.Issues {
		r.Issues[i].Comments = slices.Clone(r.Issues[i].Comments)
	}
	return &r
}

func (r *Repo) issue(number string) *Issue {
	for i := range r.Issues {
		if strconv.FormatInt(r.Issues[i].Number, 10) == number {
			return &r.Issues[i]
		}
	}
	return nil
}

func user(login string) any {
	return map[string]any{"login": login, "id": 1, "url": "https://api.github.com/users/" + url.PathEscape(login)}
}

func issueObject(full string, i Issue) map[string]any {
	out := map[string]any{
		"number": i.Number, "title": i.Title, "body": i.Body, "state": i.State, "user": user(i.Author),
		"comments": len(i.Comments), "updated_at": "2026-01-02T03:04:05Z",
		"url": "https://api.github.com/repos/" + full + "/issues/" + strconv.FormatInt(i.Number, 10),
	}
	if i.Head != "" {
		out["pull_request"] = map[string]any{"url": "https://api.github.com/repos/" + full + "/pulls/" + strconv.FormatInt(i.Number, 10)}
	}
	return out
}

// query refuses a parameter the endpoint does not take, or one given twice.
func query(r *http.Request, known ...string) (url.Values, bool) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	for name, values := range q {
		if !slices.Contains(known, name) || len(values) != 1 {
			return nil, false
		}
	}
	return q, err == nil
}

func (s *Server) repository(r *http.Request, repo *Repo, full string, p []string, body []byte, may func(...string) bool) answer {
	get, post := r.Method == http.MethodGet, r.Method == http.MethodPost
	if post && r.URL.RawQuery != "" {
		return errInvalid
	}
	switch {
	case get && len(p) > 1 && p[0] == "contents":
		if !may("contents:read") {
			return errInaccessible
		}
		return contents(r, repo, strings.Join(p[1:], "/"))

	case get && len(p) == 1 && p[0] == "issues":
		if !may("issues:read") {
			return errInaccessible
		}
		return list(r, repo, full)

	case post && len(p) == 1 && p[0] == "issues":
		if !may("issues:write") {
			return errInaccessible
		}
		var in struct {
			Title string `json:"title"`
			Body  string `json:"body"`
		}
		if !strictly(body, &in) || strings.TrimSpace(in.Title) == "" {
			return errInvalid
		}
		made := Issue{Number: repo.next(), Title: strings.TrimSpace(in.Title), Body: in.Body, State: "open", Author: "whimsey[bot]"}
		repo.Issues = append(repo.Issues, made)
		return answer{status: http.StatusCreated, body: issueObject(full, made)}

	case len(p) >= 2 && p[0] == "issues":
		issue := repo.issue(p[1])
		read, write := "issues:read", "issues:write"
		// A pull request is an issue to these endpoints, and either right does.
		also := []string{read, write}
		if issue != nil && issue.Head != "" {
			also = []string{"pull_requests:read", "pull_requests:write"}
		}
		switch {
		case get && len(p) == 2:
			if !may(read, also[0]) {
				return errInaccessible
			}
			if issue == nil {
				return errNotFound
			}
			return answer{status: http.StatusOK, body: issueObject(full, *issue)}
		case post && len(p) == 3 && p[2] == "comments":
			if !may(write, also[1]) {
				return errInaccessible
			}
			if issue == nil {
				return errNotFound
			}
			var in struct {
				Body string `json:"body"`
			}
			if !strictly(body, &in) || strings.TrimSpace(in.Body) == "" {
				return errInvalid
			}
			c := Comment{ID: int64(1000 + len(issue.Comments) + 1), Author: "whimsey[bot]", Body: in.Body}
			issue.Comments = append(issue.Comments, c)
			return answer{status: http.StatusCreated, body: map[string]any{"id": c.ID, "body": c.Body, "user": user(c.Author)}}
		}

	case get && len(p) == 2 && p[0] == "pulls":
		if !may("pull_requests:read") {
			return errInaccessible
		}
		issue := repo.issue(p[1])
		if issue == nil || issue.Head == "" {
			return errNotFound
		}
		_, branch, _ := strings.Cut(issue.Head, ":")
		return answer{status: http.StatusOK, body: map[string]any{
			"number": issue.Number, "title": issue.Title, "body": issue.Body, "state": issue.State, "user": user(issue.Author),
			"head": map[string]any{"label": issue.Head, "ref": branch},
			"base": map[string]any{"ref": issue.Base},
		}}

	case post && len(p) == 1 && p[0] == "pulls":
		if !may("pull_requests:write") {
			return errInaccessible
		}
		if !may("contents:read") {
			return errInaccessible
		}
		var in struct {
			Title string `json:"title"`
			Body  string `json:"body"`
			Head  string `json:"head"`
			Base  string `json:"base"`
		}
		if !strictly(body, &in) || strings.TrimSpace(in.Title) == "" || in.Head == in.Base ||
			!slices.Contains(repo.Branches, in.Head) || !slices.Contains(repo.Branches, in.Base) {
			return errInvalid
		}
		owner, _, _ := strings.Cut(full, "/")
		made := Issue{Number: repo.next(), Title: strings.TrimSpace(in.Title), Body: in.Body, State: "open",
			Author: "whimsey[bot]", Head: owner + ":" + in.Head, Base: in.Base}
		repo.Issues = append(repo.Issues, made)
		return answer{status: http.StatusCreated, body: map[string]any{"number": made.Number, "title": made.Title, "body": made.Body}}
	}
	return errNotFound
}

func (r *Repo) next() int64 {
	n := int64(0)
	for _, i := range r.Issues {
		n = max(n, i.Number)
	}
	return n + 1
}

func list(r *http.Request, repo *Repo, full string) answer {
	q, ok := query(r, "state", "page", "per_page")
	number := func(name string, fallback int) int {
		if !q.Has(name) {
			return fallback
		}
		n, err := strconv.Atoi(q.Get(name))
		if err != nil || n < 1 || n > 1<<20 {
			ok = false
		}
		return n
	}
	page, per := number("page", 1), number("per_page", 30)
	state := q.Get("state")
	if state == "" {
		state = "open"
	}
	if !ok || per > 100 || !slices.Contains([]string{"open", "closed", "all"}, state) {
		return errInvalid
	}
	var all []any
	// Newest first, as GitHub lists them.
	for _, i := range slices.Backward(repo.Issues) {
		if state == "all" || i.State == state {
			all = append(all, issueObject(full, i))
		}
	}
	from := min((page-1)*per, len(all))
	to := min(from+per, len(all))
	out := answer{status: http.StatusOK, body: append([]any{}, all[from:to]...)}
	if to < len(all) {
		out.link = fmt.Sprintf(`<https://api.github.com/repos/%s/issues?page=%d>; rel="next"`, full, page+1)
	}
	return out
}

func contents(r *http.Request, repo *Repo, path string) answer {
	q, ok := query(r, "ref")
	if !ok {
		return errInvalid
	}
	if ref := q.Get("ref"); ref != "" && !slices.Contains(repo.Branches, ref) {
		return problem(http.StatusNotFound, "No commit found for the ref")
	}
	content, found := repo.Files[path]
	if !found {
		var entries []any
		for _, name := range slices.Sorted(maps.Keys(repo.Files)) {
			if strings.HasPrefix(name, path+"/") {
				entries = append(entries, map[string]any{"type": "file", "path": name})
			}
		}
		if entries == nil {
			return errNotFound
		}
		return answer{status: http.StatusOK, body: entries}
	}
	encoded, encoding := "", "base64"
	if len(content) > largest {
		encoding = "none"
	} else {
		all := base64.StdEncoding.EncodeToString([]byte(content))
		for len(all) > 60 {
			encoded, all = encoded+all[:60]+"\n", all[60:]
		}
		encoded += all + "\n"
	}
	return answer{status: http.StatusOK, body: map[string]any{
		"type": "file", "encoding": encoding, "size": len(content), "name": path[strings.LastIndexByte(path, '/')+1:],
		"path": path, "content": encoded, "sha": "0000000000000000000000000000000000000000",
		"download_url": "https://raw.githubusercontent.com/" + path,
	}}
}
