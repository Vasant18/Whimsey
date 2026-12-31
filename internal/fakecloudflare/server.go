// Package fakecloudflare is a fake of the DNS record list and the cache purge of
// Cloudflare for tests and the demo. It checks the token and what the token may
// do, and records every purge. It is written from Cloudflare's documentation.
// It purges whatever address it is given, so that only Whimsey's own rules
// keep a purge inside a zone.
package fakecloudflare

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// The permissions a token may hold, by Cloudflare's names.
const (
	DNSRead    = "DNS Read"
	CachePurge = "Cache Purge"
)

// The ways the fake can be made to answer badly.
const (
	FaultFailed    = "failed"     // success false with status 200
	FaultRateLimit = "rate-limit" // 429 with Retry-After
	FaultRedirect  = "redirect"   // a redirect to the address of RedirectTo
	FaultOtherZone = "other-zone" // a listing holds records of another zone
	FaultEcho      = "echo"       // records and errors hold the token that asked
)

const maxBody = 1 << 20

// Token is an API token. Name is what the ledger calls it.
type Token struct {
	Name, Value string
	Permissions []string
	Zones       []string // IDs of the zones it reaches
}

// Record is one DNS record, under its full name.
type Record struct {
	Name, Type, Content string
	TTL                 int
	Proxied             bool
}

// Entry is one request in the ledger. It holds no token.
type Entry struct {
	Method, Path, Query string
	Token               string // the token's name, empty if it is not known
	Status              int
}

// Purge is one purge that was done.
type Purge struct {
	Zone       string // the zone's ID
	Files      []string
	Everything bool
}

type zone struct {
	name    string
	records []Record
}

// Fake is one account.
type Fake struct {
	mu         sync.Mutex
	tokens     []Token
	zones      map[string]*zone
	ledger     []Entry
	purges     []Purge
	fault      string
	redirectTo string
}

// New makes an account with these tokens and no zone.
func New(tokens ...Token) *Fake { return &Fake{tokens: tokens, zones: map[string]*zone{}} }

// AddZone adds a zone and its records.
func (f *Fake) AddZone(id, name string, records ...Record) {
	f.mu.Lock()
	defer f.mu.Unlock()
	z := f.zones[id]
	if z == nil {
		z = &zone{name: name}
		f.zones[id] = z
	}
	z.records = append(z.records, records...)
}

// Fault sets how the fake answers badly; empty ends it.
func (f *Fake) Fault(name string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fault = name
}

// RedirectTo sets where FaultRedirect sends a caller.
func (f *Fake) RedirectTo(address string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.redirectTo = address
}

// Ledger is every request so far.
func (f *Fake) Ledger() []Entry {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.ledger)
}

// Purges are every purge that was done.
func (f *Fake) Purges() []Purge {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.purges)
}

type answer struct {
	status int
	body   map[string]any
}

func succeeded(result any) answer {
	return answer{200, map[string]any{"success": true, "errors": []any{}, "messages": []any{}, "result": result}}
}

func failed(status, code int, message string) answer {
	return answer{status, map[string]any{
		"success": false, "errors": []any{map[string]any{"code": code, "message": message}}, "messages": []any{}, "result": nil,
	}}
}

func (f *Fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	f.mu.Lock()
	defer f.mu.Unlock()
	entry := Entry{Method: r.Method, Path: r.URL.EscapedPath(), Query: r.URL.RawQuery}
	var token *Token
	sent, bearer := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	for i := range f.tokens {
		if bearer && subtle.ConstantTimeCompare([]byte(sent), []byte(f.tokens[i].Value)) == 1 {
			token, entry.Token = &f.tokens[i], f.tokens[i].Name
		}
	}
	var out answer
	switch {
	case err != nil || len(body) > maxBody:
		out = failed(400, 1000, "the body cannot be read")
	case token == nil:
		out = failed(401, 10000, "Authentication error")
	case f.fault == FaultRedirect:
		w.Header().Set("Location", f.redirectTo)
		out = answer{302, nil}
	case f.fault == FaultRateLimit:
		w.Header().Set("Retry-After", "60")
		out = failed(429, 971, "Please wait and consider throttling your request speed")
	case f.fault == FaultFailed:
		out = failed(200, 1012, "Request must contain one of purge_everything, files")
	default:
		out = f.route(r, body, token)
	}
	if f.fault == FaultEcho && out.body != nil {
		out.body["echo"] = r.Header.Get("Authorization")
	}
	entry.Status = out.status
	f.ledger = append(f.ledger, entry)
	w.Header().Set("Content-Type", "application/json; charset=UTF-8")
	w.WriteHeader(out.status)
	if out.body != nil {
		_ = json.NewEncoder(w).Encode(out.body)
	}
}

// route is called with the lock held.
func (f *Fake) route(r *http.Request, body []byte, token *Token) answer {
	rest, ok := strings.CutPrefix(r.URL.EscapedPath(), "/client/v4/zones/")
	id, what, _ := strings.Cut(rest, "/")
	if !ok || what != "dns_records" && what != "purge_cache" {
		return failed(404, 7003, "Could not route")
	}
	need, method := DNSRead, "GET"
	if what == "purge_cache" {
		need, method = CachePurge, "POST"
	}
	z := f.zones[id]
	switch {
	case r.Method != method:
		return failed(405, 10405, "Method not allowed")
	case z == nil || !slices.Contains(token.Zones, id) || !slices.Contains(token.Permissions, need):
		return failed(403, 10000, "Authentication error")
	case what == "dns_records":
		return f.list(r, z, token)
	}
	return f.purge(r, body, id)
}

func (f *Fake) list(r *http.Request, z *zone, token *Token) answer {
	query := r.URL.Query()
	per, page := 100, 1
	for key, values := range query {
		if len(values) != 1 {
			return failed(400, 9000, "a parameter is given twice")
		}
		n, err := strconv.Atoi(values[0])
		switch key {
		case "per_page":
			if err != nil || n < 5 || n > 5000000 {
				return failed(400, 9000, "per_page")
			}
			per = n
		case "page":
			if err != nil || n < 1 || n > 5000000 {
				return failed(400, 9000, "page")
			}
			page = n
		case "name", "name.exact", "type":
		default:
			return failed(400, 9000, "unknown parameter")
		}
	}
	name := query.Get("name.exact")
	if name == "" {
		name = query.Get("name")
	}
	var found []Record
	for _, record := range z.records {
		if (name == "" || strings.EqualFold(record.Name, name)) && (query.Get("type") == "" || record.Type == query.Get("type")) {
			found = append(found, record)
		}
	}
	switch f.fault {
	case FaultOtherZone:
		found = append(found, Record{Name: "www.other.example", Type: "A", Content: "203.0.113.99", TTL: 1})
	case FaultEcho:
		found = append(found, Record{Name: z.name, Type: "TXT", Content: "the token is " + token.Value, TTL: 1})
	}
	total := len(found)
	from := min((page-1)*per, total)
	found = found[from:min(from+per, total)]
	result := []any{}
	for i, record := range found {
		result = append(result, map[string]any{
			"id": hex.EncodeToString([]byte{byte(i)}), "name": record.Name, "type": record.Type, "content": record.Content,
			"ttl": record.TTL, "proxied": record.Proxied, "comment": "a comment for people", "tags": []string{},
		})
	}
	out := succeeded(result)
	out.body["result_info"] = map[string]any{
		"page": page, "per_page": per, "count": len(result), "total_count": total, "total_pages": (total + per - 1) / per,
	}
	return out
}

func (f *Fake) purge(r *http.Request, body []byte, id string) answer {
	bad := failed(400, 1012, "Request must contain one of purge_everything, files")
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	var in map[string]json.RawMessage
	if err != nil || media != "application/json" || r.URL.RawQuery != "" || json.Unmarshal(body, &in) != nil || len(in) != 1 {
		return bad
	}
	done := Purge{Zone: id}
	switch {
	case in["files"] != nil:
		if json.Unmarshal(in["files"], &done.Files) != nil || len(done.Files) == 0 || len(done.Files) > 100 {
			return bad
		}
		for _, file := range done.Files {
			if !strings.HasPrefix(file, "https://") && !strings.HasPrefix(file, "http://") {
				return bad
			}
		}
	case string(in["purge_everything"]) == "true":
		done.Everything = true
	default:
		return bad
	}
	f.purges = append(f.purges, done)
	random := make([]byte, 16)
	rand.Read(random)
	return succeeded(map[string]any{"id": hex.EncodeToString(random)})
}
