package egress

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/vault"
)

// Target is where a connection sends.
type Target struct {
	BaseURL string // the connection's base_url, or the provider's own
	RootCAs []byte // the content of ca_file in PEM; nil means the system's roots
}

// Reply is a provider's answer to a call.
type Reply struct {
	model.Response
	RetryAfterS int64 // from Retry-After, in seconds; 0 if there was none
	Echoed      bool  // the answer held the credential, which was taken out
}

// The only headers a connector may set.
var requestHeaders = []string{"accept", "content-type", "x-github-api-version", "prefer"}

// The headers a signed request may also carry. Each chooses what a call does,
// so each takes one value.
var signedHeaders = map[string]string{"if-none-match": "*", "x-amz-target": "Logs_20140328.FilterLogEvents"}

var entityTag = regexp.MustCompile(`^"[A-Za-z0-9-]{1,128}"$`)

// textBody is the one Prefer value a connector may send: Microsoft Graph then
// answers with the body as text, not HTML.
const textBody = `outlook.body-content-type="text"`

// queryText writes spaces as %20 and keeps $, as OData servers are written for.
var queryText = strings.NewReplacer("+", "%20", "%24", "$")

// Send puts a stored api-key on a request and sends it. Call it inside
// vault.Use: the key is gone when that returns.
func (c *Client) Send(ctx context.Context, conn string, t Target, r model.Request, cred vault.Credential, how connector.Auth) (Reply, error) {
	if cred.Kind != vault.KindAPIKey || cred.Value.Len() < minCredential {
		return Reply{}, fail(ErrCredential, "only an open api-key goes on a request as it is")
	}
	value := string(cred.Value.Reveal())
	header, sentAs, secrets := "Authorization", "", []string{value}
	switch {
	case how.Kind == "bearer" && how.Name == "" && how.Username == "":
		sentAs = "Bearer " + value
	case how.Kind == "header" && how.Username == "" && model.ValidAuthHeader(how.Name):
		header, sentAs = how.Name, value
	case how.Kind == "basic" && how.Name == "" && model.ValidBasicUser(how.Username):
		pair := how.Username + ":" + value
		sentAs = "Basic " + base64.StdEncoding.EncodeToString([]byte(pair))
		secrets = append(secrets, pair)
	default:
		return Reply{}, fail(ErrRefused, "auth is bearer, header with a name, or basic with a username")
	}
	return c.call(ctx, conn, t, r, SealedBy(cred), header, sentAs, secrets)
}

// SendToken puts a minted token on a request and sends it.
func (c *Client) SendToken(ctx context.Context, conn string, t Target, r model.Request, token Token) (Reply, error) {
	if token.open == nil || len(token.open()) < minCredential {
		return Reply{}, fail(ErrCredential, "there is no token")
	}
	value := string(token.open())
	return c.call(ctx, conn, t, r, token.sealed, "Authorization", "Bearer "+value, []string{value})
}

// escape percent-encodes all but the unreserved characters, so that a value is
// one path segment to any server.
func escape(s string) string {
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	for _, c := range []byte(s) {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("-._~", c) >= 0 {
			b.WriteByte(c)
		} else {
			b.Write([]byte{'%', hex[c>>4], hex[c&15]})
		}
	}
	return b.String()
}

// build makes the URL and headers of a connector's request. Scheme, host and
// port come from the target alone.
func build(e endpoint, r model.Request, signed bool) (*url.URL, http.Header, error) {
	if err := r.Check(); err != nil {
		return nil, nil, fail(ErrRefused, err.Error())
	}
	if len(r.Body) > maxRequestBody {
		return nil, nil, fail(ErrRefused, "the body is over "+strconv.Itoa(maxRequestBody)+" bytes")
	}
	if len(r.Body) > 0 && (r.Method == "GET" || r.Method == "HEAD") {
		return nil, nil, fail(ErrRefused, "a "+r.Method+" has no body")
	}
	var plain, encoded strings.Builder
	for _, p := range e.base {
		plain.WriteString("/" + p)
		encoded.WriteString("/" + p)
	}
	for _, s := range r.Path {
		plain.WriteString("/" + s.Text())
		encoded.WriteString("/" + escape(s.Text()))
	}
	if r.Root {
		plain.WriteString("/")
		encoded.WriteString("/")
	}
	u := &url.URL{Scheme: "https", Host: e.hostPort(), Path: plain.String(), RawPath: encoded.String(), RawQuery: queryText.Replace(r.Query.Encode())}
	if len(u.RawPath)+len(u.RawQuery) > maxURL {
		return nil, nil, fail(ErrRefused, "the path and query are over "+strconv.Itoa(maxURL)+" bytes")
	}
	header := http.Header{}
	for name, value := range r.Header {
		lower := strings.ToLower(name)
		only, chooses := signedHeaders[lower]
		if !slices.Contains(requestHeaders, lower) && !(signed && chooses && value == only) {
			return nil, nil, fail(ErrRefused, "a header a connector may not set")
		}
		if strings.EqualFold(name, "prefer") && value != textBody {
			return nil, nil, fail(ErrRefused, "a Prefer value a connector may not set")
		}
		header.Set(name, value)
	}
	return u, header, nil
}

func (c *Client) call(ctx context.Context, conn string, t Target, r model.Request, sealed Sealed, authHeader, authValue string, secrets []string) (Reply, error) {
	e, err := parseBase(t.BaseURL)
	if err != nil {
		return Reply{}, fail(ErrRefused, "the base URL is not "+err.Error())
	}
	u, header, err := build(e, r, false)
	if err != nil {
		return Reply{}, err
	}
	header.Set(authHeader, authValue)
	reply, err := c.exchange(ctx, conn, e, sealed, t.RootCAs, r.Method, u, header, r.Body, c.maxResponse)
	if err != nil {
		return Reply{}, err
	}
	reply.scrub(secrets)
	return reply, nil
}

// exchange sends one request on a new connection and reads a bounded answer.
// Nothing is retried and no redirect is followed.
func (c *Client) exchange(ctx context.Context, conn string, e endpoint, sealed Sealed, ca []byte,
	method string, u *url.URL, header http.Header, body []byte, most int) (Reply, error) {
	if !e.sealedFor(sealed.origins) {
		return Reply{}, fail(ErrOrigin, strconv.Quote(e.origin()))
	}
	var roots *x509.CertPool
	if ca != nil {
		if roots = x509.NewCertPool(); !roots.AppendCertsFromPEM(ca) {
			return Reply{}, fail(ErrRefused, "the CA file holds no certificate")
		}
	}
	leave, err := c.enter(conn)
	if err != nil {
		return Reply{}, err
	}
	defer leave()
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	tlsConn, err := c.connect(ctx, e, sealed.private, roots)
	if err != nil {
		return Reply{}, err
	}
	defer tlsConn.Close()

	request, err := http.NewRequestWithContext(ctx, method, e.origin(), bytes.NewReader(body))
	if err != nil {
		return Reply{}, fail(ErrRefused, "the request cannot be made")
	}
	header.Set("User-Agent", "whimsey")
	// Without this a server may compress as it likes.
	header.Set("Accept-Encoding", "identity")
	request.URL, request.Header = u, header

	// One transport for one connection that is already open and checked. It
	// has no proxy and can dial nothing else.
	conns := make(chan net.Conn, 1)
	conns <- tlsConn
	transport := &http.Transport{
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			return nil, ErrConnect
		},
		DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
			select {
			case conn := <-conns:
				return conn, nil
			default:
				return nil, ErrConnect
			}
		},
		DisableKeepAlives:      true,
		DisableCompression:     true,
		MaxResponseHeaderBytes: maxResponseHeader,
	}
	response, err := transport.RoundTrip(request)
	if err != nil {
		// The error may quote the provider, so it is not kept.
		return Reply{}, lost(ErrTransport, 0, "no answer that can be read")
	}
	defer response.Body.Close()
	status := response.StatusCode
	if status < 200 {
		return Reply{}, lost(ErrTransport, 0, "no final status")
	}
	if status >= 300 && status < 400 {
		return Reply{}, lost(ErrRedirect, status, "")
	}
	if enc := response.Header.Get("Content-Encoding"); enc != "" && !strings.EqualFold(enc, "identity") {
		return Reply{}, lost(ErrEncoding, status, "")
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, int64(most)+1))
	if err != nil {
		return Reply{}, lost(ErrTransport, status, "the answer was cut short")
	}
	if len(data) > most {
		return Reply{}, lost(ErrTooLarge, status, "over "+strconv.Itoa(most)+" bytes")
	}
	contentType := response.Header.Get("Content-Type")
	if len(contentType) > 256 {
		contentType = ""
	}
	tag := response.Header.Get("ETag")
	if !entityTag.MatchString(tag) {
		tag = ""
	}
	return Reply{
		Response:    model.Response{Status: status, ContentType: contentType, Body: data, ETag: tag},
		RetryAfterS: retryAfter(response.Header.Get("Retry-After")),
	}, nil
}

func lost(kind error, status int, detail string) *Error {
	e := fail(kind, detail)
	e.Sent, e.Status = true, status
	return e
}

func retryAfter(s string) int64 {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 {
		return 0
	}
	return min(n, maxRetryAfter)
}

// scrub takes the credential that was just sent out of the answer, in the
// forms a provider could plainly give it back.
func (r *Reply) scrub(secrets []string) {
	for _, s := range secrets {
		quoted, _ := json.Marshal(s)
		inJSON := string(quoted[1 : len(quoted)-1])
		for _, form := range []string{
			s, inJSON, strings.ReplaceAll(inJSON, "/", `\/`), url.QueryEscape(s), url.PathEscape(s), escape(s),
			// The unpadded forms are inside the padded ones.
			base64.RawStdEncoding.EncodeToString([]byte(s)), base64.RawURLEncoding.EncodeToString([]byte(s)),
		} {
			if bytes.Contains(r.Body, []byte(form)) {
				r.Body, r.Echoed = bytes.ReplaceAll(r.Body, []byte(form), []byte(redacted)), true
			}
			if strings.Contains(r.ContentType, form) {
				r.ContentType, r.Echoed = strings.ReplaceAll(r.ContentType, form, redacted), true
			}
			if strings.Contains(r.ETag, form) {
				r.ETag, r.Echoed = "", true
			}
		}
	}
}
