package egress

import (
	"context"
	"encoding/base64"
	"net/http"

	"github.com/Vasant18/whimsey/internal/model"
)

// maxTokenResponse bounds what a token endpoint may answer.
const maxTokenResponse = 256 << 10

// Exchange is one request to a token endpoint, or to an endpoint that names who
// a token is for. It is a POST unless Method says otherwise.
type Exchange struct {
	Method  string
	Conn    string
	URL     string // as sealed in the entry, or built on the connection's base URL
	RootCAs []byte
	Sealed  Sealed
	Header  map[string]string

	Bearer              []byte // or
	BasicUser, BasicKey string

	Body []byte
}

// Exchange sends a token request to a sealed origin. The answer is returned as
// it came, because a new token is in it.
func (c *Client) Exchange(ctx context.Context, x Exchange) (model.Response, error) {
	e, u, err := parseToken(x.URL)
	if err != nil {
		return model.Response{}, fail(ErrRefused, "the token URL is not "+err.Error())
	}
	u.Scheme, u.Host = "https", e.hostPort()
	header := http.Header{}
	for name, value := range x.Header {
		header.Set(name, value)
	}
	switch {
	case x.BasicUser == "" && x.BasicKey != "", len(x.Bearer) > 0 && x.BasicUser != "":
		return model.Response{}, fail(ErrRefused, "one kind of authorisation at a time")
	case len(x.Bearer) > 0:
		header.Set("Authorization", "Bearer "+string(x.Bearer))
	case x.BasicUser != "":
		header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(x.BasicUser+":"+x.BasicKey)))
	}
	method := x.Method
	if method == "" {
		method = "POST"
	}
	if method != "POST" && method != "GET" {
		return model.Response{}, fail(ErrRefused, "the method of a token exchange is POST or GET")
	}
	reply, err := c.exchange(ctx, x.Conn, e, x.Sealed, x.RootCAs, method, u, header, x.Body, maxTokenResponse)
	return reply.Response, err
}
