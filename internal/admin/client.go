//go:build unix

package admin

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/Vasant18/whimsey/internal/chain"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/vault"
)

const (
	maxAnswer = 4 << 20
	// An export file in base64, with what stands beside it.
	maxExportAnswer = vault.MaxExport/3*4 + 4<<10
)

func formatKey(k ed25519.PublicKey) string { return chain.FormatPublicKey(k) }

// ErrUnreachable is a server that is not there to talk to.
var ErrUnreachable = errors.New("admin: the server is not reachable; is it running with this data directory?")

// Client talks to the server of one data directory.
type Client struct{ http *http.Client }

// NewClient makes a client. It dials the socket and nothing else.
func NewClient(dataDir string) *Client {
	path := SocketPath(dataDir)
	return &Client{&http.Client{
		Timeout: 2 * time.Minute,
		Transport: &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				conn, err := (&net.Dialer{}).DialContext(ctx, "unix", path)
				if err != nil {
					return nil, ErrUnreachable
				}
				return conn, nil
			},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

func (c *Client) send(method, path string, query url.Values, body []byte) (*http.Response, error) {
	target := "http://whimsey" + path
	if len(query) > 0 {
		target += "?" + query.Encode()
	}
	r, err := http.NewRequest(method, target, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	response, err := c.http.Do(r)
	if errors.Is(err, ErrUnreachable) {
		return nil, ErrUnreachable
	}
	if err != nil {
		return nil, errors.New("admin: the server did not answer")
	}
	return response, nil
}

// refusal reads the error of an answer.
func refusal(data []byte) error {
	var answer struct {
		Error *problem `json:"error"`
	}
	if json.Unmarshal(data, &answer) != nil || answer.Error == nil {
		return errors.New("admin: the server's answer cannot be read")
	}
	return &model.Error{Code: answer.Error.Code, Message: answer.Error.Message}
}

// Get reads into out.
func (c *Client) Get(path string, query url.Values, out any) error {
	return c.Do(http.MethodGet, path, query, nil, out)
}

// Post sends body and reads into out.
func (c *Client) Post(path string, query url.Values, body []byte, out any) error {
	return c.Do(http.MethodPost, path, query, body, out)
}

// Delete removes what is at path.
func (c *Client) Delete(path string) error { return c.Do(http.MethodDelete, path, nil, nil, nil) }

// Export asks for a vault export as the agent with this token, or with resume
// takes up one that was approved.
func (c *Client) Export(token, resume string) (Export, error) {
	body, err := json.Marshal(exportAsk{token, resume})
	if err != nil {
		return Export{}, err
	}
	var out Export
	err = c.do(http.MethodPost, "/admin/vault/export", nil, body, &out, maxExportAnswer)
	return out, err
}

// Selftest runs the read tools of a connection as the agent of the token.
func (c *Client) Selftest(token, connection string) (Selftest, error) {
	body, err := json.Marshal(selftestAsk{token, connection})
	if err != nil {
		return Selftest{}, err
	}
	var out Selftest
	err = c.do(http.MethodPost, "/admin/selftest", nil, body, &out, maxAnswer)
	return out, err
}

// Do makes one request and reads the answer into out, if it is not nil.
func (c *Client) Do(method, path string, query url.Values, body []byte, out any) error {
	return c.do(method, path, query, body, out, maxAnswer)
}

func (c *Client) do(method, path string, query url.Values, body []byte, out any, most int64) error {
	response, err := c.send(method, path, query, body)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, most))
	if err != nil {
		return errors.New("admin: the server's answer was cut short")
	}
	if response.StatusCode != http.StatusOK {
		return refusal(data)
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(data, out); err != nil {
		return errors.New("admin: the server's answer cannot be read")
	}
	return nil
}

// Rekey asks for a new key. shares is given any new shares, which are shown
// once, before the rekey has taken effect.
func (c *Client) Rekey(query url.Values, passphrase []byte, shares func([]string)) error {
	response, err := c.send(http.MethodPost, "/admin/vault/rekey", query, passphrase)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		data, _ := io.ReadAll(io.LimitReader(response.Body, maxAnswer))
		return refusal(data)
	}
	lines := bufio.NewScanner(io.LimitReader(response.Body, maxAnswer))
	lines.Buffer(nil, maxAnswer)
	for lines.Scan() {
		var line rekeyLine
		if err := json.Unmarshal(lines.Bytes(), &line); err != nil {
			break
		}
		switch {
		case line.Error != nil:
			return &model.Error{Code: line.Error.Code, Message: line.Error.Message}
		case line.Done:
			return nil
		}
		shares(line.Shares)
	}
	return errors.New("admin: the rekey may or may not have taken effect; keep both the old key and the new")
}
