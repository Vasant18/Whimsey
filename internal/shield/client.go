// Package shield asks AgentShield what a call may do. Every failure to get a
// whole answer is a refusal.
package shield

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/strictjson"
	"github.com/Vasant18/whimsey/internal/token"
)

const (
	defaultTimeout = 5 * time.Second
	maxAnswer      = 64 << 10
	maxKeys        = 1 << 20
	// AgentShield holds one request this long at most.
	maxWaitSeconds = 30
	maxWait        = time.Minute
)

var (
	planeTokenForm = regexp.MustCompile(`^[!-~]{16,512}$`)
	approvalForm   = regexp.MustCompile(`^[0-9a-f]{16,64}$`)
)

// Config is where AgentShield is and how this plane proves who it is.
type Config struct {
	URL        string
	PlaneToken string
	// CA is the content of ca_file in PEM; nil means the system's roots.
	CA      []byte
	Timeout time.Duration
}

// Client talks to one control plane. It is safe for concurrent use.
type Client struct {
	base    string
	plane   string
	timeout time.Duration
	http    *http.Client
}

// New refuses a configuration that would send the plane token in the clear.
func New(cfg Config) (*Client, error) {
	u, err := url.Parse(cfg.URL)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Opaque != "" || (u.Path != "" && u.Path != "/") ||
		strings.ContainsAny(cfg.URL, "?#") {
		return nil, errors.New("shield: the URL is a scheme, a host and a port, and nothing else")
	}
	switch u.Scheme {
	case "https":
	case "http":
		// An address, not a name: a name may resolve anywhere.
		if ip, err := netip.ParseAddr(u.Hostname()); err != nil || !ip.IsLoopback() {
			return nil, errors.New("shield: plain HTTP is only for a loopback address")
		}
	default:
		return nil, errors.New("shield: the URL starts with https://")
	}
	if !planeTokenForm.MatchString(cfg.PlaneToken) {
		return nil, errors.New("shield: the plane token is 16 to 512 printable characters with no space")
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.CA != nil {
		tlsConfig.RootCAs = x509.NewCertPool()
		if !tlsConfig.RootCAs.AppendCertsFromPEM(cfg.CA) {
			return nil, errors.New("shield: the CA file holds no certificate")
		}
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	return &Client{
		base: u.Scheme + "://" + u.Host, plane: cfg.PlaneToken, timeout: timeout,
		http: &http.Client{
			// No proxy: the plane token and the agent's token go to one place.
			// HTTP/1.1 only, so that a decision is never asked for twice.
			Transport: &http.Transport{
				TLSClientConfig: tlsConfig, DisableCompression: true, MaxResponseHeaderBytes: 16 << 10,
				MaxIdleConnsPerHost: 8, IdleConnTimeout: 30 * time.Second,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

func unavailable(what string) *model.Error {
	return &model.Error{Code: model.CodeControlPlaneUnavailable, Message: what}
}

func unusable(what string) *model.Error {
	return &model.Error{Code: model.CodeControlPlaneRefused, Message: what}
}

func internal(what string) *model.Error {
	return &model.Error{Code: model.CodeInternal, Message: what}
}

// do makes one request and returns the whole body of a 200. It never retries.
func (c *Client) do(ctx context.Context, timeout time.Duration, method, path, bearer string, body []byte, most int) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, bytes.NewReader(body))
	if err != nil {
		return nil, internal("the request to AgentShield cannot be made")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, unavailable("AgentShield cannot be reached")
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode >= 500:
		return nil, unavailable("AgentShield failed with status " + strconv.Itoa(resp.StatusCode))
	case resp.StatusCode != http.StatusOK:
		return nil, unusable("AgentShield answered with status " + strconv.Itoa(resp.StatusCode))
	case resp.Header.Get("Content-Encoding") != "":
		return nil, unusable("AgentShield's answer is encoded")
	}
	out, err := io.ReadAll(io.LimitReader(resp.Body, int64(most)+1))
	switch {
	case err != nil && ctx.Err() != nil:
		return nil, unavailable("AgentShield did not finish its answer in time")
	case err != nil:
		return nil, unusable("AgentShield's answer was cut short")
	case len(out) > most:
		return nil, unusable("AgentShield's answer is over the size limit")
	}
	return out, nil
}

// Authorize sends one call tree and says what to do with it. The server, the
// tool and whether a person is required are read from the tree, so they cannot
// disagree with what is hashed.
//
// A refusal is Action Refuse with a *model.Error.
func (c *Client) Authorize(ctx context.Context, agent token.Claims, tree []byte) (Decision, error) {
	if agent.Agent == "" || agent.Bearer() == "" {
		return Decision{}, internal("a call without a verified token is not sent")
	}
	call, effect, err := model.ParseCallTree(tree)
	if err != nil {
		return Decision{}, internal("a call tree Whimsey did not write is not sent")
	}
	body, err := json.Marshal(struct {
		Server          string          `json:"server"`
		Tool            string          `json:"tool"`
		Args            json.RawMessage `json:"args"`
		Token           string          `json:"token"`
		RequireApproval bool            `json:"require_approval,omitempty"`
	}{call.Connection, effect.Tool, tree, agent.Bearer(), call.Floor == model.FloorAsk})
	if err != nil {
		return Decision{}, internal("the request to AgentShield cannot be written")
	}
	out, err := c.do(ctx, c.timeout, http.MethodPost, "/v1/plane/authorize", c.plane, body, maxAnswer)
	if err != nil {
		return Decision{}, err
	}
	return judge(out, agent.Agent, call.Floor)
}

// State is where a request for approval stands.
type State string

const (
	Pending  State = "pending"
	Approved State = "approved"
	Denied   State = "denied"
	Used     State = "used"
	Expired  State = "expired"
)

// Status is what AgentShield reports about a request. It allows nothing: the
// call is decided again by Authorize.
type Status struct {
	State     State
	ExpiresMs int64
}

// Wait long-polls a request for up to d, at most a minute.
func (c *Client) Wait(ctx context.Context, approval string, d time.Duration) (Status, error) {
	if !approvalForm.MatchString(approval) {
		return Status{}, internal("not an approval ID")
	}
	left := int(min(max(d, 0), maxWait) / time.Second)
	for {
		n := min(left, maxWaitSeconds)
		out, err := c.do(ctx, c.timeout+time.Duration(n)*time.Second, http.MethodGet,
			"/v1/plane/approvals/"+approval+"?wait="+strconv.Itoa(n), c.plane, nil, maxAnswer)
		if err != nil {
			return Status{}, err
		}
		var a struct {
			Status    State  `json:"status"`
			Approval  string `json:"approval"`
			ExpiresMs int64  `json:"expires_ms"`
			Approvers string `json:"approvers"`
			Note      string `json:"note"`
		}
		if err := strictjson.Unmarshal(out, maxAnswer, &a); err != nil || a.Approval != approval {
			return Status{}, unusable("AgentShield's report of the approval cannot be read")
		}
		switch a.Status {
		case Pending, Approved, Denied, Used, Expired:
		default:
			return Status{}, unusable("AgentShield reported an unknown state of the approval")
		}
		if left -= n; a.Status != Pending || left <= 0 {
			return Status{State: a.Status, ExpiresMs: a.ExpiresMs}, nil
		}
	}
}

// Keys reads the issuer keys AgentShield publishes. Only a pinned one is ever
// used; see token.Verifier.SetKeys.
func (c *Client) Keys(ctx context.Context) ([]token.Key, error) {
	out, err := c.do(ctx, c.timeout, http.MethodGet, "/v1/agent/keys", "", nil, maxKeys)
	if err != nil {
		return nil, err
	}
	var served []struct {
		KID       string `json:"kid"`
		Public    string `json:"public"`
		CreatedMs int64  `json:"created_ms"`
		RetiredMs int64  `json:"retired_ms"`
	}
	bad := unusable("AgentShield's issuer keys cannot be read")
	if err := strictjson.Unmarshal(out, maxKeys, &served); err != nil {
		return nil, bad
	}
	keys := make([]token.Key, 0, len(served))
	for _, k := range served {
		pub, err := base64.StdEncoding.Strict().DecodeString(k.Public)
		if err != nil || len(pub) != ed25519.PublicKeySize || k.RetiredMs < 0 {
			return nil, bad
		}
		key := token.Key{Public: pub}
		if k.RetiredMs > 0 {
			key.Retired = time.UnixMilli(k.RetiredMs).UTC()
		}
		keys = append(keys, key)
	}
	return keys, nil
}
