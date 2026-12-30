//go:build unix

// Package agentlogin logs in to AgentShield with the agent's own key, checks the
// token it gets, and sends one request to Whimsey with it. It dials two
// destinations, both fixed by its configuration.
package agentlogin

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"time"

	"github.com/Vasant18/whimsey/internal/agentkey"
	"github.com/Vasant18/whimsey/internal/clock"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/token"
)

const (
	// MinTTL, MaxTTL and DefaultTTL bound what a token asks for.
	MinTTL     = 60 * time.Second
	MaxTTL     = 900 * time.Second
	DefaultTTL = 300 * time.Second
	// MaxScopes and MaxPins are the limits of the file.
	MaxScopes = 32
	MaxPins   = 8

	defaultTimeout = 10 * time.Second
)

var (
	scopeForm = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}:[a-z][a-z0-9_]{0,63}$`)
	pinForm   = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	urlForm   = regexp.MustCompile(`^https://[^/?#]+$|^http://(127\.0\.0\.1|localhost)(:[0-9]{1,5})?$`)
)

// ValidURL accepts https://host[:port], or http:// to a loopback address, and
// nothing else: no path, no query, no user.
func ValidURL(s string) error {
	bad := errors.New("a URL is https://host[:port], or http:// to 127.0.0.1 or localhost, and nothing more")
	if !urlForm.MatchString(s) {
		return bad
	}
	u, err := url.Parse(s)
	if err != nil || u.User != nil || u.Hostname() == "" || u.Opaque != "" {
		return bad
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			return bad
		}
	}
	return nil
}

// ValidScope reports whether s is one scope as the file spells it.
func ValidScope(s string) bool { return scopeForm.MatchString(s) }

// Destination is where one of the two servers is.
type Destination struct {
	URL string
	// CA is a certificate file's content in PEM; nil means the system's roots.
	CA []byte
}

// Config is everything a client needs. Nothing in it is a secret: the key is a
// file.
type Config struct {
	Agent string
	// KeyFile is read once, here, into locked memory.
	KeyFile string
	// Scopes is what every token asks for; AllScopes asks for none and takes
	// whatever the agent's roles grant. Exactly one of them is set.
	Scopes    []string
	AllScopes bool
	// TTL is a whole number of seconds from 60 to 900; 0 is five minutes.
	TTL        time.Duration
	Plane      string
	Shield     Destination
	IssuerPins []string
	Whimsey    Destination
	Clock      clock.Clock
	// Timeout bounds each call to AgentShield; 0 is ten seconds.
	Timeout time.Duration
}

// Client is the agent's login and its one way to Whimsey. It is safe for
// concurrent use.
type Client struct {
	cfg     Config
	key     agentkey.Key
	shield  *http.Client
	whimsey *http.Client
	baseS   string
	baseW   string
}

// New checks the whole configuration before it reads the key, so that a bad
// file never maps a key. A refused key file is an *agentkey.Refusal.
func New(cfg Config) (*Client, error) {
	if err := cfg.check(); err != nil {
		return nil, err
	}
	if cfg.TTL == 0 {
		cfg.TTL = DefaultTTL
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = defaultTimeout
	}
	c := &Client{cfg: cfg}
	var err error
	if c.shield, c.baseS, err = destination(cfg.Shield); err != nil {
		return nil, err
	}
	if c.whimsey, c.baseW, err = destination(cfg.Whimsey); err != nil {
		return nil, err
	}
	if c.key, err = agentkey.Read(cfg.KeyFile); err != nil {
		return nil, err
	}
	return c, nil
}

func (cfg Config) check() error {
	scopes := cfg.Scopes
	switch {
	case !model.ValidAgentName(cfg.Agent):
		return errors.New("agentlogin: the agent name is not valid")
	case !model.ValidPlaneName(cfg.Plane):
		return errors.New("agentlogin: the plane name is not valid")
	case cfg.Clock == nil:
		return errors.New("agentlogin: a clock is needed")
	case !filepath.IsAbs(cfg.KeyFile):
		return errors.New("agentlogin: the key file is a full path")
	case cfg.AllScopes && len(scopes) > 0:
		return errors.New("agentlogin: scopes and all scopes are asked for together")
	case !cfg.AllScopes && len(scopes) == 0:
		return errors.New("agentlogin: no scopes are asked for, and not all of them either")
	case len(scopes) > MaxScopes:
		return fmt.Errorf("agentlogin: more than %d scopes", MaxScopes)
	case cfg.TTL != 0 && (cfg.TTL < MinTTL || cfg.TTL > MaxTTL || cfg.TTL%time.Second != 0):
		return errors.New("agentlogin: the lifetime of a token is a whole number of seconds from 60 to 900")
	case len(cfg.IssuerPins) == 0 || len(cfg.IssuerPins) > MaxPins:
		return fmt.Errorf("agentlogin: 1 to %d issuer keys are pinned", MaxPins)
	}
	for _, s := range scopes {
		if !ValidScope(s) {
			return errors.New("agentlogin: a scope is not connection:tool")
		}
	}
	if sorted := slices.Sorted(slices.Values(scopes)); len(slices.Compact(sorted)) != len(scopes) {
		return errors.New("agentlogin: a scope is listed twice")
	}
	for _, pin := range cfg.IssuerPins {
		if !pinForm.MatchString(pin) {
			return errors.New("agentlogin: an issuer key is not sha256: and 64 hex digits")
		}
	}
	return nil
}

// destination makes the one client for a server. It follows no redirect, uses
// no proxy, and never changes the address it was given.
func destination(d Destination) (*http.Client, string, error) {
	if err := ValidURL(d.URL); err != nil {
		return nil, "", err
	}
	u, _ := url.Parse(d.URL)
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if d.CA != nil {
		tlsConfig.RootCAs = x509.NewCertPool()
		if !tlsConfig.RootCAs.AppendCertsFromPEM(d.CA) {
			return nil, "", errors.New("agentlogin: the CA file holds no certificate")
		}
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	local := u.Scheme == "http" && u.Hostname() == "localhost"
	return &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: tlsConfig, DisableCompression: true, MaxResponseHeaderBytes: 16 << 10,
			MaxIdleConnsPerHost: 8, IdleConnTimeout: 30 * time.Second,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				// A name could resolve anywhere; plain HTTP goes to this host only.
				if local {
					_, port, _ := net.SplitHostPort(addr)
					addr = net.JoinHostPort("127.0.0.1", port)
				}
				return dialer.DialContext(ctx, network, addr)
			},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, u.Scheme + "://" + u.Host, nil
}

// KeyID is the ID of the agent's key, as AgentShield names it.
func (c *Client) KeyID() string { return c.key.ID() }

// Close overwrites the key and closes idle connections.
func (c *Client) Close() {
	c.key.Close()
	c.shield.CloseIdleConnections()
	c.whimsey.CloseIdleConnections()
}

// Token is a token that was checked. It names itself and shows no more; Forward
// is the only way to use it.
type Token struct{ claims token.Claims }

// ID is the token's ID. A zero Token has none.
func (t Token) ID() string { return t.claims.ID }

// Issued and Expires are the token's own times.
func (t Token) Issued() time.Time  { return t.claims.Issued }
func (t Token) Expires() time.Time { return t.claims.Expires }

// Scopes are the scopes the token holds, nil for one that is not narrowed.
func (t Token) Scopes() []string { return slices.Clone(t.claims.Scopes) }
