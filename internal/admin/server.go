//go:build unix

// Package admin is the operator's API, on a unix socket in the data directory
// and nowhere else, and its client. No call here returns a stored secret and
// none approves a call.
package admin

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/Vasant18/whimsey/internal/broker"
	"github.com/Vasant18/whimsey/internal/mint"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/safeout"
	"github.com/Vasant18/whimsey/internal/strictjson"
	"github.com/Vasant18/whimsey/internal/sys"
	"github.com/Vasant18/whimsey/internal/token"
	"github.com/Vasant18/whimsey/internal/vault"
)

const (
	socketName = "admin.sock"
	// A unix socket's path has this much room on macOS, less elsewhere.
	maxSocketPath = 100
	maxSecret     = 64 << 10
)

// SocketPath is where the server of a data directory listens.
func SocketPath(dataDir string) string { return filepath.Join(dataDir, socketName) }

// allowed is who may use the socket: the server's own user, and root.
func allowed(uid uint32) bool { return int(uid) == os.Geteuid() || uid == 0 }

// Listen makes the socket, private to its owner. The caller holds the data
// directory's lock, so a socket left there is from a server that is gone.
func Listen(dataDir string) (net.Listener, error) { return listen(dataDir, allowed) }

func listen(dataDir string, may func(uid uint32) bool) (net.Listener, error) {
	path := SocketPath(dataDir)
	if len(path) > maxSocketPath {
		return nil, fmt.Errorf("admin: %s is longer than a socket's path may be; use a shorter data_dir", safeout.Line(path))
	}
	switch info, err := os.Lstat(path); {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return nil, err
	case info.Mode().Type() != fs.ModeSocket:
		return nil, fmt.Errorf("admin: %s is not a socket; it is left alone", safeout.Line(path))
	default:
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, fmt.Errorf("admin: %w", err)
	}
	// The directory is 0700, so nobody reaches it before this.
	if err := os.Chmod(path, 0o600); err != nil {
		l.Close()
		return nil, err
	}
	return peers{l, may}, nil
}

// peers lets in only connections from a user that may.
type peers struct {
	*net.UnixListener
	may func(uint32) bool
}

func (p peers) Accept() (net.Conn, error) {
	for {
		conn, err := p.AcceptUnix()
		if err != nil {
			return nil, err
		}
		if checkPeer(conn, p.may) {
			return conn, nil
		}
		conn.Close()
	}
}

func checkPeer(conn *net.UnixConn, may func(uint32) bool) bool {
	raw, err := conn.SyscallConn()
	if err != nil {
		return false
	}
	ok := false
	if err := raw.Control(func(fd uintptr) {
		uid, err := sys.PeerUID(fd)
		ok = err == nil && may(uid)
	}); err != nil {
		return false
	}
	return ok
}

// Options are what the admin API runs on.
type Options struct {
	Broker *broker.Broker
	// KeyFile unseals a keyfile vault.
	KeyFile string
	// Reload reads the connection files again.
	Reload func() error
	// Verify checks the token of the agent an export is asked as.
	Verify func(string) (token.Claims, error)
	// ControlPlane and Unpinned report on AgentShield.
	ControlPlane func() model.Code
	Unpinned     func() []string
	Log          func(string)
}

// Status is what the server says about itself.
type Status struct {
	broker.Report
	ControlPlane string   `json:"control_plane,omitempty"`
	Unpinned     []string `json:"unpinned_issuer_keys,omitempty"`
}

// Unsealed is the answer to one unseal.
type Unsealed struct {
	Sealed bool `json:"sealed"`
	Have   int  `json:"have,omitempty"`
	Need   int  `json:"need,omitempty"`
}

// Credential is one entry, without its secret.
type Credential struct {
	Name    string   `json:"name"`
	ID      string   `json:"id"`
	Kind    string   `json:"kind"`
	Version int64    `json:"version"`
	State   string   `json:"state"`
	Origins []string `json:"origins"`
}

func view(i vault.Info) Credential {
	return Credential{i.Name, i.ID, string(i.Kind), i.Version, i.State, i.Origins}
}

// NewHandler serves the admin API. The paths are those of api.md.
func NewHandler(o Options) http.Handler {
	if o.Log == nil {
		o.Log = func(string) {}
	}
	s := &server{o}
	mux := http.NewServeMux()
	for pattern, h := range map[string]func(*http.Request, []byte) (any, error){
		"GET /admin/status":                      s.status,
		"POST /admin/unseal":                     s.unseal,
		"POST /admin/oauth/exchange":             s.signIn,
		"POST /admin/seal":                       s.seal,
		"POST /admin/credentials":                s.add,
		"POST /admin/credentials/{name}/rotate":  s.rotate,
		"POST /admin/credentials/{name}/confirm": s.confirm,
		"DELETE /admin/credentials/{name}":       s.remove,
		"POST /admin/revoke":                     s.revoke,
		"POST /admin/reload":                     s.reload,
		"GET /admin/calls":                       s.calls,
		"POST /admin/calls/{id}/resolve":         s.resolve,
		"GET /admin/leases":                      s.leases,
		"POST /admin/leases/revoke":              s.revokeLeases,
		"GET /admin/taint":                       s.taint,
		"DELETE /admin/taint/{agent}":            s.clear,
		"POST /admin/log/rotate-key":             s.rotateLogKey,
		"POST /admin/vault/export":               s.export,
		"POST /admin/selftest":                   s.selftest,
	} {
		mux.HandleFunc(pattern, s.serve(h))
	}
	mux.HandleFunc("POST /admin/vault/rekey", s.rekey)
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		s.fail(w, &model.Error{Code: model.CodeNotFound, Message: "there is nothing at that path"})
	})
	return mux
}

type server struct{ o Options }

// problem is an error as the client reads it.
type problem struct {
	Code    model.Code `json:"code"`
	Message string     `json:"message"`
}

func (s *server) problem(err error) problem {
	var e *model.Error
	switch {
	case errors.As(err, &e):
		return problem{e.Code, e.Message}
	case errors.Is(err, vault.ErrWrongKey):
		return problem{model.CodeDenied, "that does not open this vault"}
	case errors.Is(err, vault.ErrUnsealed):
		return problem{model.CodeBadRequest, "the vault is already unsealed"}
	case errors.Is(err, vault.ErrSealed):
		return problem{model.CodeSealed, "the vault is sealed"}
	}
	// The operator owns the server: the text is theirs to read, and no error
	// here holds a secret.
	text := safeout.Line(err.Error())
	s.o.Log(text)
	return problem{model.CodeInternal, text}
}

func (s *server) fail(w http.ResponseWriter, err error) {
	p := s.problem(err)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(p.Code.Status())
	_ = json.NewEncoder(w).Encode(map[string]problem{"error": p})
}

func (s *server) serve(h func(*http.Request, []byte) (any, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxSecret))
		defer clear(body)
		if err != nil {
			s.fail(w, &model.Error{Code: model.CodeTooLarge, Message: "the body is over the limit"})
			return
		}
		out, err := h(r, body)
		if err != nil {
			s.fail(w, err)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out)
	}
}

type none struct{}

func (s *server) status(*http.Request, []byte) (any, error) {
	out := Status{Report: s.o.Broker.Report()}
	if s.o.ControlPlane != nil {
		out.ControlPlane = string(s.o.ControlPlane())
	}
	if s.o.Unpinned != nil {
		out.Unpinned = s.o.Unpinned()
	}
	return out, nil
}

func (s *server) unseal(_ *http.Request, body []byte) (any, error) {
	source, err := s.o.Broker.Source()
	if err != nil {
		return nil, err
	}
	switch source {
	case vault.SourcePassphrase:
		err = s.o.Broker.UnsealPassphrase(vault.Hide(body))
	case vault.SourceShamir:
		have, need, err := s.o.Broker.UnsealShare(vault.Hide(body))
		if err != nil {
			return nil, &model.Error{Code: model.CodeDenied, Message: safeout.Line(err.Error())}
		}
		return Unsealed{Sealed: have < need, Have: have, Need: need}, nil
	case vault.SourceKeyFile:
		if s.o.KeyFile == "" {
			return nil, &model.Error{Code: model.CodeBadRequest, Message: "no [key] file is configured"}
		}
		err = s.o.Broker.UnsealKeyFile(s.o.KeyFile)
	}
	if err != nil {
		return nil, err
	}
	return Unsealed{}, nil
}

func (s *server) seal(*http.Request, []byte) (any, error) {
	s.o.Broker.Seal()
	return none{}, nil
}

func (s *server) add(r *http.Request, body []byte) (any, error) {
	q := r.URL.Query()
	info, err := s.o.Broker.CredentialAdd(q.Get("name"), vault.Kind(q.Get("kind")), q["origin"], q["allow_private"], body)
	if err != nil {
		return nil, err
	}
	return view(info), nil
}

// signIn takes what a sign-in in a browser gave. It answers with the
// credential's name and version, never with a token.
func (s *server) signIn(r *http.Request, body []byte) (any, error) {
	var in mint.SignIn
	defer func() {
		clear(in.ClientSecret)
		clear(in.Code)
		clear(in.Verifier)
	}()
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&in); err != nil {
		return nil, &model.Error{Code: model.CodeBadRequest, Message: "the sign-in cannot be read"}
	}
	q := r.URL.Query()
	info, err := s.o.Broker.CredentialSignIn(r.Context(), q.Get("name"), q["origin"], q["allow_private"], q.Get("renew") == "true", in)
	if err != nil {
		return nil, err
	}
	return view(info), nil
}

func (s *server) rotate(r *http.Request, body []byte) (any, error) {
	info, err := s.o.Broker.CredentialRotate(r.PathValue("name"), body)
	if err != nil {
		return nil, err
	}
	return view(info), nil
}

func (s *server) confirm(r *http.Request, _ []byte) (any, error) {
	info, err := s.o.Broker.CredentialConfirm(r.PathValue("name"))
	if err != nil {
		return nil, err
	}
	return view(info), nil
}

func (s *server) remove(r *http.Request, _ []byte) (any, error) {
	return none{}, s.o.Broker.CredentialRemove(r.PathValue("name"))
}

func (s *server) revoke(r *http.Request, _ []byte) (any, error) {
	q := r.URL.Query()
	connection, all := q.Get("connection"), q.Get("all") == "true"
	// An empty name must not come to mean every credential.
	if all == (connection != "") {
		return nil, &model.Error{Code: model.CodeBadRequest, Message: "one of connection and all"}
	}
	return s.o.Broker.Revoke(r.Context(), connection)
}

func (s *server) reload(*http.Request, []byte) (any, error) {
	if s.o.Reload == nil {
		return nil, &model.Error{Code: model.CodeBadRequest, Message: "this server has nothing to read again"}
	}
	if err := s.o.Reload(); err != nil {
		return nil, &model.Error{Code: model.CodeBadRequest, Message: safeout.Line(err.Error())}
	}
	return s.o.Broker.Report().Connections, nil
}

func (s *server) calls(r *http.Request, _ []byte) (any, error) {
	q := r.URL.Query()
	return s.o.Broker.Calls(q.Get("pending") == "true", q.Get("unresolved") == "true"), nil
}

func (s *server) resolve(r *http.Request, _ []byte) (any, error) {
	outcome := r.URL.Query().Get("outcome")
	if outcome != "sent" && outcome != "not-sent" {
		return nil, &model.Error{Code: model.CodeBadRequest, Message: "outcome is sent or not-sent"}
	}
	return none{}, s.o.Broker.Resolve(r.PathValue("id"), outcome == "sent")
}

func (s *server) leases(*http.Request, []byte) (any, error) { return s.o.Broker.Leases(), nil }

func (s *server) revokeLeases(r *http.Request, _ []byte) (any, error) {
	q := r.URL.Query()
	return s.o.Broker.LeaseRevoke(r.Context(), q.Get("id"), q.Get("all") == "true")
}

func (s *server) taint(*http.Request, []byte) (any, error) { return s.o.Broker.TaintList(), nil }

func (s *server) clear(r *http.Request, _ []byte) (any, error) {
	return none{}, s.o.Broker.TaintClear(r.PathValue("agent"))
}

func (s *server) rotateLogKey(*http.Request, []byte) (any, error) {
	public, err := s.o.Broker.RotateLogKey()
	if err != nil {
		return nil, err
	}
	return map[string]string{"public_key": formatKey(public)}, nil
}

// rekeyLine is one line of the answer to a rekey: the new shares, shown once,
// or how it ended.
type rekeyLine struct {
	Shares []string `json:"shares,omitempty"`
	Done   bool     `json:"done,omitempty"`
	Error  *problem `json:"error,omitempty"`
}

func (s *server) rekey(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxSecret))
	defer clear(body)
	if err != nil {
		s.fail(w, &model.Error{Code: model.CodeTooLarge, Message: "the body is over the limit"})
		return
	}
	q := r.URL.Query()
	number := func(name string) int {
		n, _ := strconv.Atoi(q.Get(name))
		return n
	}
	key := vault.KeyOptions{Source: vault.Source(q.Get("source")), Shares: number("shares"), Threshold: number("threshold"),
		KeyFile: q.Get("key_file")}
	if len(body) > 0 {
		key.Passphrase = vault.Hide(body)
	}
	if key.KeyFile != "" && !filepath.IsAbs(key.KeyFile) || strings.ContainsRune(key.KeyFile, 0) {
		s.fail(w, &model.Error{Code: model.CodeBadRequest, Message: "the key file is named by an absolute path"})
		return
	}
	w.Header().Set("Content-Type", "application/x-ndjson")
	out := json.NewEncoder(w)
	flush := http.NewResponseController(w)
	err = s.o.Broker.Rekey(key, func(shares []string) error {
		// The shares must have left before the vault is sealed under them.
		if err := out.Encode(rekeyLine{Shares: shares}); err != nil {
			return err
		}
		return flush.Flush()
	})
	if err != nil {
		p := s.problem(err)
		_ = out.Encode(rekeyLine{Error: &p})
		return
	}
	_ = out.Encode(rekeyLine{Done: true})
}

// Export is the answer to one vault export: it waits for a person, or it is the
// sealed file.
type Export struct {
	CallID    string `json:"call_id"`
	Pending   bool   `json:"pending,omitempty"`
	Approval  string `json:"approval,omitempty"`
	ExpiresMs int64  `json:"expires_ms,omitempty"`
	File      []byte `json:"file,omitempty"`
	SHA256    string `json:"sha256,omitempty"`
	Recipient string `json:"recipient,omitempty"`
	Signer    string `json:"signer,omitempty"`
	Entries   int    `json:"entries,omitempty"`
}

type exportAsk struct {
	Token  string `json:"token"`
	Resume string `json:"resume,omitempty"`
}

type selftestAsk struct {
	Token      string `json:"token"`
	Connection string `json:"connection"`
}

// Selftest is what a live self-test found.
type Selftest struct {
	Checks []broker.LiveCheck `json:"checks"`
}

func (s *server) selftest(r *http.Request, body []byte) (any, error) {
	var ask selftestAsk
	if err := strictjson.Unmarshal(body, maxSecret, &ask); err != nil {
		return nil, &model.Error{Code: model.CodeBadRequest, Message: "the request for a self-test cannot be read"}
	}
	refused := &model.Error{Code: model.CodeUnauthenticated, Message: "a self-test needs a valid agent token"}
	if s.o.Verify == nil {
		return nil, refused
	}
	claims, err := s.o.Verify(ask.Token)
	if err != nil {
		return nil, refused
	}
	checks, err := s.o.Broker.LiveSelftest(r.Context(), claims, ask.Connection)
	if err != nil {
		return nil, err
	}
	return Selftest{checks}, nil
}

func (s *server) export(r *http.Request, body []byte) (any, error) {
	var ask exportAsk
	if err := strictjson.Unmarshal(body, maxSecret, &ask); err != nil {
		return nil, &model.Error{Code: model.CodeBadRequest, Message: "the request for an export cannot be read"}
	}
	refused := &model.Error{Code: model.CodeUnauthenticated, Message: "an export needs a valid agent token"}
	if s.o.Verify == nil {
		return nil, refused
	}
	claims, err := s.o.Verify(ask.Token)
	if err != nil {
		return nil, refused
	}
	out, err := s.o.Broker.Export(r.Context(), claims, ask.Resume)
	if err != nil {
		return nil, err
	}
	return Export{out.CallID, out.Pending, out.Approval, out.ExpiresMs, out.File, out.SHA256, out.Recipient, out.Signer, out.Entries}, nil
}
