//go:build unix

package login

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/Vasant18/whimsey/internal/agentlogin"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/strictjson"
)

// CheckResult is what `check` found out.
type CheckResult struct {
	Tools   int
	TokenID string
	KeyID   string
	Scopes  []string
	Expires time.Time
}

const checkBody = `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"` + metaVersion +
	`":"` + currentVersion + `","io.modelcontextprotocol/clientCapabilities":{}}}}`

// Check reads every file, logs in once, checks the token, asks Whimsey for its
// tools with it, and keeps nothing. The error has the exit code of the finding:
// 3 for a login or token that is refused, 4 for a destination out of reach.
func (h *Helper) Check(ctx context.Context) (CheckResult, error) {
	if err := h.begin("check", ""); err != nil {
		return CheckResult{}, exit(ExitFailed, errors.New("the journal cannot be written"))
	}
	result, err := h.check(ctx)
	if err != nil {
		h.end("error")
	} else {
		close(h.stop)
		h.journal.flush()
	}
	return result, err
}

func (h *Helper) check(ctx context.Context) (CheckResult, error) {
	if h.cfg.ClientSecretFile != "" {
		if _, err := readSecret(h.cfg.ClientSecretFile); err != nil {
			return CheckResult{}, err
		}
	}
	// The same record of a login as when it is made for a request.
	one := &session{client: h.client, clk: h.opts.Clock, j: h.journal}
	f := &flight{done: make(chan struct{})}
	one.flight = f
	one.run(f)
	if f.err != nil {
		var m *model.Error
		errors.As(f.err, &m)
		if m != nil && m.Code == model.CodeControlPlaneUnavailable {
			return CheckResult{}, exit(ExitUnreachable, errors.New(m.Message))
		}
		return CheckResult{}, exit(ExitUnconfirmed, f.err)
	}
	tok := one.cur.tok
	resp, err := h.client.Forward(ctx, tok, agentlogin.Request{Body: []byte(checkBody), Header: readMessage([]byte(checkBody)).headers()})
	switch {
	case err != nil:
		return CheckResult{}, exit(ExitUnreachable, err)
	case resp.Status == http.StatusUnauthorized:
		return CheckResult{}, exit(ExitUnconfirmed, errors.New("Whimsey did not accept the token"))
	case resp.Status != http.StatusOK:
		return CheckResult{}, exit(ExitFailed, errors.New("Whimsey answered tools/list with an error"))
	}
	tools, ok := countTools(resp.Body)
	if !ok {
		return CheckResult{}, exit(ExitFailed, errors.New("Whimsey's list of tools cannot be read"))
	}
	return CheckResult{Tools: tools, TokenID: tok.ID(), KeyID: h.client.KeyID(), Scopes: tok.Scopes(), Expires: tok.Expires()}, nil
}

func countTools(body []byte) (int, bool) {
	tree, err := strictjson.DecodeAnswer(body, agentlogin.MaxAnswer)
	if err != nil {
		return 0, false
	}
	object, _ := tree.(map[string]any)
	result, _ := object["result"].(map[string]any)
	tools, isList := result["tools"].([]any)
	return len(tools), isList
}
