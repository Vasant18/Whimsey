//go:build unix

package broker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Vasant18/whimsey/internal/chain"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/shield"
	"github.com/Vasant18/whimsey/internal/testkit/recovery"
	"github.com/Vasant18/whimsey/internal/token"
	"github.com/Vasant18/whimsey/internal/vault"
)

const operator = "ops-agent"

func to(t testing.TB, key recovery.Key) *vault.Recipient {
	t.Helper()
	r, err := vault.ParseRecipient(key.Public, key.Fingerprint)
	must(t, err)
	return r
}

// exporting is a world with a recipient configured.
func exporting(t testing.TB) *world {
	t.Helper()
	return start(t, func(o *Options) { o.Recipient = to(t, recovery.New(t)) })
}

func (w *world) export(resume string) (Exported, error) {
	w.t.Helper()
	return w.b.Export(context.Background(), w.claims(operator), resume)
}

// asked is an export that waits for a person.
func (w *world) askedExport() Exported {
	w.t.Helper()
	out, err := w.export("")
	must(w.t, err)
	if !out.Pending || out.Approval == "" || out.CallID == "" || out.ExpiresMs == 0 || out.File != nil {
		w.t.Fatalf("not held: %+v", out)
	}
	return out
}

// opened reads a file with a recovery key and the checkpoint key it names.
func opened(t testing.TB, out Exported, key recovery.Key) (*vault.Exported, error) {
	t.Helper()
	from, err := chain.ParsePublicKey(out.Signer)
	must(t, err)
	return vault.OpenExport(out.File, from, key.Private, vault.Hide(key.Passphrase))
}

func names(in *vault.Exported) []string {
	var out []string
	for _, c := range in.List() {
		out = append(out, c.Name)
	}
	return out
}

func noFile(t testing.TB, out Exported) {
	t.Helper()
	if out.File != nil || out.SHA256 != "" {
		t.Fatalf("a file was given: %d bytes", len(out.File))
	}
}

func TestExportNeedsSpentApproval(t *testing.T) {
	w := exporting(t)
	held := w.askedExport()
	if ctx, effect, err := model.ParseCallTree(w.plane.trees[len(w.plane.trees)-1]); err != nil ||
		ctx.Floor != model.FloorAsk || ctx.Connection != "whimsey" || effect.Tool != "vault_export" ||
		effect.Risk != model.RiskIrreversible || !effect.External {
		t.Fatal(ctx, effect, err)
	}

	// Not yet approved: still nothing, and a second request is the same one.
	out, err := w.export(held.CallID)
	must(t, err)
	if !out.Pending {
		t.Fatalf("%+v", out)
	}
	noFile(t, out)
	if again := w.askedExport(); again.CallID != held.CallID {
		t.Fatal("asked twice")
	}

	w.plane.set(t, held.Approval, shield.Approved)
	out, err = w.export(held.CallID)
	must(t, err)
	if out.Pending || out.File == nil || out.Entries != 2 || out.Recipient != recovery.New(t).Fingerprint {
		t.Fatalf("%+v", out)
	}
	sum := sha256.Sum256(out.File)
	if out.SHA256 != hex.EncodeToString(sum[:]) || out.Signer != chain.FormatPublicKey(w.b.chain.PublicKey()) {
		t.Fatalf("%+v", out)
	}
	in, err := opened(t, out, recovery.New(t))
	must(t, err)
	if !slices.Equal(names(in), []string{"app", "tool-key"}) {
		t.Fatal(names(in))
	}
	if _, err := opened(t, out, recovery.Other(t)); err == nil {
		t.Fatal("another key opened it")
	}
}

func TestADeniedExportGivesNothing(t *testing.T) {
	w := exporting(t)
	held := w.askedExport()
	w.plane.set(t, held.Approval, shield.Denied)
	out, err := w.export(held.CallID)
	wantCode(t, err, model.CodeApprovalDenied)
	noFile(t, out)
	w.plane.set(t, held.Approval, shield.Approved)
	out, err = w.export(held.CallID)
	wantCode(t, err, model.CodeApprovalDenied)
	noFile(t, out)
}

// Whatever AgentShield answers, only the spent approval of this export lets it
// through.
func TestNoOtherAnswerExports(t *testing.T) {
	failing := func(code model.Code) (shield.Decision, error) {
		return shield.Decision{}, &model.Error{Code: code, Message: "no"}
	}
	answers := map[string]func() (shield.Decision, error){
		"allowed outright":  func() (shield.Decision, error) { return shield.Decision{Action: shield.Run, Step: "role"}, nil },
		"no approval named": func() (shield.Decision, error) { return shield.Decision{Action: shield.Run, Step: "approved"}, nil },
		"no step": func() (shield.Decision, error) {
			return shield.Decision{Action: shield.Run, Approval: strings.Repeat("a", 32)}, nil
		},
		"refused":            func() (shield.Decision, error) { return shield.Decision{}, nil },
		"denied":             func() (shield.Decision, error) { return failing(model.CodeDenied) },
		"unreachable":        func() (shield.Decision, error) { return failing(model.CodeControlPlaneUnavailable) },
		"an unknown failure": func() (shield.Decision, error) { return shield.Decision{}, os.ErrDeadlineExceeded },
	}
	for name, answer := range answers {
		t.Run(name, func(t *testing.T) {
			w := exporting(t)
			w.plane.answer(func(token.Claims, []byte) (shield.Decision, error) { return answer() })
			out, err := w.export("")
			if err == nil {
				t.Fatalf("%+v", out)
			}
			noFile(t, out)
			if len(w.records(chain.KindVaultExport)) != 0 {
				t.Fatal("recorded as exported")
			}

			// The same answers when a held export is resumed.
			w.plane.answer(nil)
			held := w.askedExport()
			w.plane.answer(func(token.Claims, []byte) (shield.Decision, error) { return answer() })
			out, err = w.export(held.CallID)
			if err == nil {
				t.Fatalf("%+v", out)
			}
			noFile(t, out)
			if len(w.records(chain.KindVaultExport)) != 0 {
				t.Fatal("recorded as exported")
			}
		})
	}
}

func TestAnApprovalOfAnotherRequestExportsNothing(t *testing.T) {
	w := exporting(t)
	held := w.askedExport()
	w.plane.answer(func(token.Claims, []byte) (shield.Decision, error) {
		return shield.Decision{Action: shield.Run, Step: "approved", Approval: strings.Repeat("b", 32)}, nil
	})
	out, err := w.export(held.CallID)
	if err == nil || out.File != nil {
		t.Fatalf("%+v %v", out, err)
	}
}

func TestAnExportNeedsARecipientATokenAndAnOpenVault(t *testing.T) {
	bare := start(t)
	out, err := bare.export("")
	wantCode(t, err, model.CodeBadRequest)
	noFile(t, out)
	if bare.plane.asked() != 0 {
		t.Fatal("AgentShield was asked")
	}

	w := exporting(t)
	_, err = w.b.Export(context.Background(), token.Claims{Agent: operator}, "")
	wantCode(t, err, model.CodeUnauthenticated)
	w.b.Seal()
	_, err = w.export("")
	wantCode(t, err, model.CodeSealed)
	if w.plane.asked() != 0 {
		t.Fatal("AgentShield was asked")
	}
}

func TestAnEmptyVaultIsNotExported(t *testing.T) {
	w := exporting(t)
	_, err := w.b.Revoke(context.Background(), "")
	must(t, err)
	_, err = w.export("")
	wantCode(t, err, model.CodeBadRequest)
	if w.plane.asked() != 0 {
		t.Fatal("asked to approve nothing")
	}
}

func TestAnApprovedExportRunsOnce(t *testing.T) {
	w := exporting(t)
	held := w.askedExport()
	w.plane.set(t, held.Approval, shield.Approved)
	// The stand-in lets the approval be spent again, so that only the broker's
	// own memory refuses a second run.
	w.plane.answer(func(token.Claims, []byte) (shield.Decision, error) {
		return shield.Decision{Action: shield.Run, Step: "approved", Approval: held.Approval}, nil
	})
	var mu sync.Mutex
	var files int
	var wg sync.WaitGroup
	claims := w.claims(operator)
	for range 8 {
		wg.Go(func() {
			out, err := w.b.Export(context.Background(), claims, held.CallID)
			mu.Lock()
			defer mu.Unlock()
			if err == nil && out.File != nil {
				files++
			} else if code(err) != model.CodeAlreadyRun {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if files != 1 || len(w.records(chain.KindVaultExport)) != 1 {
		t.Fatalf("%d files", files)
	}

	// Nor after a restart, nor with the held file put back as it was.
	path := filepath.Join(w.data, "held", held.CallID+".json")
	done, err := os.ReadFile(path)
	must(t, err)
	w.restart()
	_, err = w.export(held.CallID)
	wantCode(t, err, model.CodeAlreadyRun)
	must(t, os.WriteFile(path, []byte(strings.Replace(string(done), `"state":"done"`, `"state":"pending"`, 1)), 0o600))
	w.restart()
	out, err := w.export(held.CallID)
	wantCode(t, err, model.CodeAlreadyRun)
	noFile(t, out)
}

// What a person approved is the recipient and exactly these credentials.
func TestAnExportIsBoundToWhatWasApproved(t *testing.T) {
	more := func(w *world) {
		_, err := w.b.CredentialAdd("late", vault.KindAPIKey, []string{w.things.URL}, []string{"127.0.0.1/32"},
			document(w.t, map[string]any{"value": "late-" + strings.Repeat("Qz7w", 4)}))
		must(w.t, err)
	}
	rotate := func(w *world) {
		_, err := w.b.CredentialRotate("tool-key", document(w.t, map[string]any{"value": "next-" + strings.Repeat("Qz7w", 4)}))
		must(w.t, err)
	}
	for name, change := range map[string]func(*world){
		"a credential added":   more,
		"a credential rotated": rotate,
		"a credential removed and added again": func(w *world) {
			_, err := w.b.Revoke(context.Background(), "things")
			must(w.t, err)
			_, err = w.b.CredentialAdd("tool-key", vault.KindAPIKey, []string{w.things.URL}, []string{"127.0.0.1/32"},
				document(w.t, map[string]any{"value": toolKey}))
			must(w.t, err)
		},
		"a credential removed": func(w *world) {
			_, err := w.b.Revoke(context.Background(), "things")
			must(w.t, err)
		},
		"the recipient swapped": func(w *world) {
			w.options.Recipient = to(w.t, recovery.Other(w.t))
			w.restart()
		},
		"the recipient taken away": func(w *world) {
			w.options.Recipient = nil
			w.restart()
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := exporting(t)
			held := w.askedExport()
			w.plane.set(t, held.Approval, shield.Approved)
			change(w)
			asked := w.plane.asked()
			out, err := w.export(held.CallID)
			wantCode(t, err, model.CodeCallStale)
			noFile(t, out)
			if w.plane.asked() != asked {
				t.Fatal("the approval was offered")
			}
		})
	}
}

// A change after the approval is spent is caught where the secrets are read.
func TestAChangeWhileAgentShieldAnswersExportsNothing(t *testing.T) {
	w := exporting(t)
	held := w.askedExport()
	w.plane.answer(func(token.Claims, []byte) (shield.Decision, error) {
		_, err := w.b.CredentialRotate("tool-key", document(t, map[string]any{"value": "next-" + strings.Repeat("Qz7w", 4)}))
		must(t, err)
		return shield.Decision{Action: shield.Run, Step: "approved", Approval: held.Approval}, nil
	})
	out, err := w.export(held.CallID)
	wantCode(t, err, model.CodeCallStale)
	noFile(t, out)
	if len(w.records(chain.KindVaultExport)) != 0 {
		t.Fatal("recorded as exported")
	}
}

// The held approval itself, without the step that says a person gave it.
func TestAnUnspentApprovalExportsNothing(t *testing.T) {
	w := exporting(t)
	held := w.askedExport()
	w.plane.answer(func(token.Claims, []byte) (shield.Decision, error) {
		return shield.Decision{Action: shield.Run, Step: "role", Approval: held.Approval}, nil
	})
	out, err := w.export(held.CallID)
	wantCode(t, err, model.CodeFloorNotMet)
	noFile(t, out)
	if len(w.records(chain.KindVaultExport)) != 0 {
		t.Fatal("recorded as exported")
	}
}

// The file is signed and whole, and still not given: its record failed.
func TestAnExportThatIsSignedButNotRecordedGivesNoFile(t *testing.T) {
	w := exporting(t)
	held := w.askedExport()
	w.plane.set(t, held.Approval, shield.Approved)
	w.b.crash = func(at string) {
		if at == "signed" {
			must(t, w.b.chain.Close())
		}
	}
	out, err := w.export(held.CallID)
	wantCode(t, err, model.CodeChainUnavailable)
	noFile(t, out)
}

func TestAnExportTheChainCannotRecordGivesNoFile(t *testing.T) {
	w := exporting(t)
	held := w.askedExport()
	w.plane.answer(func(token.Claims, []byte) (shield.Decision, error) {
		must(t, w.b.chain.Close())
		return shield.Decision{Action: shield.Run, Step: "approved", Approval: held.Approval}, nil
	})
	out, err := w.export(held.CallID)
	wantCode(t, err, model.CodeChainUnavailable)
	noFile(t, out)
	// Nor is AgentShield asked while the chain is shut.
	asked := w.plane.asked()
	_, err = w.export("")
	wantCode(t, err, model.CodeChainUnavailable)
	if w.plane.asked() != asked {
		t.Fatal("asked")
	}
}

func TestAHeldExportExpiresAndSurvivesARestart(t *testing.T) {
	w := exporting(t)
	held := w.askedExport()
	w.restart()
	w.plane.set(t, held.Approval, shield.Approved)
	out, err := w.export(held.CallID)
	must(t, err)
	if out.File == nil {
		t.Fatalf("%+v", out)
	}
	held = w.askedExport()
	w.plane.set(t, held.Approval, shield.Approved)
	w.clock.Advance(11 * time.Minute)
	out, err = w.export(held.CallID)
	wantCode(t, err, model.CodeCallExpired)
	noFile(t, out)
}

// An agent has no way to an export: only the operator's socket asks for one.
func TestAnExportIsNotAnAgentsCall(t *testing.T) {
	w := exporting(t)
	_, err := w.b.Call(context.Background(), w.claims(operator), callBody(t, "whimsey", "vault_export", map[string]any{}))
	wantCode(t, err, model.CodeNotFound)
	_, err = w.b.CallTool(context.Background(), w.claims(operator), "whimsey", "vault_export", nil)
	wantCode(t, err, model.CodeNotFound)

	held := w.askedExport()
	w.plane.set(t, held.Approval, shield.Approved)
	asked := w.plane.asked()
	_, err = w.b.Resume(context.Background(), w.claims(operator), held.CallID)
	wantCode(t, err, model.CodeNotFound)
	if w.plane.asked() != asked {
		t.Fatal("the approval was offered")
	}
	tools, err := w.b.Tools(w.claims(operator))
	must(t, err)
	for _, tool := range tools {
		if tool.Connection == "whimsey" {
			t.Fatal("listed")
		}
	}
	// And it is still there for the operator.
	out, err := w.export(held.CallID)
	must(t, err)
	if out.File == nil {
		t.Fatalf("%+v", out)
	}
}

func TestOnlyItsOwnAgentResumesAnExport(t *testing.T) {
	w := exporting(t)
	held := w.askedExport()
	w.plane.set(t, held.Approval, shield.Approved)
	out, err := w.b.Export(context.Background(), w.claims("other-agent"), held.CallID)
	wantCode(t, err, model.CodeNotFound)
	noFile(t, out)

	// A held call of another kind is not an export.
	call := w.held("A comment.")
	w.plane.set(t, call.Approval, shield.Approved)
	out, err = w.b.Export(context.Background(), w.claims(agent), call.CallID)
	wantCode(t, err, model.CodeNotFound)
	noFile(t, out)
	if w.comments() != 0 {
		t.Fatal("sent")
	}
}

func TestAnExportIsRecordedWithoutASecret(t *testing.T) {
	w := exporting(t)
	held := w.askedExport()
	w.plane.set(t, held.Approval, shield.Approved)
	out, err := w.export(held.CallID)
	must(t, err)

	records := w.records(chain.KindVaultExport)
	if len(records) != 1 {
		t.Fatal(records)
	}
	for _, part := range []string{`"call_id":"` + held.CallID, `"approval":"` + held.Approval, `"file_sha256":"` + out.SHA256,
		`"recipient_fingerprint":"` + recovery.New(t).Fingerprint, `"entries":2`, `"agent":"` + operator,
		`"connection":"whimsey"`, `"tool":"vault_export"`, `"step":"approved"`, `"source":"keyfile"`, `"effect_sha256":"`} {
		if !strings.Contains(records[0], part) {
			t.Errorf("%s is not in %s", part, records[0])
		}
	}
	said := fmt.Sprint(w.records(""), w.logs, out, w.b.Report(), w.b.Calls(false, false))
	for _, secret := range forms(toolKey) {
		if strings.Contains(said, secret) || strings.Contains(string(out.File), secret) {
			t.Fatal("a secret is shown")
		}
	}
	if strings.Contains(said, strings.Split(string(appPEM()), "\n")[1]) {
		t.Fatal("the app's key is shown")
	}
}

// restored is a new, empty vault and the options to import into it.
func restored(t testing.TB, w *world) (Options, func(*vault.Vault) error) {
	t.Helper()
	root := t.TempDir()
	options := w.options
	options.DataDir = filepath.Join(root, "data")
	keyFile := filepath.Join(root, "kek")
	_, err := Init(options, vault.KeyOptions{Source: vault.SourceKeyFile, KeyFile: keyFile}, nil)
	must(t, err)
	return options, func(v *vault.Vault) error { return v.UnsealKeyFile(keyFile) }
}

func TestImportNeverOverwritesACredential(t *testing.T) {
	w := exporting(t)
	held := w.askedExport()
	w.plane.set(t, held.Approval, shield.Approved)
	out, err := w.export(held.CallID)
	must(t, err)
	in, err := opened(t, out, recovery.New(t))
	must(t, err)

	options, unlock := restored(t, w)
	added, err := Import(options, unlock, in)
	must(t, err)
	if len(added) != 2 {
		t.Fatal(added)
	}
	_, err = Import(options, unlock, in)
	wantCode(t, err, model.CodeBadRequest)
	// Nor into the vault it came from, once that is stopped.
	w.b.Close()
	_, err = Import(w.options, func(v *vault.Vault) error { return v.UnsealKeyFile(w.keyFile) }, in)
	wantCode(t, err, model.CodeBadRequest)

	// The new host serves the same connections with what was imported, and its
	// chain shows where each credential came from.
	w.data, w.options = options.DataDir, options
	b, err := New(options)
	must(t, err)
	t.Cleanup(b.Close)
	w.b = b
	must(t, b.SetConnections(w.links))
	must(t, unlock(b.vault))
	b.Seal()
	w.keyFile = filepath.Join(filepath.Dir(options.DataDir), "kek")
	must(t, b.UnsealKeyFile(w.keyFile))
	if warnings := b.Report().Warnings; len(warnings) != 0 {
		t.Fatal(warnings)
	}
	if added := w.records(chain.KindCredAdd); len(added) != 2 {
		t.Fatal(added)
	}
	result, err := w.call("things", "peek", map[string]any{"text": "x"})
	must(t, err)
	if result.Pending {
		t.Fatal(result)
	}
	_, err = w.call("github", "get_issue", map[string]any{"repo": "acme/support", "number": 1})
	must(t, err)
}

func TestImportNeedsTheNewVaultsKeyAndNoServer(t *testing.T) {
	w := exporting(t)
	held := w.askedExport()
	w.plane.set(t, held.Approval, shield.Approved)
	out, err := w.export(held.CallID)
	must(t, err)
	in, err := opened(t, out, recovery.New(t))
	must(t, err)

	options, unlock := restored(t, w)
	if _, err := Import(options, func(*vault.Vault) error { return nil }, in); err == nil {
		t.Fatal("imported into a sealed vault")
	}
	running, err := New(options)
	must(t, err)
	if _, err := Import(options, unlock, in); err == nil {
		t.Fatal("imported beside a server")
	}
	running.Close()
	_, err = Import(options, unlock, in)
	must(t, err)

	empty := options
	empty.DataDir = filepath.Join(t.TempDir(), "none")
	if _, err := Import(empty, unlock, in); err == nil {
		t.Fatal("imported where there is no vault")
	}
}

// A file is given only after its record, so a stop never leaves one unknown and
// never lets an export be given twice.
func TestAnExportThatStopsIsNeverGivenTwice(t *testing.T) {
	type died struct{}
	for point, want := range map[string]struct {
		code    model.Code
		records int
	}{
		"authorized": {model.CodeCallStale, 0},
		"executing":  {model.CodeAlreadyRun, 0},
		"exported":   {model.CodeAlreadyRun, 1},
	} {
		t.Run(point, func(t *testing.T) {
			w := exporting(t)
			held := w.askedExport()
			w.plane.set(t, held.Approval, shield.Approved)
			w.b.crash = func(at string) {
				if at == point {
					panic(died{})
				}
			}
			func() {
				defer func() {
					if _, ok := recover().(died); !ok {
						t.Fatal("did not stop there")
					}
				}()
				_, _ = w.export(held.CallID)
			}()
			w.kill()
			out, err := w.export(held.CallID)
			wantCode(t, err, want.code)
			noFile(t, out)
			if len(w.records(chain.KindVaultExport)) != want.records || len(w.b.Calls(false, true)) != 0 {
				t.Fatal(w.records(chain.KindVaultExport), w.b.Calls(false, true))
			}
		})
	}
}

func TestAnImportThatCannotBeRecordedLeavesNothing(t *testing.T) {
	w := exporting(t)
	held := w.askedExport()
	w.plane.set(t, held.Approval, shield.Approved)
	out, err := w.export(held.CallID)
	must(t, err)
	in, err := opened(t, out, recovery.New(t))
	must(t, err)
	options, unlock := restored(t, w)

	full := errors.New("the disk is full")
	real, appended := appendImport, 0
	t.Cleanup(func() { appendImport = real })
	appendImport = func(c *chain.Chain, kind chain.Kind, body map[string]any) (chain.Record, error) {
		if appended++; appended > 1 {
			return chain.Record{}, full
		}
		return real(c, kind, body)
	}
	if added, err := Import(options, unlock, in); !errors.Is(err, full) || added != nil {
		t.Fatal(added, err)
	}
	left, err := vault.List(options.DataDir)
	must(t, err)
	if len(left) != 0 {
		t.Fatal(left)
	}
}
