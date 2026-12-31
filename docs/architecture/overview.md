# Architecture overview

This folder turns [DESIGN.md](../../DESIGN.md) into something a builder can
implement without guessing. Where the two differ, this folder is right; the
differences are listed at the end of [decisions.md](decisions.md).

| File | What it fixes |
|---|---|
| [decisions.md](decisions.md) | the choices that bind every part, with reasons |
| this file | layers, packages, import rules, data flow, trust boundaries |
| [formats.md](formats.md) and [formats/](formats/) | every file and wire format, with JSON Schemas |
| [api.md](api.md) | agent HTTP API, MCP and the admin socket, with errors |
| [cli.md](cli.md) | commands, flags, exit codes, environment |
| [vault.md](vault.md) | sealing, the external key, break-glass export, rotation |
| [backup.md](backup.md) | the backup file, restore into a new host, what a backup never holds |
| [connectors.md](connectors.md) | tools, bounds, and what each provider can narrow |
| [connectors-microsoft.md](connectors-microsoft.md), [connectors-atlassian.md](connectors-atlassian.md) | Outlook mail and calendar, Jira, Confluence |
| [login-helper.md](login-helper.md) | the helper that logs in for a stock MCP client |
| [policy.md](policy.md) | tokens, decisions, approvals, session taint |
| [security.md](security.md) | invariants, each tied to a named test |
| [testing.md](testing.md) | test layers, fake providers, the attack suite |
| [build-plan.md](build-plan.md) | parts in order, acceptance criteria, what runs in parallel |

## Where it sits

![Where Whimsey sits between agents, AgentShield and the SaaS accounts](../diagrams/whimsey-where.png)

An agent holds only its own AgentShield key. It asks AgentShield for a
short-lived token and calls Whimsey with it. Whimsey asks AgentShield what may
happen, asks a person through AgentShield when needed, and makes the provider
call itself. The agent gets the result, never a credential.

## The call and its trust boundaries

![The path of one call, from agent to provider and back](../diagrams/whimsey-call.png)

| Stage | Package | Input trust | Output | Secrets |
|---|---|---|---|---|
| authenticate | `token` | the token: hostile until verified | agent, token ID, scopes | none |
| parse and validate | `strictjson`, `schema` | arguments: hostile | one typed tree, or a refusal | none |
| bound and render | `connector/<name>` | typed values, hostile strings | an effect | none |
| decide | `shield` | AgentShield's answer: trusted only if it parses fully | allow, ask or deny | plane token |
| record intent | `chain` | — | a durable `call.intent` | checkpoint key |
| mint and send | `mint`, `egress` | the provider: hostile | raw response, bounded | **yes, only here** |
| filter | `respond`, `scan` | provider bytes: hostile | allowlisted, scanned, marked result | fingerprints |
| record result | `chain`, `taint` | — | `call.result`, taint | none |

Everything before "record intent" works without touching a provider credential.

## Packages and import rules

![Package layers and the import rules](../diagrams/whimsey-packages.png)

```
cmd/whimsey              flags, wiring, the CLI
cmd/fakesaas             fake providers for tests and the demo
cmd/whimsey-attack       the attack suite runner
internal/selftest        `whimsey selftest`, against a fake GitHub it serves

edge      internal/server    agent HTTP API and MCP
          internal/admin     the unix-socket API and its client
          internal/signin    the loopback redirect of a command-line sign-in
          internal/config    whimsey.toml and connection files

flow      internal/broker    the call pipeline; held calls; taint; limits

net       internal/egress    the only dialer for providers; attaches credentials
          internal/mint      app JWT, installation, refresh and client-credential tokens
          internal/shield    the AgentShield client

state     internal/vault     sealed entries, KEK sources, export
          internal/chain     hash chain, checkpoints, verify
          internal/held      sealed held calls
          internal/backup    the backup file; restore into an empty home
          internal/statefs   atomic writes, permissions, the lock
          internal/sys       peer credentials and terminal echo; the only unsafe

core      internal/connector the Tool and Connector types and the registry
          internal/connector/github, slack, gmail, gcalendar, openapi
          internal/connector/outlook, outlookcalendar
          internal/respond   projection, redaction, markers, size caps
          internal/scan      fingerprints of held secrets and known token shapes
          internal/token     AgentShield token verification
          internal/decisions AgentShield's decision export, read for log verify
          internal/schema    the argument schema subset
          internal/adf       Atlassian documents: plain text out, text only in
          internal/graph     what the Outlook connectors share: the connection, the mailbox in a path, the tool

base      internal/model     IDs, names, Effect, Request, error codes
          internal/strictjson  strict decoding and canonical bytes
          internal/safeout   one sanitiser for terminals and logs
          internal/clock     the injected clock

          internal/archtest  the import-rule tests
          internal/testkit   helpers imported only by tests
          internal/fakeapi, fakegithub, fakeslack, fakegoogle, fakemicrosoft
                               fake providers; only fakes, the attack suite
                               and tests import them
policy/                  the shipped AgentShield policy, embedded
contracttest/            sibling module: a real AgentShield control plane
```

Rules, enforced by `internal/archtest`, which type-checks every package for
Linux and macOS:

1. **One way down:** `cmd` → edge → flow → net and state → core → base. Net and
   state do not import each other, except `mint` and `egress` → `vault`. A
   connector does not import another connector. Among base packages only `model`
   imports others (`strictjson`, `safeout`).
2. **Core and base are pure:** they import from a short list of the standard
   library, which holds no network, file or process package.
3. **Secrets have one road:** only `vault`, `mint` and `egress` may name the
   type `vault.Secret` or hold a value of it, inferred types included. It has no
   `String`, `MarshalJSON` or `Format` output.
4. **Only `egress`, `shield` and the client in `admin` dial**, the last of them
   the unix socket. Only `server`, `admin` and `signin` listen. `mint` sends its token
   requests through `egress`. Of the network packages only `net`, `net/http`
   and `crypto/tls` are imported at all.
5. **No process execution** in any package of the `whimsey` binary, directly or
   through a dependency.
6. **Dependencies** are only those in [decisions.md](decisions.md), each
   imported only by the package named there.
7. **Only `clock` reads the time.**

The fake providers and the attack suite are not the broker: they may dial,
listen and start processes.

### Release 0.2 additions

Each package below is in the layer table of `internal/archtest`, and the test
fails if one is missing.

```
cmd/whimsey-login        the login helper's command: flags, wiring
cmd/fakesaas             also serves the fake Microsoft and the fake Atlassian

edge      internal/login        the helper: its listener, standard-input mode, checks, journal
          internal/fakemicrosoft, fakeatlassian    fake providers, as the others

net       internal/agentlogin   the helper's dialer: the login to AgentShield, the forward to Whimsey

state     internal/agentkey     the helper's key file; signs, never shows the key

core      internal/connector/outlook, outlookcalendar, jira, confluence
```

What changes in the rules above, and nothing else:

- **Rule 1.** `internal/adf` is a core package that two connectors import. It is
  not a connector, so the rule that a connector does not import another is
  unchanged. `internal/agentkey` is a state package and `internal/agentlogin` a
  net one; they do not import each other's group, except that the second takes
  the first's signing interface.
- **Rule 4.** `internal/agentlogin` is a dialer and `internal/login` a listener,
  of the helper binary only. `egress` stays the only dialer to a provider: the
  helper dials AgentShield and one Whimsey, both named in its file, and no
  provider.
- **Rule 3.** The type that holds the helper's agent key may be named only by
  `agentkey` and `agentlogin`, with the same shape as `vault.Secret`.
- **A new rule for the helper.** `login`, `agentlogin` and `agentkey` import none
  of `vault`, `mint`, `egress`, `broker`, `chain`, `held`, `config`, `admin`,
  `server` and the connectors, and no package of the `whimsey` binary imports
  them. See [login-helper.md](login-helper.md).
- **The guard.** A guarded tool's read is sent by the broker through `egress`,
  after the intent is recorded and before the write; see
  [connectors.md](connectors.md). The table of one call gains a stage between
  "record intent" and "mint and send": **guard**, in `broker`, with a provider
  answer as hostile input, and the credential only in `mint` and `egress` as for
  the write. "Everything before record intent works without touching a provider
  credential" stays true.

### Release 0.3 additions

`sigv4`, `awsxml`, `fakeaws`, `fakecloudflare`, `awss3`, `awslogs` and
`cloudflare` exist. Each of the others
goes into the layer table of `internal/archtest` with the code that adds it.

```
edge      internal/fakeaws, fakecloudflare    fake providers, as the others

state     internal/lease         sealed lease files

core      internal/sigv4         signs a request; a pure function
          internal/awsxml        the strict reader of AWS's XML answers
          internal/connector/awss3, awslogs, cloudflare
```

`sigv4` takes a key as bytes, so only `egress` and `mint` call it with one (and
`fakeaws`, with a test key). `egress` stays the only dialer to a provider, STS
included. A connector stays pure: it names the service and never signs. The flow
of a lease is `broker`'s; see [leases.md](leases.md).

## Core types (the contract between parts)

```go
package model

type Risk string // "read", "write", "irreversible"

// Effect is the complete, normalised description of one call. It is shown to
// the approver, hashed, and is the only input to the request builder.
type Effect struct {
	Tool        string         // "send_message"
	ToolVersion int            // bumps when rendering or building changes
	Risk        Risk
	External    bool
	Fields      map[string]any // strings, int64, bool, []any, nested maps
}

// Request is what a connector asks egress to send. It names no host and no
// credential: egress takes both from the connection and the vault entry.
type Request struct {
	Method   string
	Path     []Segment  // literal, or a value that egress percent-encodes
	Query    url.Values
	Header   map[string]string // only names on the egress allowlist
	Body     []byte
	ReadOnly bool // may be retried; only GET and HEAD
}

type Response struct {
	Status      int
	ContentType string
	Body        []byte // bounded by egress
}
```

```go
package connector

type Tool interface {
	Info() Info // name, risk class, args schema, rights needed, effect keys
	// Render checks the connection's bounds and returns the effect.
	Render(args schema.Value, c Connection) (model.Effect, error)
	// Check re-applies the bounds to an effect just before execution.
	Check(e model.Effect, c Connection) error
	Build(e model.Effect) (model.Request, error)
	Filter(r model.Response) (Result, error) // allowlisted fields only
}

type Connector interface {
	Name() string
	Version() int
	Tools(c Connection) ([]Tool, error) // refuses a connection it cannot enforce
}
```

`Registry.Tools` checks every tool's `Info`, and `CheckEffect` holds each
rendered effect to it: same tool, version and risk, and only declared keys.

```go
package shield

type Client interface {
	Authorize(ctx context.Context, agent token.Claims, tree []byte) (Decision, error)
	Wait(ctx context.Context, approval string, d time.Duration) (Status, error)
	Keys(ctx context.Context) ([]token.Key, error)
}
```

`model.CallTree` writes the tree of [policy.md](policy.md) from an effect and
its context, and `model.ParseCallTree` reads back exactly those bytes and no
others, so a held call is built from what was hashed.

`Decision` is what to do: `Run`, `Hold` or `Refuse`, with the step, the rule
and the approval. Its zero value refuses, and a refusal comes with a
`*model.Error`. The table it applies is in [policy.md](policy.md).

## What runs where

| Where | What runs | Data it holds |
|---|---|---|
| broker host | `whimsey serve` | data directory: sealed vault, chain, held calls; connection files; the plane token |
| AgentShield host | `veilcp` | agents, policy, approvals, decision log |
| agent host | the agent | its own Ed25519 key; no provider credential |
| approver | `veilctl` | their approver token |

The data directory and `veilcp` may share a host. The agent should not.

## Diagrams

| Diagram | File |
|---|---|
| where Whimsey sits | [whimsey-where.png](../diagrams/whimsey-where.png) |
| one call and its trust boundaries | [whimsey-call.png](../diagrams/whimsey-call.png) |
| package layers and import rules | [whimsey-packages.png](../diagrams/whimsey-packages.png) |
| approval of a held call | [whimsey-approval.png](../diagrams/whimsey-approval.png) |
| the keys and what they seal | [whimsey-keys.png](../diagrams/whimsey-keys.png) |
| what runs on which host | [whimsey-deploy.png](../diagrams/whimsey-deploy.png) |

They are drawn by [whimsey_spec.py](../diagrams/whimsey_spec.py) with the
product diagram kit on `PYTHONPATH`, and redrawn when the architecture changes.
