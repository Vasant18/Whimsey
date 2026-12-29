# Whimsey

Whimsey lets an AI agent use a company's SaaS accounts without ever holding a
password, an API key or a refresh token. The agent asks Whimsey to do
something. Whimsey checks the request against policy, attaches the real
credential itself, makes the call to the service, and hands back only the
result. If an agent is tricked or compromised, there is no secret in it to
steal, and what it can do is limited by rules the agent cannot widen.

Actions that matter, such as sending data out or writing after the agent has
read untrusted content, pause for a person to approve. The approval shows
exactly what will be sent.

Whimsey runs as part of AgentShield, the agent identity and approval layer in
[Veil](https://github.com/Vasant18/Veil), and reuses its identities, tokens,
policy rules and decision log. Credentials sit in an encrypted vault, one
Whimsey per customer.

## Status

Early. GitHub, Slack, Gmail, Google Calendar and any REST API described by an
OpenAPI document work end to end: the broker, its HTTP API, its MCP endpoint and
the `whimsey` command are built and tested against a real AgentShield control
plane and fakes of the providers. Nothing has been run against a real service.
A break-glass export of the vault, and its import into a new one, are built.

`make attack` runs a hostile agent, content, provider and disk against the built
broker with a real control plane, and reports per scenario whether anything got
through. The same author wrote the rules and the scenarios, so it is a
regression net and not an independent assessment. `whimsey selftest` checks a
build on your own machine against a fake provider.

Release packaging is not built yet. A starting AgentShield policy is in
[policy/whimsey.toml](policy/whimsey.toml).

| Part | Status |
|---|---|
| Research | done |
| Design | done |
| Architecture | done |
| Build | started: the sealed vault, the signed record chain, token minting, token verification and the AgentShield client, filtering of provider answers, the GitHub, Slack, Gmail, Calendar and OpenAPI connectors, the command-line Google sign-in, the call pipeline with held calls, taint and limits, the agent API, the MCP endpoint, the operator socket and the command, the break-glass export and import, the attack suite and the self-test |

## Try it

Go 1.27 on Linux or macOS.

```
make check      # tests, with the race detector
make contract   # against a real AgentShield control plane
make e2e        # the built programs, over TLS: read, held write, approval, resume, sign-in, log verify
make attack     # the attack suite, against the built broker
go build ./cmd/whimsey
```

`scripts/e2e.sh` is a working example of the whole setup: the configuration, a
connection file, the policy, and each command in order. An agent calls
`POST /v1/call` with its AgentShield token; a person approves a held call with
`veilctl approve`; `whimsey log verify` checks the record.

An MCP client uses `https://<listen address>/mcp` with the same bearer token. It
speaks revision 2026-07-28, or 2025-11-25 for a client that opens with
`initialize`. An AgentShield token lasts at most 15 minutes, so the client must
be able to set the header afresh; see [API](docs/architecture/api.md).

Connectors: GitHub, Slack, Gmail, Google Calendar and any service described by
an OpenAPI file.

For a REST API, a connection names the document and lists the operations the
agent may call, the result fields it may see and any tighter limits. What cannot
be held to a closed shape is refused at start, operation by operation, with the
reason; see [connectors](docs/architecture/connectors.md).

For Google, create a desktop-app OAuth client in your own Google Cloud project,
download its client file and connect one account:

```
whimsey cred add google-support --kind oauth-refresh \
  --origin https://gmail.googleapis.com --origin https://www.googleapis.com \
  --origin https://oauth2.googleapis.com \
  --account support@acme.example --scope gmail.readonly --scope gmail.send \
  --file client_secret.json
```

The bounds that keep an agent to its recipients and labels, and what they do not
cover, are in [connectors](docs/architecture/connectors.md#google-gmail-gcalendar).

## Break glass

For the day the broker host is lost, the whole vault can be exported, sealed to a
[KRYPT](https://github.com/Vasant18/KRYPT) recovery key that is kept offline, and
imported into a new vault.

```
krypt keygen recipient -out break-glass.key        # on another machine
# whimsey.toml: [export] recipient_file = "break-glass.key.pub", fingerprint = "…"
whimsey vault export --agent-token-file ops.token -out vault.wxp    # held: exit 6
veilctl approve APPROVAL_ID
whimsey vault export --agent-token-file ops.token -out vault.wxp --resume CALL_ID
# on the new host, after whimsey init
whimsey vault import vault.wxp -key break-glass.key --from checkpoint.pub
```

A person approves each export, seeing who it is sealed to and which credentials
it holds. Import needs the public checkpoint key that `init` printed, so that only
a file that the old vault signed is taken, and writes into an empty vault only.
See [vault and keys](docs/architecture/vault.md#break-glass-export).

## Read more

- [DESIGN.md](DESIGN.md): the problem, goals, how a request flows, the vault, the connectors, the threat model and the limits.
- [docs/research.md](docs/research.md): how the providers' credentials work and what Whimsey must enforce itself.
- [Architecture](docs/architecture/overview.md): layers, packages, data flow and trust boundaries.
- [Decisions](docs/architecture/decisions.md): each choice, what else was considered and why.
- [Formats](docs/architecture/formats.md), [API](docs/architecture/api.md) and [CLI](docs/architecture/cli.md).
- [Vault and keys](docs/architecture/vault.md), [connectors](docs/architecture/connectors.md) and [policy with AgentShield](docs/architecture/policy.md).
- [Security invariants](docs/architecture/security.md), [testing](docs/architecture/testing.md) and the [build plan](docs/architecture/build-plan.md).
- [RUNNING.md](RUNNING.md): the test commands and ports.
