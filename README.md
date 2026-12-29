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

Early. The core packages exist and are tested; there is no program to run yet,
and nothing has been run against a real service. `make check` runs the tests and
`make contract` runs the AgentShield client against a real control plane (Go 1.27,
Linux or macOS). A starting AgentShield policy is in
[policy/whimsey.toml](policy/whimsey.toml).

| Part | Status |
|---|---|
| Research | done |
| Design | done |
| Architecture | done |
| Build | started: core types, strict decoding, argument schemas, state files, connector interfaces, the sealed vault, the signed record chain, provider calls and token minting (against stubs only), token verification and the AgentShield client, filtering of provider answers, the GitHub connector (against a fake GitHub only) |

Planned first connectors: GitHub, Slack, Google (Gmail and Calendar), and any
service described by an OpenAPI file.

## Read more

- [DESIGN.md](DESIGN.md): the problem, goals, how a request flows, the vault, the connectors, the threat model and the limits.
- [docs/research.md](docs/research.md): how the providers' credentials work and what Whimsey must enforce itself.
- [Architecture](docs/architecture/overview.md): layers, packages, data flow and trust boundaries.
- [Decisions](docs/architecture/decisions.md): each choice, what else was considered and why.
- [Formats](docs/architecture/formats.md), [API](docs/architecture/api.md) and [CLI](docs/architecture/cli.md).
- [Vault and keys](docs/architecture/vault.md), [connectors](docs/architecture/connectors.md) and [policy with AgentShield](docs/architecture/policy.md).
- [Security invariants](docs/architecture/security.md), [testing](docs/architecture/testing.md) and the [build plan](docs/architecture/build-plan.md).
