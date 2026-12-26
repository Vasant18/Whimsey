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

Design only. There is no code yet and nothing to run.

| Part | Status |
|---|---|
| Research | done |
| Design | done |
| Architecture | not started |
| Build | not started |

Planned first connectors: GitHub, Slack, Google (Gmail and Calendar), and any
service described by an OpenAPI file.

## Read more

- [DESIGN.md](DESIGN.md): the problem, goals, how a request flows, the vault, the connectors, the threat model and the limits.
- [docs/research.md](docs/research.md): how the providers' credentials work and what Whimsey must enforce itself.
