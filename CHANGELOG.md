# Changelog

## Unreleased

### Added

- Short leases on GitHub connections: an agent that a grant lists can borrow a
  new installation token for named repositories and permissions, for at most an
  hour, for a tool such as `git`. Leases are off under the shipped policy, every
  one asks a person, a session that read another's words gets none, and the
  token is in one answer and nowhere else. `whimsey.lease` over MCP,
  `POST /v1/connections/{connection}/lease` over HTTP, `whimsey lease list` and
  `lease revoke`, the records `lease.issued`, `lease.expired` and
  `lease.revoked`, the `[lease]` table of a connection and six attack
  scenarios. An earlier release refuses these. It is `early`: no GitHub account
  was used.
- Short leases on Amazon S3 and CloudWatch Logs connections: an agent that a
  grant lists can borrow a new role session for listed prefixes or log groups,
  for 15 to 60 minutes, for a tool such as the `aws` command. Off and asked for
  as GitHub leases are. **Whimsey cannot revoke a lent session**: `lease revoke`
  answers `not_possible`, prints a role policy that denies that one session and
  exits 1. Grant keys `s3_read`, `s3_write` and `log_groups`, the lease state
  `not_revocable` and two attack scenarios. An earlier release refuses these. It
  is `early`: no AWS account was used.
- Connectors for Amazon S3 (`awss3`: list, read and create objects under listed
  prefixes) and CloudWatch Logs (`awslogs`: read listed log groups). Each call
  uses a 15-minute role session whose policy names only that tool's actions on
  the listed resources. Objects are never replaced or deleted. A fake AWS that
  checks signatures and enforces the session policy (`fakesaas --only aws`) and
  six attack scenarios keep them to it. Both are `early`: no AWS account was
  used.
- A connector for Cloudflare (`cloudflare`: list the DNS records of listed zones
  and purge their cache, by URL or whole). It takes an API token as `api-key` and
  the new bound `zones`, changes no record, and every purge waits for a person. A
  fake Cloudflare (`fakesaas --only cloudflare`) and four attack scenarios keep
  it to that. It is `early`: no Cloudflare account was used.
- For AWS, the vault takes a long-term
  IAM access key (`cred add --kind aws-access-key`), a connection file has the
  keys `region` and `role_arn` and the bounds `s3_read`, `s3_write` and
  `log_groups`, and requests are signed with Signature Version 4. An earlier
  release refuses all of these.
- A support and upgrade policy: which versions get fixes, how file formats
  change, going back to `v0.1.0`, and how a security fix reaches you. See
  [docs/support.md](docs/support.md).
- A [data-handling statement](docs/data-handling.md): what Whimsey stores, what
  it never stores or logs, where its keys live and how to delete a connection,
  each claim tied to code or a test.
- `outlook` and `outlookcalendar`, for Microsoft 365 through Microsoft Graph, as a
  person (`whimsey cred add --provider microsoft --tenant ID`) or as an
  application on one mailbox. Both are early. A sign-in or a token of another
  tenant is refused, every invitation waits for a person, and `internal/fakemicrosoft`
  with six attack scenarios keeps them to it.
- Connectors for Jira Cloud and Confluence Cloud, in listed projects and spaces,
  with a fake Atlassian for tests (`fakesaas --only atlassian`), `cred add
  --provider atlassian --cloud-id` for a 3LO sign-in that must reach exactly the
  connection's site, and six new attack scenarios. Both are `early`.
- A guard read: a write can name a read that must admit it, sent after the
  intent is recorded and before the write, and recorded as `call.guard`.
- Sign-in and token requests that follow the provider: a JSON body or a form,
  the client secret in the body or in a basic header, and no PKCE or revoke
  address where the provider has none.
- Connection keys for a tenant, a mailbox and a site, and the bounds that
  go with them, ahead of the connectors that use them.
- `whimsey-login` in every release archive, next to `whimsey`: the SBOM lists it
  as a second program of the archive and the provenance names both. The container
  image still holds the broker only.
- The Docker demo serves fake Microsoft and fake Atlassian, with an Outlook and a
  Jira connection, and runs the helper beside the demo agent: a client reaches
  Whimsey through it, with a read allowed, a write outside its scopes refused and a
  wrong pairing secret refused.
- Example configurations of the helper and, for Claude Code, Claude Desktop,
  Cursor and Visual Studio Code, in `docs/examples`, and a Microsoft 365 and
  Atlassian company example in `examples/microsoft-atlassian`. No stock client has
  loaded them.
- Pages on creating the Microsoft 365 and Atlassian applications, and on running
  the helper, in the deploy, configure and operate pages.
- An SBOM for each release archive and for each Linux container image, and a
  build provenance statement, written by `make dist`. `make verify-release`
  rebuilds a release from its tag and compares every file. See
  [docs/release.md](docs/release.md).
- `whimsey backup` and `whimsey restore`: one file with the sealed vault, the
  chain and the connection files, which holds no key and no plain secret, and
  its restore into an empty home after every digest and the chain are checked.
- `whimsey-login`, a separate program for MCP clients that cannot sign a login
  or renew a token. It holds the agent's key, logs in to AgentShield, checks the
  token, and puts it on each request to Whimsey. It serves one loopback port
  behind a pairing secret, or standard input and output with no port. It holds
  no provider credential. Which stock MCP clients work with it is not yet
  confirmed.

### Changed

- The base images in the Dockerfile are named by digest.
- A comment on a Jira issue is refused where the project has no kind or a kind
  that is not known, a Jira document is read to its 40 levels in a comment as in
  a description, the login helper takes only a token for its own plane alone, and
  an Atlassian sign-in must be granted `offline_access` and `read:me`.

### Fixed

- Cloudflare's `cfut_` and `cfat_` tokens, `cfk_` global API keys and `cfoat_`
  Wrangler OAuth tokens are recognised by their shape.
- A DNS record's content and a log message were cut before they were searched
  for secrets, so a token across the cut could be shown in part. They are now
  cut after the search.
- A Jira or Confluence document of over 512 KiB was cut before the search in the
  same way. It is now read whole, and only the result's own limit shortens it.
- A token in an imported tool's description is replaced before the description
  is cut.

## v0.1.0 - 2026-12-29

The first release. It is early: no connector has been run against a real
provider, and no independent security review has been done.

### Added

- A vault that seals each credential to its destinations, opened by a
  passphrase, Shamir shares or a key file.
- Connectors for GitHub (as a GitHub App), Slack, Gmail, Google Calendar and
  any REST API described by an OpenAPI document. All are `early`.
- An HTTP API and an MCP endpoint for agents, with AgentShield identities,
  policy and approvals.
- Held calls that run once, on the exact effect a person approved.
- Session taint: after an agent reads content someone else wrote, its writes
  wait for a person.
- A signed, hash-chained record of calls, and `log verify`.
- A break-glass export of the vault to a KRYPT recovery key, on approval by two
  people, and its import into a new vault.
- `whimsey selftest`, against a fake provider or a running connection's reads.
- An attack suite, a Docker demo with fake providers, a systemd unit, an example
  configuration and release archives for Linux and macOS.

### Not in this release

Backup and restore commands, signed release files, an SBOM, metrics, several
customers in one process, a login helper for MCP clients that cannot renew a
token, and connectors for Microsoft 365, Jira, Confluence, AWS or Cloudflare.
