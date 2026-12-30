# Changelog

## Unreleased

### Added

- An SBOM for each release archive and for each Linux container image, and a
  build provenance statement, written by `make dist`. `make verify-release`
  rebuilds a release from its tag and compares every file. See
  [docs/release.md](docs/release.md).
- `whimsey backup` and `whimsey restore`: one file with the sealed vault, the
  chain and the connection files, which holds no key and no plain secret, and
  its restore into an empty home after every digest and the chain are checked.

### Changed

- The base images in the Dockerfile are named by digest.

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
