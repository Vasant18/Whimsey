# Build plan

Each part is sized for one builder session unless said otherwise. The contract
between parts is this folder: the types in [overview.md](overview.md), the
schemas in [formats/](formats/) and the test names in
[security.md](security.md). A part that needs to change the contract writes the
change and its reason into [decisions.md](decisions.md) in the same commit.

## Before the first part

Whimsey's contract test runs a real AgentShield control plane, so it needs the
first VEIL tag with `require_approval` and paged approvals (VEIL 0.1.2 and its
`controlplane/` module tag). `contracttest/` requires that tag.

## Order

```
base and core types
 ├── vault ─────────────┐
 ├── chain ─────────────┤
 ├── egress and mint ───┤
 ├── token and shield ──┤
 └── respond ───────────┤
                        │
fake GitHub and the GitHub connector
                        │
broker, server, admin, CLI          <- GitHub works end to end
 ├── Slack
 ├── Gmail and Calendar
 ├── generic OpenAPI
 ├── MCP
 └── export and import
                        │
attack suite, fuzzers, self-test
                        │
packaging, demo, documentation
```

## Parts

| Part | Builds | Done when | Needs | Sessions | Status |
|---|---|---|---|---|---|
| base and core types | `model`, `strictjson`, `schema`, `safeout`, `clock`, `statefs`, `archtest`, the `connector` interfaces, Makefile, CI | import rules enforced; canonical bytes and strict decoding pass property tests; `make check` green | — | 1 | built |
| vault | sealing, the three key sources, unseal, rekey, the `Secret` type | the vault invariants pass; an interrupted rekey recovers | base | 1 | built |
| chain | records, checkpoints, verify, key rotation | the record invariants pass; a torn line recovers; 10,000 records verify | base | 1 | built |
| egress and mint | the dialer, request building, credential attachment, App JWT, installation, refresh and client-credential tokens | the network invariants pass; mint works against a stub | base, the vault interface | 1 to 2 | built |
| token and shield | token verification, the client, `contracttest/`, the shipped policy | the hash test passes against a real control plane; every answer in [policy.md](policy.md) is covered | base | 1 | built |
| respond | projection, secret scan, markers, size caps, truncation | output invariants pass; the scanner is fuzzed | base | 1 | built |
| GitHub | the connector and the fake GitHub | every tool has golden effects and requests; the fake enforces narrowing | egress and mint, respond | 1 | built |
| broker, server, admin, CLI | the pipeline, held calls, taint, limits, configuration, the commands | the end-to-end script runs a read, a held write, an approval with `veilctl`, a resume and `log verify`; decision invariants pass | all above | 2 | built |
| Slack | connector and fake | tools, bounds, golden tests | broker | 1 | built |
| Gmail and Calendar | connectors, fake, the sign-in flow | recipient invariants pass; MIME golden tests; refresh rotation handled | broker | 2 | built |
| generic OpenAPI | importer, connector, fake | refusals listed with reasons; the fuzzer finds no panic | broker | 1 | built |
| MCP | `/mcp` | a conformance test against the published revision; the same refusals as the HTTP API | broker | 1 | built |
| export and import | the file, the approval path, import | export without approval is impossible; round trip into a new vault | broker | 1 | built |
| attack suite | `whimsey-attack`, fuzz targets, `selftest` | every scenario in [testing.md](testing.md) passes | the parts it attacks | 1 to 2 | built |
| real accounts | one run of every connector against throwaway GitHub, Slack and Google accounts, and an OpenAPI service, by the owner with their own test accounts; each connector's label set from `early` to `verified` only for what ran | every tool of every connector ran once for real, or is labelled `early` with the reason; no credential is kept after the run | the connectors, attack suite | 1 | not started |
| packaging and docs | Makefile targets, Docker, systemd unit, examples, demo, README, deploy, configure and operate pages, SECURITY, CHANGELOG | the quick start run from a clean clone prints what the README shows | all above | 1 to 2 | built |

Estimate: 18 to 21 builder sessions, counting the run on real accounts. With the parallel groups run together, the
longest chain is 9 to 12 sessions: base, egress and mint, GitHub, broker, Gmail
and Calendar, attack suite, packaging.

## Working in parallel

- Base and core types come first and alone: everything else compiles against it.
- The five parts under it touch separate directories. Egress needs only the
  vault's interface, which base declares.
- After the broker, each connector is its own directory, its own fake and its
  own rows in [connectors.md](connectors.md). The connector registry is one line
  each, merged by hand.
- One part is one branch, reviewed before it is merged. The attack suite is
  better written by someone who did not write the part it attacks.

## Release checklist for v0.1.0

- `make check`, `make contract`, `make e2e`, `make attack` pass on a clean clone.
- Every invariant has its test; `archtest` checks the list.
- The quick start is run by hand and its output pasted.
- `--version` prints name, version, commit and date.
- Ports are listed in RUNNING.md and checked before use.
- Each connector's label (`early` or `verified`) matches what was run.
- README says what is not built and what is not protected.
- History is audited for identity, secrets and local paths before any push.

## Later releases

Each later release starts with an architecture page for every new connector
(what the provider can narrow, what Whimsey enforces itself, the fake, the
tests), reviewed before any code, in the same form as [connectors.md](connectors.md).

| Release | Adds |
|---|---|
| 0.2 | Microsoft 365, Jira and Confluence; a signed-login helper for MCP clients. Architecture: [connectors-microsoft.md](connectors-microsoft.md), [connectors-atlassian.md](connectors-atlassian.md), [login-helper.md](login-helper.md). Parts below. |
| 0.3 | AWS and Cloudflare; short leases for tools that cannot go through a broker. Architecture: [connectors-aws.md](connectors-aws.md), [connectors-cloudflare.md](connectors-cloudflare.md), [leases.md](leases.md). Parts below. |
| later | KMS key source, chain anchoring, tenants, a web page for connecting accounts |

### Whimsey 0.2

The architecture is written and reviewed first. Every code part below is not
started. Each part's tests are the ones named on its architecture page.

| Part | Builds | Done when | Needs | Sessions | Status |
|---|---|---|---|---|---|
| 0.2 architecture | the three pages, the four schema files, the connector table rows, the decisions, the layer and port additions | the pages are reviewed; the schemas parse; the existing tests still pass | 0.1 | 1 | built |
| Connector groundwork | the guard read (`Guarded`, the `call.guard` record), sign-in and token-request forms with a JSON body and a client-authentication choice, `internal/adf`, the 0.2 connection and secret fields merged into their schemas, the new owners in the security tables | the guard invariants pass; the merged schemas match the Go types; GitHub, Slack and Google still pass unchanged | 0.1 | 1 to 2 | built |
| Microsoft 365 | `outlook`, `outlookcalendar`, `fakemicrosoft` | every tool has golden effects and requests; the fake enforces mailbox, folder and tenant narrowing; the Microsoft invariants pass | groundwork | 1 to 2 | built |
| Jira and Confluence | `jira`, `confluence`, `fakeatlassian` | every tool has golden effects and requests; the fake enforces site, project and space narrowing; the Atlassian invariants pass | groundwork | 2 | built |
| Login helper | `internal/agentkey`, `internal/agentlogin`, `internal/login`, `cmd/whimsey-login` | the helper tests in [login-helper.md](login-helper.md) pass against a real AgentShield control plane; the helper holds no provider credential | 0.1 | 1 to 2 | built |
| Attack suite additions | the scenarios on the three pages, added to `whimsey-attack` and the fuzz targets | every new scenario passes; the suite is written by someone who did not write the part it attacks | connectors, helper | 1 | built |
| Packaging and docs | Makefile and archive targets for `whimsey-login`, demo ports, README, configure and operate pages, example client configurations, RUNNING.md ports, redrawn diagrams | the quick start with the helper runs from a clean clone | all above | 1 | built |
| Real accounts for 0.2 | one run of each new connector against throwaway Microsoft 365, Jira and Confluence accounts, by the owner; labels move from `early` to `verified` only for what ran | every tool ran once for real, or stays `early` with the reason | the connectors | 1 | not started |

These run together: the login helper, with the groundwork and then the
connectors, because the helper touches no connector code. Microsoft 365 and
Jira with Confluence run together once the groundwork is merged. The attack
suite follows the connectors and the helper. Packaging comes last. The longest
chain is the groundwork, one connector part, the attack suite and packaging:
4 to 6 sessions.

### Whimsey 0.3

The architecture is written first and reviewed before any code. Each part's
tests are the ones named on its page.

| Part | Builds | Done when | Needs | Sessions | Status |
|---|---|---|---|---|---|
| 0.3 architecture | the three pages, the connector table rows, the decisions, the package additions | the pages are reviewed; the existing tests still pass | 0.1 | 1 | built |
| Signing groundwork | `internal/sigv4`, `internal/awsxml`, the signing credential in `egress`, the `aws-access-key` kind, the `region` and `role_arn` keys and the AWS bounds in the schemas | the signature examples pass; hostile XML is refused; the existing connectors pass unchanged | 0.3 architecture | 1 | built |
| Amazon S3 and CloudWatch Logs | `awss3`, `awslogs`, `AssumeRole` in `mint`, `fakeaws` | every tool has golden effects and requests; the fake enforces the session policy; the AWS tests pass | signing groundwork | 2 | built |
| Cloudflare | `cloudflare`, `fakecloudflare`, the `zones` bound | every tool has golden effects and requests; the Cloudflare tests pass | 0.3 architecture | 1 | built |
| GitHub leases | `internal/lease`, the lease flow, the API and MCP tool, `lease list` and `lease revoke`, the three record kinds | the lease tests pass with GitHub; the data-handling page names the new files and says what a lease returns | 0.3 architecture | 2 | built |
| AWS and Cloudflare leases | their grants, minting and Cloudflare's deletion | the lease tests pass with both fakes | GitHub leases, both connectors | 1 to 2 | AWS built; Cloudflare waits for a decision |
| Attack suite additions | the scenarios on the three pages | every new scenario passes; written by someone who did not write the part it attacks | connectors, leases | 1 | not started |
| Packaging and docs | demo, README, configure, operate and data-handling pages, diagrams | the demo runs from a clean clone with the fakes | all above | 1 | not started |
| Real accounts for 0.3 | one run of each tool and lease against throwaway AWS, Cloudflare and GitHub accounts, by the owner | every tool ran once for real, or stays `early` with the reason | all code parts | 1 | not started |

Signing groundwork, Cloudflare and GitHub leases can run together.

## Ready to sell (1.0)

What a buyer asks before they hand a credential broker their company's keys.
Several parts need the owner, an outside reviewer or a customer.

| Part | Builds | Done when | Needs | Sessions | Status |
|---|---|---|---|---|---|
| Signed releases | archives and container images signed; checksum files signed | the release notes say how to check each signature, and a check in CI does it | owner (signing keys) | 1 | not started |
| SBOM and provenance | an SBOM per archive and image, and a signed build provenance attestation from CI | a rebuild from the tag matches the provenance | — | 1 | built |
| Backup and restore | `whimsey backup` and `whimsey restore` of the sealed vault and the chain, and a restore drill in the tests | a restore into a new host serves the same connections; a backup never holds an unsealed secret; the operate page has the drill | — | 1 | built |
| Independent security review | an outside review of the vault, egress, mint and approval paths | the report is published with each finding's fix or reason | owner | owner | not started |
| Design partners | two to three companies run Whimsey for their agents for a month | what they asked for is in this plan; each connector they used is labelled `verified` | owner | owner | not started |
| Support and upgrade policy | `docs/support.md`: supported versions, how the vault and chain formats migrate, how security fixes reach customers | the page exists and matches what releases do | — | 1 | built |
| Data-handling statement | `docs/data-handling.md`: what Whimsey stores, what it never stores or logs, where keys live, how to delete a connection and its history | each claim points at the code or test that makes it true | — | 1 | built |

## Open questions

- **MCP clients and short tokens.** AgentShield tokens live at most 15 minutes
  and stock MCP clients cannot sign a new login. v0.1 serves clients that can
  set the header per request. The helper in [login-helper.md](login-helper.md)
  closes the gap in release 0.2.
- **Approval size.** Settled: AgentShield shows a long call in pages and the
  person approves the hash of the whole text. The limit is now 1 MiB of text.
- **A data plane cannot force an ask.** Settled: AgentShield takes
  `require_approval` from a data plane. Whimsey sends it and still refuses a
  call that ran without a spent approval.
- **Real accounts.** Nothing here has been run against a provider.
