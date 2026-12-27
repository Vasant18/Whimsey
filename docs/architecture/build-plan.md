# Build plan

Each part is sized for one builder session unless said otherwise. The contract
between parts is this folder: the types in [overview.md](overview.md), the
schemas in [formats/](formats/) and the test names in
[security.md](security.md). A part that needs to change the contract writes the
change and its reason into [decisions.md](decisions.md) in the same commit.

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

| Part | Builds | Done when | Needs | Sessions |
|---|---|---|---|---|
| base and core types | `model`, `strictjson`, `schema`, `safeout`, `clock`, `statefs`, `archtest`, the `connector` interfaces, Makefile, CI | import rules enforced; canonical bytes and strict decoding pass property tests; `make check` green | — | 1 |
| vault | sealing, the three key sources, unseal, rekey, the `Secret` type | the vault invariants pass; an interrupted rekey recovers | base | 1 |
| chain | records, checkpoints, verify, key rotation | the record invariants pass; a torn line recovers; 10,000 records verify | base | 1 |
| egress and mint | the dialer, request building, credential attachment, App JWT, installation, refresh and client-credential tokens | the network invariants pass; mint works against a stub | base, the vault interface | 1 to 2 |
| token and shield | token verification, the client, `contracttest/`, the shipped policy | the hash test passes against a real control plane; every answer in [policy.md](policy.md) is covered | base | 1 |
| respond | projection, secret scan, markers, size caps, truncation | output invariants pass; the scanner is fuzzed | base | 1 |
| GitHub | the connector and the fake GitHub | every tool has golden effects and requests; the fake enforces narrowing | egress and mint, respond | 1 |
| broker, server, admin, CLI | the pipeline, held calls, taint, limits, configuration, the commands | the end-to-end script runs a read, a held write, an approval with `veilctl`, a resume and `log verify`; decision invariants pass | all above | 2 |
| Slack | connector and fake | tools, bounds, golden tests | broker | 1 |
| Gmail and Calendar | connectors, fake, the sign-in flow | recipient invariants pass; MIME golden tests; refresh rotation handled | broker | 2 |
| generic OpenAPI | importer, connector, fake | refusals listed with reasons; the fuzzer finds no panic | broker | 1 |
| MCP | `/mcp` | a conformance test against the published revision; the same refusals as the HTTP API | broker | 1 |
| export and import | the file, the approval path, import | export without approval is impossible; round trip into a new vault | broker | 1 |
| attack suite | `whimsey-attack`, fuzz targets, `selftest` | every scenario in [testing.md](testing.md) passes | the parts it attacks | 1 to 2 |
| packaging and docs | Makefile targets, Docker, systemd unit, examples, demo, README, deploy, configure and operate pages, SECURITY, CHANGELOG | the quick start run from a clean clone prints what the README shows | all above | 1 to 2 |

Estimate: 17 to 20 builder sessions. With the parallel groups run together, the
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

| Release | Adds |
|---|---|
| 0.2 | Microsoft 365, Jira and Confluence; a signed-login helper for MCP clients |
| 0.3 | AWS and Cloudflare; short leases for tools that cannot go through a broker |
| later | KMS key source, chain anchoring, tenants, a web page for connecting accounts |

## Open questions

- **MCP clients and short tokens.** AgentShield tokens live at most 15 minutes
  and stock MCP clients cannot sign a new login. v0.1 serves clients that can
  set the header per request. A small local helper would close the gap.
- **Approval size.** AgentShield shows at most 32 KiB, so a long mail or file
  that needs a person is refused.
- **A data plane cannot force an ask.** Whimsey relies on the policy and refuses
  when the floor is not met. A minimum-decision field in AgentShield would be
  cleaner.
- **Real accounts.** Nothing here has been run against a provider.
