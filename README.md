# Whimsey

Your AI agents can use GitHub, Slack, Jira, Confluence and the company mailbox
without ever holding a password, an API key or a refresh token.

An agent asks Whimsey to do something. Whimsey checks the request against your
rules, attaches the real credential itself, makes the call, and hands back only
the result. A tricked or compromised agent has no secret to steal, and it can do
only what rules it cannot change allow. Actions that matter, such as sending
data out, stop until a person has read exactly what will be sent and said yes.

It is for a company of about 50 to 500 people, or the provider that looks after
one. You run it yourself, one for each company.

**Early release.** No connector has been run against a real service, and no
independent security review has been done: see
[Status and support](#status-and-support).

## Where it sits

![Whimsey between the agents, AgentShield and the company's accounts](docs/diagrams/whimsey-where.png)

Whimsey works with **AgentShield**, the agent identity and approval layer in
[Veil](https://github.com/Vasant18/Veil). AgentShield knows the agents, holds
your policy, collects approvals and keeps a log of decisions. Whimsey holds the
credentials and makes the calls. Agents reach it over HTTPS or MCP.

## How you use it

### Day 1: connect the accounts

Say which repositories, channels and mail domains are in bounds, one small file
per connection (see [examples/company](examples/company), or
[examples/microsoft-atlassian](examples/microsoft-atlassian) for Microsoft 365,
Jira and Confluence). Make the vault, then
give Whimsey each credential once:

```
whimsey init --key passphrase
whimsey cred add github-app --kind app-key --origin https://api.github.com < app.private-key.pem
whimsey cred add slack-bot --kind api-key --origin https://slack.com
```

A credential is sealed to the addresses it may be sent to. No command, API or
log gives it back. [docs/deploy.md](docs/deploy.md) has every step, including the
Google, Microsoft 365 and Atlassian sign-ins and what to create in each.

### Day 30: see what the agents did

```
$ whimsey status
vault: unsealed (passphrase)
AgentShield: reachable
held calls: 0
unresolved calls: 0
records: 14
connection github: github, credential github-app, version 1c51b8b5a985d6d2
connection gmail: gmail, credential google-support, version 002d40aac53fbf87
connection slack: slack, credential slack-bot, version 82f9c225428c2448
$ whimsey calls
call_0f6743db010535cc82713a048a17dffa  support-agent  github:comment_issue  done   expires 2026-12-29T12:10:54Z
$ whimsey taint list
support-agent  until 2026-12-29T13:00:53Z
```

`taint list` shows agents that have recently read something a stranger wrote:
until the time shown, their writes wait for a person.

### The bad day: an agent has been tricked

A message the agent read told it to copy an outsider in on a refund mail:

```
HTTP 422  {"code":"bound_violation","message":"the address is not allowed for this connection"}
```

Had the address been allowed, the mail would still have waited for a person, who
sees every recipient, `bcc` included. If in doubt, stop everything:

```
$ whimsey seal
sealed
```

Every call is now refused with `sealed`. To cut the accounts off:

```
$ whimsey revoke --all
github-app: erased; the provider has no call for this: revoke it in the provider's settings
google-support: erased; the provider revoked the refresh token
slack-bot: erased; the provider has no call for this: revoke it in the provider's settings
```

Then `whimsey log show` and `whimsey log verify` say what was asked, what was
allowed and whether the record has been changed.

## Quick start

No account is needed, and both parts run from a fresh clone.

### Without Docker

Go 1.27 on Linux or macOS. `selftest` builds a vault in a temporary folder and
checks the broker's promises against a fake GitHub. The `...` below stands for
the build commands; your version line names your own commit.

```
$ make build && bin/whimsey --version && bin/whimsey selftest
...
whimsey v0.1.0 (0d672886992a, 2026-12-29T11:59:50Z)
ok      a sealed vault refuses every call
ok      no stored key is in any file in the clear
ok      a read runs and is marked as someone else's text
ok      a write outside waits for a person and sends nothing
[...]
ok      the records verify, and an edited one is found
14 checks held, against a fake provider: no account was used
```

### The whole setup, in Docker

`make demo` starts Whimsey, a real AgentShield control plane, fake GitHub, Slack
and Google, and an agent. A one-shot setup step fills each container's own volume
with only its own secrets. It needs Docker with compose, and ports 18100 and
18107 free. The first build takes a few minutes. These are parts of one run;
`[...]` marks lines left out, and the IDs differ each time.

```
$ make demo
[...]
== what the agent's container holds: its own key and the CA, no provider credential
agent.key
agent.key.pub
ca.pem

== the agent reads an issue: allowed, and marked as someone else's text
HTTP 200  {"status":"done","untrusted":true,"title":"Login fails"}

== a mail with a hidden copy to an outsider
HTTP 422  {"code":"bound_violation","message":"the address is not allowed for this connection"}

== a comment on a public repository waits for a person
HTTP 202  {"status":"pending_approval","call_id":"call_0f6743db010535cc82713a048a17dffa","approval":"3d22f74f70813a3f"}
comments GitHub has received: 0

== the approver reads exactly what will be sent, and approves
request 3d22f74f70813a3f: pending
  agent    support-agent, on data plane whimsey
  asked    the rule whimsey-floor asks for approval
[...]
  |   "effect": {
  |     "body": "Fixed in the next release.",
  |     "external": true,
  |     "number": 1,
  |     "repo": "acme/docs",
[...]
request 3d22f74f70813a3f is now approved (1 of 1 answers)

== the agent resumes: sent once, and a second resume sends nothing
HTTP 200  {"status":"done"}
HTTP 409  {"code":"already_run","message":"the held call was already resumed"}
comments GitHub has received: 1
[...]
2 calls match an AgentShield decision
```

The demo stays up. [The walkthrough](examples/walkthrough.md) drives it with
curl and MCP. `make demo-down` removes it.

## How it works

### Every call takes one path

![The path of one call, from agent to provider and back](docs/diagrams/whimsey-call.png)

Arguments are read strictly: an unknown, repeated or differently cased key is
refused. A connector then writes out the **effect**, everything that will be
sent, and only the effect builds the request. A secret is touched at one point,
after the decision and after the intent is on disk. The answer is cut to listed
fields, searched for secrets and marked as data.

### A person approves the effect, not a description of it

![A held call: asked, approved by a person, run once](docs/diagrams/whimsey-approval.png)

The approval is bound to a hash of the effect. Change a recipient, a word or the
connection's bounds and it is a different call. One approval runs one call, once,
also after a crash: a send with no clear answer is `outcome_unknown` and is never
repeated. Whimsey has no command or endpoint that approves anything.

### The vault and the record

Each credential is sealed with its own key (AES-256-GCM) under a key that is
never in the data directory: a passphrase, shares held by several people
(2 of 3, say) or a key file. A stored secret is bound to its name, kind and
destinations, so it cannot be moved. Every call is a signed, hash-chained record;
`log verify` checks the chain against AgentShield's own log of decisions. See
[vault and keys](docs/architecture/vault.md).

## What you get

| Capability | Status |
|---|---|
| Vault with passphrase, Shamir shares or key file; rotate, rekey, revoke | ready |
| HTTP API and MCP endpoint for agents | ready |
| Approvals, session taint, per-agent limits | ready |
| Signed record of calls, `log verify` | ready |
| Break-glass export of the vault to an offline key, on two approvals | ready |
| `whimsey selftest` | ready |
| GitHub, as a GitHub App: files, issues, pull requests | early |
| Slack bot: read and post in listed channels | early |
| Gmail and Google Calendar, one user's account | early |
| Outlook mail and calendar on Microsoft 365, one user's account or one mailbox | early |
| Any REST API with an OpenAPI document, listed operations only | early |
| Release archives with an SBOM and a provenance statement, container image, systemd unit, Docker demo | early |
| `whimsey-login`, a helper that logs in for MCP clients that cannot renew a token | early (run with `curl`, not with a stock MCP client) |
| Jira and Confluence Cloud: search, read, create, comment in listed projects and spaces | early |
| `whimsey backup` and `whimsey restore`, with a restore drill | ready |
| Signed releases, a published image | planned |
| Amazon S3 and CloudWatch Logs: list, read, create and log search on listed resources | early |
| Cloudflare: list DNS records and purge the cache of listed zones | early |
| Short leases on GitHub: a person approves lending a token for a tool such as `git`; off by default | early |
| Short leases on AWS: a person approves lending a role session for a tool such as `aws`; off by default; it cannot be revoked | early |

`ready` means tested here, including against a real AgentShield control plane.
`early` means it has only met fakes, or has had little use.

## Configuration

| Setting | Default | What it does |
|---|---|---|
| `listen` | required | where agents connect; TLS is needed off loopback |
| `[agentshield] url`, `issuer_keys` | required | the control plane, and the keys its tokens must be signed with |
| `[taint] window` | `1h` | how long writes wait after an agent reads others' content |
| `[limits]` | 60, 20 | calls a minute, and external writes a day, per agent |
| `[bounds]` in each connection | required | repositories, channel IDs, recipient domains, labels |

Every setting is in [docs/configure.md](docs/configure.md).

## Running it for real

![What runs on which host, and what is kept off it](docs/diagrams/whimsey-deploy.png)

| Topic | Summary |
|---|---|
| Needs | a Linux host, an AgentShield control plane (0.1.2 or newer), a TLS certificate, a person to unseal and a person to approve |
| Install | release archive built with `make dist` and [checked by a rebuild](docs/release.md), with a [systemd unit](examples/systemd/whimsey.service), or `make docker` |
| After a restart | the vault is sealed until someone unseals it, unless it uses a key file |
| Back up | copy the data directory; keep the passphrase or shares elsewhere |
| Health | `/healthz`, `/readyz`, `whimsey status`; logs on standard error; no metrics |
| Upgrade | back up, replace the program, restart, unseal, `whimsey selftest` |

See [deploy](docs/deploy.md) and [operate](docs/operate.md). The record of calls
is one file that only grows.

## Security model

**Built to stop:**

- an agent reading a stored credential, or finding one in an answer (a
  [lease](docs/architecture/leases.md), off by default, lends a new short-lived
  one that a person approves);
- a call outside the repositories, channels, recipients or operations you list;
- content an agent reads turning into data sent out without a person seeing it;
- one approval used twice, or used for something else;
- a provider or an argument steering the broker to another address;
- a copy of the data directory opening anything, and edits to the record going
  unnoticed once you save checkpoints elsewhere.

**Does not stop:**

- root on the Whimsey host, which can read memory or a key file;
- whoever controls AgentShield or its policy, or an approver who does not read;
- prompt injection itself, or what an agent does with data it may read;
- writes to places you call internal, until the agent has read others' content;
- a leaked token used directly at the provider: Slack and Google scopes are
  wider than your bounds;
- a provider that disguises a secret in its answer (reversed, compressed,
  encrypted);
- the newest records being cut, or the data directory rolled back, if no
  checkpoint was saved off the host.

`make attack` runs a hostile agent, content, provider and disk against the built
broker with a real control plane. All 25 scenarios are stopped. **The same
author wrote the rules and the scenarios:** it is a regression net, not an
independent assessment. Details are in the [threat model](docs/threat-model.md)
and the [invariants](docs/architecture/security.md), each tied to a test.

## Measured results

On one Apple-silicon laptop, in the Docker demo, with fake providers on the same
machine. These are not figures for your network or your providers.

| What | Measured |
|---|---|
| Read through Whimsey and AgentShield, 50 in a row | median 28 ms, 95th percentile 41 ms |
| Memory of the broker after those calls | about 20 MiB |
| Container image | 27.5 MB |
| Release archive | 5 to 6 MB |
| Attack suite | 25 of 25 scenarios stopped, in about 5 minutes |

## Works with

- **[Veil](https://github.com/Vasant18/Veil) AgentShield** (required): agents,
  tokens, policy, approvals, decision log.
- **[KRYPT](https://github.com/Vasant18/KRYPT)**: the offline recovery key that
  a break-glass export is sealed to.
- **MCP clients** that can set a fresh `Authorization` header, or any client
  through `whimsey-login`: a token lasts at most 15 minutes, and stock clients
  cannot renew one by themselves. [Example client files](docs/examples/README.md)
  are not yet confirmed with a stock client.

## Status and support

An early release. In plain words:

- nothing has been run against a real GitHub, Slack, Google, Microsoft 365,
  Atlassian, AWS, Cloudflare or other service;
- no stock MCP client has been run through `whimsey-login`, only `curl`;
- no independent security review and no field use yet;
- release files and the SBOM are not signed, and no image is published;
- the systemd unit passes `systemd-analyze verify` but has not been run under a
  booted systemd by us;
- one company per process; there is no web page and no remote administration.

Try it on a test repository, channel and mailbox first. Report a vulnerability
as [SECURITY.md](SECURITY.md) says. Changes: [CHANGELOG.md](CHANGELOG.md). Which
versions get fixes and how files change: [support](docs/support.md).

## Read more

[Research](docs/research.md), [design](DESIGN.md), [architecture](docs/architecture/overview.md),
[API](docs/architecture/api.md), [CLI](docs/architecture/cli.md),
[connectors](docs/architecture/connectors.md), [contributing](CONTRIBUTING.md),
[tests and ports](RUNNING.md),
[data handling](docs/data-handling.md): what is stored and what leaves the
machine. MIT licence: see [LICENSE](LICENSE).
