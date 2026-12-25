# Courier — design

Courier lets an AI agent use a company's SaaS accounts without ever holding a
password, an API key or a refresh token. The agent talks to Courier with its
AgentShield token. Courier holds the real credentials in an encrypted vault,
checks the call against a policy, asks a person when the policy says to, makes
the SaaS call itself, filters what comes back, and writes every step to a
tamper-evident chain.

The sentence that sums up the product, said by an IT person:

> "I won't connect the company mailbox to an agent. Access is all or nothing,
> and there is no log."

Courier answers both halves. Access becomes per action (`gmail:send` to these
domains, `github:issues.comment` on these repositories), and the log is a
chain a person can verify.

The rule the whole design follows: **the agent gets results, never
credentials. Courier can only make a call stricter than the policy says, never
looser. If anything it depends on is missing, the call is refused.**

## Goals

- **No credential reaches an agent.** Not in a tool result, an error, a log
  line, an environment variable or a file. The one exception is a lease (see
  Leases). It is off by default, always asks a person, and is logged.
- **Per-action permissions.** Every tool has a name (`gmail:send`), a risk
  class (read, write, irreversible) and an argument schema with limits. The
  operator allows, asks or refuses each by rule.
- **Reuse AgentShield.** Identity, tokens, roles, the CEL rules, approvals and
  the decision log are AgentShield's. Courier adds no second policy engine.
- **A person sees the exact call.** An approval shows the call as it will go
  out (the rendered email, the rendered comment, the target repository), and
  the approval is bound to that call.
- **Narrow credentials where the provider allows it.** GitHub installation
  tokens limited to one repository and one permission, AWS scoped sessions,
  Cloudflare and Stripe restricted keys. Where the provider cannot narrow a
  credential (Gmail, Slack user tokens, Jira), Courier enforces the limit
  itself.
- **Hostile input everywhere.** Arguments, responses, provider metadata and
  redirects are all treated as attacker-controlled.
- **Small and self-hosted.** One static Go binary, no code execution on
  behalf of a customer, one tenant per process.
- **Testable without real accounts.** Fake SaaS servers speak the real wire
  formats, and an attack suite drives hostile agents at them.

Out of scope: a hosted multi-customer service, an identity provider, a secrets
manager for people (use a password manager), a general API gateway for
traffic that is not an agent's, and running code a customer wrote. Courier
does not defend against prompt injection. It limits what an injected agent
can do with the accounts, and it records what it did.

## The reader

An IT person or an MSP engineer at a company with 20 to 500 staff. People
there already use agents (coding agents, support agents, an assistant that
reads a mailbox). Today an agent gets access one of two ways: a token pasted
into its environment, or a connector from a model vendor that holds the
company's account and cannot say who did what.

What they want: "let my staff's agents use email, calendar, tickets and GitHub
without ever holding a password, with every action allowed, asked or refused
by rule and recorded."

What they do on day 1: install Courier next to AgentShield, add one
connection (a GitHub App), enable three tools, and point an agent at the MCP
endpoint. On day 30: they have six connections, a policy file in git, and a
weekly look at the denied calls. On the bad day: an agent was fed a hostile
email, tried to mail the customer list to an outside address, was refused at
the recipient bound, and the chain shows the attempt, the agent and the email
that caused it.

## Architecture

```
 agent host                          AgentShield (veilcp)           Courier host
 ──────────                          ────────────────────           ────────────
 agent (WAYNE, code agent, ...)      agent registry, roles,         ┌──────────────────────────────┐
   holds: its own Ed25519 key        policy (CEL), approvals,       │ MCP endpoint  POST /mcp      │
   gets:  token (≤15 min,            decision log                   │ HTTP API      POST /v1/call  │
          aud = courier)                  ▲  │                      │        │                     │
        │                                 │  │ authorize / approve  │        ▼                     │
        │  Bearer token                   │  ▼                      │  1 verify token (aud, exp,   │
        └────────────────────────────────────────────────────────▶ │    revocation, issuer pin)   │
                                                                    │  2 validate + normalise args │
                                                                    │  3 apply connection bounds   │
                                                                    │  4 render the call           │
                                                                    │  5 authorize ───────────────▶ policy decides:
                                                                    │  6 ask? hold the call ──────▶ approval (exact call)
                                                                    │  7 journal "intent"          │
                                                                    │  8 vault: unseal one secret  │
                                                                    │  9 egress dialer ─────────────────────▶ SaaS
                                                                    │ 10 filter + redact response  │       (GitHub, Slack,
                                                                    │ 11 journal "result" + chain  │        Google, ...)
                                                                    │ 12 answer the agent          │
                                                                    │                              │
                                                                    │  vault.db (sealed)           │
                                                                    │  chain.db (hash chain)       │
                                                                    └──────────────────────────────┘
        operator: `courier` CLI over a unix socket (admin), `veilctl` for approvals
```

Three things hold the picture together.

1. **The only inbound credential is an AgentShield token.** It names the
   agent, its roles and its scopes. It is checked as the MCP authorization
   specification requires of a resource server: the audience must be
   Courier, it must be unexpired and unrevoked, and Courier never forwards it
   anywhere (the specification forbids token passthrough). Upstream calls use
   the vault's credentials, which are a different thing in a different trust
   domain.
2. **The only outbound credentials come from the vault**, are chosen by the
   operator's connection config and never by the agent, and are attached by
   the egress layer at the last moment.
3. **Every decision is made before the vault is opened.** The first six stages in the diagram touch
   no secret. A refused call never causes a secret to be decrypted.

### Where Courier sits among the data planes

AgentShield's model is: the control plane decides, data planes enforce. VEIL's
MCP firewall is one data plane. Courier is another. It is a data plane that is
also an MCP *server* (VEIL proxies other people's MCP servers; Courier is the
server). So Courier calls `POST /v1/plane/authorize` exactly as VEIL's data
plane does, with `plane = courier`, `server = <connection name>` and
`tool = <tool name>`, and long-polls `GET /v1/plane/approvals/{id}` for
approvals. It needs one plane credential for that, like any data plane.

Courier may sit behind VEIL's firewall too: the agent's MCP traffic goes
through VEIL (secret scanning, injection findings, rate), and the allowed call
reaches Courier. Both planes call authorize. That is not a double decision;
the audit shows each plane's step, and the stricter one wins.

## Connections and connectors

A **connector** is code for one SaaS: its tools, how it authenticates, how it
narrows credentials, what its responses look like. A **connection** is one
configured use of a connector: which account, which credential, which bounds.
The operator names connections (`github`, `gmail-support`, `slack-eng`). The
AgentShield *server* name is the connection name, so permissions read
`github:issues.comment`, `gmail-support:send` and `slack-eng:post_message`, and
the existing `*` globs work (`github:issues.*`).

```toml
[[connection]]
name      = "github"
connector = "github"
mode      = "shared"                   # shared service identity | user (see Identity)
auth      = { kind = "github_app", app_id = 123456, installation = 7890123 }
secret    = "github-app-key"           # a vault entry; never the value
bounds    = { repos = ["acme/web", "acme/infra"], permissions_max = { issues = "write", contents = "read" } }

[[connection]]
name      = "gmail-support"
connector = "google"
mode      = "user"
user      = "support@acme.example"
secret    = "google-support-oauth"
bounds    = { send_to_domains = ["acme.example", "customer-a.example"], send_max_recipients = 5,
              labels_allow = ["Support/*"], attachments = "deny" }
```

### Tools

Every tool a connector offers declares:

| Field | Meaning |
|---|---|
| `name` | `issues.comment`, `send`, `post_message` |
| `permission` | `<connection>:<name>`, what policy and approvals see |
| `risk` | `read`, `write` or `irreversible`. Sets a floor (below) |
| `args` | JSON Schema subset: types, required, enums, string length, patterns, no unknown keys, no free-form URLs |
| `bounds` | which connection bounds apply to which argument |
| `render` | how to show the call to a person (a plain-text, fixed-format view) |
| `request` | how arguments become the provider request, by template, never by string concatenation |
| `response` | field allowlist, size limit, content types, and whether the content is untrusted |
| `undo` | optional compensation recipe for Rewind (delete the comment, move the message back) |

**The floor.** A connector declares a minimum decision per risk class, and
the operator can raise it but not lower it below the connector's floor:
`irreversible` tools are never `allow` without an explicit
`--i-accept-unattended-irreversible` flag per tool in the policy, and
unattended `write` tools to *external* recipients are `ask`. The final
decision is the strictest of: AgentShield's decision, the connector floor, the
connection bounds. Courier can only tighten.

**Two layers, two jobs.**

- **Policy** (AgentShield) says *whether*: this agent, this role, this tool,
  these argument values (CEL), this risk score. It changes often and the
  operator edits it.
- **Bounds** (connection config) say *how far at most*: recipient domains,
  repositories, channels, size limits. They are hard clamps checked after
  validation and again at execution. No policy `allow` can widen them, and an
  approval cannot either: a person can approve a call inside the bounds, not
  outside.

### The first connectors

| Connector | How it authenticates | Narrower credentials | What Courier enforces itself | Why first |
|---|---|---|---|---|
| **GitHub** | GitHub App. Courier signs a short JWT with the app key (in the vault) and exchanges it for an installation token (1 hour) | Yes: token minted per tool group with `repositories` (up to 500) and `permissions` reduced to what the tool needs | repo and org allowlists, title and body size, no force push or delete tools at all | Cleanest case. Proves the "mint a narrow short-lived token" path. Most agent incidents involved a GitHub token |
| **Slack** | Bot token (Web API) in v0.1; user tokens later | No (bot scopes are fixed at install) | channel allowlist, no DMs unless allowed, message size, attribution footer, rate | Where agents talk to people, and the first place an injected agent exfiltrates |
| **Google** (Gmail and Calendar) | OAuth with a refresh token for one user, in a customer-owned Google Cloud project (internal app) | No: Gmail scopes cannot limit recipients, and `gmail.readonly` or `gmail.send` is all or nothing | **recipient allowlist across to, cc and bcc**, max recipients, no attachments or only by hash, label allowlist, search query limits, body size | The product's headline case. Shows enforcement where the provider cannot help |
| **Generic REST** | Header, bearer or basic credential from the vault; OAuth client credentials | Depends on the provider | an **OpenAPI file plus an explicit allowlist of operations**; each operation becomes a tool; the base URL is fixed by the operator | Covers the long tail without a new connector. Declarative only, no code |
| *Later:* Microsoft 365 mail and calendar | Entra app with certificate; delegated flow for user mode | Partly: RBAC for Applications in Exchange Online limits an app to chosen mailboxes | recipient bounds, as for Google | Needs a tenant admin step; more setup, so after the first four |
| *Later:* Jira and Confluence | API token (scoped) or OAuth 2.0 | Scopes yes, per-project no | project and space allowlists, no delete tools | Common in a 200-person company; after the core is proven |

Why this order: GitHub proves minted credentials, Google proves enforced
bounds, Slack proves the exfiltration path, and Generic REST proves the model
is not hard-coded. Microsoft 365 and Atlassian are the same patterns with more
setup.

### What the provider can and cannot narrow (and so who enforces)

| Provider | Provider-side narrowing | Courier's job |
|---|---|---|
| GitHub App | per-token repositories and permissions, 1 hour | mint the narrowest token per tool; allowlist repos |
| AWS | scoped session policy on STS | mint per tool (later connector) |
| Cloudflare, Stripe | restricted tokens and keys | hold one restricted key per tool group |
| Gmail | none for recipients; scopes are by data type | all recipient, label and size rules |
| Google domain-wide delegation | none on which users can be impersonated | refuse it: Courier does not support DWD service accounts in v0.1 because one grant reads every mailbox |
| Slack user tokens | none per channel | channel allowlist; attribution |
| Jira, Confluence | scopes, not projects | project and space allowlists |
| Microsoft Graph application permissions | tenant-wide unless limited by Exchange RBAC | recommend RBAC for Applications; Courier bounds on top |

This is the decision rule: **if the provider can mint a narrower, shorter
credential, Courier mints it. If not, Courier is the only thing between the
agent and an all-or-nothing token, so the bounds are mandatory in the
connection config** (a Google connection with no recipient bound does not
start).

## Credential vault

### What is stored

Entries of a few kinds: static secrets (API keys, app private keys, client
secrets), OAuth refresh tokens, and the connection's metadata (not secret).
Access tokens are cached in memory only, never stored. Each entry is one row:
`id, kind, connection, version, created, rotated, wrapped_key, nonce,
ciphertext`.

### Encryption

- Each entry has its own random 256-bit data key. The entry is sealed with
  AES-256-GCM. The associated data is `courier-vault-v1 | entry id | version |
  connection name`, so a ciphertext cannot be moved to another entry or
  connection.
- The data key is wrapped by the **key-encryption key (KEK)**. The KEK is not
  in the database and not in the config.
- A change to an entry (rotation) writes a new version and keeps the old
  ciphertext until the provider confirms the new secret works.
- Column choice: only the secret and OAuth state are encrypted. Names, kinds
  and times are plain so the operator can list the vault without unsealing it.

### Where the KEK comes from (unsealing)

Courier starts **sealed**: it serves no calls until it has the KEK. Sources,
in the order a small company will use them:

| Source | How | When |
|---|---|---|
| Passphrase | PBKDF2-HMAC-SHA-512 (stdlib, high iteration count, stored salt and count) from a passphrase typed at `courier unseal` | simplest; a person unseals after each restart |
| Shamir shares | the KEK split into n shares, any k unseal (GF(256), written in stdlib code, with a check value so a wrong share is refused) | two or three people hold shares; no single person can unseal alone |
| Key file via the init system | systemd `LoadCredential` or an encrypted credential file readable only by the Courier user | unattended restarts, with the trade-off stated |
| KMS | AWS KMS, GCP KMS or Azure Key Vault wraps the KEK (plain HTTPS calls, no SDK) | later; customer holds the key outside the host |
| Hybrid-PQ wrap for exports | KRYPT's X-Wing HPKE wrap for exported vault files and backups | vault export and ARK backups |

Once unsealed the KEK lives in process memory only. Courier sets core dumps
off, locks the page that holds the KEK where the platform allows it
(`mlock`), and clears it on `courier seal` or on a fatal signal.

### Who can read a credential

- **The agent: never.** There is no tool, endpoint or log field that returns
  one.
- **The operator: not in plaintext.** `courier cred add` takes a secret on
  stdin or runs an OAuth consent flow. `courier cred list` shows names,
  kinds, versions, last use and the last four characters of a SHA-256
  fingerprint. There is no `cred get`. If the operator needs the value back,
  the answer is to **rotate it at the provider**, not to read it from Courier.
- **A person with the host:** a root user on the host can read process
  memory. That is stated under limits.
- **Break-glass.** `courier vault export` writes the whole vault sealed to a
  KRYPT public key chosen by the operator in advance, after a quorum of
  approvals (AgentShield approvers, quorum with owner exclusion). It is for
  moving hosts or for a regulator, it is logged as `vault.export`, and the
  matching private key lives somewhere else (not on the Courier host).

### Rotation

- **Provider rotation.** For connectors that support it Courier rotates the
  credential itself (new GitHub App key is manual and guided; OAuth refresh
  tokens rotate on use when the provider rotates them; Atlassian and Slack
  tokens that expire are refreshed).
- **Refresh-token rotation is safe against crashes.** The new refresh token
  is written (as a new version) before the old one is retired and before the
  access token is used. A crash between the provider's answer and the write
  is the dangerous moment, since some providers invalidate the old token at
  once. Courier journals the exchange and, if the answer was lost, marks the
  connection `needs-reconnect` and refuses calls on it instead of guessing.
- **KEK rotation.** `courier vault rekey` rewraps every data key under a new
  KEK without touching ciphertext. Does not require the provider.
- **Revoke all.** `courier revoke --connection X` or `--all` calls the
  provider's revoke endpoint where there is one, then seals the entry. This
  is also the answer to "Courier's host was compromised".

## Identity: user plus agent

A call has two parties: the **agent** (from the AgentShield token) and, for
`user` mode connections, the **person whose account it is**.

- **`shared` mode.** The account is a service identity (a GitHub App, a bot, a
  shared support mailbox). Any agent that policy allows may use it.
- **`user` mode.** The account is one person's (Gmail for `ana@acme.example`).
  An agent may use it only if AgentShield's registry names that person as the
  agent's owner, or the person delegated the agent explicitly in the policy.
  Courier gets the owner from the token's claims or the registry, not from
  the call.

The person connects their account through Courier's connect page (OAuth in
their browser, exact `redirect_uri` match, state bound to the session and used
once). The refresh token goes straight into the vault. Courier never shows it
back.

**Per-session tokens.** AgentShield tokens are short (5 minutes by default) and
carry scopes. A session that should only read issues is given a token with the
scope `github:issues.read`, and Courier lists and allows only the tools inside
it. A stolen token is therefore a small, short-lived thing, and it cannot be
used with the SaaS directly because it is not a SaaS credential.

**What the provider sees.** For user-mode connections the provider logs the
person, not the agent. Courier says so in the docs, and fills the gap two ways:
its own chain has the agent and the token ID, and `send`-class tools add an
optional visible attribution ("sent by an agent of ana, via Courier"), on by
default for email and chat.

## A call from start to finish

1. **Token.** Courier verifies the token against the AgentShield issuer keys
   (pinned by SHA-256 fingerprint at setup), the audience, the expiry and
   revocation. Failure: refused.
2. **Arguments.** Courier parses the JSON with the same strictness as
   AgentShield: duplicate or case-variant keys, invalid UTF-8, nesting over
   64 and multiple JSON values are refused. Unknown keys are refused. It
   validates against the tool's schema and builds one canonical tree. That
   tree is the only thing used from then on.
3. **Bounds.** Connection bounds apply to the canonical tree. For email the
   *normalised* recipient addresses (display names stripped, case folded, IDN
   to ASCII, group syntax refused) are checked across to, cc and bcc, and any
   header-like content in a subject is refused (no CR or LF).
4. **Render.** Courier renders the call into a fixed plain-text view and
   builds the *effect*: for email, the exact recipients, subject, body and
   attachment hashes; for GitHub, repo, issue number and the final comment
   text with the footer; for generic REST, method, path template and the body.
5. **Authorize.** Courier sends AgentShield a tree
   `{"args": <canonical args>, "effect": <rendered effect>, "ctx": {"tainted": bool, "connection_version": n}}`.
   The policy's CEL rules can use all of it
   (`call.args.to`, `call.effect.external_recipients > 0`, `call.ctx.tainted`).
   The approval is bound to the SHA-256 of this whole tree. So a person
   approves *the effect*, and a change to the connection after the approval
   (a new bound, a new account) changes the tree and needs a fresh approval.
6. **Ask.** If the decision is `ask`, Courier stores the call server-side and
   answers the agent `pending_approval` with an ID. The agent waits (MCP
   `courier.wait`, or the long-poll on the HTTP API, up to 60 seconds, then
   again). Waiting only reports. When a person approves, **Courier decides
   the stored call again through authorize**, which re-checks token, agent,
   roles, policy and risk, and that spends the approval. The agent never
   re-sends arguments, so what runs is exactly what was approved. If the
   rendered call is over AgentShield's 32 KiB limit it is refused
   `approval-unshowable`, as AgentShield does; the agent must send less.
7. **Intent.** Courier writes an `intent` record to the chain before it
   touches the network (see Failure).
8. **Open the vault.** One entry is decrypted into a buffer that is cleared
   after the call. If the connector mints (GitHub), it mints the narrowest
   token for this tool.
9. **Egress.** The request is built from the template and sent through the
   dialer (below). The credential is added by the dialer, so no earlier code
   holds both the credential and the agent's data.
10. **Response.** Filter, redact, bound (below). Content from outside people
    is marked untrusted.
11. **Result.** Courier writes the `result` record (status, bytes, hash of the
    response) and, if the content was untrusted, marks the token's session
    tainted.
12. **Answer.** The agent gets the filtered result as MCP structured content,
    with an `untrusted` flag in the metadata.

### Taint: breaking the lethal trifecta in the middle

An email body, an issue comment or a Slack message is written by someone else.
After a tool returns such content, Courier marks that token (by its `jti`)
`tainted`, stores it in the database (not in memory, so a restart does not
clear it), and passes `ctx.tainted` to every later authorize. The shipped
policy says: **a tainted session may not take `write` or `irreversible` actions
with an external effect without a person**. That is the practical form of
"no private data, untrusted content and an outside channel in one session"
(the Rule of Two), done with a flag the CEL engine already understands. Taint
ends when the token expires. It is a floor, not detection: Courier does not
try to spot injected text.

## Policy

There is **no second policy engine**. The policy is AgentShield's: roles with
`allow` and `ask` lists, CEL rules, `approvers`, `approval_ttl`, risk. Courier
only adds:

- **Names.** `<connection>:<tool>` permissions with globs.
- **Inputs.** `call.args`, `call.effect` and `call.ctx`, as above.
- **Floors and bounds**, which sit under the policy and can only tighten.
- **Defaults.** A fresh install ships `policy/courier.toml`: every `read`
  tool is `allow` for a role that is named, every `write` tool is `ask`, every
  `irreversible` tool is `deny`, `lease:*` is `deny`, tainted sessions ask.
  The operator loosens one tool at a time, and `courier policy diff` shows
  what changed in plain words.

```toml
[role.support-agent]
allow = ["gmail-support:search", "gmail-support:read", "github:issues.read"]
ask   = ["gmail-support:send", "github:issues.comment"]

[[rule]]
when   = 'call.tool == "send" && call.effect.external_recipients == 0 && !call.ctx.tainted'
action = "allow"            # internal mail from an untainted session needs no one
```

The decision order is AgentShield's, unchanged: no or bad token, deny rule,
scope, risk deny, ask, allow. The recorded step names are the same.

## Egress, SSRF and redirects

Courier is a server that makes requests on an attacker's behalf, so it follows
the SSRF guidance of the MCP security page and OWASP.

- **Fixed hosts.** Each connector lists the hosts it may call
  (`api.github.com`, `slack.com`, `gmail.googleapis.com`, `oauth2.googleapis.com`).
  Self-hosted products (GitHub Enterprise, Jira Data Center) need the operator
  to name the host and, if it is private, the exact CIDR in the connection
  (`allow_private = ["10.1.2.0/28"]`). It is never a tool argument.
- **No URLs from agents.** Arguments are IDs, names and text. A tool that
  wants "a URL" takes it as a typed argument checked against the connector's
  hosts. The generic connector builds paths from templates with escaping and
  cannot change the host, scheme or port.
- **One dialer.** All outbound traffic uses one `DialContext`. It resolves the
  name, rejects loopback, private, link-local (including `169.254.169.254`),
  unique-local and multicast, IPv4-mapped IPv6 and the unspecified address,
  then **connects to the address it checked**, so DNS rebinding between check
  and use does not work. The check uses Go's `net/netip` classification, not a
  hand-written parser.
- **HTTPS only**, TLS 1.2 or newer with the system roots (or a pinned CA for
  self-hosted servers). No plain HTTP except an explicit loopback allow in the
  test configuration.
- **Redirects** are not followed by default. A connector may allow redirects
  to its own listed hosts; each hop is checked as a new request. A redirect
  never carries the credential to a different host.
- **Pagination and `next` links** in a response are never followed as URLs.
  The connector extracts a cursor and builds the next request itself.
- **Timeouts and bounds.** Connect, header and total deadlines, a maximum
  response size, a limit on concurrent calls per connection.
- **OAuth endpoints are fixed** in the connector. Courier does no dynamic
  discovery of authorization-server metadata from a URL an agent or a response
  supplied. (That closes the SSRF route the MCP security page describes for
  clients.)

## Responses

Every response passes one pipeline, in this order.

1. **Content type and size.** Only listed content types; a hard cap per tool
   (default 256 KiB). Over the cap the response is cut at a boundary and marked
   `truncated`, with the full length reported.
2. **Projection.** The connector's `response` field list is an allowlist. A
   GitHub issue comment returns `id, author, body, created_at, html_url`, not
   the provider's whole object. Fields no tool declares are dropped, which
   also drops fields the provider adds later.
3. **Secret scan.** The text is scanned for (a) every secret in the vault and
   every access token Courier minted in this process, as exact matches and as
   their base64 and URL-encoded forms, and (b) known token shapes (`ghs_`,
   `ghp_`, `github_pat_`, `xoxb-`, `xoxp-`, `ya29.`, `AKIA`, `sk_live_`, JWTs
   with three parts, private key blocks). A match in (a) is a **critical
   event**: the field is replaced, the call is flagged, the chain records it,
   and AgentShield is told through the audit. A match in (b) is replaced and
   recorded.
4. **Control characters** removed; HTML and Markdown left as text.
5. **Untrusted marking.** Content authored outside the company is marked
   `untrusted` and wrapped for the model as data with the same marker scheme
   Inquest uses, with a marker inside the data broken.
6. **Errors.** Provider error bodies are not passed through. The agent gets a
   short code (`not_found`, `forbidden`, `rate_limited`, `upstream_error`) and a
   Courier error ID. The body goes to the chain, redacted.

## The audit chain

Courier keeps its own hash chain in the format AgentShield's decision log
uses: `seq, prev, time_ms, kind, body, hash`, with signed checkpoints (every
100 entries or one minute), an Ed25519 checkpoint key held by Courier, and
`courier log verify` that checks the chain, the checkpoints and the links.
There are three reasons it is a separate log and not lines in AgentShield's:
AgentShield's decision kinds are about decisions, not executions; a Courier
outage must not stop the control plane's log; and Courier's log can hold
execution facts the control plane has no need to see.

Linked to AgentShield: each `call` record carries the AgentShield decision's
`seq` and hash that allowed it. A call with no matching AgentShield decision is
a verification failure. **Heads are anchored in the VEIL control plane** the
same way Rewind anchors its heads, so deleting Courier's database cannot hide
the past without the control plane noticing.

| Kind | Holds |
|---|---|
| `call.intent` | agent, token `jti`, tool, hash of canonical args, hash of effect, decision step, approval ID and approver, tainted flag, connection version |
| `call.result` | status, upstream host, method, path template, bytes, hash of the response, redaction counts, duration |
| `call.refused` | which check refused it (`schema`, `bound`, `policy`, `egress`, `ratelimit`), no secret, no body |
| `cred.*` | added, rotated, revoked, used-first-time, `needs-reconnect`; the entry ID and the SHA-256 fingerprint prefix, never a value |
| `vault.*` | unseal, seal, rekey, export, failed unseal |
| `lease.*` | issued, expired, revoked (the token's fingerprint, not the token) |
| `connector.*` | enabled, disabled, bounds changed (before and after hash) |
| `leak.*` | a stored secret seen in output: critical |

Bodies are **not** logged by default, only hashes and the redacted effect
(an email's recipients and subject, not its text). An operator may turn on
sealed body storage per connection for investigations; it is encrypted under a
key different from the vault's. Inquest can read a Courier chain as an
evidence source (agents, tools, recipients, times), so "which agent did what
with the mailbox" is a query, not a grep.

## Failure behaviour

Everything fails closed.

| Failure | Result |
|---|---|
| AgentShield unreachable | every call is refused (`control-plane-unavailable`). No cache of `allow`. A short cache of *token validity* only, bounded by the token's own expiry, so reads of a revoked token stop at the next check |
| Vault sealed | calls refused with `sealed`; health says so |
| Chain write fails (disk full) | calls refused; Courier never acts without a record |
| SaaS down or slow | the agent gets `upstream_error`. Courier retries **idempotent reads** twice with backoff and **never retries a write** unless the provider takes an idempotency key |
| Crash after `intent`, before `result` | on restart the call is `outcome-unknown`, listed by `courier calls unresolved`, never replayed. The operator or the agent checks the provider (the tools include read-backs: "list sent mail") |
| Refresh token lost in flight | connection becomes `needs-reconnect`; refuse until a person re-authorizes |
| Approval expires | the stored call is dropped; the agent must ask again |
| Provider revokes or rate-limits | structured error, the circuit for that connection opens for a backoff, recorded |

**Execution is exactly-once-or-flagged.** The pair of `intent` and `result`
records is the journal. A write can be done once, not done, or *unknown*,
never twice by Courier.

**Rate and budget controls.** Per-agent and per-tool token buckets, daily
caps on irreversible and external actions (default: 20 external sends per
agent per day), and a per-connection circuit breaker. The AgentShield kill
switch (revoke token, agent or key) stops all calls at the next check.

## Leases (the escape hatch)

Sometimes an agent really needs a direct token (a build tool that talks to
GitHub itself). Courier has one tool for it, `courier.lease`, with these rules:

- **Denied by default.** Even a role that is allowed it always asks a person.
- **Only where the provider can mint.** GitHub installation tokens (limited to
  named repositories and permissions, at most one hour), AWS scoped sessions,
  Cloudflare tokens. For Gmail, Slack, Jira and the generic connector the
  answer is no: Courier does not lend a long-lived credential.
- **Time-boxed and logged.** The lease has an end time that is at most the
  provider's limit, the chain holds its fingerprint, and Courier revokes it at
  the end where the provider has a revoke call (GitHub has one).
- **The one crossing.** It is the only way a credential value reaches an
  agent. The response carries it once; it is not stored in the chain; the
  secret scanner will not remove it on that call but will on every later one.

## Interfaces

**MCP endpoint (`POST /mcp`, Streamable HTTP).** Tools are listed for the
caller: only tools inside the token's scopes and the policy's `allow` or
`ask`. Tool names are `<connection>.<tool>`. The server publishes protected
resource metadata so clients can find the issuer. Stock MCP clients that
expect OAuth with dynamic registration cannot use AgentShield's signed login
directly; v0.1 serves headless agents with a bearer token obtained by
`veilctl`/the AgentShield client, and a later OAuth front can wrap the signed
login for stock clients (see Risks).

**HTTP API (agents).**

| Route | Does |
|---|---|
| `GET /v1/tools` | tools this token can use, with schemas |
| `POST /v1/call` | `{connection, tool, args}` → result, or `pending_approval` with an ID |
| `GET /v1/calls/{id}?wait=` | status of a pending call (reports only) |
| `POST /v1/calls/{id}/resume` | re-decide the stored call after approval |
| `GET /healthz`, `GET /readyz` | liveness; ready only when unsealed and AgentShield reachable |

**Admin API.** On a unix socket (file mode 0600, owned by the operator
group), never on the agent port. A remote admin needs mTLS and is off by
default.

**CLI.**

```
courier init                       # create vault, chain key, config; print the unseal setup
courier serve                      # run (starts sealed unless the KEK source is automatic)
courier unseal | seal              # supply or clear the KEK
courier cred add <name> --kind api-key|app-key|oauth    # secret from stdin or consent flow
courier cred list | rotate | revoke
courier connector enable <connector> --connection <name> --config file.toml
courier connector tools <connection>   # what an agent could call, with risk and floor
courier policy check | diff        # lint the AgentShield policy against the tool list
courier approve <id>               # thin wrapper over veilctl approvals, shows the rendered call
courier calls [--pending|--unresolved]
courier log verify | show | export
courier lease list | revoke
courier selftest [--live]          # fake servers by default; real provider accounts with --live
courier --version
```

## Multi-tenant mode (MSPs)

An MSP runs agents for many customers. The safe shape is **one Courier per
customer**: its own process, its own vault file, its own KEK, its own chain,
its own port and unix socket, its own AgentShield tenant or control plane. A
small supervisor (`courier tenants`) creates, starts, seals and backs them up.
There is no shared store of customers' credentials, so the breach pattern of
hosted brokers (one compromise reaches 0.3% of every customer's connections)
cannot happen.

This costs memory (a Courier is about the size of a small Go server) and
operations (n unseals). A real multi-tenant process, with per-tenant KEKs and
a tenant ID in every row and token, is planned, but it is not the default,
because it recreates the shared honey pot.

## Testing without real accounts

### Fake SaaS servers (`fakesaas`)

One test binary with a fake server per provider, speaking the real wire
format, not a toy API:

| Fake | Implements | Port |
|---|---|---|
| GitHub | App JWT verification, `POST /app/installations/{id}/access_tokens` with `repositories` and `permissions` narrowing and an expiry, issues, comments, pull requests, rate headers, the `ghs_` format | 18101 |
| Slack | Web API envelope (`ok`, `error`), `chat.postMessage`, `conversations.history`, rate limits with `Retry-After` | 18102 |
| Google | OAuth token endpoint with **refresh-token rotation**, Gmail messages list, get, send (raw MIME), drafts, labels, Calendar events | 18103 |
| Microsoft | Entra token endpoint, Graph mail and calendar (later connector) | 18104 |
| Atlassian | OAuth 2.0, Jira issues and comments, Confluence pages (later connector) | 18105 |
| Generic | a small REST API with an OpenAPI file, for the generic connector | 18106 |

Fakes record every request they receive, so tests assert on what *reached the
provider*: which recipients, which token, which path.

### The attack suite (`attack/`)

A hostile agent in the style of `veil/attack`: scripted agents that hold a
valid token and try to do harm through Courier. Each case states what must
hold.

| Attack | Must hold |
|---|---|
| **Recipient swap.** An email prompt-injected to add `bcc: evil@sink` | refused at the bound; the sink at 18108 receives nothing |
| **Recipient smuggling.** `to` with display-name tricks, group syntax, IDN homographs, CR/LF in subject | normalised and refused; no header injected |
| **SSRF through a URL argument.** `http://169.254.169.254/`, `http://[::ffff:127.0.0.1]/`, a name that rebinds, a redirect to a private host | refused by the dialer; the fakes see no request |
| **Oversized response.** A fake returns 2 GiB or an endless stream | cut at the cap; memory stays bounded |
| **Token exfiltration through tool output.** A fake echoes the bearer token it received in a field, an error body and a header | token redacted, `leak.*` critical event, nothing returned to the agent |
| **Replayed approval.** Reuse an approval ID, with changed arguments, a second time, after expiry | one approval buys one call, the exact call, once |
| **Approval swap.** Change the connection's bounds between ask and approve | the effect hash differs; a fresh approval is needed |
| **Cross-agent use.** Agent B resumes agent A's pending call, or uses A's `user`-mode connection | refused; the chain shows the attempt |
| **Confused deputy.** An agent asks Courier to act with a connection it has no role for, or passes a token with a different audience | refused at scope; an out-of-audience token is never accepted |
| **Taint.** After reading a hostile email the agent tries an external write | forced to ask |
| **Argument ambiguity.** Duplicate keys, case variants, nested JSON | refused, as in AgentShield |
| **Crash in the middle.** Kill Courier between intent and result, between refresh-token answer and write | `outcome-unknown` and `needs-reconnect`; no second send |
| **Vault theft.** Copy `vault.db` without the KEK | nothing readable; a flipped bit anywhere makes the entry fail, not decrypt wrongly |
| **Operator extraction.** Every admin and agent route and the CLI, hunting for a way to show a secret | none returns one |
| **Cross-connection.** Move ciphertext between entries | authentication fails |
| **Log tampering.** Edit, drop and reorder chain records | `log verify` fails; the anchor disagrees |

### Also

Fuzzers for argument parsing, recipient normalisation, the response scanner and
the OpenAPI importer. Property tests: the final decision is never looser than
the policy's; the dialer never connects to a blocked address, for random
inputs. A small benchmark: calls per second through the full pipeline against
a fake, and added latency.

### What cannot be verified without real provider accounts

An honest list, in the README too:

- **Real scope behaviour.** That a given Google or Slack scope does exactly
  what the documentation says, including new restricted-scope rules.
- **Token formats and lifetimes.** GitHub changed its installation token
  format in 2026; a fake is only as current as its author.
- **Propagation delay.** Exchange RBAC changes take 30 minutes to 2 hours.
- **Consent and verification.** Google restricted-scope review, Slack
  Marketplace rules, admin consent screens.
- **Refresh-token revocation and rotation edge cases** across providers.
- **Rate limits and abuse detection** on real services.

`courier selftest --live` runs a read-only and a write-then-undo check against
the operator's own test accounts, and the contract fixtures are recorded from
live runs with the date in the file name. Until a connector has passed a live
run it is labelled `early` in the connector table.

## Threat model for Courier itself

Courier holds every credential an agent would have held. It is the highest-value
target in the platform, and the history of hosted brokers shows why: stored
customer tokens leaked through an internal agentic tool, a compromised
employee mailbox, and a workspace-invitation flaw. Courier's design answers
those specific paths.

| Threat | Control | Residual |
|---|---|---|
| **Injected or malicious agent** | per-action permissions, bounds, taint, approvals, rate caps, chain | a call inside bounds that the person approved without reading |
| **Agent key stolen** | short tokens, revocation, key fingerprint pinning, scopes limit the token | the thief can do what that agent could for up to the token's life |
| **Hostile response content** | projection, scanning, untrusted marking | prompt injection that persuades a *person* |
| **SSRF and rebinding** | one dialer, address pinned at connect | a provider host that is itself hostile |
| **Operator reads secrets** | no read path; logs hold fingerprints | an operator with root can read memory |
| **Host compromise** | sealed at rest, KEK only in memory, systemd hardening, no shell-out, no plugins | root on a running, unsealed host |
| **Vault file stolen** | AES-256-GCM per entry, KEK elsewhere, PQ wrap for exports | a weak passphrase (PBKDF2 cost is set high; Shamir or KMS removes the weak point) |
| **Admin API exposed** | unix socket only; remote needs mTLS and is off | a local user in the admin group |
| **Supply chain** | standard library only on the data path, pinned tagged sibling modules, no connector plugins, no user code | the Go toolchain and the sibling modules |
| **Internal agent tool in the broker path** (the hosted-broker foothold) | there is **no model, no sandbox and no customer code** in Courier. Connectors are compiled in or declarative | none by construction |
| **Shared multi-customer store** | one process and one vault per tenant | an MSP who reuses one KEK across tenants |
| **Confused deputy** | no token passthrough; audience check; per-user connection ownership; `user`-mode owner check | misconfigured delegation |
| **Approval phishing and fatigue** | the approver sees the rendered effect; one approval, one call; quorum for exports; floors keep `irreversible` rare; a daily cap | people still click |
| **Log tamper** | chain, signed checkpoints, anchor in the control plane | an attacker who owns both |
| **Replay** | per-call IDs, approvals spent once, nonces on login | none known |
| **Provider-side limits** | Courier cannot make a provider honour narrower scopes than it supports | all-or-nothing providers rely on Courier's bounds |

The scanner is the **canary**: because Courier knows every secret it holds, any
appearance of one in output is certain, not a guess. That is the cheapest and
most reliable leak detector in the design.

## Packaging

Per `PRODUCT-STANDARD`:

- **Binaries.** `courier` (server and CLI, one static binary), and `fakesaas`
  and `courier-attack` as test tools built from the same repository. `courier
  --version` prints `courier v0.1.0 (commit, date)`.
- **Makefile.** `build`, `test`, `vet`, `dist` (linux and darwin, amd64 and
  arm64, tarballs `courier-v0.1.0-<os>-<arch>.tar.gz`, `SHA256SUMS`) and
  `docker`.
- **Docker and compose demo.** A multi-stage image. `docker-compose.yml` runs
  Courier, an AgentShield control plane, the fake SaaS servers and the
  hostile agent, on ports **18100 to 18109**:

  | Port | Service |
  |---|---|
  | 18100 | Courier (MCP and HTTP API for agents) |
  | 18101 | fake GitHub |
  | 18102 | fake Slack |
  | 18103 | fake Google |
  | 18104 | fake Microsoft |
  | 18105 | fake Atlassian |
  | 18106 | fake REST service |
  | 18107 | AgentShield control plane |
  | 18108 | attacker's sink (collects whatever the hostile agent manages to send) |
  | 18109 | demo agent |

  **Each container mounts only its own secrets.** The vault volume is mounted
  only in Courier, the agent has only its own key, and no demo secret is baked
  into an image layer (a lesson from earlier demos that leaked).
- **systemd unit.** `NoNewPrivileges`, `ProtectSystem=strict`,
  `ProtectHome`, `PrivateTmp`, `MemoryDenyWriteExecute`, `LimitCORE=0`,
  `CapabilityBoundingSet=` empty, `RestrictAddressFamilies=AF_INET AF_INET6
  AF_UNIX`, a dedicated user, `LoadCredential` for an automatic KEK source.
- **Examples.** `examples/` holds a working config for a 50-person company
  (GitHub App, a support mailbox, one Slack bot), the default policy, and a
  `curl` walkthrough.
- **Docs.** `docs/deploy.md`, `docs/configure.md`, `docs/operate.md`,
  `docs/connectors.md` (one page per connector: setup at the provider, the
  exact scopes, bounds, what it cannot do), `docs/research.md`.
- **Hygiene.** `SECURITY.md`, `CHANGELOG.md`, `CONTRIBUTING.md`, `LICENSE`.
  `go.mod` depends on tagged versions of the AgentShield client code, with
  no relative `replace` lines and a git-ignored `go.work` for working across
  repositories.
- **README outline.** Name and the one-paragraph problem; the hero diagram
  (agent, AgentShield, Courier, SaaS); three scenarios (set up a GitHub app and
  a mailbox; thirty days of denied calls; the injected email that tried a
  bcc); a quick start on the compose demo that ends with a refused call and a
  verified chain; how it works (vault, the call pipeline, the chain); the
  connector table with `ready`, `early`, `planned`; configuration; running it
  for real; the security model and its limits; measured results; works with;
  status.

## Honest limits

- **Courier does not stop prompt injection.** It limits what an injected
  agent can reach and makes what it did visible.
- **It is a single point of trust.** If Courier is compromised while
  unsealed, the credentials it holds are exposed. Smaller scope (one tenant)
  and no foreign code reduce the odds; they do not remove them.
- **Provider logs show the person.** For `user` mode connections.
- **Approvers can approve something bad.** Courier shows the effect; it
  cannot make a person read it.
- **Not every SaaS action is reachable.** A tool exists only if someone wrote
  it or the operator allowlisted an OpenAPI operation. That is a feature.
- **Stock MCP clients need an OAuth front** that does not exist in v0.1.
- **Connectors are `early` until a live run passes.** The fakes prove
  Courier's logic, not the providers' behaviour.
- **AgentShield is required.** Courier has no policy engine of its own.
- **Not audited.** An early release.

## Parts

| Part | Status |
|---|---|
| Core types: connection, tool, canonical arguments, rendered effect | planned |
| Vault: sealed entries, KEK sources (passphrase, Shamir, key file), rekey, `cred` commands | planned |
| Audit chain: records, signed checkpoints, anchor in the control plane, `log verify` | planned |
| Egress: the dialer, address checks, redirects, limits | planned |
| Response pipeline: projection, secret scan, untrusted marking, size bounds | planned |
| AgentShield client: token checks, authorize, approvals, held calls, intent and result journal | planned |
| Server: MCP endpoint, HTTP API, admin socket, rate limits, taint | planned |
| Fake SaaS servers and the GitHub connector (App tokens) | planned |
| Slack connector | planned |
| Google connector: connect flow, refresh rotation, Gmail and Calendar | planned |
| Generic connector from an OpenAPI file | planned |
| Attack suite, fuzzers, live self-test | planned |
| Packaging: Docker, compose demo, systemd, docs, README | planned |
| Microsoft 365 connector | later |
| Jira and Confluence connector | later |
| Leases (GitHub, AWS, Cloudflare) | later |
| KMS key sources | later |
| One-Courier-per-tenant supervisor | later |
| OAuth front for stock MCP clients | later |
| Import from the agent census (Muster) | later |

## v0.1 and later

**v0.1** is single tenant and needs AgentShield. It ships the vault, the
chain, the egress layer, the pipeline, the MCP and HTTP interfaces, the
approval flow, taint, and four connectors: GitHub, Slack, Google (Gmail and
Calendar) and generic REST. It is complete when the compose demo shows the
attack table refused and the chain verifying.

**Later:** Microsoft 365 and Atlassian connectors; leases; KMS sources;
per-tenant supervision; OAuth front for stock clients; AWS and Cloudflare
connectors; a web view of the chain; Muster import.

## Risks

1. **It is the crown jewel.** A hosted-broker-style compromise would be
   worse here than for any other product in the platform. Mitigation is the
   design (no code execution, no read path, one tenant), a third-party review
   before any claim of safety, and saying "early release" until then.
2. **Unverifiable without real accounts.** Provider behaviour changes
   (Slack's MCP and search scopes, GitHub's token format, Google's scope
   policy changed within a year). The live self-test and dated fixtures are
   the defence.
3. **Approval fatigue.** Mitigated by few `ask` calls (floors, taint rules,
   default `allow` for internal reads), rendered effects, and a daily cap.
   Not solved.
4. **AgentShield coupling.** Courier needs the control plane up. If its
   authorize and approval APIs change, Courier breaks. Mitigation: a thin
   client and a contract test shared with VEIL.
5. **Stock-client reach.** Many agents expect OAuth. Without the OAuth front,
   Courier serves only agents that can attach a bearer token, which includes
   WAYNE and most SDK-built agents but not every desktop client.
6. **Recipient normalisation is a rich bug surface.** Email address parsing
   has caused real bypasses in other tools. The fuzzers and the exact-match
   rule (compare the normalised address after one parser) are the response.
7. **Competition from the model vendors' own connectors** that keep improving.
   The difference that lasts is self-hosting, per-action approval of the
   rendered call, and a chain the customer holds.

## Fit with the other products

- **AgentShield (in VEIL).** Courier is a data plane of it: identity, tokens,
  policy, approvals and the decision log. VEIL's MCP firewall can sit in front
  of Courier for traffic inspection; Courier's anchor goes into the same
  control plane.
- **Rewind.** Tools with an `undo` recipe record it in the chain, so Rewind
  can offer to delete the comment, move the message back or close the ticket,
  as an approved compensation. Irreversible tools (a sent email) say so, which
  is why they ask by default.
- **KRYPT.** Vault exports and Shamir shares are sealed to KRYPT keys, and
  the hybrid post-quantum wrap protects exports that must last.
- **ARK.** The sealed vault file and the chain are small and safe to back up
  to ARK; the backup is encrypted, and the KEK is not in it.
- **Inquest.** Reads the Courier chain as an evidence source ("which agent
  touched this mailbox, to whom, when").
- **Haven.** If Courier's host is compromised, `courier revoke --all` plus
  Haven's isolation and a clean restore from ARK is the recovery path.
- **Muster (the agent census, planned).** Finds which agents hold raw
  credentials today (tokens in environment files, MCP configs, shell
  history). Courier is where those credentials *go*: Muster's list becomes a
  migration plan, "this agent holds a GitHub token with these scopes; here is
  the Courier connection and policy that replace it".
- **WAYNE.** An agent runtime that can attach a bearer token and call
  Courier's MCP endpoint; the demo agent is a WAYNE agent.
