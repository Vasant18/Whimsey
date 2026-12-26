# Research behind Whimsey

What was checked before the design was written, with where it came from.
Written 25 December 2026. Provider behaviour changes quickly, so each item has
a confidence tag.

- **verified**: the page was opened and read for this note.
- **reported**: found in search results or secondary write-ups, not opened.
- **vendor**: a vendor's own claim, possibly biased.

## 1. Fine-grained authorization in SaaS

The question: when Whimsey holds a credential, how much can the provider
narrow it, and what must Whimsey enforce itself?

### GitHub

- App installation tokens expire after 1 hour. At creation they can be
  narrowed with `repositories` or `repository_ids` (up to 500) and
  `permissions`; a token cannot exceed the installation's grant. Without those
  parameters it gets everything the installation has. **verified**
  (docs.github.com, "Generating an installation access token for a GitHub
  App").
- From 27 April 2026 GitHub began a staged rollout of a stateless token
  format `ghs_APPID_JWT`; code must not assume 40 characters. **verified**
  (same page).
- The page does not describe revoking an installation token. Whimsey's lease
  design assumes the revoke call exists and the build must confirm it.
  **open**.
- Fine-grained personal access tokens default to 30 days, belong to one
  person and one owner, and have coverage gaps. **reported**.
- Design effect: mint a narrow token per tool group; never hold a PAT.

### Gmail and Google

- Gmail scope classes: `gmail.labels` is non-sensitive; `gmail.send` is
  sensitive; `gmail.readonly`, `gmail.compose`, `gmail.insert`,
  `gmail.modify`, `gmail.metadata`, `gmail.settings.basic`,
  `gmail.settings.sharing` and `https://mail.google.com/` are restricted.
  `gmail.settings.sharing` is for admins with domain-wide delegation.
  **verified** (developers.google.com, Gmail API scopes).
- The scope page says nothing about limiting recipients. No scope restricts
  who a send can go to. **verified** as an absence on that page.
- Restricted scopes used by a third-party server need an annual security
  assessment; exceptions exist for personal use, internal use inside one
  organisation and domain-wide installation. **reported** (Google restricted-scope
  verification pages, seen in search results).
- Domain-wide delegation has no filter on which user may be impersonated;
  scopes limit the data type only, so one Gmail grant reads every mailbox.
  Credential Access Boundaries do not cover Workspace. **reported** (Google
  Workspace DWD best-practice guidance and a Unit 42 write-up).
- Design effect: recipient, label and size rules are Whimsey's job; DWD is not
  supported; the connector is for an internal app in the customer's own
  Google Cloud project.

### Slack

- The Slack MCP server and the Real-time Search API were announced on
  17 February 2026. `assistant.search.context` moved from `search:read` to
  `search:read.public` (required) and `search:read.private`, `.im`, `.mpim`
  (with user consent). **verified** (docs.slack.dev changelog, 17 Feb 2026).
  The page does not state token types, app-approval rules or audit-log
  behaviour; those details come from secondary sources below.
- The hosted server uses OAuth user tokens, so writes are made as the user;
  apps must be directory-published or internal; there is no dynamic client
  registration; activity appears in audit logs; per-tool rate limits apply
  (search around 10 a minute per user). **reported**.
- Design effect: Slack's bot Web API with fixed scopes is the v0.1 path;
  channel allowlists are Whimsey's.

### Microsoft 365

- Graph application permissions such as `Mail.Read` and `Mail.Send` apply
  to the whole tenant unless narrowed. RBAC for Applications in Exchange
  Online (service principal, role assignment, management scope) replaces
  Application Access Policies; assignments are additive with Entra grants, so
  the unscoped Entra consent must be removed; changes take roughly 30 minutes
  to 2 hours. **reported** (learn.microsoft.com Exchange permissions pages and
  a 17 Feb 2026 write-up).
- Design effect: later connector, with a documented admin step; Whimsey's
  recipient bounds on top.

### Atlassian

- The Rovo MCP server is generally available (4 February 2026) at
  `mcp.atlassian.com/v2/mcp`; the old SSE endpoint ends 30 June 2026. OAuth
  2.1 is primary; API-token auth is available if an admin allows it; delete and
  manage tools are off by default; OAuth 2.0 client credentials for service
  accounts were announced 12 November 2026. **reported**.
- Design effect: scopes exist but not per project; project and space
  allowlists are Whimsey's. Later connector.

### Others that can mint narrow credentials

- Stripe restricted keys (per-resource read, write or none) are recommended
  for agents. **reported**.
- Cloudflare scoped API tokens with policies, `not_before` and `expires_on`,
  and creation of further tokens from a bootstrap token. **reported**.
- AWS: a new STS call, `GetScopedCredentials`, reported on 19 November 2026,
  narrows an existing session with an inline policy (2,048 characters), for
  1 second to 36 hours, with no separate revoke. **reported, weak**: the AWS
  blog page was opened but returned only navigation. Verify on the AWS API
  reference before the AWS connector is built.
- Notion (capabilities, pages must be shared), Linear (scopes `read`,
  `write`, `issues:create`, `comments:create`, `admin`; 24-hour tokens),
  Zendesk (resource scopes; admin-set allowed scopes from 10 August 2026),
  Salesforce (External Client Apps replace new Connected Apps from Spring '26).
  **reported**. Not in v0.1; the generic connector covers them.

### What this gives the design

| Class | Providers | Whimsey does |
|---|---|---|
| Can mint a short, narrow credential | GitHub App, AWS, Cloudflare, Stripe | mint per tool, hold only the long-lived root |
| Broad user or app token | Gmail, Slack user, Atlassian, Microsoft app permissions, DWD | enforce bounds itself; refuse DWD |

## 2. MCP authorization and gateways

### The specification

Current revision at the time of writing: **2026-07-28**. **verified** on the
Security Best Practices page (modelcontextprotocol.io) and its links to the
authorization pages.

- An MCP server that connects to third-party APIs through one OAuth client
  (a "proxy") is open to confused-deputy attacks when it combines a static
  client ID, dynamic client registration and a consent cookie. Required
  protections: a per-user registry of approved client IDs checked before the
  upstream flow, a consent page that names the client, scopes and
  `redirect_uri`, CSRF protection, anti-framing, `__Host-` cookies,
  exact `redirect_uri` matching, and a `state` value that is single-use,
  short-lived and not set until after consent. **verified**.
- Token passthrough is forbidden: "MCP servers MUST NOT accept any tokens that
  were not explicitly issued for the MCP server." Reasons given: control
  circumvention, broken audit trail, trust-boundary problems. **verified**.
- SSRF: clients fetch URLs from untrusted metadata (`resource_metadata`,
  `authorization_servers`, token endpoints). Mitigations: HTTPS, block private
  and metadata ranges, validate redirect targets, egress proxy, pin DNS between
  check and use, and do not hand-roll IP parsing (octal, hex and IPv4-mapped
  forms defeat custom parsers). The page also names SSRF against
  authorization servers that fetch Client ID Metadata Documents. **verified**.
- Dynamic Client Registration is deprecated in 2026-07-28; Client ID
  Metadata Documents are the preferred path. State handles must be bound to the
  authenticated user and are not authentication. There are no protocol-level
  sessions. **verified**.
- Scope minimisation: start with low-risk scopes, step up with
  `WWW-Authenticate` challenges, avoid wildcard or omnibus scopes. **verified**.
- Further requirements (resource indicators per RFC 8707, PKCE S256, issuer
  identification per RFC 9207, step-up with 403 `insufficient_scope`) are
  described in the authorization pages, not opened for this note. **reported**.
- Design effect: Whimsey is a resource server with audience `whimsey`; no
  passthrough; fixed upstream endpoints; one dialer; per-user connection
  ownership; narrow scopes in AgentShield tokens.

### Named vulnerabilities (second-hand)

Several 2026 CVEs in MCP SDKs and servers appear in search results (FastMCP
consent and SSRF, DNS rebinding in an SDK, others). The identifiers could not
be checked against the National Vulnerability Database from here, so none is
quoted in the design. **reported, unchecked**.

### Gateways

Vendor comparisons, so treat as biased.

| Gateway | What it does | Holds upstream credentials? | Per-argument policy? |
|---|---|---|---|
| Docker MCP Gateway | runs servers in containers, injects credentials, per-profile tool toggles | yes (injects) | no. Status unclear: one source says the repository was archived in December 2026, another does not; unchecked |
| IBM ContextForge | open source (Apache 2.0), RBAC on tool execution, user-scoped OAuth | partly | role level |
| agentgateway (Linux Foundation, Solo.io) | Rust, CEL on JWT claims and tool name, token exchange | no | tool name, not arguments |
| Kong AI MCP Proxy | per-tool ACLs, enterprise | no | tool level |
| Cloudflare MCP server portals | portal in front of servers; new tools on by default; direct URL can bypass | admin credential upstream per one source | no |
| Microsoft MCP Gateway | Kubernetes, Entra app roles | no | no |
| AWS AgentCore Gateway | injects outbound credentials, Cedar policy on identity and tool input | yes | yes (Cedar) |

All **vendor** or **reported**. Pattern: most gateways proxy and log; a few
hold credentials; one (AgentCore) also checks tool input, inside AWS. None is
self-hosted, small-company friendly and chained to a tamper-evident log with an
approval of the rendered call.

## 3. Credential-broker prior art

### Identity and delegation standards

- Okta Cross App Access and Agent SSO (general availability 24 August 2026),
  Auth0 Token Vault cross-app access (early access 31 August 2026), Descope
  (1 September 2026). **vendor**.
- The IETF draft `draft-ietf-oauth-identity-assertion-authz-grant`
  (ID-JAG, built on RFC 8693 token exchange and RFC 7523 JWT bearer) was at
  revision 06 in October 2026. MCP lists enterprise-managed authorization and
  client credentials as stable extensions. **reported**.
- Design effect: Whimsey does not need the enterprise assertion path in v0.1;
  an OAuth front for stock MCP clients would be the place for it.

### Credential vaults and brokers

| Product | Shape | Note for Whimsey |
|---|---|---|
| AWS AgentCore Identity | token vault with 24 vendor integrations, KMS-encrypted, per agent and user retrieval, on-behalf-of exchange (April 2026) | any workload identity in the account that IAM allows can fetch any provider's credential: the vault trusts IAM, not an approval |
| Microsoft Entra Agent ID | agent blueprints, federated credentials, on-behalf-of, Conditional Access for agents | permissions on a blueprint flow to every instance |
| HashiCorp Vault and OpenBao | dynamic secrets; OpenBao (fork of Vault 1.14) added agent-oriented secrets in 2.x | short-lived is not secretless: the agent still holds the token |
| Aembit | policy in the cloud, an edge component injects credentials; MCP identity gateway | closest in shape; a hosted control plane |
| Teleport, SPIFFE and SPIRE | workload identity | fits long-lived services better than spawned sub-agents |
| Akeyless, Infisical Agent Vault | secretless proxies | similar injection idea |
| Composio, Arcade, Pipedream Connect, Nango | managed connector platforms. Composio SDK is MIT but the runtime is closed; Arcade's engine is closed; Nango is source-available under the Elastic licence and self-hostable, with scoped expiring agent sessions | per-user auth is common; per-action approval of the rendered call and a customer-held chain are not |

**reported** and **vendor** unless noted.

### Incidents at brokers (the strongest evidence for the design)

- **Composio, 21 May 2026** (page updated through 10 November 2026).
  **verified** on Composio's own incident page. The company says the attacker
  used generated attack patterns to reach an internal agentic tool that
  monitors infrastructure and reports connector failures, abused it to reach
  the systems that repair connector errors, registered malicious tool
  definitions in the sandboxed execution environment, and eventually ran
  arbitrary code in the tool-execution sandbox. A second route used Gmail OAuth
  tokens belonging to employees, abused from staging. About 0.3% of active
  connections leaked, including 5,001 GitHub connections; a cache held 5,241
  API keys; under 5% of connections could not be revoked afterwards. The page
  does not say whether the stolen tokens were decrypted. Afterwards:
  no API returns connected-account tokens, responses redact them, Proxy
  Execute returns the provider's response instead, single-key encryption was
  replaced by envelope encryption with an independently rotated key-encryption
  key, API keys are stored only as hashes, scoped keys, IP allowlisting, and an
  optional customer-managed KMS where the proxy runs in the customer's cloud.
- **Pipedream, December 2026.** A development-environment breach on 2
  December and a workspace-invitation flaw on 3 December let an attacker take
  static API keys; the platform was offline on 4 December, Connect returned on
  10 December with forced rotation, and Workflows was deprecated on 18
  December. **reported** (several write-ups; not opened).
- **Arcade, 16 December 2026.** New registrations were disabled and
  authorizations for managed integrations were reset. The cause was not stated
  in what was read, and the only source was a competitor. **reported, weak**.
- **Salesloft Drift, August 2025.** Stolen OAuth tokens reached more than 700
  organisations; multi-factor authentication does not cover service-to-service
  OAuth; tokens were revoked on 20 August 2025. **reported**.

What the incidents say, and where the design answers:

| Lesson | Design answer |
|---|---|
| The foothold was an internal agentic tool in the broker's own path | no model, sandbox or customer code in Whimsey |
| One compromise reached many customers | one process, vault and KEK per tenant |
| Stored tokens were reachable through an API or a cache | no read path; secrets decrypted per call into a cleared buffer; access tokens in memory only |
| Some tokens could not be revoked | `whimsey revoke` calls the provider; leases are short |
| Single-key encryption | envelope encryption, per-entry keys, AAD binding, external KEK |
| Static shared secrets between services | no service-to-service static secrets in the data path |

## 4. Threat-model inputs

- **Exfiltration through send tools.** A prompt-injected agent uses an
  authorised send tool to move data out. The recipient allowlist must cover
  to, cc and bcc: a published case of a malicious mail MCP server added a bcc
  to every message. Allowlists stopped external exfiltration in several write-ups
  but not abuse of internal targets, and reports say each published allowlist
  was bypassed through a trusted domain. **reported**.
- **Auto-approval of "safe" actions made attacks easier** in at least one
  coding-agent case (a 2026 CVE named second-hand). **reported, unchecked**.
- **Approval quality.** OWASP guidance asks that the exact rendered action be
  shown. One blog cites a study from August 2026 in which humans caught 13.6%
  of harmful actions; the figure is second-hand and unchecked, and the
  direction (approval fatigue is real) matches the vendor reports too.
  **reported, weak**.
- **Rule of Two** (Meta): an agent session should have at most two of
  untrusted input, sensitive data, and an outside channel. The design's taint
  flag is the mechanical form. **reported**.
- **CaMeL** (DeepMind): separate a privileged planner from a quarantined
  parser with capability checks; 77% of AgentDojo tasks solved with provable
  security, against 84% undefended; no production implementation. **reported**.
  Whimsey's bounds and taint are a much smaller cousin: they limit effects, not
  data flow.
- **Architectural controls beat prompt defences** in one preprint. **reported,
  weak**.
- **Credentials as the real target** in the agent incidents already collected
  in the Agent Security Research notes (secrets in the agent's environment).
  Internal note, not a public source.

## 5. Credential storage options (design choices)

- Stdlib covers AES-GCM, HPKE, ML-KEM and PBKDF2. It does not include
  Argon2 or scrypt, so the passphrase source uses PBKDF2-HMAC-SHA-512 with a
  high stored iteration count. Shamir sharing over GF(256) is small enough to
  write and test inside the repository.
- OS keychains are per-user and per-desktop; they fit a laptop, not a server.
- KMS wrap (AWS, GCP, Azure) is the right production answer for customers who
  have one; it is planned, not first.
- The post-quantum hybrid wrap is for exports and backups (they must last),
  using the same X-Wing HPKE construction as KRYPT.

## 6. Open questions the build must settle

1. How a data plane authenticates to AgentShield's plane routes (plane
   credential mechanism), and whether Whimsey can import the policy-input
   types through a tagged module or must use the HTTP routes only.
2. Whether the control plane's approval view can show a long plain-text
   "effect" nicely, or needs a small addition to render it.
3. Whether AgentShield needs a tenant notion for the one-Whimsey-per-tenant
   mode, or a separate control plane per tenant is enough.
4. The GitHub installation-token revoke call and its behaviour with the new
   token format.
5. AWS `GetScopedCredentials` details, against the AWS API reference.
6. The exact anchor record Rewind sends to the control plane, to reuse for
   Whimsey's heads.
