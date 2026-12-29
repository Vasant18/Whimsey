# Policy flow with AgentShield

Whimsey has no policy engine. It verifies the token, builds one tree per call,
asks AgentShield, and enforces the answer. It can only make a decision stricter.

## Tokens

An AgentShield token is `v1.<claims>.<signature>`. The claims are base64url
JSON `{iss, sub, roles, scopes, aud, iat, exp, jti, kid, lk}`. The signature is
Ed25519 over `"veil agent token v1\0"` followed by the base64url claims text.
It lives at most 15 minutes, 5 by default.

The agent gets its token from AgentShield by signing a login request with its
own key, with `aud` containing Whimsey's plane name (default `whimsey`).
Whimsey takes it only as `Authorization: Bearer …`.

`internal/token` accepts a token when all of these hold:

- at most 4096 bytes, three parts, `v1`, strict base64url;
- claims decode with no unknown field and no trailing data;
- `kid` names a pinned issuer key whose signature checks;
- `iss` is AgentShield's, and `sub`, `jti` and `lk` are not empty;
- `exp > iat`, `exp - iat` at most 15 minutes;
- `now < exp`, and `iat` no more than 60 seconds ahead;
- `aud` contains this plane's name.

The signature is checked before a claim is read. A token is not single-use: an
agent sends the same one with each call until it expires, so a copied token
works as long as the original.

Issuer keys come from `GET /v1/agent/keys` and are used only if their SHA-256
fingerprint is pinned in `whimsey.toml`. A new key appears as a readiness
warning until the operator pins it. A retired key is used for 16 minutes more,
the life of the last token it can have signed, and a key that is no longer
served is not used.

The token is never stored, logged or sent anywhere except to AgentShield in the
`token` field of an authorize request.

## Permissions and scopes

A permission is `<connection>:<tool>`, for example `github:comment_issue`.
AgentShield intersects the token's scopes with the agent's current roles. For
listing tools Whimsey filters by the token's scopes only; the roles are applied
when the call is decided. A token with no scopes claim is not narrowed; one with
an empty list permits no tool.

A `user` connection also lists the agent names that may use it (`agents` in the
connection file). Whimsey refuses every other agent with `not_found`, before
asking AgentShield. A shared connection with an `agents` list is restricted the
same way. Only a missing key serves every agent: an empty list is refused when
the connection is loaded.

## The call tree

```json
{
  "ctx": {
    "connection": "gmail-support",
    "connection_version": "9c1f04d2a7b35e60",
    "floor": "ask",
    "tainted": true
  },
  "effect": {
    "external": true,
    "external_recipients": 1,
    "from": "support@acme.example",
    "to": ["pat@customer.example"],
    "cc": [],
    "bcc": [],
    "subject": "Your refund",
    "body": "Hello Pat,\n…",
    "risk": "write",
    "tool": "send_message",
    "tool_version": 1
  }
}
```

Sent as `POST /v1/plane/authorize`
`{"server": <connection>, "tool": <tool>, "args": <tree>, "token": <token>}`
with the plane token as bearer.

- Every `ctx` value and every effect field is produced by Whimsey.
- Keys are fixed, printable ASCII, and never match AgentShield's secret-name
  pattern (`secret`, `token`, `passw`, `credential`, `authorization`,
  `api key`, `private`, `cookie`, `session`). A matching key would make an
  approval impossible, so a registry test checks every tool.
- `ctx` holds nothing that changes with time, so the same call gives the same
  bytes and finds the same approval.

## The shipped policy

`policy/whimsey.toml` is a starting AgentShield policy. It is loaded with
`veilctl`, not by Whimsey.

```toml
anonymous = "deny"
approval_ttl = "10m"
approvers = 1

[[role]]
name  = "support-agent"
allow = ["gmail-support:search_messages", "gmail-support:get_message"]
ask   = ["gmail-support:create_draft"]

# The agent the operator runs `vault export` as. An export holds every secret:
# take these lines in only with approvers = 2 or more above, so that no one
# person, the agent's owner least of all, can give it out.
# [[role]]
# name = "operations"
# ask  = ["whimsey:vault_export"]

# Whimsey also sends require_approval for these calls; the rule keeps the
# floor visible in the policy and covers a control plane without the field.
[[rule]]
name   = "whimsey-floor"
when   = 'has(call.args.ctx) && call.args.ctx.floor == "ask"'
effect = "ask"

[[rule]]
name   = "tainted-writes-ask"
when   = 'has(call.args.ctx) && call.args.ctx.tainted && call.args.effect.risk != "read"'
effect = "ask"

[[rule]]
name   = "no-leases"
when   = 'call.tool.startsWith("lease")'
effect = "deny"
```

The `has` guards matter: a `deny` or `ask` rule that cannot be evaluated counts
as matched, so an unguarded rule would ask for calls of other data planes.

Allowing an internal send without a person looks like this:

```toml
ask = ["gmail-support:send_message"]   # in the role

[[rule]]
name   = "internal-mail-is-fine"
when   = 'call.server == "gmail-support" && call.tool == "send_message" && !call.args.effect.external && !call.args.ctx.tainted'
effect = "allow"
```

In AgentShield's order an `allow` rule can only skip the ask; it cannot override
a deny rule, a missing permission or a high risk score.

## Deciding and enforcing

AgentShield answers `decision`, `step`, `rule`, `reason`, `agent`, `approval`,
`expires_ms`.

| Answer | Whimsey does |
|---|---|
| `allow`, step `approved`, with an approval ID | execute |
| `allow`, any other step, `ctx.floor` is `none` | execute |
| `allow`, any other step, `ctx.floor` is `ask` | refuse, `floor_not_met` |
| `ask` with an approval ID | hold the call, answer `pending_approval` |
| `deny`, step `approval-unshowable` | refuse, `approval_unshowable` |
| `deny`, step `approval-denied` | refuse, `approval_denied` |
| `deny`, any other step | refuse, `denied`, with step and rule |
| `agent` is not the token's `sub`, except a `deny` that names none | refuse, `control_plane_refused` |
| anything else: 4xx, unreadable, unknown decision, `ask` without an ID | refuse, `control_plane_refused` |
| no connection, timeout, 5xx | refuse, `control_plane_unavailable` |

A `deny` made before AgentShield knows the agent (`bad-token`, `no-policy`)
names none. An answer is read only if it is one object with the fields above,
`permission` and `failed_rules`, and no others. The request is made once, over
HTTP/1.1, with no proxy and no redirect.

## Approvals bound to the exact effect

![A held call: asked, approved by a person, spent when resumed](../diagrams/whimsey-approval.png)

AgentShield binds an approval to the agent, the plane, the connection, the tool
and the SHA-256 of the canonical tree. The tree is the effect the person reads,
so any change to recipient, text, target or context is a different call and
needs a new approval. One approval runs one call, once.

1. The answer is `ask`. Whimsey seals the tree, the agent name and the approval
   ID into a held call that expires with the approval, records `call.held`, and
   returns the call ID.
2. An identical call from the same agent while one is held returns the same
   call ID. It is matched before authorize, so it asks nothing new and can never
   spend the approval: only resume does that.
3. A person reads it with `veilctl approvals` and answers. A tree of up to
   32 KiB is shown whole. A longer one (a long mail, a file) is shown in pages
   of 32 KiB (`veilctl approvals ID -page N`), and the person approves the
   SHA-256 of the whole text (`veilctl approve ID -sha256 HASH`), which
   AgentShield accepts only after every page was served to that person. A tree
   over AgentShield's text limit (1 MiB) is refused with `approval_unshowable`.
4. `GET /v1/calls/{id}?wait=` long-polls AgentShield's approval and only reports.
5. On resume Whimsey checks, in order: the caller is the same agent; the held
   call has not expired or run; the connection version is unchanged; `Check`
   still accepts the effect. Then it sends the stored tree to authorize with the
   current token. That decision spends the approval, and checks again the token,
   the agent, its roles, the policy and its risk.
6. The held call is marked `executing` and synced to disk before the provider
   request. A crash after that makes it `outcome_unknown`; it is never run
   again.

A held call keeps the `tainted` value from when its arguments arrived: later
reading cannot change text already frozen. The connection version and bounds are
checked against the present.

## Session taint

A tool declares whether its response is untrusted; the default is yes. Before
such a response leaves Whimsey, it writes `tainted_until = now + window` for the
agent name. While that is in the future, `ctx.tainted` is true.

- Taint follows the agent name, not the token, and survives restarts.
- The shipped policy asks a person for every write while tainted.
- `whimsey taint clear AGENT` removes it, over the admin socket, and is logged.
- If the taint file cannot be written, the response is not returned.

## Limits Whimsey adds

These are checked before AgentShield is asked and only ever refuse:

| Limit | Default |
|---|---|
| calls per agent and connection | 60 a minute |
| external writes per agent | 20 a day |
| held calls per agent | 20 |
| held calls in total | 200 |

Counts are taken when the intent is recorded, so a failed send still counts. The
daily count is kept across restarts.

## What AgentShield does not give

- No tenant field: one control plane per tenant.
- No sequence number or hash in the authorize answer: the logs are joined later
  by agent, token ID and effect hash.
- No way for a data plane to force an ask: see the floor above.
- Tokens are bearer tokens. A stolen one works until it expires or is revoked.
