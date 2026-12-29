# API

Three surfaces: the agent HTTP API and MCP on the listen address, and the admin
API on a unix socket. Bodies are in
[formats/api.schema.json](formats/api.schema.json).

## Common rules

- TLS 1.2 or newer. Plain HTTP is served only on a loopback address.
- `Authorization: Bearer <AgentShield token>` on every agent request except
  health and metadata. Nothing is read from the query string or cookies.
- Requests are `application/json`, at most 256 KiB, strictly decoded.
- A request with an `Origin` header is refused: no browser is a client.
- Responses carry `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`.
- Read and write timeouts, a header limit, and a cap on concurrent requests: 64
  at once and 32 long polls, of which one agent has at most 8 and 4. Over either
  is `busy`.
- A body arrives within 10 seconds. It is read before the request takes one of
  the shared places, so a slow sender holds only its own share.

## Agent HTTP API

| Method and path | Does | Success |
|---|---|---|
| `GET /v1/tools` | tools this token's scopes allow | 200 tool list |
| `POST /v1/call` | one call | 200 done, or 202 pending |
| `GET /v1/calls/{id}?wait=N` | state of a held call; `N` 0 to 60 seconds; runs nothing | 200 status |
| `POST /v1/calls/{id}/resume` | run an approved held call, once | 200 done, or 202 pending |
| `GET /healthz` | the process is up | 200 |
| `GET /readyz` | unsealed, chain writable, AgentShield reachable | 200, or 503 with one reason code |
| `GET /.well-known/oauth-protected-resource` | RFC 9728 metadata naming AgentShield as issuer | 200 |

Only the agent that made a held call can see or resume it; others get
`not_found`.

### Example

```
POST /v1/call
{"connection":"github","tool":"comment_issue",
 "args":{"repo":"acme/support","number":12,"body":"Fixed in the next release."}}

202
{"status":"pending_approval","call_id":"call_4be1…","approval":"apr_9f2c…",
 "expires_ms":1798383600000}
```

## Errors

```json
{"error":{"code":"bound_violation","message":"the repository is not allowed for this connection",
          "id":"err_1c07…","field":"repo"}}
```

`message` is written by Whimsey. Provider text never appears in it.

| Code | HTTP | Meaning | Retry |
|---|---|---|---|
| `bad_request` | 400 | arguments or body refused | fix the request |
| `unauthenticated` | 401 | no token, or it failed verification | get a new token |
| `denied` | 403 | AgentShield denied; `step` and `rule` say why | no |
| `approval_denied` | 403 | a person said no | no |
| `approval_unshowable` | 403 | over AgentShield's approval text limit (1 MiB) or unfit to show an approver | make it smaller |
| `floor_not_met` | 403 | a person must decide and AgentShield's answer was not a spent approval | operator checks the control plane version and the policy |
| `not_found` | 404 | no such connection, tool or call for this agent | no |
| `call_stale` | 409 | the connection changed since the call was held | call again |
| `already_run` | 409 | the held call was already resumed | no |
| `needs_reconnect` | 409 | the provider refresh token was lost or revoked | operator reconnects |
| `call_expired` | 410 | the approval ran out | call again |
| `too_large` | 413 | body over the limit | make it smaller |
| `bound_violation` | 422 | outside the connection's bounds; `field` says where | no |
| `secret_in_request` | 422 | the outbound content holds a stored secret | no |
| `rate_limited` | 429 | a Whimsey limit; `retry_after_s` | later |
| `control_plane_refused` | 502 | AgentShield answered and it cannot be used | operator |
| `upstream_error` | 502 | the provider failed | reads only |
| `upstream_forbidden` | 502 | the provider refused the right | operator |
| `upstream_not_found` | 502 | the provider has no such thing | no |
| `upstream_rate_limited` | 502 | the provider's limit; `retry_after_s` | later |
| `outcome_unknown` | 502 | a write was sent and no answer came | **do not repeat**; check at the provider |
| `sealed` | 503 | the vault is sealed | after unseal |
| `control_plane_unavailable` | 503 | AgentShield cannot be reached | later |
| `chain_unavailable` | 503 | the record cannot be written | operator |
| `busy` | 503 | too many requests at once | later |
| `internal` | 500 | a fault in Whimsey; details only in the log under `id` | no |

A write that the provider accepted is reported as `done` even if its response
could not be read, with a note.

## MCP

`POST /mcp`, Streamable HTTP, protocol revision 2026-07-28: stateless, one JSON
response per request, no server-sent stream. The builder checks names against
the published revision and keeps a conformance test.

| Method | Answer |
|---|---|
| `server/discover` | versions, the `tools` capability, server name and version |
| `tools/list` | tools the token's scopes allow, named `<connection>.<tool>`, in a fixed order, `cacheScope` private |
| `tools/call` | the result, the pending notice, or an error result |

- The protocol version is read from `_meta`; an unsupported one is error
  `-32022`. `Mcp-Method` and `Mcp-Name` must agree with the body, else `-32020`.
- `initialize` and `notifications/initialized` are answered, with no session,
  for clients on 2025-11-25.
- Two built-in tools: `whimsey.wait {call_id, seconds}` reports;
  `whimsey.resume {call_id}` runs an approved call.
- A refusal is a tool result with `isError: true` and the error object as
  structured content. A pending approval is not an error. Unreadable JSON-RPC is
  a protocol error.
- Text from a provider is wrapped in the untrusted markers and the result says
  `untrusted: true`.
- Authorization: the same bearer token. Whimsey is the resource server,
  AgentShield the issuer; no token is passed on to a provider.

A client that cannot renew a short-lived token cannot use this endpoint for
long. See the open questions in [build-plan.md](build-plan.md).

## Admin API

HTTP over `<data_dir>/admin.sock`, mode 0600 in a 0700 directory, also checking
the peer's user ID. Never served on the listen address; there is no remote
admin in v0.1.

| Method and path | Used by |
|---|---|
| `GET /admin/status` | `status` |
| `POST /admin/unseal`, `POST /admin/seal` | `unseal`, `seal` |
| `GET /admin/credentials`, `POST /admin/credentials` | `cred list`, `cred add` |
| `POST /admin/credentials/{name}/rotate`, `…/confirm` | `cred rotate` |
| `DELETE /admin/credentials/{name}` | `cred remove` |
| `POST /admin/oauth/exchange` | `cred add --kind oauth-refresh`; not built yet |
| `POST /admin/revoke` | `revoke` |
| `POST /admin/reload` | `reload`, `connector enable`, `connector disable` |
| `GET /admin/calls`, `POST /admin/calls/{id}/resolve` | `calls` |
| `GET /admin/taint`, `DELETE /admin/taint/{agent}` | `taint` |
| `POST /admin/vault/rekey` | `vault rekey` |
| `POST /admin/vault/export` | `vault export`; not built yet |
| `POST /admin/log/rotate-key` | `log rotate-key` |

No admin endpoint returns a stored secret, and none approves a call. The one
answer that holds key material is a rekey to Shamir shares: the new shares are
sent once, before the rekey takes effect.

`/mcp` is not built yet.
