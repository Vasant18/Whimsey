# API

Three surfaces: the agent HTTP API and MCP on the listen address, and the admin
API on a unix socket. Bodies are in
[formats/api.schema.json](formats/api.schema.json).

## Common rules

- TLS 1.2 or newer. Plain HTTP is served only on a loopback address.
- `Authorization: Bearer <AgentShield token>` on every agent request except
  health and metadata. Nothing is read from the query string or cookies.
- Requests are `application/json`, at most 256 KiB, strictly decoded.
- A request with an `Origin` header is refused, on `/mcp` with 403: no browser is
  a client.
- Responses carry `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`.
- Read and write timeouts, a header limit, and a cap on concurrent requests: 64
  at once and 32 long polls, of which one agent has at most 8 and 4. Over either
  is `busy`.
- A connection has at most 8 calls under way at its provider, and one agent at
  most 4 of them. A fifth is `busy` before anything is asked or spent on it.
- A body arrives within 10 seconds. It is read before the request takes one of
  the shared places, so a slow sender holds only its own share.

## Agent HTTP API

| Method and path | Does | Success |
|---|---|---|
| `GET /v1/tools` | tools this token's scopes allow | 200 tool list |
| `POST /v1/call` | one call | 200 done, or 202 pending |
| `GET /v1/calls/{id}?wait=N` | state of a held call; `N` 0 to 60 seconds; runs nothing | 200 status |
| `POST /v1/calls/{id}/resume` | run an approved held call, once | 200 done, or 202 pending |
| `POST /v1/connections/{connection}/lease` | ask for a [lease](leases.md): `{"grant", "minutes", "reason"}` | 202 pending, then 200 done on resume |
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

## Leases

```
POST /v1/connections/github/lease
{"grant":"push-fix","minutes":20,"reason":"push the fix for the login page"}

202
{"status":"pending_approval","call_id":"call_4be1…","approval":"apr_9f2c…",
 "expires_ms":1798383600000}

POST /v1/calls/call_4be1…/resume

200
{"status":"done","call_id":"call_4be1…","untrusted":false,"truncated":false,
 "result":{"lease_id":"call_4be1…","provider":"github","grant":"push-fix",
           "token":"…","repositories":["acme/support"],
           "permissions":{"contents":"write"},"ends_ms":1798384800000}}
```

An AWS grant is asked for the same way, for 15 minutes at least (`bad_request`
below that). Its result holds a session in place of a token:

```json
{"lease_id":"call_8ac2…","provider":"aws","grant":"read-reports",
 "access_key_id":"…","secret_access_key":"…","session_token":"…",
 "region":"eu-west-1","actions":["s3:ListBucket","s3:GetObject"],
 "s3_read":["acme-reports/daily/"],"ends_ms":1798384800000}
```

Whimsey cannot revoke it: see [leases](leases.md#revoking-an-aws-lease).

This answer is the only place the lent value appears. A second resume is
`already_run`, and the status of the call holds `lease_id` and `lease_ends_ms`.
A lease is refused without asking with `denied` for a tainted session, and with
`rate_limited` when the agent already holds one on the connection, ten are live,
or the day's external writes are used up. A grant that does not list the agent
is `not_found`. It is `call_stale` after a revocation, and while an approval is
open for a request that was ended; see [leases](leases.md#a-lease-is-lent-to-the-request-that-waited-for-it).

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
response per request, no server-sent stream, no session. The conformance test
holds every kind of answer to the published schema.

| Method | Answer |
|---|---|
| `server/discover` | `supportedVersions`, the `tools` capability, instructions; server name and version in `_meta` |
| `tools/list` | tools the token's scopes allow, named `<connection>.<tool>` and sorted, then `whimsey.lease` if a grant lists the agent, then the two built in; one page, `ttlMs` 0, `cacheScope` private |
| `tools/call` | the result, the pending notice, or an error result |

The two built-in tools act only on the caller's own held calls:

| Tool | Does |
|---|---|
| `whimsey.wait {call_id, seconds?}` | reports, as `GET /v1/calls/{id}?wait=seconds`; `seconds` 0 to 60, 0 if not given |
| `whimsey.resume {call_id}` | runs an approved call, as `POST /v1/calls/{id}/resume` |

A third tool, `whimsey.lease {connection, grant, minutes, reason}`, asks for a
[lease](leases.md) as `POST /v1/connections/{connection}/lease` does. A lease
call is held like any other; `whimsey.resume` answers once with the credential.

### What a request must hold

- One JSON-RPC 2.0 request in the body, decoded as strictly as every other body:
  no repeated or case-variant key, no fraction, nothing after the value. A batch
  is refused. A message with no ID runs nothing; only `notifications/initialized`
  and `notifications/cancelled` are taken, with 202.
- `_meta` names the protocol version and the client's capabilities.
  `MCP-Protocol-Version`, `Mcp-Method` and, for `tools/call`, `Mcp-Name` are
  each sent once and agree with the body.
- `params` holds no member the method does not take.
- The token, the limits, the body limit and the content type are those of the
  HTTP API. A `whimsey.wait` with `seconds` above 0 is a long poll; everything
  else is a request. The shares are the same ones, not others beside them.

### Errors

| Refusal | HTTP | JSON-RPC error |
|---|---|---|
| not strict JSON | 400 | -32700 |
| not one request with an ID | 400 | -32600 |
| `_meta` or `params` wrong | 400 | -32602 |
| a header missing or not as the body says | 400 | -32020 |
| a protocol version that is not served | 400 | -32022, with `supported` and `requested` |
| a method that is not served | 404 | -32601 |
| a method other than POST | 405 | -32600 |
| no such tool for this agent | 200 | -32602, with the error object |
| no token, too many at once, body too large or wrong type, sealed for `tools/list` | as the HTTP API | 1000, with the error object |
| an `Origin` header | 403 | 1000, with the error object |

The error object is the one of the HTTP API, under `data.error`. Every other
refusal of a `tools/call` is a result with `isError: true` and
`{"error": …}` as structured content and as text. A pending approval is not an
error.

### Results

- A result with `untrusted: false` is the `done` body of the HTTP API, as
  structured content and as text.
- A result with provider text has two text blocks: the `done` body without
  `result`, then the data between the untrusted markers. It has **no structured
  content**, and `_meta` has `io.github.vasant18.whimsey/untrusted: true`.
- A tool description is shown as one visible line, at most 1,024 bytes.

### Older clients

`initialize` is answered with protocol version 2025-11-25 and no session, and
`notifications/initialized` with 202. Requests that then carry
`MCP-Protocol-Version: 2025-11-25` are served: `ping`, `tools/list` and
`tools/call`, without `Mcp-Method` or `Mcp-Name`, which must agree with the body
if sent. An `Mcp-Session-Id` header is ignored.

### Authorization

The same bearer token. Whimsey is the resource server, AgentShield the issuer;
no token is passed on to a provider. A client that cannot renew a short-lived
token cannot use this endpoint for long. Release 0.2 adds a helper that logs in
for such a client and sends each request with a fresh token; Whimsey does not
know it is there. It is written in [login-helper.md](login-helper.md) and is not
built yet.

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
| `POST /admin/oauth/exchange` | the end of a sign-in, for `cred add` and `cred rotate`: the code, not a token |
| `POST /admin/revoke` | `revoke` |
| `POST /admin/reload` | `reload`, `connector enable`, `connector disable` |
| `GET /admin/calls`, `POST /admin/calls/{id}/resolve` | `calls` |
| `GET /admin/taint`, `DELETE /admin/taint/{agent}` | `taint` |
| `GET /admin/leases`, `POST /admin/leases/revoke?id=…` or `?all=true` | `lease list`, `lease revoke` |
| `POST /admin/vault/rekey` | `vault rekey` |
| `POST /admin/vault/export` | `vault export`: a body of `{"token": …, "resume": …}`; answers that the export is held, or gives the sealed file in base64 |
| `POST /admin/log/rotate-key` | `log rotate-key` |
| `POST /admin/selftest` | `selftest --live`: a body of `{"token": …, "connection": …}`; runs the read tools as that agent and answers with shapes, no content |

No admin endpoint returns a stored secret in a readable form, and none approves
a call. An export is the stored secrets sealed to the configured recipient, and
needs both the socket and the token of an agent whose export a person approves. A
rekey to Shamir shares also answers with key material: the new shares are sent
once, before the rekey takes effect.
