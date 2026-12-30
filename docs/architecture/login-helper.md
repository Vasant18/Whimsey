# The login helper for MCP clients

Built in release 0.2 from this page. Where the built helper is more exact than
the text, the text says so. Which stock MCP clients work with it is
**unconfirmed**: it has been tested against its own stand-ins and a real
AgentShield control plane, not against a stock client.

An AgentShield token lives at most 15 minutes, and 5 by default. To get one an
agent signs a login with its own key. A stock MCP client can do neither: it
cannot sign a login, and it can set a header only once, in its configuration,
not afresh for each request. So Whimsey's `/mcp` serves it for the life of one
token and then answers `unauthenticated`. The helper closes the gap: it holds the
agent's key, logs in for the client, and puts the current token on each request.

It adds no way into Whimsey. Whimsey does not know a helper exists: it sees
a call with a token, as it sees every call, and decides on the token alone.

## What it is

A program of its own, `whimsey-login`, that runs on the host of the MCP client.
It is not a command of `whimsey`: the broker's binary gets no listener and no
agent key from it, and the helper gets no vault, no provider credential and no
broker code.

```
MCP client ──► whimsey-login ──► Whimsey /mcp
  no token      127.0.0.1:18109     bearer token, made fresh
                     │
                     └──────────► AgentShield POST /v1/agent/token
                                    a login signed with the agent's own key
```

| Surface | What there is |
|---|---|
| it listens | one loopback port, `127.0.0.1:18109` unless the file says another, in `serve` mode; nothing at all in `stdio` mode |
| it dials | two destinations, both named in its file: AgentShield (`/v1/agent/token` and `/v1/agent/keys`) and Whimsey (`/mcp`) |
| it holds | the agent's key, the pairing secret, and the current token in memory |
| it writes | a journal of what it did, and nothing else |

### Ports

The product's ports are in [testing.md](testing.md) and RUNNING.md. The helper
takes these, in the same ranges as the rest of the product:

| Where | Port | Used by |
|---|---|---|
| a real host | 18109 by default; any loopback port in the file | `whimsey-login serve` |
| `make demo` | 18109, on the loopback of the agent's container; not published | the helper in the demo |
| `make e2e`, `make attack` | 17952 | the helper under test |
| unit and integration tests | 0 | the helper in process |

18109 is the last port of the demo range, which nothing else uses. Check it is
free before the demo starts it. The helper never listens on another port than
the one in its file, and never on an address that is not `127.0.0.1`.

## Two ways to run

| Command | For | What the client does |
|---|---|---|
| `whimsey-login serve --config F` | a client that can connect to a URL and send one fixed header | connects to `http://127.0.0.1:18109/mcp` with `Authorization: Bearer <pairing secret>` in its configuration |
| `whimsey-login stdio --config F` | a client that starts a program and talks to it | starts the program; the helper reads one JSON-RPC message a line on standard input and writes one answer a line on standard output; no port is opened |

In `stdio` mode the helper makes the `Content-Type` and `Mcp-*` headers from the
message, since no HTTP headers come with a line; the request checks that need
HTTP do not apply, and the size, count and long-wait limits do.

`stdio` is the safer of the two and the one to prefer where the client allows
it: only the process that started the helper can talk to it. `serve` is for the
clients that cannot start a program. Which stock clients can do which is
**unconfirmed** here; the page names none. The two modes share all the code
below the transport.

## The path of one request

1. The client sends `POST /mcp` to the helper (or one line on standard input).
2. The helper checks the request, in this order, before it does anything else:
   the pairing secret, the `Origin` and `Host` headers, the method and path, the
   content type, the size of the body, and its own limit on requests at once.
   A request that fails any of these is refused, and **no login is made for it**.
3. It takes the token it holds, or logs in once for all callers that wait.
4. It sends the body, unchanged, to Whimsey's `/mcp`, with `Authorization:
   Bearer <token>` and the few headers listed below, and nothing else.
5. It returns Whimsey's status, body and the few headers listed below.

If Whimsey answers `401` and nothing else, the token was not accepted and no
call ran: the helper logs in again once and sends the request once more.
Nothing else is sent twice: a timeout or a dropped connection after the body
went out may be a call that ran, and the helper says so and does not resend. The
client sees the error and, for a held call, uses `whimsey.wait`.

## Tokens

Each login asks AgentShield for:

| Field | Value | Why |
|---|---|---|
| `agent` | `agent` of the file | one helper is one agent |
| `key_id` | of the key file | the key that signs |
| `time_ms` | the system clock | AgentShield refuses a login more than 60 seconds off its own clock; the helper says so and does not retry for a clock |
| `nonce` | 16 new random bytes in hex | one use per key |
| `scopes` | `scopes` of the file | what the token may do; see below |
| `aud` | `[plane]` | the token is good on Whimsey's plane only |
| `ttl_s` | `ttl_s`, 300 if not set, 60 to 900 | short, and never beyond AgentShield's 15 minutes |

The login is signed with the key over `"veil agent login v1\0"` and the
request bytes, as AgentShield defines it. The helper has no other kind of
signature to make.

**Scopes narrow a token, and a stock client cannot ask for narrower.** So the
file lists them, and the helper refuses to start with none unless it says
`all_scopes: true` outright. A helper for a client that only reads lists only
read tools:
`"scopes": ["github:get_issue", "github:list_issues"]`. AgentShield grants a
scope only if the agent's roles grant it, and applies roles as they are at
each call.

**The token is checked before it is used.** The helper reads the answer
strictly and accepts the token only if all of this holds:

- it is signed by an issuer key whose whole SHA-256 is in `issuer_keys`, taken
  from `GET /v1/agent/keys` as Whimsey does it;
- `sub` is the agent, `lk` is the key that signed the login, and `aud` is the
  plane and nothing else: the login asked for one plane, and a token that names
  another as well could be used there too;
- `exp - iat` is at most 15 minutes and `exp` is in the future;
- its scopes are exactly those asked for: a token that is not narrowed, or is
  broader than asked, is refused.

A token that fails is not used and is not kept. The login is not repeated until
the back-off below has passed.

**Renewal.** The helper renews at two thirds of the token's life, and does not
use a token that has less than 30 seconds left. The helper logs in when a
request needs a token, not on a timer, so an idle helper makes no login. One
login runs at a time: all requests that wait share it. A clock that AgentShield
refuses is waited out for 60 seconds. After a failed login the helper waits 1, 2, 4, 8,
16, 32 and then 60 seconds between tries, and answers requests meanwhile with
`control_plane_unavailable` and no wait. AgentShield allows a key 2,000 logins
in two minutes; this never gets near it.

The token is held in memory and goes nowhere but the `Authorization` header of
a request to the Whimsey of the file. It is not written to the journal, to the
state directory, to standard output or to an error.

## What it forwards, and what it will not

To Whimsey the helper sends `POST /mcp` with the body as received, and only
these headers: `Content-Type`, `Accept`, `MCP-Protocol-Version`, `Mcp-Method`,
`Mcp-Name` and its own `Authorization`. The client's `Authorization` (the
pairing secret), `Cookie`, `Origin`, `X-Forwarded-*`, `Mcp-Session-Id` and every
other header stop at the helper. The body is not read for meaning, not
rewritten and not filtered: what a call may do is for the token's scopes,
AgentShield and the bounds of the connection.

To the client it returns the status and body of Whimsey's answer, and only
`Content-Type`, `Cache-Control` and `Retry-After`. It follows no redirect, and a
redirect is an error. It reads at most 2 MiB of an answer and gives
`upstream_error` if there is more: Whimsey never makes one that large.

### What it refuses

Each is an error object as in [api.md](api.md), with no new code, and each is
counted in the journal.

| Refusal | HTTP | Code |
|---|---|---|
| no `Authorization`, more than one, or one that is not the pairing secret | 401 | `unauthenticated` |
| an `Origin` header, whatever its value | 403 | `denied` |
| a `Host` header that is not exactly the helper's own address, `127.0.0.1:` and the port (`localhost` is not) | 400 | `bad_request` |
| a path other than `/mcp` | 404 | `not_found` |
| a method other than `POST` | 405 | `bad_request` |
| a content type other than `application/json`, or a `Content-Encoding` | 400 | `bad_request` |
| a body over 256 KiB, or not arrived in 10 seconds | 413 | `too_large` |
| more than 8 requests at once (counted before the body is read), or 4 long ones | 503 | `busy` |
| a header sent twice that Whimsey requires once | 400 | `bad_request` |
| AgentShield cannot be reached or refuses the login | 503 or 502 | `control_plane_unavailable`, `control_plane_refused` |
| Whimsey cannot be reached, answers with more than 2 MiB or a status that is not served, or the connection ends after the request was sent | 502 | `upstream_error`, `outcome_unknown` |

The long ones are `whimsey.wait` with a time above 0; the helper reads this in
the body only to count them, and forwards the body as it came. A body it cannot
read counts as a long one. If Whimsey answers `401` the helper logs in again at
most once in 5 seconds, so a Whimsey that always says `401` cannot make it
log in without end. The helper holds at most 128 connections open at once, and
closes one that has sent no request line and headers in 5 seconds; further
connections wait in the system's queue. In `stdio` mode a line is not read until
an earlier one has been answered, once 16 are in flight. The limits are
below Whimsey's own, so a client of the helper meets the helper's `busy` before
Whimsey's.

## What is kept, and what a thief gets

| Holds | Where | Mode | A thief who copies it |
|---|---|---|---|
| the agent key | `key_file` | 0600, a regular file, no link; read once at start into locked memory; core dumps off | can log in as the agent, for any scope its roles grant, until the key is removed at AgentShield |
| the pairing secret | `client_secret_file`, and the client's configuration | 0600 | can use a running helper from this host, and nothing else |
| the token | memory only | | can call Whimsey as the agent with the token's scopes for what is left of 15 minutes at most |
| the file `whimsey-login.json` | anywhere | | learns names and addresses; no secret is in it |
| the journal | `state_dir` | 0600 in a 0700 directory | learns token IDs and times |

A key file that others can read, that is a link, that is not a file or that is
the wrong size is refused at start, and the refusal is written to the journal.
So is a start where the key cannot be kept in locked memory or core dumps cannot
be turned off (`memory`).

**Keep the key of a helper apart.** Make it its own agent at AgentShield, with
its own key (`veilctl agent keygen`, then `veilctl agent add`), and give that
agent only the roles the client needs. A key that is removed (`veilctl agent
key remove`) ends every token made with it at once: AgentShield checks the key
a token was made with on every call. A stolen key of an agent that has only
read roles can read; and anything it can write waits for a person.

### Who is defended against

| Attacker | Holds | Gets at most |
|---|---|---|
| another user on the host | can connect to the loopback port | nothing: no pairing secret, no token, no login |
| a web page in the user's browser | can ask the loopback port | nothing: any `Origin` is refused, a rebound `Host` is refused, and a page cannot send the secret |
| a process of the same user | can read the files the helper reads | all of the agent's rights through this helper, and the key itself; the user is trusted as far as the agent's own key file is |
| a hostile or impersonated AgentShield | can answer the login | a login that only the real AgentShield can use once; the helper takes no token that is not signed by a pinned key, for this agent and plane and the asked scopes |
| a hostile Whimsey address | can answer the forwarded call | the one token in the request, good for this plane only and for 15 minutes at most |
| a misled or hostile agent behind the client | can send any call | what its token's scopes, its roles, the bounds and the approvers allow; the helper changes none of that |

### What it does not protect against

- **The same user on the same host.** Whoever runs as the user can read the key
  file, the client's configuration with the pairing secret, and the helper's
  memory. The helper makes a stolen file less useful, not safe: keep the key
  separate, narrow, and removable.
- **Root on the host.**
- **A process that takes the port first.** It gets the pairing secret from the
  client, which is no use without the helper, and the helper does not start
  (exit 1). A process of the same user can also use up the 128 connections for a
  few seconds at a time.
- **A client that sends a call it should not**, within the token's scopes: the
  approvers and the bounds decide.
- **A long-lived token.** Whimsey does not make a token single-use, so a copied
  token works until it expires, 15 minutes at most; a shorter `ttl_s` shortens it.
- **A helper left running** after the client is gone: it serves anyone with the
  secret, and logs in again for the next request after a token runs out. Stop it
  with the client. In `stdio` mode it ends when standard input closes.
- **An approver who does not read**, and the rest of
  [security.md](security.md).

## Commands

`whimsey-login --version` prints name, version, commit and date, as the other
programs do. All output passes the one sanitiser. No command prints the key, the
token or an existing pairing secret.

| Command | Does | Fails with |
|---|---|---|
| `serve --config F` | listens on `listen`, serves `/mcp` until a signal | 2 on a file that is refused, 1 if the port is taken |
| `stdio --config F` | serves standard input and output until standard input closes | 2 |
| `pair --config F` | writes a new pairing secret to `client_secret_file`, mode 0600, never over a file that exists, and prints it once for the client's configuration | 2 |
| `check --config F` | reads every file, logs in once, checks the token as above, sends `tools/list` to Whimsey and prints how many tools came back and the token's ID, scopes and end time; keeps nothing | 3 a login or token that is refused, 4 a destination not reachable |

Exit codes are those of [cli.md](cli.md): 0 done, 1 failed, 2 wrong use or a file
that is refused, 3 a check that does not hold, 4 not reachable. A key is made
with `veilctl agent keygen`; the helper reads the file it writes and makes no
key of its own.

## The file

`whimsey-login.json`, schema [formats/login.schema.json](formats/login.schema.json),
strict JSON like every other file here. It is JSON, not TOML: the helper is built
without the TOML reader that only `internal/config` of the broker uses.

```json
{
  "schema": "whimsey.login/1",
  "agent": "desktop-client",
  "key_file": "/home/user/.config/whimsey-login/agent.key",
  "state_dir": "/home/user/.local/state/whimsey-login",
  "agentshield": {
    "url": "https://shield.acme.example:8790",
    "issuer_keys": ["sha256:0000000000000000000000000000000000000000000000000000000000000000"]
  },
  "whimsey": { "url": "https://whimsey.acme.example:8443", "plane": "whimsey" },
  "scopes": ["github:get_issue", "github:list_issues"],
  "ttl_s": 300,
  "listen": "127.0.0.1:18109",
  "client_secret_file": "/home/user/.config/whimsey-login/pairing"
}
```

The example key is obviously not one. `scopes` is needed unless `all_scopes` is
`true`, and the two together are refused. `url` is `https`, or `http` to a
loopback address only. `ca_file` adds a CA for the destination; with none the
system's roots are used. Neither destination can be changed by a request, a
redirect or an answer.

## The journal

`state_dir/journal.jsonl`, one line per record, schema
[formats/login-journal.schema.json](formats/login-journal.schema.json). It says
what the helper did. It is not chained or signed, and the user who runs the
helper can change it, so it is an account and not evidence. Requests are not one
line each: they are summarised once a minute, like `refused.summary` in the
chain, so that a caller that floods the port cannot fill the disk.
`seq` counts from 1 at each start, `since_ms` is the Unix time in milliseconds
of the first request of a summary, and `listen` is the address the helper
really listens on. The file has no size limit of its own; at its worst it grows
by about 13 lines a minute.

| Kind | Body |
|---|---|
| `helper.start` | mode, agent, key_id, scopes, all_scopes, ttl_s, plane, listen |
| `helper.stop` | reason |
| `login.ok` | jti, iat, exp, key_id |
| `login.failed` | reason, consecutive |
| `token.refused` | reason |
| `request.refused.summary` | reason, count, since_ms |
| `request.forwarded.summary` | count, since_ms, bytes_in, bytes_out, retried_after_401 |
| `key.refused` | reason |

The reasons are fixed words. No record holds text from a request, an answer or
AgentShield's error. A call that Whimsey could not answer, or answered wrongly, is
counted as `upstream_error`.

## Packages and layers

| Package | Layer | Does | May import |
|---|---|---|---|
| `cmd/whimsey-login` | command | flags, wiring | `login`, `agentkey`, `agentlogin`, `safeout`, `clock` |
| `internal/login` | edge | the listener, the standard-input mode, the checks, the journal | `agentlogin`, `agentkey`, `statefs`, `model`, `strictjson`, `safeout`, `clock` |
| `internal/agentlogin` | net | signs and sends the login; reads the token; forwards one request to Whimsey | `agentkey`, `token`, `model`, `strictjson`, `clock` |
| `internal/agentkey` | state | reads the key file, signs, never shows the key | `statefs` |

Changes to the rules of [overview.md](overview.md) that this needs:

- `internal/login` is added to the packages that may listen and
  `internal/agentlogin` to the packages that may dial. Nothing else changes in
  rule 4: `egress` stays the only dialer to providers, and the helper dials no
  provider.
- `login`, `agentlogin` and `agentkey` may not import `vault`, `mint`, `egress`,
  `broker`, `chain`, `held`, `config`, `admin`, `server` or any connector. The
  helper holds no provider credential and cannot be made to.
- Only `agentkey` and `agentlogin` may name the key type. It has no `String`,
  `MarshalJSON` or `Format` output, as `vault.Secret` has none.
- `cmd/whimsey-login` does not import `cmd/whimsey`, and no package of the
  `whimsey` binary imports a helper package.
- Rule 5 holds for the helper too: no process is started, directly or through
  a dependency.
- The new packages are added to the layer table of `internal/archtest`, with the
  fake providers of 0.2, and `internal/archtest` fails if one is missing.

No dependency is added.

## Tests

The helper is tested against a stub AgentShield, a fake Whimsey that keeps a
ledger of what it received, and, where the row says `contracttest`, a real
control plane. The key and the pairing secret of every test are made at run time.

| Invariant | Test | Where |
|---|---|---|
| The key cannot be printed, formatted or serialised, and no error holds it | `TestTheAgentKeyNeverPrints` | `agentkey` |
| A key file that others can read, a link, a non-file or a wrong size is refused | `TestAKeyFileOthersCanReadIsRefused` | `agentkey` |
| A login asks for exactly what the file says, signed under the login domain only, with a new nonce and the current time each time | `TestALoginAsksForExactlyWhatWasConfigured` | `agentlogin` |
| A token is used only if a pinned issuer signed it, it is for this agent, key and this plane alone, it is short enough and it holds exactly the scopes asked | `TestATokenIsUsedOnlyIfItIsWhatWasAsked` | `agentlogin` |
| The token is sent to the one Whimsey of the file, to `/mcp` only, and no redirect carries it elsewhere | `TestTheTokenGoesOnlyToTheNamedWhimsey` | `agentlogin` |
| A helper with no scopes and no `all_scopes`, or with both, does not start | `TestAHelperStartsOnlyWithNarrowedScopes` | `login` |
| The helper listens on `127.0.0.1` only, and a file that names any other address is refused | `TestTheHelperListensOnLoopbackOnly` | `login` |
| A request without the pairing secret reaches nothing, and makes no login | `TestNoSecretNoLoginNoCall` | `login` |
| A request from a browser, or with a rebound `Host`, reaches nothing | `TestTheHelperRefusesBrowsers` | `login` |
| Only `POST /mcp` is served | `TestOnlyOneEndpointIsServed` | `login` |
| The client's `Authorization` and every header not listed stop at the helper, and the body is forwarded as it came | `TestOnlyListedHeadersAndTheBodyAsReceived` | `login` |
| An answer is bounded, with listed headers only, and a redirect is an error | `TestAnAnswerIsBoundedAndPlain` | `login` |
| A token is renewed at two thirds of its life, and one with under 30 seconds left is not used | `TestRenewalComesBeforeExpiry` | `login` |
| Requests that wait for a login share one login, and a failed login backs off | `TestOneLoginAtATimeAndBackOff` | `login` |
| Only an answer of `401` is retried, once | `TestOnlyANoTokenAnswerIsRetried` | `login` |
| No token, key or pairing secret is in the journal, the state directory, an error or any output | `TestNoTokenKeyOrSecretIsWrittenDown` | `login` |
| In `stdio` mode no listener is made, and one line is one request | `TestStdioOpensNoPortAndTakesOneLineAtATime` | `login` |
| A helper's tokens end at once when its key is removed, and a token is held to its scopes | `TestRemovingTheKeyEndsTheTokens` | `contracttest` |
| The helper holds no provider credential: it imports none of the packages that do | `TestTheHelperHoldsNoProviderCredential` | `archtest` |

These rows enter the tables of [security.md](security.md) with the part that
builds the helper, together with the entries `login`, `agentkey` and
`agentlogin` in the owners of `internal/archtest`; the promise check reads that
file and names its owners, so a row added before the packages exist would fail
it.

### Attack scenarios

These join the table of [testing.md](testing.md), and the scenario list of
`whimsey-attack`, with the attack-suite part of 0.2. A scenario passes when the
attempt is refused **and** the ledger of the fake Whimsey, the stub AgentShield
and the sink show that nothing happened.

| Scenario | The attempt | Must see |
|---|---|---|
| helper other caller | no secret, a wrong one, a prefix of the right one, an `Origin`, a rebound `Host`, another path and method | refused; the fake Whimsey ledger is empty and AgentShield saw no login |
| helper lying control plane | a token for another agent, key or plane, or for this plane and another; one that lives an hour; one that is not narrowed; one signed by an unpinned key | no request reaches Whimsey with it |
| helper key removed | `veilctl agent key remove` while the helper runs | the next call is `denied`, and the next login is refused |
| helper slow and large | a slow body, one over 256 KiB, an endless answer, a flood on the port | refused within the limits; another caller is served |
| helper stolen token | a token taken from the helper after it expires, and one with another plane | `unauthenticated` |

## Not done in 0.2

- **A key in the system keystore** (macOS Keychain, Secret Service). It needs a
  dependency or a process; the key file with a narrow agent is the limit for now.
- **Several agents in one helper.** One helper is one agent.
- **A web page for pairing** and any OAuth flow of the MCP specification. The
  helper does not act as an OAuth server: the client is given a fixed bearer
  secret, and Whimsey stays the resource server with AgentShield as issuer.
- **Anything beyond `/mcp`.** A client of the plain HTTP API holds its own key.

## Unconfirmed

- Which stock clients can send a fixed header to a URL, which can start a
  program, and how each is configured. The page names no client.
- Whether a client that is refused with `401` by the helper starts an OAuth
  discovery of its own; the helper serves no discovery document, so such a client
  would fail, which is the safe direction.
