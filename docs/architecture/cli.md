# CLI

One binary. `--config FILE` (or `WHIMSEY_CONFIG`) names `whimsey.toml`;
the default is `/etc/whimsey/whimsey.toml`. Commands that list take `--json`.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | done |
| 1 | the operation failed |
| 2 | wrong use, or a configuration or file that is refused |
| 3 | verification failed: the chain, a checkpoint, a self-test |
| 4 | the server is not reachable, or the vault is sealed |
| 5 | refused by policy, a bound or a limit |
| 6 | held for approval; the call ID is printed |

## Errors

One line on stderr: `whimsey: <what failed>: <why> (<code>)`, using the codes in
[api.md](api.md). All output passes one sanitiser that escapes control and
bidirectional characters. No command prints a secret.

## Commands

"Server" means the command talks to the running server over the admin socket;
the others work on files.

| Command | Needs | Does | Fails with |
|---|---|---|---|
| `init --key passphrase\|shamir\|keyfile [--shares N --threshold K] [--key-file F]` | | makes the data directory, the KEK and the checkpoint key; prints the public checkpoint key and, for shamir, the shares once | 2 if the directory is not empty |
| `serve` | | runs the broker | 2 on bad configuration or a connection that does not load |
| `status [--json]` | server | sealed or not, connections, AgentShield, held and unresolved calls | 4 |
| `unseal [--share]` | server | reads the passphrase or one share from the terminal or stdin | 1 wrong key, 4 |
| `seal` | server | drops the keys | 4 |
| `cred add NAME --kind K --origin URL… [--allow-private CIDR] [--file F]` | server | reads the secret from stdin or a file, never from an argument; for `oauth-refresh` runs the [sign-in](#sign-in) | 2 name taken, 4 |
| `cred list` | | names, kinds, versions, origins, dates, fingerprints | 2 |
| `cred rotate NAME [--file F]` / `--confirm` | server | adds a version, by a new sign-in for `oauth-refresh`; confirm erases the old one | 1, 4 |
| `cred remove NAME` | server | erases an entry no connection uses | 1 in use |
| `revoke --connection NAME` / `--all` | server | revokes at the provider, then erases | 1 provider not reached (entry still erased) |
| `connector enable CONNECTOR --connection NAME --file F` | server | checks the file and installs it | 2 refused |
| `connector disable NAME` | server | removes it | 1 |
| `connector tools NAME` | | tools, risk, permissions, arguments | 2 |
| `reload` | server | reads connection files again; all or none | 2 |
| `policy print` | | the shipped AgentShield policy | |
| `policy check FILE` | | the floor rule is there, anonymous is deny, no permission names an unknown tool, no irreversible tool is allowed outright, and no role may ask for `whimsey:vault_export` with `approvers` under 2 | 3 findings |
| `calls [--pending\|--unresolved]` | server | held calls, never their content | 4 |
| `calls resolve ID --sent\|--not-sent` | server | closes an unknown outcome after checking at the provider | 1 |
| `taint list`, `taint clear AGENT` | server | session taint | 4 |
| `lease list [--json]` | server | live [leases](leases.md): ID, agent, connection and grant, state (`live`, `ending`, `revoke_failed`, `not_revocable`), end; never what was lent | 4 |
| `lease revoke ID` / `--all` | server | revokes at the provider and says `revoked` or `failed` for each; a failed one is tried again; an AWS lease is `not_possible`, with the policy that [denies its session](leases.md#revoking-an-aws-lease); `--all` also ends the lease requests that wait | 1 a lease was not revoked, or there is no such lease, 4 |
| `log verify [--key FILE] [--checkpoint FILE] [--decisions FILE] [--accept-unproven FROM-TO:HASH]` | | hashes, links, checkpoint signatures; matches calls to AgentShield decisions | 3 broken, unmatched or unproven |
| `log show [--since T] [--call ID]`, `log export` | | records; unproven ones are marked and warned about | 2, 3 |
| `log rotate-key` | server | new checkpoint key | 4 |
| `vault export --agent-token-file F -out FILE [--resume ID]` | server | sealed export after approval | 1 cancelled or already given, 2 the file exists, 5 denied, 6 held |
| `vault import FILE -key KEYFILE --from CHECKPOINTKEY` | | into a new, empty, initialised vault | 1 wrong key, another vault's file or a vault that is not empty |
| `backup --out FILE` | | writes the sealed vault, the chain, the state files and the connection files to one file, with no server running; see [backup.md](backup.md) | 1 a server holds the directory, 2 the file exists or the configuration is refused, 3 the chain does not verify |
| `restore FILE --home DIR [--key FILE] [--checkpoint FILE] [--sha256 HEX]` | | into a home that does not exist or is empty; needs no configuration | 2 the archive or the home is refused, 3 the chain does not verify |
| `vault rekey --key passphrase\|shamir\|keyfile` | server | new KEK | 1, 4 |
| `selftest` | | runs against built-in fakes, no account needed | 3 |
| `selftest --live --connection NAME --agent-token-file F` | server | the read tools of one connection; no write | 3, 6 |
| `--version` | | `whimsey v0.1.0 (commit, date)` | |

There is no `approve` command: use `veilctl approve`. There is no command that
reads a secret back.

`log verify` without `--key` checks signatures against the keys in the data
directory and says that this proves nothing against someone who can write there.
`--checkpoint` is a file with a checkpoint line that an earlier run printed: the
chain must still hold it, so records cut or a directory put back show. A flag
that is given an empty name is wrong use, not a check left out.

Records that were written while the vault was sealed and never signed by the
same server are unproven: someone else may have written them. `log verify`
exits 3 while there are any. A range that is understood, such as one a crash
left, is accepted with `--accept-unproven FROM-TO:HASH`, copied from the line
that reports it. `HASH` is that of the last record in the range, which covers
the ones before it, so the flag accepts those records only: a range that has
grown or moved, or a record replaced by another of the same number, fails
again. An accepted range stays listed.

`--decisions FILE` holds the answers of AgentShield's `GET /v1/decisions`, one
after another. A record that appears twice counts once. Two different records
of one number, a missing record, or a hash or link that does not match exit 3.
Each recorded call needs an `allow` of its own for the same agent, token,
connection, tool, effect hash and step. The export's signatures are checked by
`veilctl decisions verify`, not here.

## What is read as a secret

A secret comes from `--file` or from standard input, never from an argument. A
terminal does not show what is typed.

| `--kind` | What is read |
|---|---|
| `api-key` | the key itself |
| `app-key` | the GitHub App's private key in PEM |
| `oauth-client` | a JSON object with `client_id`, `client_secret`, `token_url` and `scopes` |
| `aws-access-key` | a JSON object with `access_key_id` and `secret_access_key` |
| `oauth-refresh` | the OAuth client file of a desktop app, as the Google Cloud console downloads it |

The newline at the end is not part of the secret. A passphrase or a share is one
line.

## Sign-in

```
whimsey cred add google-support --kind oauth-refresh \
  --origin https://gmail.googleapis.com --origin https://www.googleapis.com \
  --origin https://oauth2.googleapis.com \
  --account support@acme.example --scope gmail.readonly --scope gmail.send \
  --file client_secret.json
```

The command prints an address. The person opens it, signs in as the account and
allows each permission. Google sends the browser back to
`http://127.0.0.1:PORT/callback`, where the command takes the code and gives it
to the server, which exchanges it and seals the refresh token. The command never
sees a token.

| Flag | Meaning |
|---|---|
| `--account EMAIL` | the account that must consent; the connection's `user` |
| `--scope NAME` | `gmail.readonly`, `gmail.compose`, `gmail.send`, `gmail.modify` or `calendar.events`; repeated |
| `--provider NAME` | `google` (the default), `microsoft` or `atlassian` (3LO: no PKCE and no revoke address) |
| `--tenant ID` | with `--provider microsoft`: the directory ID; needed. The sign-in is refused if the ID token names another |
| `--file F` | the client file; or on standard input |
| `--cloud-id UUID` | with `--provider atlassian`: the one site the sign-in must reach, which must be the connection's `cloud_id` |
| `--redirect-port N` | the port for the redirect, such as one forwarded over SSH; any free one by default |
| `--paste` | listen on nothing: the person pastes the address the browser was sent to |
| `--ca-file F` | trust this CA for the token exchange, for a test server |

For Microsoft the scopes are `Mail.Read`, `Mail.ReadWrite`, `Mail.Send`,
`Calendars.Read` and `Calendars.ReadWrite`, and the client file holds
`client_id`, `client_secret` and, for another cloud, `authority` and `graph`. The
person who signs in must be the `--account`, as Graph says with `/me`.

For Atlassian (`--provider atlassian --cloud-id UUID`) the scopes are Atlassian's
own names, the client file holds `client_id` and `client_secret`, and the site that
the sign-in reaches must be the one in `--cloud-id`, which is the connection's
`cloud_id`.

The sign-in uses PKCE (not for Atlassian, which has none) and a state used once,
and waits five minutes. A request
to the port that does not carry the state is refused and waited past.
`cred rotate NAME` takes the same flags, without `--origin`: a credential keeps
its destinations.

## Connection files

`connector enable` and `connector disable` change the file in `connections_dir`
and then have the server read the directory again; what the server refuses is
put back as it was. So does `reload` after an edit by hand: all or none. The
server records `connector.enable` or `connector.disable` for what changed.

## Export and import

`vault export` writes FILE itself, mode 0600. It makes the file before it asks
the server, so that no approval is spent on a path that cannot be written, never
writes over one that exists, and removes it unless the export arrived whole. The
first run prints the call ID and exits 6; after approval the same command with
`--resume ID` writes the file and prints the checkpoint key that an import
needs.

`vault import` runs with the server of the new data directory stopped. `--from`
is a file with the public checkpoint key of the source vault, in the form that
`init` printed it. It asks for the passphrase of the recovery key, then for what
unseals the new vault: its passphrase, or shares until the threshold; a key file
vault uses `[key] file`. From a pipe each is one line, in that order.

See [vault.md](vault.md#break-glass-export) for what the file holds.

## Self-test

`whimsey selftest` needs no configuration, account or server. It serves a fake
GitHub on loopback, stands in for AgentShield, builds a vault in a temporary
directory and checks what this build promises: sealed means refused, a write
outside waits for a person and is sent once, bounds, secrets, redirects, private
addresses and the records. Any check that does not hold exits 3.

`whimsey selftest --live --connection NAME --agent-token-file F` has the running
server call each read tool of one connection as that agent, through AgentShield
and the records like any call. The arguments `repo`, `channel`, `label` and
`calendar` come from `[selftest] target` in the connection file; a tool that
needs another argument is skipped and said to be. Only the shape of each answer
is printed. It exits 3 when a read fails or none ran, and 6 when one is held.

`--write` is refused: see [decisions](decisions.md).

## Not built yet

`record_content = true` in a connection is refused.

## Configuration example

```toml
schema = "whimsey.config/1"
data_dir = "/var/lib/whimsey"
connections_dir = "/etc/whimsey/connections"
listen = "127.0.0.1:18100"

[agentshield]
url = "https://shield.acme.example:8790"
plane = "whimsey"
plane_token_file = "/run/credentials/whimsey.service/plane-token"
issuer_keys = ["sha256:…"]

# Who `vault export` seals to: a KRYPT public key and its key ID.
[export]
recipient_file = "break-glass.key.pub"
fingerprint = "…32 hex characters…"

[taint]
window = "1h"

[limits]
external_writes_per_day = 20
```

## The other binaries

| Command | Does | Exit |
|---|---|---|
| `fakesaas --listen-base ADDR [--only github\|slack\|google\|microsoft\|atlassian\|openapi]` | one fake provider with a request ledger | 0, 2 |
| `whimsey-attack [--scenario NAME] [--json] [--list] [--port-base N] [--whimsey P] [--whimsey-login P] [--veilcp P] [--veilctl P] [--krypt P]` | the attack suite; the programs are taken from beside it | 0 all refused, 3 any got through, 2 could not run |
| `whimsey-login serve\|stdio\|pair\|check --config F` (0.2) | the login helper for MCP clients; see [login-helper.md](login-helper.md) | 0, 1, 2, 3, 4 |
