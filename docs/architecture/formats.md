# Formats

Every file and message Whimsey reads or writes. The schemas in
[formats/](formats/) are JSON Schema 2020-12 and are the contract; this page
says what a schema cannot.

## Rules for all formats

- Every stored file carries `schema: "whimsey.<name>/<major>"`. An unknown name
  or major number is refused; nothing is guessed or upgraded silently.
- Adding, removing or changing a field raises the major number. A release reads
  the previous number for one release and has an explicit upgrade step.
- Decoding is strict: unknown keys, duplicate keys, keys differing only in case,
  invalid UTF-8, more than 64 levels and trailing data are refused.
- Times are integer milliseconds since 1970 UTC, in fields ending `_ms`.
- Binary values are unpadded base64url. Hashes are lowercase hex SHA-256.
- Files are written whole: temporary file, `fsync`, rename, directory `fsync`.
  Mode 0600, directories 0700. A link or a file readable by others is refused.

## Index

| Format | Version | Schema | Written by |
|---|---|---|---|
| configuration `whimsey.toml` | `whimsey.config/1` | [config](formats/config.schema.json) | operator |
| connection `connections/<name>.toml` | `whimsey.connection/1` | [connection](formats/connection.schema.json) | operator |
| vault header `vault/vault.json` | `whimsey.vault/1` | [vault](formats/vault.schema.json) | vault |
| vault entry | `whimsey.entry/1` | [entry](formats/entry.schema.json) | vault |
| sealed plaintext of an entry | by `kind` | [secret](formats/secret.schema.json) | vault |
| chain record | `whimsey.record/1` | [record](formats/record.schema.json) | chain |
| checkpoint | `whimsey.checkpoint/1` | [checkpoint](formats/checkpoint.schema.json) | chain |
| held call | `whimsey.held/1` | [held](formats/held.schema.json) | broker |
| taint and counters | `whimsey.taint/1`, `whimsey.limits/1` | [state](formats/state.schema.json) | broker |
| call tree sent to AgentShield | `tool_version` in the effect | [tree](formats/tree.schema.json) | broker |
| HTTP API bodies | path prefix `/v1` | [api](formats/api.schema.json) | server |
| export file | `whimsey.export/1` | [export](formats/export.schema.json) | vault |
| Shamir share | `whimsey-share-1` | below | `init`, `rekey` |

`whimsey.toml` and connection files are TOML; their schemas describe the same
data as JSON.

## Data directory

```
<data_dir>/
  lock                     held while a server or an offline command runs
  admin.sock               the admin API, mode 0600
  vault/
    vault.json             header: key source, check value, generation
    entries.<generation>/  <entry id>.<version>.json
  chain/
    000001.jsonl           records, one a line
    checkpoints.jsonl      one a line
    keys.json              public checkpoint keys
  held/<call id>.json
  state/
    taint.json
    limits.json
    entries.json           last use of each entry
```

## Canonical bytes

The bytes that are hashed, approved and sealed are what Go's `encoding/json`
writes for a tree decoded with numbers kept as text:

- object keys sorted by bytes, no space between tokens, no trailing newline;
- `<`, `>`, `&`, U+2028 and U+2029 written as the six-character escapes
  `\u003c`, `\u003e`, `\u0026`, `\u2028`, `\u2029`;
- integers in plain decimal; fractions and exponents are refused.

The **effect hash** is SHA-256 of the canonical `{"ctx", "effect"}` tree. It
equals `args_sha256` in AgentShield's approval and decision log. The contract
test compares the two for a set of hard strings.

## Chain

A record is `{seq, prev, time_ms, kind, body, hash}`. `body` is a string holding
JSON, kept as the exact bytes hashed.

```
hash = SHA-256("whimsey record v1\0" ‖ seq ‖ "\n" ‖ prev ‖ "\n" ‖ time_ms ‖ "\n" ‖ kind ‖ "\n" ‖ body)
```

The first record has `seq` 1 and `prev` 64 zeros. A checkpoint is
`{schema, seq, head, time_ms, kid, signature}` with an Ed25519 signature over
`"whimsey checkpoint v1\0" ‖ seq ‖ "\n" ‖ head ‖ "\n" ‖ time_ms`, written every
100 records, every minute when there are new records, and at clean shutdown.

| Kind | Body |
|---|---|
| `call.intent` | call_id, agent, jti, connection, tool, args_sha256, effect_sha256, step, rule, approval, approver_count, tainted, floor, connection_version, effect (redacted) |
| `call.result` | call_id, status, host, method, path_template, bytes_in, bytes_out, response_sha256, redactions, duration_ms, undo |
| `call.refused` | call_id, agent, jti, connection, tool, code, step, rule, effect_sha256 |
| `call.held` | call_id, agent, connection, tool, effect_sha256, approval, expires_ms |
| `call.cancelled` | call_id, reason |
| `call.resolved` | call_id, outcome, by |
| `refused.summary` | agent, code, count, since_ms |
| `cred.add`, `cred.rotate`, `cred.confirm`, `cred.revoke` | name, kind, version, origins, provider_answer |
| `cred.refresh.start`, `cred.refresh.done` | name, from_version, to_version |
| `vault.init`, `vault.unseal`, `vault.seal`, `vault.rekey`, `vault.export` | source, recipient_fingerprint, file_sha256, entries |
| `connector.enable`, `connector.disable` | connection, connector, connection_version |
| `taint.clear` | agent, by |
| `leak.response`, `leak.effect` | call_id, connection, entry name, encoding |
| `log.key` | old kid, new kid, both signatures |

The redacted effect in `call.intent` replaces `body`, `text` and other fields a
tool marks as content with `{"sha256": …, "bytes": …}`. A connection with
`record_content = true` also keeps the whole tree, sealed, under
`chain/content/<effect hash>`.

Requests with no valid token are counted in memory and summarised in
`refused.summary`, so they cannot fill the disk.

A torn last line, with no newline, is cut off at start. Nothing was done on it:
work starts only after `fsync` returns.

## Vault

The sealing and its additional data are in [vault.md](vault.md). The header's
`check` is `HMAC-SHA-256(KEK, "whimsey kek check v1" ‖ vault_id)`, where
`vault_id` is the 32 hex characters.

An entry file is `<entry id>.<version>.json`; all versions of a credential have
its ID. The header and entries are read as strictly as they are written: a
missing key, or an empty value that would not be written, is refused. The vault
directory and a generation hold nothing else.

## Held call

Sealed like a vault entry: its own data key, wrapped by the key encryption key.
The additional data of both seals is the canonical JSON of:

```json
["whimsey-held-v1", "<vault id>", "<call id>", "<agent>", "<connection>",
 "<tool>", "<approval id>", "<effect sha256>", <created ms>, <expires ms>]
```

`state` and `reason` change during the call's life and are not part of it.

## Shamir share

```
whimsey-share-1:<set>:<k>:<x>:<y>:<sum>
```

`set` is 8 random bytes in hex, shared by one split. `k` is the threshold,
`x` the share number from 1 to 255, `y` the 32 bytes in base64url, `sum` the
first 8 hex digits of SHA-256 over everything before it, not counting the colon
in front of the sum. Arithmetic is over GF(256) with the polynomial 0x11b.
Numbers have no sign or leading zero.

## Export file

```
"whimsey-export/1\n"
uint32 big-endian length, header JSON
uint16 big-endian length, the data key wrapped with kem.Wrap
KRYPT segmented stream of the payload, bound to SHA-256(header)
```

The header is in [formats/export.schema.json](formats/export.schema.json), with
the payload's shape under `$defs/payload`. The checkpoint signing key is not
exported.
