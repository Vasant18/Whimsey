# Formats

Every file and message Whimsey reads or writes. The schemas in
[formats/](formats/) are JSON Schema 2020-12 and are the contract; this page
says what a schema cannot.

## Rules for all formats

- Every stored file carries `schema: "whimsey.<name>/<major>"`. An unknown name
  or major number is refused; nothing is guessed or upgraded silently.
- Adding, removing or changing a field raises the major number. A release reads
  the previous number for one release and has an explicit upgrade step. 0.2 adds
  keys and a record kind without raising a number:
  [support](../support.md#how-file-formats-change) says what that means.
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
| public checkpoint keys `chain/keys.json` | `whimsey.keys/1` | [keys](formats/keys.schema.json) | chain |
| held call | `whimsey.held/1` | [held](formats/held.schema.json) | broker |
| lease | `whimsey.lease/1` | [lease](formats/lease.schema.json) | broker |
| taint, counters, last use | `whimsey.taint/1`, `whimsey.limits/1`, `whimsey.entries/1` | [state](formats/state.schema.json) | broker |
| call tree sent to AgentShield | `tool_version` in the effect | [tree](formats/tree.schema.json) | broker |
| HTTP API bodies | path prefix `/v1` | [api](formats/api.schema.json) | server |
| export file | `whimsey.export/1` | [export](formats/export.schema.json) | vault |
| backup file | `whimsey.backup/1` | [backup](formats/backup.schema.json) | `backup` |
| Shamir share | `whimsey-share-1` | below | `init`, `rekey` |
| login helper configuration `whimsey-login.json` (0.2) | `whimsey.login/1` | [login](formats/login.schema.json) | operator |
| login helper journal `journal.jsonl` (0.2) | `whimsey.login.journal/1` | [login-journal](formats/login-journal.schema.json) | helper |

`whimsey.toml` and connection files are TOML; their schemas describe the same
data as JSON.

The connection keys of the four 0.2 connectors and the two sealed keys that say
how a provider is asked for tokens are in `connection.schema.json` and
`secret.schema.json`; the helper's two schemas are tested against its reader and
writer. `call.guard` is the one record kind that 0.2 adds to the chain; see
[connectors.md](connectors.md).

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
  leases/<call id>.json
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

A record is `{seq, prev, time_ms, kind, body, hash, sig}`. `body` is a string
holding JSON, kept as the exact bytes hashed.

```
hash = SHA-256("whimsey record v1\0" ‖ seq ‖ "\n" ‖ prev ‖ "\n" ‖ time_ms ‖ "\n" ‖ kind ‖ "\n" ‖ body)
```

`sig` is the checkpoint key's Ed25519 signature over
`"whimsey record signature v1\0" ‖ hash`, made as the record is written. It is
empty for a record written while the vault was sealed. `cred.*` and `log.*`
records are always signed: they are written only while the vault is unsealed.

The first record has `seq` 1 and `prev` 64 zeros. A checkpoint is
`{schema, seq, head, time_ms, kid, signature}` with an Ed25519 signature over
`"whimsey checkpoint v1\0" ‖ seq ‖ "\n" ‖ head ‖ "\n" ‖ time_ms`, written every
100 records, every minute when there are new records, and at clean shutdown.

A line is exactly what Whimsey writes: the fields in the order above, no space
and no other spelling. `body` is one object in canonical form, of at most
131,072 bytes. `kid` is the first 16 hex characters of the SHA-256 of the public
key. `chain/keys.json` lists the public keys, the first one first; it is not
signed.

A change of key is a `log.key` record with the body
`{"new_key","new_kid","new_signature","old_key","old_kid","old_signature"}`.
Both keys sign
`"whimsey key change v1\0" ‖ seq ‖ "\n" ‖ prev ‖ "\n" ‖ time_ms ‖ "\n" ‖ old_key ‖ "\n" ‖ new_key`,
the keys as base64url. A checkpoint at or after that record is signed by the new
key, and the old key is erased once that checkpoint is on disk. A change that is
interrupted leaves one key in use, the old or the new, and can be asked for
again.

A chain verifies when all of this holds:

- the records are numbered 1, 2, 3 and each `prev` is the `hash` before it;
- each checkpoint signs a later record than the one before it, names the record's
  hash and is signed by the key in use at that record;
- every `sig` that is not empty is by the key in use at that record;
- no record is more than 100 after the last checkpoint ahead of it, not counting
  `log.recovery` records, and there is at least one checkpoint;
- no checkpoint signs a record that is not there;
- the pinned key, when one is given, is one of the chain's keys. Each change is
  signed by both sides, so any one of them vouches for the line. After a change
  made because a key leaked, pin the new one: whoever holds the old one can still
  write a history that ends at it. Without a pinned
  key `keys.json` must list the first of the keys the records show.

A checkpoint line kept outside the data directory can be given as well: the chain
must still hold the record it signs.

### Records that are not proven

A start does not take unsigned records after the last checkpoint on trust: the
server did not see them written. Before its first checkpoint it writes a
`log.recovery` record with the body `{"from", "to"}`, naming from the first such
record to the last. A clean shutdown writes a `log.close` record with the body
`{}` and then a checkpoint.

A chain that verifies can still hold unproven records, and verification lists
them: the unsigned records a `log.recovery` names, which stay listed for good,
and the unsigned records after the last checkpoint. Each run says whether it
follows a clean shutdown, where the server leaves nothing behind it.

| Kind | Body |
|---|---|
| `call.intent` | call_id, agent, jti, connection, tool, args_sha256, effect_sha256, step, rule, approval, tainted, floor, connection_version, effect (redacted) |
| `call.result` | call_id, outcome (`done`, `failed`, `outcome_unknown`), code, status, host, method, path_template, bytes_in, bytes_out, response_sha256, redactions, duration_ms |
| `call.refused` | call_id, agent, jti, connection, tool, code, step, rule, effect_sha256 |
| `call.held` | call_id, agent, connection, tool, effect_sha256, approval, expires_ms |
| `call.guard` | call_id, host, method, path_template, status, outcome (`admitted`, `refused`, `failed`), response_sha256, bytes_in |
| `call.cancelled` | call_id, reason |
| `call.resolved` | call_id, outcome, by |
| `refused.summary` | agent, code, count, since_ms |
| `cred.add`, `cred.rotate`, `cred.confirm`, `cred.revoke` | name, id, kind, version, origins, provider_answer |
| `cred.refresh.start`, `cred.refresh.done` | name, id, from_version, to_version |
| `vault.init`, `vault.unseal`, `vault.seal`, `vault.rekey` | source, and for a rekey entries |
| `vault.export` | call_id, agent, jti, connection, tool, effect_sha256, step, rule, approval, source, recipient_fingerprint, file_sha256, entries |
| `connector.enable`, `connector.disable` | connection, connector, connection_version |
| `taint.clear` | agent, by |
| `leak.response`, `leak.effect` | call_id, connection, entry name, encoding |
| `lease.issued` | lease_id, call_id, agent, connection, grant, ends_ms, provider_ends_ms, fingerprint |
| `lease.expired` | lease_id, call_id, agent, connection, grant, outcome (`revoked`, `failed`, `not_possible`) |
| `lease.revoked` | lease_id, call_id, agent, connection, grant, outcome (as above), by (`operator`, `credential`, `configuration`, `restart`, `retry`, `withheld`) |
| `log.key` | both public keys, both key IDs, both signatures |
| `log.close` | none |
| `log.recovery` | from, to |

The chain reads the credential records: all carry `name` and `id`, the vault
entry's ID; `cred.add`, `cred.rotate`, `cred.confirm` and `cred.revoke` also
`version`, `cred.refresh.start` `from_version`, `cred.refresh.done`
`to_version`. One without them is refused. The entry and version they add up to
for each name are compared with the vault's after unsealing.

A held call keeps no hash of the arguments it came from, so `args_sha256` is
empty in the intent of a resume. AgentShield's answer does not say how many
approvers there were; its own log does. No connector records an `undo` yet.

The redacted effect in `call.intent` replaces `body`, `text` and other fields a
tool marks as content with `{"sha256": …, "bytes": …}`. A connection with
`record_content = true`, which would also keep the whole tree sealed, is not
built yet and is refused when the connection is loaded. An effect too large for
a record is recorded as the hash and length of its tree.

Requests with no valid token are counted in memory and summarised in
`refused.summary`, so they cannot fill the disk.

A torn last line, with no newline, is cut off at start. Nothing was done on it:
work starts only after `fsync` returns. Start checks the whole chain first and
changes nothing in one that does not verify. It also refuses to carry on a chain
whose key the vault does not hold. After a write that fails, nothing more is
written until a restart.

## Vault

The sealing and its additional data are in [vault.md](vault.md). The header's
`check` is `HMAC-SHA-256(KEK, "whimsey kek check v1" ‖ vault_id)`, where
`vault_id` is the 32 hex characters.

An entry file is `<entry id>.<version>.json`; all versions of a credential have
its ID. The header and entries are read as strictly as they are written: a
missing key, or an empty value that would not be written, is refused. The vault
directory and a generation hold nothing else.

## Held call

Sealed like a vault entry: its own data key, wrapped by the vault's `held-key`,
which is itself an entry wrapped by the key encryption key. A rekey rewraps that
entry with all the others, so held calls outlive it. The additional data of
both seals of a held call is the canonical JSON of:

```json
["whimsey-held-v1", "<vault id>", "<call id>", "<agent>", "<connection>",
 "<tool>", "<approval id>", "<effect sha256>", <created ms>, <expires ms>]
```

`state` and `reason` change during the call's life and are not part of it.

### Leases

A lease file is sealed as a held call is, under the same `held-key`, with its
own label, so that the box of one is never opened as the other's. The additional
data of both seals is the canonical JSON of:

```
["whimsey-lease-v1", "<vault id>", "<call id>", "<agent>", "<connection>",
 "<grant>", "<credential>", "<provider>", <created_ms>, <ends_ms>,
 <provider_ends_ms>, <revoke_failed>, <ended>]
```

`revoke_failed` and `ended` change during a lease's life, and each change seals
the lease anew.
The sealed plaintext is one object: `token`, `base_url`, `ca`, `origins`,
`allow_private`, `repositories` and `permissions`, where `token` and `ca` are
base64. A lease file that cannot be read stops the start; one that does not
open stops the unseal.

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
64 bytes: Ed25519 by the source vault's checkpoint key
```

The header is in [formats/export.schema.json](formats/export.schema.json), with
the payload's shape under `$defs/payload`. The signature is over
`"whimsey export signature v1\0" ‖ SHA-256(every byte before it)`, and is
checked before anything in the file is read. The checkpoint signing key is not
exported. A file is at most 70 MiB. The payload is read as strictly as it is
written: every key present, lists never `null`, no name twice, and each entry
held to what a credential added by hand is held to.
