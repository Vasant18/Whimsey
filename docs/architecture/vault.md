# Vault and keys

![The external key, the data keys and the break-glass export](../diagrams/whimsey-keys.png)

## What is stored

| Kind | Holds | Used to |
|---|---|---|
| `api-key` | one static secret | attach as bearer, header or basic |
| `app-key` | a GitHub App private key (PEM, RSA 2048 or more) | sign the App JWT |
| `oauth-refresh` | client ID, client secret, refresh token, the account that consented | mint access tokens |
| `oauth-client` | client ID, client secret | client-credential tokens |
| `aws-access-key` | a long-term IAM access key: its ID and secret | sign `AssumeRole` |
| `signing-key` | the chain's Ed25519 checkpoint key | sign checkpoints |
| `held-key` | a random 256-bit key | wrap the data key of each held call and each lease |

Minted tokens (App JWT, installation token, access token) live only in memory
and are dropped at expiry, seal or exit. A token lent with a
[lease](leases.md) is the exception: it is sealed in `leases/` until it is
revoked.

## Sealing

Each entry has its own random 256-bit data key (DEK). The secret is sealed with
AES-256-GCM under the DEK. The DEK is sealed with AES-256-GCM under the key
encryption key (KEK). Nonces are 12 random bytes and new on every write.

The additional data of both seals is the canonical JSON of:

```json
["whimsey-vault-v1", "<vault id>", "<entry id>", <version>, "<name>",
 "<kind>", ["<origin>", …], ["<private cidr>", …]]
```

So an entry cannot be moved to another vault, renamed, turned into another kind,
rolled back into a newer version's place, or given another destination without
failing to open.

Plain in the file: name, kind, version, times, origins, allowed CIDRs and a
fingerprint (last four hex digits of SHA-256 of the secret), so `cred list`
works while sealed.

## The external key

The KEK is not in the data directory and not in the configuration. It comes from
one of these, chosen at `whimsey init`:

| Source | How | Unseal after restart |
|---|---|---|
| `passphrase` | PBKDF2-HMAC-SHA-512, 16-byte random salt, 600,000 iterations (at least 210,000 accepted), at least 14 characters | `whimsey unseal` |
| `shamir` | random KEK split k-of-n over GF(256); shares printed once | `whimsey unseal`, k times, by k people |
| `keyfile` | 32 random bytes in a file, normally given by systemd `LoadCredential` | automatic |

A KMS source is left for later.

systemd gives a service that does not run as root a root-owned credential it
reads through an ACL, which shows as mode 0440. That shape is accepted only for
a file directly in `$CREDENTIALS_DIRECTORY`.

A new passphrase may not hold a control or unseen character. A rekey to a key
file needs a new path: a file that exists is never written over, and the key
already in use is refused. Afterwards `[key] file` must name the new file.

A new set of shares is handed out before the header is written, so a vault is
never sealed under shares that nobody received.

`vault.json` holds a check value,
`HMAC-SHA-256(KEK, "whimsey kek check v1" ‖ vault id)`, so a wrong passphrase
or a mixed set of shares is refused without opening any entry. Shares carry a
set ID and their own checksum. A key file that others can read, that is a link,
or that sits inside the data directory is refused.

`keyfile` protects the vault if its files are copied without the key file. It
does not protect against someone who controls the host. The documentation says
so where the source is chosen.

## Sealed, unsealed

The server starts sealed. While sealed it answers `/healthz`, refuses calls with
`sealed`, and serves the admin socket. `whimsey seal`, `SIGTERM` and a fatal
signal drop the KEK, minted tokens and fingerprints. Unsealing fingerprints
every secret again.

In memory: core dumps are off (`RLIMIT_CORE` 0), the KEK is held in a locked
page (`mlock`) and overwritten on seal, and a decrypted secret is overwritten
after use. Go can copy memory it manages, so overwriting reduces exposure and
does not guarantee erasure.

## Never readable

There is no command, API or log field that returns a stored secret. `cred list`
shows name, kind, version, origins, created, rotated, last used and the
fingerprint. The only way out is the sealed export below.

## Break-glass export

For the day the broker host is lost or a provider account must be recovered by
hand.

**Set up in advance.** A person makes a KRYPT recipient key on a machine that is
not the broker (`krypt keygen recipient -out break-glass.key`), keeps the
private file offline, copies the `.pub` file to the broker and puts the key ID
that `keygen` printed in `whimsey.toml`
(`[export] recipient_file = "break-glass.key.pub"`, `fingerprint = "…"`). Only
MLKEM768-X25519 (X-Wing) keys are accepted. The server reads the file when it
starts and refuses one whose key has another ID. The public checkpoint key that
`init` printed is kept too: an import needs it.

**Exporting** is a tool call like any other, so AgentShield decides it:

1. The operator runs `whimsey vault export --agent-token-file F -out vault.wxp`,
   with a token of an agent registered for operations. It asks and exits 6.
2. Whimsey asks authorize for connection `whimsey`, tool `vault_export`, with
   the recipient's key ID, the vault ID and the name, entry ID, kind and version
   of every credential. Its floor is always `ask`.
3. The approvers compare the key ID with the one they wrote down at set-up, so a
   changed configuration is noticed, and answer with `veilctl`. Set
   `approvers = 2` or more: AgentShield then does not let the agent's owner be one
   of them. The shipped policy grants the export to no role until then, and
   `whimsey policy check` reports a policy that grants it with one approver.
4. The operator runs the command again with `--resume ID`. Whimsey builds the
   call anew and offers the approval only if it is byte for byte the one that
   was held: a changed recipient, or a credential added, removed or rotated,
   cancels it. With the approval spent, the same list is checked again where the
   secrets are read.
5. Whimsey records `vault.export` with the recipient, the file's hash and the
   decision, and only then gives the file out. The command writes it, mode 0600,
   and never over an existing file. One approval gives one file.

An agent cannot reach an export: the agent API and `/mcp` neither list nor run
it, and resuming the held call there finds nothing. The request is made on the
operator's socket only.

**The file** holds a plain header, a 32-byte data key wrapped to the recipient
with `kem.Wrap` (info `"whimsey export v1" ‖ SHA-256(header)`), the entries with
their plaintext sealed in KRYPT's segmented stream under that data key, bound to
the header hash, and an Ed25519 signature of all of that by the vault's
checkpoint key. Anyone who has the recipient's public key can seal a file to it,
so the signature is what says which vault made one. The signature is classical:
it does not stand against an attacker who can break Ed25519, as the chain does
not. After `log rotate-key`, an earlier export still needs the key that was
printed when it was made.

It holds the version of each credential that is in use. A version that a
rotation replaced and that was not yet confirmed is not in it. The checkpoint
signing key and the held-call key are not exported.

**Importing** happens on a new host, with no server running:

```
whimsey init --key passphrase
whimsey vault import vault.wxp -key break-glass.key --from checkpoint.pub
```

`--from` names a file with the public checkpoint key of the vault that made the
export, so that a changed file, a forged one and another tenant's are refused. It
asks for the KRYPT passphrase, then for what unseals the new vault. It takes a
vault with no credential only, writes all of them or none, seals each under the
new key encryption key and records `cred.add` for each. It never prints a
secret. Connection files are not part of an export.

## Rotation

| What | How | Old value |
|---|---|---|
| a provider secret | `whimsey cred rotate NAME` adds version n+1 | kept until `--confirm` after a successful call, then erased |
| an OAuth refresh token the provider replaced | written as a new version and synced **before** the new access token is used | replaced |
| the KEK (passphrase change, new shares, key file) | `whimsey vault rekey` rewraps every DEK under a new KEK | old KEK no longer opens anything |
| the DEK | every new version has a new DEK | |
| the checkpoint key | `whimsey log rotate-key`; the change is a chain record signed by both | old public key kept for verification |

`rekey` writes every new entry file beside the old one, then swaps `vault.json`
last. An interrupted rekey leaves the old KEK working and is finished or removed
at the next unseal. If writing `vault.json` itself fails, the vault seals and
says that either key may be the one; both are kept until an unseal shows which.
Calls go on while new shares are handed out; other changes wait.

A refresh exchange is journalled: `cred.refresh.start` before the request,
`cred.refresh.done` after the new token is stored. If the answer is lost, the
connection is `needs_reconnect` and every call through it is refused until the
operator connects it again.

## What is checked, and when

Unsealing opens every version of every entry. One that is changed, moved,
missing its newer version or not expected keeps the vault sealed, and nothing is
removed. Only after that are the leftovers of interrupted changes removed: other
generations, replaced versions and temporary files.

While unsealed the vault remembers which version of each credential is live. A
file rolled back, added or removed by anyone else is refused at its next use or
at the next change.

The vault itself keeps no record of the set of entries, so after a restart it
does not see an entry deleted whole. The chain does: its credential records say
which entry and version the vault should hold for each name, and the broker
compares the two after unsealing. It compares with what unsealing opened, not
with a listing of the files, which anyone who can write there can add to.

What the data directory alone cannot show is that all of it was put back as it
was earlier. Verifying against a checkpoint saved outside the host shows that;
anchoring checkpoints automatically comes later. Restore a backup into an empty
directory, so that newer files are not mixed with older ones.

The names `checkpoint-key` and `held-key` belong to Whimsey. The signing key never leaves the
vault; the chain asks for signatures.

When a provider replaces a refresh token the vault is given only the new token;
the client, the URLs, the scopes and the destinations are carried over from the
entry it has proved.

A secret that goes into a header or a form must be printable ASCII with no space
at either end.

## Revoking

`whimsey revoke --connection NAME` (or `--all`) calls the provider's revoke
endpoint where one exists, then erases the entry and records `cred.revoke` with
the provider's answer. If the provider cannot be reached the entry is still
erased, and the command exits 1 and says the provider-side token may still work.

## Backup

`whimsey backup` writes the sealed files, the chain and the connection files to
one archive, and `whimsey restore` puts it into an empty home. Everything secret
in it is sealed, and the key source is kept somewhere else: a backup plus the
key is the whole vault. See [backup.md](backup.md).
