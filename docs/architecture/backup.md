# Backup and restore

`whimsey backup` writes one file that holds what a new host needs to serve the
same connections: the sealed vault, the chain, the two small state files that
keep a taint and a day's count, and the connection files. `whimsey restore`
puts such a file into an empty home after checking it. Both work on files, with
no server running, and open no network connection.

A backup holds no key and no plain secret. A backup and the key that opens the
vault are together the whole vault, so keep them in different places.

## What the archive holds

| Area | Files | Why |
|---|---|---|
| `vault` | `vault.json`; every file of the generation it names, `entries.N/<id>.<version>.json` | the sealed credentials, byte for byte as stored. The `checkpoint-key` and `held-key` entries are among them, sealed, so the restored chain is signed by the same key |
| `chain` | `000001.jsonl`, `checkpoints.jsonl`, `keys.json` | the records and the checkpoints, as stored |
| `state` | `taint.json` and `limits.json`, when there | so that a restore does not forget which agents are tainted or how many external writes were made today |
| `config` | each `<connections folder>/<name>.toml`, and each file such a file names in `document` or `ca_file` | the same connections, with the same version hashes |

A file that a connection names must lie in the connections folder or in the
folder that holds it, with no link on the way. One that lies elsewhere, or is
the configuration file, the key file, the plane token, the TLS key, the
recipient file or inside the data directory, stops the backup.

## What it never holds

| Never in it | How that is kept |
|---|---|
| a stored secret in plain form | The vault is read as it is stored and is never unsealed: `backup` asks for no key. Each file must parse as a sealed entry or the header, and anything else in the vault stops the backup. Each connection file and each file it names is searched with the token-shape scanner, and a hit stops the backup |
| the passphrase, the shares, the key file | no key is read. `[key] file` is not opened. The header holds the salt, the iteration count and the check value, which are public by design |
| a minted token, an agent token, an approval secret | they live in memory only |
| a held call | `held/` is left out. A held call that was resumed after the backup would otherwise come back as one that was not, and its approval would run it a second time |
| a lease | `leases/` is left out: what is lent ends at the provider's own expiry, and a restored host neither knows nor revokes it |
| `whimsey.toml`, the plane token, the TLS key, the recipient file | they belong to the host and name secret files. They come from the operator's own configuration and secret store |
| the lock, the admin socket, temporary files, other vault generations, last-use times | they are not state a new host needs. A vault generation other than the one `vault.json` names is the leftover of a rekey that was cut short; `backup` says how many it left out |

## The file

```
"whimsey-backup/1\n"
uint32 big-endian length, manifest JSON
every file of the manifest, one after the other, as many bytes as it says
32 bytes: SHA-256 of every byte before them
```

The manifest is in [formats/backup.schema.json](formats/backup.schema.json). It
is written as Go's `encoding/json` writes the structure, and a reader accepts
nothing else: no unknown key, no repeated or case-variant key, nothing after the
value, no other spelling of the same value.

```json
{"schema":"whimsey.backup/1","created_ms":…,"vault_id":"…","key_source":"keyfile",
 "generation":3,
 "chain":{"records":412,"checkpoints":7,"head":"…","last_checkpoint":"…"},
 "connections_dir":"connections",
 "connections":[{"name":"github","version":"…"}],
 "files":[{"area":"vault","path":"vault.json","size":300,"sha256":"…"},…]}
```

- Files are listed in order of area (`vault`, `chain`, `state`, `config`) and
  then of path, each once. A path is built from the closed forms of
  [formats.md](formats.md): `vault.json`, `entries.<generation>/<id>.<version>.json`
  with the manifest's generation, the three chain names, the two state names,
  or up to six parts of `[A-Za-z0-9][A-Za-z0-9._-]*` of at most 64 characters.
  Nothing else is a name, so no archive can name a place outside its home.
  Two paths that differ only in case are one name. A file name that is also the
  folder of another file is refused.
- `connections` lists every file `<connections_dir>/<name>.toml` and nothing
  else, with the version that the connection has when it is loaded.
- `chain` is what `log verify` reports for the chain as it was backed up.
  `last_checkpoint` is the line to keep outside the host.

### Limits, each reported with its count

| Limit | Value |
|---|---|
| manifest | 1 MiB |
| files | 2,000 |
| vault entry files | 1,000 |
| connection files and the files they name | 1,000 |
| one vault entry, the header | 256 KiB, 4 KiB |
| one state file | 4 MiB |
| one connection file or file it names | 16 MiB |
| all the configuration files together | 256 MiB |
| the whole archive | 16 GiB |
| one chain file | what is left of the archive's 16 GiB |

A refusal says which limit and gives both numbers.

## Backup

`whimsey backup --out FILE` reads `data_dir` and `connections_dir` from the
configuration.

1. It takes the data directory's lock. If a server or another command holds it,
   the backup is refused: a server writes the chain and rotates entries while it
   runs, and a copy of that is not one state. Stop the service, back up, start
   and unseal.
2. It reads the vault without a key (`vault.json` and the entries of its
   generation, each checked as a sealed entry) and verifies the chain. A vault
   that is damaged or a chain that does not verify is not backed up (exit 3 for
   the chain).
3. It reads the connection files through the configuration's own loader, so a
   connection that the server would refuse is not backed up, and takes the
   files they name.
4. It writes the manifest and the files to FILE, which it makes mode 0600 and
   never over an existing file, and removes unless the archive was written
   whole. Every file is read twice, once for its digest and once as it is
   written; a file that changed between the two stops the backup.
5. It prints the number of files and bytes, the vault ID and key source, the
   chain's records and head, the last checkpoint, and the file's SHA-256 (what
   `sha256sum` prints). Keep the last two outside the host.

FILE may not be inside `data_dir`.

## Restore

`whimsey restore FILE --home DIR [--key FILE] [--checkpoint FILE] [--sha256 HEX]`
needs no configuration file. It makes a home with two folders:

```
DIR/
  data/                  the data directory: vault/, chain/, state/
  config/
    connections/         the connection files, and what they name
```

Set `data_dir` to `DIR/data` and `connections_dir` to `DIR/config/connections`
in the new host's `whimsey.toml`, or move the two folders and set what you moved
them to. The vault holds no path. A file that a connection names by a relative
path is found again, because the folders keep their places beside each other.

`--key`, `--checkpoint` and `--sha256` are the same checks as in `log verify`,
and a flag that is given an empty value is wrong use, not a check left out.

### How it refuses

Everything is built in a new folder beside DIR (`.whimsey-restore-…`, mode
0700, in the same file system). Nothing reaches DIR until all of this holds, and
a refusal removes the new folder.

| Check | Refused as |
|---|---|
| DIR is a link, a file, or a folder with anything in it | exit 2 |
| the file does not begin with `whimsey-backup/`, or is a later major number than this release reads, or its manifest has a later `schema` | exit 2, and a later one says that a newer release made it |
| the manifest is over its limit, is not read strictly, has an unknown or repeated key, a path or a list that is not in the closed form above, or a count over a limit | exit 2 |
| a required file is missing: `vault.json`, at least one entry, the three chain files; or a connection is listed with no file, or a connection file is not listed | exit 2 |
| a file ends before its size, or the archive ends before the trailer, or anything follows the trailer | exit 2 (truncated) |
| a file's digest differs from the manifest, or the trailer differs from the bytes before it | exit 2 (altered) |
| `--sha256` is not the SHA-256 of the file, the digest that `sha256sum` prints | exit 2 |
| the vault files do not read as a sealed vault, or are not the vault, key source and generation the manifest names | exit 2 |
| the chain does not verify, or its records, checkpoints, head or last checkpoint are not what the manifest says | exit 3 |
| `--key` is not one of the chain's keys, or `--checkpoint` names a record the chain does not hold or hold as another | exit 3 |
| a connection file is refused by this release, names a file outside the restored folders, or has another version than the manifest says | exit 2 |
| another process makes DIR non-empty before the folder is moved in | exit 2 |

Bytes are written only from the archive's own stream. A file is made with
`O_EXCL` inside the new folder through `os.Root`, so a name, a link or a race
cannot lead out of it. Folders are 0700 and files 0600, whatever the archive or
the umask says.

A backup is made with no key, so it carries no signature. Its digests catch
damage and a cut archive. Against someone who can write the archive, `--key` (the public
checkpoint key that `init` printed, kept off the host) makes the chain prove
itself, `--checkpoint` makes it prove that it is not an older state, and
`--sha256` (printed at backup time and kept elsewhere) covers the connection
files, which nothing else signs. Without `--key` the restore says that it
proves nothing against a writer.

### The key on the new host

The archive says which source opens the vault. What the new host needs is that
source and nothing else, and it must be the source that was current when the
backup was made: after a `vault rekey`, take a new backup.

| Source | Needed | When it is missing or wrong |
|---|---|---|
| `passphrase` | the passphrase, at `whimsey unseal` | `unseal` exits 1 and the vault stays sealed. Nothing is opened and no file changes |
| `shamir` | the threshold's number of shares of the current set, at `whimsey unseal --share` | a share of another set, or fewer than the threshold, leaves the vault sealed |
| `keyfile` | the key file, mode 0600, outside the data directory, at the path `[key] file` names in the new host's `whimsey.toml` | `serve` does not start with a file that is not there or does not open the vault, and exits 1. Nothing is opened |

`restore` itself never asks for a key and never unseals. The check value in
`vault.json` refuses a wrong key before any entry is opened.

The new host's `whimsey.toml` is the operator's: AgentShield's address, the
plane token, the pinned issuer keys, `[key]` and `[export]` come from the
configuration store and the secret store, as they did for the first host.

### After the restore

- Records written after the last checkpoint of a backup taken from a server that
  was killed are unproven, and the first start writes a `log.recovery` record
  for them, as after any crash. A backup taken after a clean stop has none.
- Nothing carries over that was in memory: minted tokens, held calls and the
  unsealed state. Agents ask again, and an approval is asked for again.
- The restored chain continues from the head the backup printed. The first
  record the new host writes has the next number and names that head.
- Restore an older archive over a newer state and the chain goes back in time.
  Pass `--checkpoint` with the line a later `log verify` printed, and the older
  archive is refused.

## Tests

| Property | Test | Where |
|---|---|---|
| A restore into a new host serves the same connections and the chain goes on from the same head | `TestARestoreIntoANewHostServesTheSameConnections` | `whimsey` |
| A backup holds no secret value, no key material and no plane token | `TestABackupHoldsNothingUnsealed` | `whimsey` |
| A backup stops for a secret in a connection file or a file it names, and for a file that is not a sealed entry | `TestABackupStopsAtAnUnsealedSecret` | `backup` |
| A cut or changed archive is refused, wherever it is cut or changed | `TestATruncatedOrChangedArchiveIsRefused` | `backup` |
| Nothing is written outside the new home, whatever names the archive holds | `TestAHostileArchiveWritesNothingOutsideItsHome` | `backup` |
| A restore never writes over a home, and a refusal leaves nothing behind | `TestARestoreNeverWritesOverAHome` | `backup` |
| A restored vault with a wrong key opens nothing | `TestARestoredVaultNeedsItsKey` | `whimsey` |
| A restore opens no file that a connection file in the archive names outside the restored folders | `TestARestoreOpensNoFileTheArchiveNamesOutsideItsFolders` | `whimsey` |
| A restore verifies the chain against a pinned key and a saved checkpoint | `TestARestoreChecksTheChainAgainstWhatItIsGiven` | `backup` |
| The archive reader takes any bytes and writes only what it was told is whole | `FuzzReadArchive` | `backup` |
