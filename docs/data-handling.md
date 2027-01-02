# Data handling

What Whimsey stores, what it never stores or logs, where its keys live and how
to delete a connection. Each statement names the code or the test that makes it
true; a test fails when a named file, function or test is gone, or when a new
file starts to write or remove files without being listed here.

Whimsey is a program you run. It works for the AgentShield server and the
providers that your files name. The people who make it receive nothing from it.

## Short answers

| Question | Answer |
|---|---|
| Does it send data to its makers, or check for updates? | No |
| Which parts of it may use the network? | Only the packages the architecture test lists (`TestImportRules`) |
| Is message content written to its records? | No, a hash and a length (`TestContentAndAnswersAreNotWrittenInClear`) |
| Are the other details of a call written? | Yes, in clear: recipients, repository, channel, issue summary and the like |
| Is message content kept at all? | Only in a held call, sealed, until the call is removed |
| Are provider answers kept? | No, a hash and a size (`TestContentAndAnswersAreNotWrittenInClear`) |
| Can a stored secret be read back? | No command or API returns one; the sealed export is the only way out |
| Is a credential ever given to an agent? | Only one made for a [lease](#what-a-lease-returns), which is off until the operator turns it on. Never a stored one (`TestALeaseNeverLendsAStoredCredential`) |
| Does AgentShield see the content of a call? | **Yes, all of it** |

## What Whimsey reads

- `whimsey.toml` (`internal/config/config.go#Load`), and the files it names: the
  token for AgentShield, a CA file, a TLS certificate and key, the key file of a
  `keyfile` vault and the public key that exports are sealed to.
- The connection files of `connections_dir`
  (`internal/connector/connection.go#Connection`), and the CA and API document
  files they name.
- Two environment variables: `WHIMSEY_CONFIG` and `CREDENTIALS_DIRECTORY`.
- A secret you give it, from standard input or `--file`, never from an argument
  (`cmd/whimsey/commands.go#credAdd`).
- What agents send, what AgentShield answers and what providers answer.
- For the login helper: `whimsey-login.json` (`internal/login/config.go#Config`),
  the agent's key file, the pairing secret and the CA files the file names.

It runs no other program (`TestImportRules`).

## What Whimsey stores

The data directory holds these (the layout is in
[formats](architecture/formats.md#data-directory)). Files are mode 0600 and
folders 0700; a link, or a file that others can read, is refused
(`TestStateFilesPrivate`).

| File | Holds | Sealed |
|---|---|---|
| `vault/` | every credential, the key that signs checkpoints and the key of held calls | secrets and their keys are; see below |
| `chain/` | the records, the signed checkpoints and the public keys | no, signed and hash-chained |
| `held/` | one file per call that waits for approval: the whole call as it will be sent; for a lease call also the lease's ID and end | the call is; agent, connection, tool, approval ID and times are not |
| `leases/` | one file per live lease: the lent token or the three parts of the lent AWS session, where and how to revoke it or what a role policy can deny, and what it may do (`internal/lease/lease.go#Secret`) | those are; ID, agent, connection, grant, credential name and times are not (`TestLeaseFilesAreSealed`) |
| `state/taint.json` | names of tainted agents and until when | no |
| `state/limits.json` | the day, and each agent's count of external writes | no |
| `state/entries.json` | when each credential name was last used | no |
| `lock`, `admin.sock` | nothing | |

Beside each credential the vault keeps in clear: ID, name, kind, version, state,
dates, allowed destinations and a fingerprint, which is the last four
hexadecimal digits of the SHA-256 of the secret (`internal/vault/format.go#entry`).

### In the records

Every record kind and its fields are listed in
[formats](architecture/formats.md#chain). A call leaves the agent's name, the ID
of its token, the connection, the tool, the policy's rule and approval, hashes,
and the effect of the call. The provider's host, method, path template, status
and sizes follow.

In the effect, what a tool marks as content is replaced by its SHA-256 and
length (`internal/broker/records.go#redacted`):

| Connector | Recorded as hash and length |
|---|---|
| GitHub | `title`, `body` |
| Gmail | `words`, `subject`, `body` |
| Google Calendar, Outlook Calendar | `title`, `description`, `location` |
| Outlook | `subject`, `body` |
| Slack | `text` |
| Jira | `description`, `body` |
| Confluence | `body` |
| Amazon S3 | `text` |
| Your own API | `query`, `body` |

Everything else in the effect is recorded as it is, among it: addresses of
senders, recipients and attendees, repository, file path and branch names,
channel IDs, the summary of a Jira issue, the title of a Confluence page, the
words of a Jira or Confluence search, S3 bucket names, keys and prefixes, the
name and filter pattern of a log group search, the zone, record name, host and
purged paths of a Cloudflare call and the path values of your own API.

A call that had no valid token, and some other refusals, are only counted and
written as a sum (`TestRefusalsAreCountedAndSummarised`).

### The login helper

`whimsey-login` runs beside the agent and listens on a loopback port. It writes a journal in its `state_dir`, of
fixed words, numbers, token IDs and key IDs (`internal/login/journal.go#journal`,
`TestTheJournalHoldsFixedWordsAndNumbers`), and, when you pair, the pairing
secret (`internal/login/secret.go#Pair`). It reads the agent's key from a file
you make, holds tokens in memory only, and holds no provider credential
(`TestTheHelperHoldsNoProviderCredential`, `TestNoTokenKeyOrSecretIsWrittenDown`).

## What Whimsey never stores or logs

- A secret in clear: not in a file, a record, a log line, an error or an answer
  to an agent (`TestNoSecretLeaves`, `TestSecretTypeNeverPrints`,
  `TestSecretsNeverReturned`). The data directory alone opens nothing
  (`TestDataDirAloneOpensNothing`).
- A token minted from a credential for Whimsey's own calls. It lives in memory
  and is dropped when it expires and when the vault is sealed
  (`internal/broker/admin.go#Seal`). The same holds for the three parts of an
  AWS role session (`internal/mint/aws.go#session`, `TestNoAWSCredentialLeaves`).
  What is lent with a lease is the exception: it is kept sealed in `leases/`
  until it is revoked or, where it cannot be, until the provider has ended it, so
  that it can be revoked and recognised.
- An agent's token. Records keep its ID, and a held call has no field for it
  (`internal/held/held.go#file`).
- A provider's answer. It is cut down to the fields of the tool, returned to the
  agent and forgotten (`TestContentAndAnswersAreNotWrittenInClear`). The body of
  a provider's error is not passed on either
  (`TestErrorBodiesAreNotPassedThrough`).
- Message content in clear (`TestContentAndAnswersAreNotWrittenInClear`).
  Keeping it in the records is not built: a connection with `record_content` is
  refused (`internal/config/config.go`).

## What a lease returns

A [lease](architecture/leases.md) is the one answer that holds a credential: a
new GitHub installation token for the repositories and permissions of a grant,
or a new AWS role session (access key ID, secret access key and session token)
for the resources of a grant. With it come the lease's ID, the grant, what the
grant names and the end time. The value is in that one answer and nowhere else:
not in the records, the held call, a report, a backup, a second resume, a log
line or an error (`TestALeaseValueIsSentOnce`, `TestAnAWSLeaseValueIsSentOnce`).
Over MCP the answer is a tool result, so the value enters the model's context.

The records hold the lease's ID, agent, connection, grant, end time, the time
the provider ends what was lent and its fingerprint, the last four hexadecimal
digits of the SHA-256 of the token or session token
(`internal/broker/lease.go#keepLease`). The agent's reason for asking is shown
to the approver and recorded as a hash and a length. Whimsey cannot say what was
done with it; the provider's own log can.

The log is what the server writes to standard error: start and stop, warnings,
and failures, a fault of Whimsey's under an ID
(`internal/broker/records.go#asModel`). It has no access log and no metrics; see
[operate](operate.md#logs). Whatever collects standard error keeps those lines
as long as it is set to.

## What leaves the machine

| To | What | Code |
|---|---|---|
| AgentShield, at the address in `whimsey.toml` | the agent's token and the whole call: connection, tool and every value, message bodies included | `internal/shield/client.go#Authorize` |
| The provider of a connection | the request and the credential for it | `internal/egress/send.go` |
| GitHub, for a lease | the request for the lent token, and later its revocation, made with that token | `internal/mint/lease.go#Lease`, `internal/mint/lease.go#RevokeLease` |
| AWS STS, for a lease | the role to assume, a session name `lease-<call ID>`, the minutes and a policy that names the grant's resources | `internal/mint/aws_lease.go#leaseSession` |
| The agent that was approved for a lease | the lent token or session | `internal/broker/lease.go#issue` |
| A provider's sign-in and token addresses | what the sign-in or refresh needs, and a revocation | `internal/mint` |
| AWS STS, for `awss3` and `awslogs` | the role to assume, a session name `w-<connection>` that AWS logs, and a policy that names the listed buckets, prefixes and log groups | `internal/mint/aws.go#assume` |
| The agent that called | the provider's answer, cut down to the fields of the tool | `internal/respond` |
| AgentShield and Whimsey, from `whimsey-login` | a signed request for a token, then the agent's calls with that token | `internal/login/helper.go` |

A credential goes only to the destinations sealed with it
(`TestCredentialOnlyToSealedOrigin`, `TestDialerBlocksAddresses`). Redirects are
not followed (`TestNoRedirectNoNextLink`) and no proxy is used
(`TestNoProxyIsUsed`). What AgentShield and each provider keep is theirs to
say.

## Where keys live

The key that opens the vault (KEK) is in neither the data directory nor the
configuration ([vault](architecture/vault.md#the-external-key)).

| `[key] source` | Where the KEK is between restarts |
|---|---|
| `passphrase` | nowhere: it is derived from what a person types |
| `shamir` | nowhere: it is put together from shares that people keep |
| `keyfile` | in a file you provide, which must not be in the data directory (`TestKeyFileRefusals`) |

Each credential has its own data key, sealed under the KEK; the vault file holds
a secret only sealed under that data key (`TestEntryBindingRejectsEveryChange`).
While unsealed, the KEK is in a locked page of memory, core dumps are off
(`internal/vault/memory.go`, `TestLockedKey`, `TestCoreDumpsOff`), and sealing
overwrites it.

The token for AgentShield and the TLS key are files you provide and protect.
The private key that opens a break-glass export is never on the server
([export](architecture/vault.md#break-glass-export)).

## Where data is stored

Everything that creates or changes a file:

| Where | Written by | When |
|---|---|---|
| Data directory, private files | `internal/statefs/statefs.go`, `internal/statefs/private.go` | the file layer under the rows below |
| `vault/` | `internal/vault/disk.go`, `internal/broker/admin.go#Init` | `init`, credential changes, rekey |
| `chain/` | `internal/chain/chain.go`, `internal/chain/rotate.go`, `internal/broker/records.go#record` | each record and checkpoint |
| `held/` | `internal/held/held.go` | a call waits for approval or changes state |
| `leases/` | `internal/lease/lease.go` | a lease is made, or a revoke of one fails |
| `state/` | `internal/broker/state.go` | taint, daily counts, last use |
| `admin.sock` | `internal/admin/server.go` | while the server runs |
| Key file of a `keyfile` vault | `internal/vault/keys.go` | `init` or rekey with a path that does not exist |
| `connections_dir` | `cmd/whimsey/commands.go` | `connector enable`; mode 0644 |
| A backup you name | `cmd/whimsey/backup.go` | `backup --out` |
| An export you name | `cmd/whimsey/vault.go`, `internal/broker/export.go` (records an import) | `vault export`, `vault import` |
| The home you restore into | `internal/backup/restore.go` | `restore` |
| Login helper | `internal/login/journal.go`, `internal/login/secret.go` | while it runs, and `pair` |
| A temporary directory | `internal/selftest/selftest.go` | `selftest` |

A [backup](operate.md#back-up-and-restore) holds the sealed vault, the records,
the taint and daily counts, and the connection files with their CA and API
document files. It holds no key, no unsealed secret, no held call
(`TestABackupHoldsNothingUnsealed`) and no lease (`TestLeasesAreNotBackedUp`). An export holds every secret, sealed to
your recipient key, and needs a spent approval (`TestExportNeedsSpentApproval`).

## How long data is kept

| Data | Kept | Removed by |
|---|---|---|
| Records and checkpoints | as long as the data directory; no expiry, no rotation | nothing; `internal/chain/chain.go` cuts off only a torn last line and its own temporary files |
| Credentials | until removed or revoked | `internal/vault/disk.go` |
| Versions before a rotation | until `cred rotate NAME --confirm` | `internal/vault/disk.go` |
| Held calls | until more than 24 hours after they expire, removed only while unsealed (`TestSweepExpiresAndForgets`) | `internal/held/held.go`, `internal/broker/resume.go#sweep` |
| Leases | until revoked; one that cannot be revoked, until the provider has ended it, at most about an hour and a quarter after it was made (`TestALeaseGitHubHasEndedIsForgotten`, `TestAnAWSLeaseEndsWithItsTime`) | `internal/broker/lease.go#endLease`, `internal/lease/lease.go#Remove` |
| Taint | until `taint clear`, or the next change to the taint state after it expires | `internal/broker/state.go` |
| Daily counts of writes | until the first external write of a later day | `internal/broker/state.go` |
| Last use of a credential | until a use is next noted after no connection names the credential | `internal/broker/uses.go#mark` |
| Connection files | until `connector disable` | `cmd/whimsey/commands.go` |
| Login journal | not rotated or trimmed | you |
| Backups and exports | until you delete them | you; a failed one is removed by `cmd/whimsey/backup.go` and `cmd/whimsey/vault.go` |

The other files that remove something remove only their own leftovers:
`internal/broker/broker.go` and `internal/statefs/statefs.go` temporary files,
`internal/statefs/private.go` a private file that could not be finished,
`internal/admin/server.go` an old socket, `internal/broker/admin.go` the empty
folder of a refused `init`, `internal/broker/export.go` the entries of a refused
import, `internal/vault/keys.go` a key file that could not be finished,
`internal/backup/restore.go` a restore that failed and
`internal/selftest/selftest.go` its temporary directory.

## How to delete a connection and its history

1. `whimsey revoke --connection NAME`, with the server unsealed and the
   connection still enabled. It asks the provider to revoke where the provider
   has a call for that, then erases the credential
   (`internal/broker/admin.go#Revoke`, `TestRevokeTellsTheProviderAndErases`).
   Where it has none, or cannot be reached, it says that the token may still
   work, and you end it in the provider's settings
   (`TestARefreshTokenWithNoRevokeEndpointIsErasedAndSaidToLive`). For an AWS
   access key it says that AWS still holds it
   (`TestAnAccessKeyIsErasedAndSaidToStay`). Other connections that use the
   same credential stop working too.
2. `whimsey connector disable NAME`. It removes the connection file. The CA and
   API document files it named are yours to delete.

`whimsey revoke` and `whimsey connector disable` revoke the connection's live
leases first (`TestACredentialRevokeEndsItsLeasesFirst`,
`TestARemovedConnectionEndsItsLeases`). A lease that cannot be revoked is
reported, and ends at the provider's own expiry. No AWS session can be revoked:
see [revoking an AWS lease](architecture/leases.md#revoking-an-aws-lease).

To erase the credential without asking the provider, disable every connection
that uses it and run `whimsey cred remove NAME`, which refuses one in use
(`internal/broker/admin.go#CredentialRemove`).

Held calls of the connection expire and are removed as above.

**The history cannot be removed for one connection.** The records are one chain,
and taking any out breaks its verification (`TestChainTamperDetected`). They go
only with the whole data directory: stop the server and delete it. Copies stay
in your backups and exports, in AgentShield's own log, in your log collector and
at the provider.

Erasing a credential removes its files; it does not overwrite the disk blocks,
and a backup made before still opens with the key it was made under.

## Personal data

- Account and mailbox addresses in connection files, which are mode 0644, so
  other users of the host can read them.
- The account that consented, sealed with an `oauth-refresh` credential.
- Addresses and names in the effects in the records, as listed above.
- Message content, sealed, in held calls.
- Agent names in the records, held calls, taint and counts. Name an agent after
  its job rather than a person if you want none.

`whimsey log show` and `whimsey log export` print the records, which is where to
look for a person's address. A record cannot be edited.

## Sub-processors

None. No one receives data from Whimsey on behalf of its makers. AgentShield and
the providers are the ones you configure.

## Known limits

- The hash of a short text can be checked against guesses, so a record does not
  hide a one-word message from someone who can read the records.
- Fields that are not marked as content are recorded in clear, and may hold
  personal or sensitive text, such as a search or a page title.
- AgentShield sees the whole call. Protect it as you protect Whimsey.
- Go may copy memory it manages, so overwriting a secret reduces exposure and
  does not guarantee that no copy is left.
- A `keyfile` vault is protected if its files are copied without the key file,
  not against someone who controls the host.
- Someone who controls the host while the vault is unsealed can use every
  credential ([security](architecture/security.md)).
