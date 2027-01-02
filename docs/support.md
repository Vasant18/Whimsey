# Support and upgrade policy

Which versions get security fixes, how the files of the vault and the record
chain change, how a security fix reaches you and how to report a vulnerability.

Everything under "today" describes what the code, the build and the released
files do now. Where Whimsey does not do something yet, this page says so. A
number that the maintainer has not chosen is shown as **Proposed, owner to
confirm**.

## Which versions are supported

Today: The latest release is `v0.1.0`. It is the only release, and there is no
branch for fixes to an older one.

| Version | Security fixes |
|---|---|
| `0.1.x` | yes |

**Proposed, owner to confirm:**

| When | Versions that get security fixes |
|---|---|
| before 1.0 | the latest release only |
| from 1.0 | the latest minor release and the one before it, each for at least 6 months |

From 1.0, version numbers follow semantic versioning: a change that needs you to
do something comes only in a new major version. The end of support for a version
is announced in [CHANGELOG.md](../CHANGELOG.md) one minor release before.

## How file formats change

Today:

- A stored file carries a format name and a number. The lines of the record
  chain and of the helper's journal carry no name: the chain's number is in what
  is hashed, and a sealed secret is told apart by its `kind`.
- A release refuses a name, a number, a key or a record kind it does not know.
  It guesses nothing and converts nothing.
- No release has yet raised a number, and there is no conversion command.
- 0.2 reads the data folder, the configuration and the connection files of
  `v0.1.0`. You change nothing in them to upgrade.
- 0.2 adds keys and one record kind without raising a number. `v0.1.0` refuses
  them. So an upgrade can be a one-way step: see [Going back](#going-back).

| Format | Version | What it is | 0.2 against `v0.1.0` |
|---|---|---|---|
| `whimsey.config` | 1 | `whimsey.toml` | no change |
| `whimsey.connection` | 1 | a connection file | new connectors and the keys they need |
| `whimsey.vault` | 1 | the vault header | no change |
| `whimsey.entry` | 1 | a vault entry | a sign-in with Microsoft or Atlassian can seal two new keys, `body_format` and `client_auth` |
| `whimsey.record` | 1 | a record of the chain | a new kind, `call.guard`, written by Jira and Confluence calls |
| `whimsey.checkpoint` | 1 | a checkpoint of the chain | no change |
| `whimsey.keys` | 1 | the public checkpoint keys | no change |
| `whimsey.held` | 1 | a call that waits for a person | no change |
| `whimsey.lease` | 1 | a live lease, sealed | none; it is new in 0.3 |
| `whimsey.taint`, `whimsey.limits`, `whimsey.entries` | 1 | the state of the broker | no change |
| `whimsey.export`, `whimsey-export` | 1 | a break-glass export | no change |
| `whimsey-share` | 1 | a Shamir share | no change |
| `whimsey.backup`, `whimsey-backup` | 1 | a backup file | new |
| `whimsey.login` | 1 | the configuration of the login helper | new |
| `whimsey.login.journal` | 1 | the journal of the login helper | new |

0.3 adds the secret kind `aws-access-key` to `whimsey.entry` and
`whimsey.export`, and the connectors `awss3` and `awslogs`, the keys `region` and
`role_arn` and the bounds `s3_read`, `s3_write` and `log_groups` to
`whimsey.connection`, without raising a number. An earlier release refuses them,
and does not unseal a vault that holds an AWS access key. It also adds the
connector `cloudflare` and the bound `zones`, which an earlier release refuses in
the same way. A Cloudflare token is an `api-key`, so it changes no vault format.

GitHub leases, also 0.3, add the `[lease]` table to `whimsey.connection`, the
keys `lease_id` and `lease_ends_ms` to `whimsey.held` for a lease call, the
record kinds `lease.issued`, `lease.expired` and `lease.revoked` to
`whimsey.record`, and `write` for `contents` in `permissions_max` of a
connection that lends. An earlier release refuses each of them. Before going
back to one, revoke the live leases, which it neither knows nor revokes.

AWS leases, also 0.3, add `[lease]` to `awss3` and `awslogs` connections, the
grant keys `s3_read`, `s3_write` and `log_groups`, and the provider `aws` to
`whimsey.lease`. A release without them refuses the connection, and does not
start where `leases/` holds an AWS lease. AWS leases cannot be revoked: wait
until `whimsey lease list` shows none before going back.

The HTTP API is under the path `/v1`.

**Proposed, owner to confirm:** from 1.0 the rule of
[formats](architecture/formats.md#rules-for-all-formats) holds with no
exception: a change to a field raises the number, a release reads the number
before it for one release, and an explicit command moves the files. The vault
and the chain of a supported version can always be moved forward. Before 1.0 a
release may add to a format without a new number, and the change log says so.

## Upgrading

The steps are in [operate](operate.md#upgrade). Take a copy of your files first.

### Going back

`v0.1.0` has no `backup` command. Before you upgrade from it, stop the server
and copy the data directory, the connections directory and `whimsey.toml`. Keep
the copy as closely as you keep the originals, and the key file apart from it.

To go back, stop the server, install the old program and put the copy back.
That loses every record written after the copy. It also brings back credentials
as they were: a refresh token that a provider has replaced since then may no
longer work, and that credential needs `whimsey cred rotate`.

In one trial `v0.1.0` read a data directory that 0.2 had written, where no
Microsoft or Atlassian connection or credential had been added. No test repeats
this, so do not rely on it.

## How a security fix reaches you

Today:

1. The fix is made on the main branch.
2. A new release is tagged and published on the repository's releases page. It
   holds everything on the main branch, not the fix alone. The tag is signed,
   and GitHub shows it as verified.
3. [CHANGELOG.md](../CHANGELOG.md) says what changed.
4. You download the archive, check it against `SHA256SUMS` and install it over
   the old one.

Whimsey does not look for updates and does not tell you about one. Watch the
repository's releases. The programs are static, so a fix in Go or in a module
also reaches you only in a new release.

What this does not give you today:

- `SHA256SUMS` is not signed. It shows that a download is whole, not who made it.
- `v0.1.0` has no SBOM and no provenance statement. The build writes them from
  the next release on, and they stay unsigned until the release workflow runs.
- The release workflow has never run, and no hosted test runs on a change.
- The programs carry no code signature, so macOS does not know their maker.
- A signed tag vouches for the source, not for the archives beside it.
- No container image is published.

How to rebuild a release and compare it is in [release](release.md).

**Proposed, owner to confirm:**

| Step | Within |
|---|---|
| a first answer to a report | 3 working days |
| a fix for a critical or high severity flaw | 30 days |
| a fix for any other flaw | 90 days |

A security fix is named under a "Security" heading in the change log and in a
GitHub security advisory. The report becomes public when the fix is out, or
after 90 days, with credit to the person who reported it unless they ask not to
be named.

## How to report a vulnerability

Do not open a public issue. Use the repository's **Security** tab, then **Report
a vulnerability**. If that is not available, write to
vasantspujar018@gmail.com with "Whimsey security" in the subject. What to put
in a report, and what is in scope, is in [SECURITY.md](../SECURITY.md).

## What is decided and what is not

Decided, and true of the code today: unknown formats are refused, 0.2 reads the
files of `v0.1.0`, and reports go to the maintainer in private.

Not decided: how long a version is supported, how fast a fix comes, the rule for
format changes before 1.0, whether 0.2 raises the numbers of the formats it
added to, and how releases are signed. There is no paid support and no promise
of availability.
