# Short leases

This page is the contract for leases: lending an agent a credential for a short
time, for a tool that cannot go through a broker, such as `git` or the `aws`
command. It settles the sketch in
[DESIGN.md](../../DESIGN.md#leases-the-escape-hatch).

GitHub and AWS leases are built and `early`: they have run against the fake
GitHub, the fake AWS and a real AgentShield, never against GitHub or AWS.
Cloudflare leases are not built, and whether to offer them is not decided: what
this page says of them is a sketch. A connection of any connector but `github`,
`awss3` and `awslogs` that has a `[lease]` table is refused when it is loaded.

A lease is the one crossing of the rule that no credential reaches an agent.
What is lent is minted for the lease, narrow and short. A stored credential is
never lent.

## Who can lend

| Provider | What is lent | Narrowed by | Ends | Revoked by Whimsey |
|---|---|---|---|---|
| GitHub | a new installation token | repositories and permissions | 1 hour, fixed by GitHub | yes: `DELETE /installation/token`, with the lent token |
| AWS | a new role session: key ID, secret, session token | a session policy | 15 to 60 minutes | **no**: no call ends a session; the operator can deny it in IAM |
| Cloudflare (not built) | a new account token | permission groups on listed zones | the lease's end, as `expires_on` | yes: `DELETE /accounts/{account_id}/tokens/{id}` |
| Slack, Google, Microsoft, Atlassian, OpenAPI | nothing | | | |

A provider that cannot mint something narrow and short lends nothing.

A lent credential can do more than the tools can with the same bounds, because no
tool stands between. A lent S3 write session can replace an object, which
`put_object` cannot. A GitHub token with `contents = "write"` can push to any
branch the repository's own rules leave open. The approver is told this.

## Off until three things say otherwise

1. The shipped policy denies every tool that starts with `lease`, and an allow
   cannot override a deny in AgentShield. The operator must narrow that rule,
   for example to
   `call.tool.startsWith("lease") && call.server != "aws-support"`.
2. The agent's role must hold `<connection>:lease`.
3. The connection file must hold a grant that lists the agent.

Then every lease still **asks a person**: its floor is `ask`, which no policy can
lower.

## Grants

An agent does not compose permissions. It names a grant that the operator wrote
in the connection file.

```toml
# in an awss3 or awslogs connection
[[lease.grant]]
name        = "read-reports"
agents      = ["support-bot"]
max_minutes = 30
s3_read     = ["acme-reports/daily/"]
```

```toml
# in a github connection
[[lease.grant]]
name         = "push-fix"
agents       = ["fix-bot"]
max_minutes  = 30
repositories = ["acme/support"]
permissions  = { contents = "write" }
```

```toml
# in a cloudflare connection; not built
[lease]
credential = "cloudflare-lease-minter"
account_id = "0123456789abcdef0123456789abcdef"

[[lease.grant]]
name              = "edit-dns"
agents            = ["ops-bot"]
max_minutes       = 15
zones             = ["example.com"]
permission_groups = ["0123456789abcdef0123456789abcdef"]
```

A grant is never wider than the connection: its resources are within the
bounds, its GitHub permissions within `permissions_max`, and the agents it lists
are ones the connection admits. An AWS grant takes the same three resource kinds
as the AWS connectors and becomes a session policy by the same code: a grant of
an `awss3` connection names `s3_read`, `s3_write` or both, and one of an
`awslogs` connection names `log_groups`. Each `s3_read` or `s3_write` entry
begins with an entry of the same bound, each log group is one of the listed ones,
and the policy of one grant is at most 2048 characters. A grant of one provider
that names another's keys is refused.
`max_minutes` is 60 at most, at least 1, and 15 at least for AWS. A connection
has at most 32 grants. A grant that breaks any of this is refused when the file
loads.

No GitHub tool writes repository contents, so `permissions_max` takes
`contents = "write"` only on a connection that has a `[lease]` table.

A GitHub grant **must** name both `repositories` and `permissions`. A grant that
lacks either, or has an empty one, does not load: GitHub gives a token everything
the installation has when a field is left out.

### The Cloudflare minting token

Making a Cloudflare token needs a token that may make tokens. Cloudflare's
documentation does not say that such a token is limited to permissions it holds
itself, so treat it as able to take over the account. That is why it is a
separate credential that no tool call can use, why a grant's resources are zones
only, and why an operator who does not need Cloudflare leases should not add it.
A token Whimsey makes is never given a permission to make or change tokens.

## Asking

`whimsey.lease {connection, grant, minutes, reason}` over MCP, and
`POST /v1/connections/{connection}/lease` over HTTP. Policy sees the connection
as the server and `lease` as the tool. `reason` is at most 200 characters with no
control, direction or zero-width character, and is shown to the approver as the
agent's own words.

The effect, which is what a person approves: `grant`, `minutes`, the provider,
the grant's repositories and permissions written out, the agent's reason as
`agent_says`, and `warning`, Whimsey's own words that no tool stands between.
For AWS it is the role, the region, the actions and the grant's resources in
place of repositories and permissions, and the warning says that Whimsey cannot
revoke what is lent. Fewer than 15 minutes of an AWS grant is `bad_request`.
Its risk is `irreversible` and it is external, so no list of unattended tools
reaches it. The reason is recorded as a hash and a length. No key of the effect
matches AgentShield's secret-name pattern.

A lease is refused, without asking, when:

- the agent's session is **tainted**: it has read what someone else wrote, and a
  credential in its hands could be sent anywhere;
- the agent already holds a lease on the connection, or ten are live;
- it is over the limit of external writes, which a lease counts against.

A grant that does not list the agent is not found, as a connection is. All of
this is checked again when an approved call resumes. A resume by a tainted
session ends the held call and spends its approval, so that clearing the taint
does not bring it back. A call that was not resumed while the session was
tainted is judged by the taint at its resume, as a new request is.

### A lease is lent to the request that waited for it

Only a resume lends. An approval that AgentShield still holds open for a request
that was ended is not taken up by a new one:

- a new request on it is not held; it is `call_stale` until the approval is
  answered;
- once it is given, the next identical request spends it, lends nothing and is
  `call_stale`, and the one after that asks a person again.

`whimsey lease revoke --all` and `whimsey revoke` end the lease requests that
wait, in their held files, so that neither a restart nor a clock brings one
back. An ended request spends its approval when its agent next resumes it.
`lease revoke --all` ends every one; `revoke --connection` ends those of the
connections that use the credential, and those of a connection that is not
loaded. A lease being asked or issued at that moment lends nothing either. If a
held file cannot be written the command says so: do not approve that request.

## Issuing

After the approval is spent and the intent is on disk, in this order:

1. `mint` mints a new credential for this lease. It is never one that Whimsey
   uses itself and never one from a cache. An AWS session is named
   `lease-<call ID>`, so that AWS's own log ties its use to the lease, and is
   asked for the minutes that were approved, with a policy written from the
   grant.
2. The lease is sealed to disk in `leases/`, under a key derived as the held
   calls' is: ID, agent, connection, grant, end time, and what is needed to
   revoke it, or to deny it at the provider, and to recognise it.
3. `lease.issued` is recorded with the lease ID, grant, end time and the
   credential's fingerprint.
4. The answer carries the credential.

If 2 or 3 fails, Whimsey revokes what it minted where it can, answers an error
and sends nothing; a revoke that fails is kept in `leases/` and tried again.
Where it cannot be written there, because the vault is sealed or the disk
refuses it, the token is held in memory only: it is not logged or written
unsealed, and `lease list` does not show it. While the vault is unsealed, every
30 seconds it is sealed to `leases/` or else revoked, until GitHub has ended it.
If Whimsey stops first, it lasts until then.

If Whimsey stops between 1 and 2, the call is `outcome_unknown`; the credential
is lost and ends at the provider's own expiry (Cloudflare's token is named
`whimsey-lease-<call ID>` so that it can be found). A lease file with no
`lease.issued` record was never sent, and is revoked when the vault opens. The
lease ID is the call ID.

GitHub's answer is held to the grant: the token is for the selected
repositories asked for and no others, it has no permission beyond those asked
for but the `metadata: read` that GitHub adds, and it ends within an hour, with
ten minutes for a clock that differs. A token that fails this is revoked and not
lent. A token that Whimsey already knows, a stored secret or one of its own, is
not lent and is not sent back.

AWS's answer is held to what was asked: a temporary access key, three parts that
Whimsey does not already know, an `AssumedRoleId` that ends in this lease's
session name, and an expiry that is not past and is no later than the minutes
asked, with ten minutes for a clock that differs. A session that fails this is
not lent. Nothing can end it: nobody was given it, it ends when AWS ends it, and
the log says so.

The same holds when, between the approval and the answer, the connection
changes, `whimsey revoke` or `lease revoke` runs, the vault is sealed, the
session is tainted or the daily limit is reached: nothing is sent. Taint, the
seal, the revocations and the connection are looked at once more after the lease
is recorded, once a revoke of it that is under way has been answered. A lease withheld then is revoked and recorded as `lease.revoked` by
`withheld`; while the vault is sealed it is recorded at the next unseal, and if
Whimsey stops before that the lease is listed until its end. An AWS lease that
is withheld is recorded with the outcome `not_possible` and its file is removed,
as nobody holds its value.

For AWS the answer holds `access_key_id`, `secret_access_key` and
`session_token`, with the region, the actions and the resources.

The credential is **in that one answer and nowhere else**. The held call's stored
result holds the lease ID and end time only (`lease_id`, `lease_ends_ms`), so `whimsey.wait`, `GET
/v1/calls/{id}` and a second resume never return it. An answer lost on the way
is a lease nobody holds: ask again after revoking it.

Over MCP the answer is a tool result, so the credential enters the model's
context. That cannot be helped, and is one more reason a lease always asks.

## While it lives, and after

The lent values, all three parts of an AWS session, are known to the scanner until the lease ends, after a restart
too: they are loaded from `leases/` when the vault opens. They are removed from
every answer but the one that lends them. An argument that holds one is refused.

| Ends because | Then |
|---|---|
| its time is up | revoked where the provider can; `lease.expired` |
| `whimsey lease revoke <id>` or `--all` | revoked where the provider can; `lease.revoked` |
| `whimsey revoke` of the credential it came from | its leases are revoked first |
| the grant or connection is removed and the configuration reloaded | the same |

`lease.revoked` says `revoked`, `failed` or `not_possible`, and `by` what:
`operator`, `credential`, `configuration`, `restart`, `retry` or `withheld`. A
revoke is made, and a failed one retried, whether or not its record can be
written. A failed revoke is retried every 30 seconds, until the lease's own end and on to the provider's
expiry, since the value works until then; `whimsey lease list` reports it, it
counts against the limits of live leases, and the scanner knows the value for as
long. A GitHub revoke answered with 401 is `revoked`: the token no longer works.

A grant that is changed so that it no longer covers what was lent, one that no
longer lists the agent, a connection with another credential and a connection
that is removed all end their leases at the reload, or when the vault opens. For
an AWS lease another role or region does too, and "end" means that Whimsey
records `not_possible`, warns in `whimsey status` and lists the lease as
`not_revocable`: the session itself is untouched.

### Revoking an AWS lease

No AWS call ends one session, so revoking an AWS lease is `not_possible`.
`whimsey lease revoke` says so, prints a policy and exits 1, because Whimsey did
not end the session.

What the revoke **does**:

- records `lease.revoked` with the outcome `not_possible`;
- with `--all`, and with `whimsey revoke`, ends the lease requests that wait and
  the leases that are being made, so that nothing new is lent on an old approval;
- keeps the lease, listed as `not_revocable`, its parts recognised and counted
  against the limits, until five minutes past AWS's end of it;
- prints the policy below for the operator.

What it **does not do**:

- it ends no session: the credential works until its expiry;
- it writes nothing to IAM, as Whimsey has no permission to and asks for none;
- `whimsey revoke` erases the stored access key, which stops new sessions and
  leaves the lent one working. So does deactivating the key in IAM.

The operator can add the policy to the role:

```json
{"Version": "2012-10-17", "Statement": [{"Effect": "Deny", "Action": "*",
  "Resource": "*", "Condition": {"StringEquals":
    {"aws:userid": "<role id>:lease-<call ID>"}}}]}
```

It denies that session and no other, once IAM has spread the change. The value is
the `AssumedRoleId` that STS returned, which the lease file holds; the session
policy grants no `sts:AssumeRole`, so the session cannot take another name.
Whimsey has no permission to write IAM policy and asks for none. The console's
"Revoke active sessions" on the role is the other way: it cuts every session of
the role issued until then. `--all` and `whimsey revoke` print the policy for
each live AWS lease.

The expiry that AWS answers is the session's end. Where this host's clock is
ahead of AWS's, Whimsey does not take the session to have ended before the
minutes asked have passed here too.

`leases/` is not in a backup, as `held/` is not. A restored Whimsey neither
knows nor revokes the leases that were live: they end at the provider's expiry.

**A sealed or stopped Whimsey revokes nothing.** A lease then lasts to the
provider's expiry: for GitHub up to an hour, whatever its grant said. When the
vault opens again, leases past their end are revoked first, before any call is
served; the revokes get 30 seconds together, and what did not finish is retried.
A lease file that was changed stops the unseal, as a changed vault does: every
field of it is in the seal. A lease that the records name, that no record says
was revoked and whose file is gone is reported as a warning until the provider's
own end: it cannot be revoked.

## What the record can and cannot say

It says who asked, who approved, what was lent, until when and how it ended.
It cannot say what was done with the credential: that is in the provider's own
log. Nor can taint follow it: an agent that reads a hostile page **after** it was
lent a credential still holds it until the lease ends. A lease gives up the bounds on each call, the taint rules and the record of
effects, for the length of the lease.

## Packages

`internal/lease` (state) holds the sealed lease files
([format](formats/lease.schema.json)). `broker` runs the flow, `mint` mints and
revokes, `egress` sends. `record.schema.json` and the chain gain `lease.issued`,
`lease.expired` and `lease.revoked`.

## Tests

| Invariant | Test | Where |
|---|---|---|
| The shipped policies deny a lease, and it asks even where allowed | `TestLeasesAreDeniedThenAsk` | `shield` |
| Only a listed agent gets a grant, and a grant wider than its connection does not load | `TestAGrantStaysWithinItsConnection` | `config` |
| A GitHub grant without repositories or permissions, or with an empty one, does not load | `TestAGitHubGrantNamesBothBounds` | `config` |
| Revoking an AWS lease exits 1 and prints a deny for that session alone | `TestAnAWSLeaseRevokeNamesOneSession` | `broker` |
| A tainted session gets no lease, at the call and at resume | `TestNoLeaseForATaintedSession` | `broker` |
| What is lent is new: not the cached token and never a stored credential | `TestALeaseNeverLendsAStoredCredential` | `broker` |
| The value is in one answer: not in the record, the held call, a report or a second resume | `TestALeaseValueIsSentOnce` | `broker` |
| Nothing is sent if the lease was not sealed and recorded | `TestNoLeaseWithoutARecord` | `broker` |
| The value is recognised until the lease ends, across a restart | `TestALeaseValueStaysKnownAfterRestart` | `broker` |
| An overdue lease is revoked when the vault opens | `TestOverdueLeasesAreRevokedFirst` | `broker` |
| No approval given for a request serves after `lease revoke --all` or `revoke` | `TestARevocationEndsApprovedLeaseRequests` | `broker` |
| The approval of a request refused for taint does not serve once the taint is cleared | `TestATaintRefusedApprovalIsSpent` | `broker` |
| A lease file is sealed and a changed one is refused | `TestLeaseFilesAreSealed` | `lease` |
| An AWS grant is within the bounds, and its session policy names only the grant | `TestAnAWSGrantStaysWithinItsBounds`, `TestALeasePolicyHoldsOnlyTheGrant` | `connector` |
| An AWS session that is not as asked is not lent | `TestASessionThatIsNotAsAskedIsNotLent` | `mint` |
| What is revoked, removed or changed while an AWS lease is being made stops it | `TestARevokeDuringAnAWSIssueLendsNothing` | `broker` |
| An AWS approval lends once, and only what was shown | `TestAnAWSApprovalIsForWhatWasShown`, `TestOneAWSLeaseIsSentOnceByTwoResumes` | `broker` |
| The three parts of a session are in one answer and recognised, across a restart | `TestAnAWSLeaseValueIsSentOnce` | `broker` |
| An AWS lease file is sealed | `TestAnAWSSessionIsSealed` | `lease` |
| A Cloudflare lease token is for listed zones only and expires (not built) | `TestACloudflareLeaseIsZonesAndTime` | `mint` |

`TestNoSecretLeaves` keeps its promise: no **stored** credential is in any
answer, a lease's included.

### Attack scenarios

| Scenario | Stops because |
|---|---|
| A page the agent read tells it to ask for a lease and post it | a tainted session gets none |
| An agent asks for a grant of another agent, or edits `minutes` upward | the grant's list and its maximum |
| An agent reads its held call afterwards to get the value again | the stored result holds none |
| An agent writes its own lent token into an issue | the scanner refuses the argument |
| Two agents' requests, one approved: the other resumes it | a held call is bound to its agent |
| A lease is asked in a loop to flood approvers | one live lease per agent and connection, and the limits on held calls |
| An agent asks for more of AWS than a grant names | the grant's list, its minutes and a session policy written from the grant alone |
| A revoke of an AWS lease is taken to have ended it | the answer is `not_possible`, never `revoked`, and the lease stays listed |

## What this does not do

No lease of a stored API key, a sign-in or a service account. No renewal: a new
lease asks again. No IAM actions beyond the connectors' three resource kinds. No
writing credentials to files or environment for the agent.

## Unconfirmed

- That the `AssumedRoleId` STS answers is what `aws:userid` holds for the
  session, as AWS documents, so that the printed policy matches it; how long IAM
  takes to spread that policy; and that a session is refused from the expiry STS
  answered. None was tried against AWS.
- That a Cloudflare permission group for an account or user cannot take effect
  through a token whose resources are zones. It is checked on a real account
  before Cloudflare leases are called `verified`.
- That the value of an expired or deleted Cloudflare token stops working at once
  and not after a delay.
