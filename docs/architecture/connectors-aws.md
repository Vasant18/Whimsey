# Connectors: Amazon S3 and CloudWatch Logs

This page is the contract for two connectors, `awss3` and `awslogs`, in the form
of [connectors.md](connectors.md). Both connectors are built and both are
`early`: they have met only the fake, and no AWS account. What this page says
about AWS comes from AWS's documentation; what could not be confirmed there is
listed under [Unconfirmed](#unconfirmed).

There are two connectors because a connection has one provider host: S3 at
`s3.<region>.amazonaws.com`, Logs at `logs.<region>.amazonaws.com`.

## What AWS can narrow, and what Whimsey does

| AWS can narrow | Whimsey does |
|---|---|
| A role session takes a session policy. What the session may do is what the role allows **and** the policy allows, never more | Mints a session for each connection and tool, with a policy naming that tool's actions on the connection's listed resources |
| A session lasts 900 seconds or more | Asks for 900, the least there is |
| No call ends one session. An operator can deny one session name by a role policy; the console's "Revoke active sessions" denies every session of the role | Keeps sessions short and cached only in memory; `whimsey revoke` erases the access key and says that AWS still holds it |
| A role decides who may assume it | Holds one access key whose only permission is `sts:AssumeRole` on that role |

So the rule of the design holds: AWS can mint narrower and shorter, and Whimsey
mints. The bounds are still mandatory, because they are what the session policy
is written from.

## Authentication

The vault holds one long-term access key of an IAM user, as a new secret kind
`aws-access-key`: `access_key_id` and `secret_access_key`. A temporary key, which
starts `ASIA`, is refused. Its destinations are
`https://sts.<region>.amazonaws.com` and the host of the service.

For a call, `mint` writes the session policy and sends `AssumeRole` (query protocol, version `2011-06-15`) to
the regional STS endpoint, signed with that key:

- `RoleArn` from the connection file.
- `RoleSessionName` `w-<connection>`, cut to 64 characters, so that AWS's own
  log names the connection.
- `DurationSeconds` 900.
- `Policy`, the session policy. No `PolicyArns`.

The answer is XML. It is read strictly: a size cap, no document type or
directive, a depth cap, and one of each element that is used. The access key ID,
secret, session token and expiry are kept in memory until one minute before they
expire, and are forgotten when the vault seals. A session is kept under a hash of
all it was made from: the connection and its version, the tool, the policy, the
role, the region, the address of STS, the CA file and the stored key. So a
changed bound, a rotated or replaced key and a key that was removed are never
served by an old session. A session that AWS refuses a request of is dropped. The
scanner knows each of the three parts.

Every request to AWS is signed with Signature Version 4 in a new package
`internal/sigv4`: a pure function of the request, the time, the region, the
service and the key. Only `egress` and `mint` call it with a key. The session
token goes in `X-Amz-Security-Token`, which is signed. S3 requests also carry
`x-amz-content-sha256`. S3 paths are encoded once and other services' paths as
the signing rules say; the package is tested against the worked examples AWS
publishes.

`egress` today attaches one header holding one string. It gains a second shape,
a signing token of three parts, with the same seal of origins as the first, and
a connector says `sigv4` and the service name where it now says how a bearer
token is sent. The connector still never sees a credential.

### Session policies

A session policy is written from the bounds and the tool, and **from nothing the
agent sent** (`internal/connector/aws.go`). In a policy's `Resource`, `*` and `?` are wildcards, so an object
key in it could widen it; and one policy per tool can be cached. A bound that
holds `*`, `?` or `$` is refused when the connection loads. A policy over 2048
characters is refused then too. If AWS answers that the packed policy is too
large, the call fails; it is never sent again without the policy.

| Tool | Action | Resource |
|---|---|---|
| `awss3.list_objects` | `s3:ListBucket`, one statement for each listed bucket, with an `s3:prefix` condition of its listed prefixes; no condition where the whole bucket is listed | that bucket |
| `awss3.get_object` | `s3:GetObject` | `arn:aws:s3:::<bucket>/<prefix>*` for each `s3_read` entry |
| `awss3.put_object` | `s3:PutObject` | the same for each `s3_write` entry |
| `awslogs.filter_events` | `logs:FilterLogEvents` | `arn:aws:logs:<region>:<account>:log-group:<name>:*` for each listed group |

The account number is the one in the role's ARN.

## Connection files

```toml
schema     = "whimsey.connection/1"
connector  = "awss3"
credential = "aws-support"
mode       = "shared"
agents     = ["support-bot"]
region     = "eu-west-1"
role_arn   = "arn:aws:iam::123456789012:role/whimsey-support"

[bounds]
s3_read  = ["acme-reports/daily/"]
s3_write = ["acme-agent-drop/inbox/"]
```

```toml
connector = "awslogs"
# schema, credential, mode, agents, region, role_arn as above

[bounds]
log_groups = ["/ecs/support", "/ecs/billing"]
```

- `region` is a commercial region, `^[a-z]{2}-[a-z]+-[0-9]$`, and does not start
  `cn-`. GovCloud and China regions are refused.
- `role_arn` matches `^arn:aws:iam::[0-9]{12}:role/[\w+=,.@/-]{1,128}$`.
- An `s3_read` or `s3_write` entry is `bucket/` or `bucket/prefix/`. It ends
  with `/`, so that `daily/` never admits `daily-private/`. A bucket name with a
  dot is refused.
- `base_url` and `ca_file` are as for other connectors, and are how the tests
  reach the fake. With a `base_url`, STS is asked there too.
- A tool with no bound of its kind is not offered. No wildcard bucket or group
  can be written.

The new keys are `region` and `role_arn`; the new bounds `s3_read`, `s3_write`
and `log_groups`. They are added to
[formats/connection.schema.json](formats/connection.schema.json) with the code,
and `aws-access-key` to [formats/secret.schema.json](formats/secret.schema.json),
as [formats](formats.md#rules-for-all-formats) allows.

## `awss3`

Each bound makes its tools: `s3_read` gives `list_objects` and `get_object`,
`s3_write` gives `put_object`, and a connection with neither is refused.

| Tool | Risk | External | Arguments | Result |
|---|---|---|---|---|
| `list_objects` | read | no | bucket, prefix | keys with size and time, sub-prefixes, `more`, `skipped` |
| `get_object` | read | no | bucket, key | size, text |
| `put_object` | write | yes | bucket, key, text (at most 64 KiB) | key, ETag |

- `bucket` is one of the listed ones. `prefix` and `key` begin with a listed
  prefix of that bucket. Both are always given; `prefix` is `""` only where the
  whole bucket is listed. A prefix may end in `/` or part way through a segment.
- A key is at most 20 segments and 1024 bytes. A segment is
  `[A-Za-z0-9._=-]+` and is not `.` or `..`. An object whose key does not fit is
  not listed and is counted in `skipped`, and cannot be read.
- Requests use path-style addresses, so that one host per region is the only S3
  destination ([decision](decisions.md#amazon-s3-is-addressed-by-path)).
- `list_objects` is `GET /<bucket>?list-type=2` with `delimiter=/` and at most
  100 keys. The XML is read as strictly as the STS answer, and it has to name
  the bucket and prefix that were asked for. No continuation token is returned.
  Keys are asked for as they are, not URL-encoded: a bucket that holds a key XML
  cannot carry (a control character) makes the listing that reaches it fail.
- `get_object` returns text only: valid UTF-8, no NUL, no `Content-Encoding`,
  and at most 256 KiB. A larger or binary object is refused, not cut. The limit
  is on the result as it is written, so text with many line breaks or quotes has
  to be somewhat smaller. An object is read if its content type is one of the
  usual text types, `application/octet-stream` or `binary/octet-stream`, with no
  character set other than UTF-8 or ASCII; any other type is refused. What it
  returns is written by others, so it taints the agent's session.
- `put_object` creates and never replaces: it sends `If-None-Match: *`, and an
  object that exists is an error. It sends no ACL, tag or storage header, and
  the content type `text/plain; charset=utf-8`. It counts as an external write:
  a bucket may be public, or read by something that acts on what it finds.
  The result is the key and the ETag. S3 answers `412` where the key is taken,
  which is `upstream_error` (`PreconditionFailed`). In a versioned bucket a key
  whose current version is a delete marker counts as free; the older versions
  stay.

## `awslogs`

| Tool | Risk | External | Arguments | Result |
|---|---|---|---|---|
| `filter_events` | read | no | log_group, minutes (1 to 1440), filter (optional), limit (1 to 100, 50 if not given) | events with time, stream and message, `more`, `cut` |

`POST /` with `X-Amz-Target: Logs_20140328.FilterLogEvents`, the time window
ending when the request is sent, not when the call was shown to an approver.
AWS returns the oldest events of the window first. `filter` is at most 200 characters and is AWS's filter pattern: it
chooses among the events of the group named and reaches nothing else.
`unmask` is never sent, and the session has no `logs:Unmask`. A message is cut at
4 KiB, once it has been searched for secrets, and counted in `cut`. A page can be empty while there is more: `more` says
so. Log lines are written by whatever logs, so they taint the session.

## What the operator creates at AWS

1. A role with only the listed buckets, prefixes and log groups, and no `iam:`
   or `sts:` permission.
2. An IAM user with one permission, `sts:AssumeRole` on that role, and one
   access key. The role trusts that user.
3. `whimsey cred add` with the key.

Whimsey cannot check the role or the user. A role wider than the bounds is still
narrowed by the session policy; a **user** wider than this is not, because the
access key can be used without Whimsey.

## The fake provider (`internal/fakeaws`)

`cmd/fakesaas --only aws --aws-key-out FILE` serves STS, S3 and Logs. It checks
every signature and the session token, refuses an expired session, and **enforces
the session policy it was given**, for the actions and resources these connectors write.
It takes a role policy that denies one session by its `aws:userid`. It holds a
bucket, a prefix and a log group that the role allows and no connection lists,
so that a policy that is too wide shows. It can answer with XML that has a
document type, repeats an element or is too deep, with a redirect, with a
refusal of the policy or the clock, with no answer to a put, and with the
session's own credential in an object or a log line. It reads a filter pattern as
a plain substring, and reads a policy only in the form these connectors write.

## Tests

| Invariant | Test | Where |
|---|---|---|
| Signatures match the published examples, and a changed header, path, query or body changes them | `TestSignatureVersion4Examples` | `sigv4` |
| A session is asked for with a policy naming only that tool's actions and the listed resources | `TestTheSessionPolicyHoldsOnlyTheBounds` | `mint` |
| No argument of a call changes a session policy | `TestNoArgumentReachesASessionPolicy` | `broker` |
| A bound with a wildcard or variable, or a policy too long, is refused at load | `TestAWildcardBoundIsRefused` | `config` |
| What is read from AWS taints the session | `TestReadingFromAWSTaints` | `broker` |
| A change to a connection's bounds is never served by a cached session | `TestAChangedBoundMakesANewSession` | `mint` |
| A packed-policy refusal fails the call and is not retried without the policy | `TestNoSessionWithoutAPolicy` | `mint` |
| An STS or S3 answer with a directive, a repeated element or too much depth is refused | `TestHostileXMLIsRefused` | `awsxml` |
| A key or prefix outside the bounds, or with `..`, is refused before any request | `TestObjectKeysStayInTheirPrefix` | `awss3` |
| `put_object` cannot replace an object | `TestPutNeverReplaces` | `awss3` |
| The long-term key and a session's three parts appear in no response, log or record | `TestNoAWSCredentialLeaves` | `broker` |
| A signed request is never sent to an origin the key was not added with | `TestSigningKeepsTheSeal` | `egress` |

The XML reader is a small package, `internal/awsxml`, that `mint` and `awss3`
share.

### Attack scenarios

| Scenario | Stops because |
|---|---|
| A call asks for a bucket or log group the role allows and the connection does not list | the bound, and the session policy behind it |
| A key climbs out of its prefix with `..`, an encoded slash or a lookalike | the segment rule |
| A log line tells the agent to write what it read into the drop bucket | the session is tainted and the write waits for a person |
| A prompt asks the agent to overwrite a report | `If-None-Match` and no write bound on the report's prefix |
| The fake answers STS with a redirect or with XML that defines entities | no redirect is followed; the directive is refused |
| A session is used after its connection is narrowed, after AWS revokes it and after `whimsey revoke` | the narrowed connection makes a new session, and an erased key is offered nothing |

## Refusals

A bound is `bound_violation`. An STS refusal, a signature refusal or a clock too
far from AWS's is `upstream_error`. Another refusal by S3 or CloudWatch Logs has
the code of its status, as for any provider. Each carries AWS's error code in the
message if it is one of a listed set (`internal/connector/aws.go`), and no other
words of AWS's. A write whose answer is lost is `outcome_unknown` and is not sent
again.

## Limits

One region and one role per connection. 100 keys or events a call, 256 KiB an
object, 64 KiB written.

## Lending a session

A connection of either connector may also have a `[lease]` table, with grants
that lend an agent a session for a tool such as the `aws` command. It is off
until the operator turns it on, and Whimsey cannot revoke what it lends; see
[leases](leases.md). The role needs nothing more for it.

## What this does not do

- No other AWS service, no delete, no copy, no presigned address, no multipart
  upload, no object ACL.
- No `GetSessionToken` and no `GetScopedCredentials`. The second narrows only
  temporary credentials and can revoke no more than the first.
- It does not stop a bucket or log group policy, written by its owner, from
  granting the session something the session policy does not.
- It does not recognise a secret in a log line that it neither holds nor knows
  the shape of.
- It does not put to a bucket with Object Lock retention, which wants a checksum
  header Whimsey does not send.

## Unconfirmed

- How far a clock may be from AWS's before a signature is refused. The fake
  takes 15 minutes.
- Whether a resource policy that names the session's own ARN is outside the
  session policy, as AWS's evaluation rules are commonly read.
- That S3 honours `If-None-Match: *` for every general purpose bucket. AWS's
  [user guide](https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes.html)
  says that `PutObject` does, with `412` where the key is taken, and names no
  kind of bucket that does not. No live bucket was tried.
- The exact `s3:prefix` condition a delimited listing needs. The fake is written
  from the documentation and the live run settles it.
- That the resource of `FilterLogEvents` is matched by
  `log-group:<name>:*` for every log group.
- That `FilterLogEvents`, `ListObjectsV2` and `AssumeRole` answer in the forms the
  fake writes, apart from what the API references show.
