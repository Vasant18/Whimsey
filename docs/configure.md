# Configure

Whimsey reads `whimsey.toml`, one file per connection, and nothing else. A key
it does not know, spelled exactly, stops the load. A relative path is taken from
the folder of the file that names it.

The file is `/etc/whimsey/whimsey.toml`, or the one named by `--config FILE` or
the `WHIMSEY_CONFIG` environment variable.

## whimsey.toml

| Key | Default | Meaning |
|---|---|---|
| `schema` | required | `"whimsey.config/1"` |
| `data_dir` | required | the vault, the record chain and held calls; a short path, because the operator's socket is inside it |
| `connections_dir` | required | the folder of connection files |
| `listen` | required | IP address and port for agents, such as `127.0.0.1:18100` |
| `public_url` | none | the `https` URL agents use, named in the OAuth resource metadata |
| `[tls] cert`, `key` | none | without them only a loopback address is served |
| `[agentshield] url` | required | the control plane, `https` |
| `[agentshield] plane` | `"whimsey"` | this data plane's name: a token's `aud` must hold it |
| `[agentshield] plane_token_file` | required | the token this plane proves itself with; others must not be able to read it |
| `[agentshield] issuer_keys` | required | `sha256:` fingerprints of the issuer keys that may sign agent tokens |
| `[agentshield] ca_file` | system roots | authority of the control plane's certificate |
| `[agentshield] timeout` | `"5s"` | 100ms to 1m; no answer in time means refusal |
| `[key] file` | none | the key file, for a vault made with `init --key keyfile` |
| `[taint] window` | `"1h"` | how long after reading others' content an agent's writes wait; 15m to 720h |
| `[limits] calls_per_minute` | 60 | per agent and connection, 1 to 100000 |
| `[limits] external_writes_per_day` | 20 | per agent, 0 to 100000 |
| `[limits] held_per_agent` | 20 | calls waiting for a person, 1 to 100000 |
| `[limits] held_total` | 200 | the same, over all agents |
| `[export] recipient_file` | none | the KRYPT public key `vault export` seals to; with no `[export]`, exports are refused |
| `[export] fingerprint` | none | that key's ID, 32 hex characters |

The JSON Schema is
[config.schema.json](architecture/formats/config.schema.json).

`reload` reads the connection files again. A change in `whimsey.toml` needs a
restart, and after a restart the vault is sealed unless it has a key file.

## Connection files

`connections/<name>.toml`. The name is `[a-z][a-z0-9-]{0,31}` and is what the
policy and the agent call it; `whimsey` is reserved. At most 100.

| Key | Meaning |
|---|---|
| `schema` | `"whimsey.connection/1"` |
| `connector` | `github`, `slack`, `gmail`, `gcalendar`, `outlook`, `outlookcalendar`, `jira`, `confluence` or `openapi` |
| `credential` | the name given to `whimsey cred add` |
| `mode` | `shared`, or `user` for one person's account |
| `user` | that person's address, for `user` mode |
| `agents` | the agents that may use it; left out means any agent the policy allows |
| `base_url` | the provider's address, for a self-hosted or test server; its origin must be one the credential was added with |
| `ca_file` | authority for that address |
| `unattended` | irreversible tools that may run without a person, if the policy allows them; leave it out |
| `[selftest] target` | the repository, channel, label or calendar that `selftest --live` reads |

`record_content = true` is not built and is refused.

### github

`app_id` and `installation_id`, and in `[bounds]`:

| Key | Default | Meaning |
|---|---|---|
| `repos` | required | `owner/name`, all of one owner |
| `internal_repos` | none | private repositories: a write there is internal; every other write asks a person |
| `permissions_max` | required | the most a token may ask: `issues`, `contents`, `pull_requests`, each `read` or `write`; `contents = "write"` only with a `[lease]` table |
| `max_title`, `max_body` | 256, 16000 | characters |
| `footer` | false | "Sent by agent NAME through Whimsey" on what is written |

#### Leases

A [lease](architecture/leases.md) hands an agent a new installation token for a
short time, for a tool that cannot go through Whimsey, such as `git`. It is off
until you do three things: narrow the shipped policy's `no-leases` rule, give
the agent's role `<connection>:lease`, and write a grant. Every lease still asks
a person.

```toml
[[lease.grant]]
name         = "push-fix"
agents       = ["fix-bot"]
max_minutes  = 30            # 1 to 60
repositories = ["acme/support"]
permissions  = { contents = "write" }
```

```toml
# in the AgentShield policy, in place of the rule named no-leases
[[rule]]
name   = "no-leases"
when   = 'call.tool.startsWith("lease") && call.server != "github"'
effect = "deny"
```

A grant names both `repositories` and `permissions`, within the connection's
`repos` and `permissions_max`. What is lent can do all that they allow: no tool
stands between. `whimsey lease list` shows what is live and `whimsey lease
revoke` ends it. A sealed or stopped Whimsey revokes nothing; GitHub then ends
the token within the hour.

### slack

| Key | Default | Meaning |
|---|---|---|
| `channels` | required | channel IDs, not names |
| `internal_channels` | none | a write there is internal; every other write asks |
| `max_text` | 4000 | characters, never more |
| `footer` | false | as above |

### gmail and gcalendar

`mode = "user"`, `user` and `agents` are needed.

| Key | Default | Meaning |
|---|---|---|
| `send_to_domains` | none | domains mail and invitations may go to; `["*"]` means everyone |
| `send_to_addresses` | none | single addresses; one of the two must name someone |
| `internal_domains` | none | recipients here do not count as external |
| `max_recipients` | 5 | `to`, `cc` and `bcc` together, 1 to 100 |
| `search_from_labels` (gmail) | none | only mail with one of these labels is searched and read |
| `labels` (gmail) | none | labels that may be put on or taken off |
| `calendars` (gcalendar) | required | calendar IDs; `primary` is the user's own |
| `max_subject` (gmail), `max_title` (gcalendar) | 200 | characters |
| `max_body` | 16000 | characters |
| `footer` | false | as above |

### outlook and outlookcalendar

Both are `early`. A connection names a `tenant` (the directory ID, in lower case)
and either `mode = "user"` with `user` and `agents`, which acts for the person
who signed in with `--provider microsoft`, or `mode = "shared"` with one
`mailbox`, which acts as an application with an `oauth-client` credential and
reaches that mailbox only. See
[connectors-microsoft.md](architecture/connectors-microsoft.md).

| Key | Default | Meaning |
|---|---|---|
| `send_to_domains`, `send_to_addresses`, `internal_domains`, `max_recipients`, `max_body`, `footer` | as for gmail | the same |
| `read_folders` (outlook) | none | folder IDs, as Graph gives them: a name such as `inbox` is refused. With none, nothing is read |
| `calendars` (outlookcalendar) | required | calendar IDs, as Graph gives them |
| `max_subject` (outlook), `max_title` (outlookcalendar) | 200 | characters, at most 255 |

Every invitation is held for a person, because Microsoft mails each attendee and
cannot be told not to.

### jira and confluence

Both are `early`: they have only met a fake Atlassian. A connection names the
site with `cloud_id` (the site's UUID, needed) and is `mode = "shared"`, for a
service account, or `mode = "user"` for one person's sign-in. Whimsey writes
every query itself, sends plain text only, and never sends an edit, a
transition, a delete or a mention. See
[connectors-atlassian.md](architecture/connectors-atlassian.md).

| Key | Default | Meaning |
|---|---|---|
| `cloud_id` | required | the site, as a UUID; it is in no argument and no answer |
| `projects` (jira) | required | project keys, such as `SUP`, at most 50; a key or an answer outside the list is refused |
| `internal_projects` (jira) | none | projects whose writes are not external. Do not list a Jira Service Management project: a comment there is visible to the customer |
| `issue_types` (jira) | none | issue type names `create_issue` may use, at most 20; with none, there is no `create_issue` |
| `spaces` (confluence) | required | space key to the space's numeric ID, as a table `[bounds.spaces]`, at most 20; Whimsey uses both and cannot check at start that they belong together, so copy them from the same page |
| `internal_spaces` (confluence) | none | space keys whose writes are not external |
| `max_summary` (jira) | 200 | characters, at most 255 |
| `max_title` (confluence), `max_body`, `footer` | 200, 16000, false | as above |

Every write is external unless its project or space is listed as internal, so
a forgotten line asks a person. A document is plain text in both directions.

### awss3 and awslogs

Both are `early`: they have only met a fake AWS. Each connection is for one
region and one role, is `mode = "shared"`, and names a stored
`aws-access-key`, whose one permission at AWS should be `sts:AssumeRole` on that
role. See [connectors-aws.md](architecture/connectors-aws.md).

| Key | Default | Meaning |
|---|---|---|
| `region` | required | a commercial region, such as `eu-west-1`; GovCloud and China regions are refused |
| `role_arn` | required | the role a session is made of |
| `s3_read` (awss3) | none | what may be listed and read, as `bucket/` or `bucket/prefix/`; with none, there is no `list_objects` or `get_object` |
| `s3_write` (awss3) | none | where new objects may be made, in the same form; with none, there is no `put_object` |
| `log_groups` (awslogs) | required | the log groups that may be read, by name |

No bound takes a wildcard. Together they must make a session policy of at most
2048 characters for each tool. Add the key with the addresses of STS and of the
service, one `--origin` for each:

```
whimsey cred add aws-support --kind aws-access-key \
  --origin https://sts.eu-west-1.amazonaws.com \
  --origin https://s3.eu-west-1.amazonaws.com \
  --origin https://logs.eu-west-1.amazonaws.com --file key.json
```

`key.json` holds `access_key_id` and `secret_access_key`; delete it afterwards.
Every `put_object` is external, so it waits for a person.

#### Lending an AWS session

An `awss3` or `awslogs` connection may lend an agent a role session for a short
time, for a tool such as the `aws` command. It is turned on as a
[GitHub lease](#leases) is: narrow the `no-leases` rule for the connection, give
the role `<connection>:lease`, and write a grant. Every lease asks a person.

```toml
[[lease.grant]]
name        = "read-reports"
agents      = ["support-bot"]
max_minutes = 30                        # 15 to 60
s3_read     = ["acme-reports/daily/"]   # within [bounds]; also s3_write
```

A grant of an `awslogs` connection names `log_groups` in place of `s3_read` and
`s3_write`. **Whimsey cannot revoke a lent session**: no AWS call ends one.
`whimsey lease revoke` says so, prints a role policy that denies that one session
and exits 1; see [leases](architecture/leases.md#revoking-an-aws-lease).

### cloudflare

It is `early`: it has only met a fake Cloudflare. A connection is
`mode = "shared"` and names a stored `api-key` that holds a Cloudflare API token
with `DNS Read` or `Cache Purge` on the listed zones. Make one connection and one
token for reading and another for purging. See
[connectors-cloudflare.md](architecture/connectors-cloudflare.md).

| Key | Default | Meaning |
|---|---|---|
| `zones` | required | each zone that may be used, as `name=id`: `example.com=` and the 32 hex digits of the zone ID |

```
whimsey cred add cloudflare-dns-read --kind api-key \
  --origin https://api.cloudflare.com --file token
```

Delete `token` afterwards. Every purge waits for a person. No record can be
created, changed or deleted.

### openapi

`base_url` and `document` (an OpenAPI 3.0 or 3.1 file in JSON) are needed, and
`auth`: `{ kind = "bearer" }`, `{ kind = "header", name = "X-Api-Key" }`,
`{ kind = "basic", username = "…" }` or `{ kind = "client-credentials" }`. Each
`[[operation]]` has:

| Key | Default | Meaning |
|---|---|---|
| `id` | required | the operationId in the document |
| `tool` | required | the name the agent sees |
| `fields` | required | the answer fields the agent may see; `[]` shows nothing |
| `risk` | by method | `read`, `write` or `irreversible`; may only raise |
| `external` | true for writes | whether a write leaves the organisation |
| `limits` | none | tighter bounds on arguments, such as `{ "body.amount_cents" = { maximum = 5000 } }` |

What the importer refuses is listed in
[connectors](architecture/connectors.md#generic-rest-openapi).

## whimsey-login.json

The login helper reads one file, strict JSON like every other: a key it does not
know, a repeated key or one that differs only in case stops it. The helper is a
separate program and takes no part of `whimsey.toml`. The JSON Schema is
[login.schema.json](architecture/formats/login.schema.json); a file to start
from is [examples/whimsey-login.json](examples/whimsey-login.json). The helper
holds no provider credential and no setting of the broker.

| Key | Default | Meaning |
|---|---|---|
| `schema` | required | `"whimsey.login/1"` |
| `agent` | required | the AgentShield agent the helper logs in as; one helper is one agent |
| `key_file` | required | that agent's private key, as `veilctl agent keygen` writes it; mode 0600, a file and not a link |
| `state_dir` | required | holds the journal; mode 0700 |
| `agentshield.url` | required | the control plane, `https` (`http` to a loopback address only) |
| `agentshield.issuer_keys` | required | `sha256:` fingerprints of the issuer keys a token may be signed with: the same as Whimsey's `issuer_keys`, 1 to 8 |
| `agentshield.ca_file` | system roots | authority of the control plane's certificate |
| `whimsey.url` | required | the Whimsey the helper forwards to, `https` (`http` to a loopback address only) |
| `whimsey.plane` | required | the name in the token's `aud`: Whimsey's `[agentshield] plane` |
| `whimsey.ca_file` | system roots | authority of Whimsey's certificate |
| `scopes` | required | what every token asks for, as `connection:tool`, at most 32 |
| `all_scopes` | `false` | `true` asks for a token that is not narrowed below the agent's roles; refused together with `scopes`, and one of the two is needed |
| `ttl_s` | 300 | a token's life in seconds, 60 to 900 |
| `listen` | `127.0.0.1:18109` | for `serve`: a loopback IPv4 address and a port, and nothing else |
| `client_secret_file` | none | for `serve`: the pairing secret the client sends; mode 0600; made by `whimsey-login pair` |

`url` and `ca_file` are the only destinations: no request, redirect or answer
can change them. A key file or a pairing secret that others can read is
refused at start.

## Fixed limits

These are not settings: a request body of 256 KiB; 64 requests and 32 long
polls at once, of which one agent has 8 and 4; 8 calls under way per
connection, 4 per agent; a result of 256 KiB, cut and marked `truncated`;
30 seconds for a provider to answer.

## The AgentShield policy

Whimsey has no policy of its own. Start from `whimsey policy print`, give each
agent's role the permissions it needs as `<connection>:<tool>`, and run
`whimsey policy check FILE` before you load it. It reports a policy that lets
an irreversible tool run unasked, that lacks the floor rule, or that lets one
person release the vault. See [policy](architecture/policy.md).
