# Connectors

A **connector** is the code for one provider. A **connection** is one configured
use of it. Connectors are pure: they validate, render an effect, build a request
and filter a response (see [decisions.md](decisions.md)).

Provider behaviour below comes from documentation, not from live accounts. Each
connector is labelled `early` until a live run has passed.

## What Whimsey must enforce

| Provider | The provider can narrow | Whimsey must enforce itself |
|---|---|---|
| GitHub App | installation token for chosen repositories (up to 500) and chosen permissions, 1 hour | repository and organisation allowlists, text limits, which tools exist |
| Slack bot | only the OAuth scopes granted at install, workspace-wide | channel allowlist, no direct messages, message size, rate, footer |
| Google (one user) | only the OAuth scopes granted; none limits recipients, labels or queries | recipients, attendees, labels, query form, sizes, rate |
| Generic REST | usually nothing | the operation allowlist, parameters, body, base URL |

Where the provider cannot narrow, a stolen access token would be broader than
the policy. Whimsey never hands one out, so the narrowing that matters is here.

## Rules for every tool

- A tool declares every effect key it may write. No key matches AgentShield's
  secret-name pattern, which is why a page is chosen with `page_cursor`.
- Arguments are validated against a schema subset: types, `required`, `enum`,
  string length, pattern, integer range, array length. Unknown keys are refused.
  No floating point numbers.
- No argument is a URL, a host, a header or a free path.
- Outbound text refuses control characters other than newline and tab,
  bidirectional controls and zero-width characters.
- Path values are one segment each and percent-encoded by `egress`; `.`, `..`,
  `/` and `%` are refused in them.
- A tool lists its result fields. Responses are filtered to the listed fields. `untrusted` is true for every
  tool that returns text someone else could have written.
- Only the content types a tool lists are read. A result over its cap (256 KiB
  unless the tool says less) is cut and marked `truncated`.
- Besides stored and minted secrets, `respond` replaces text shaped like a
  known token (GitHub, Slack, Google, AWS and Stripe prefixes, JWTs, private
  key blocks) and counts it in `redactions`.
- No tool follows a `next` link. A page is chosen by number or by a cursor value
  taken from the response.

## Connection file

One file per connection, `connections/<name>.toml`. Names are
`[a-z][a-z0-9-]{0,31}`; `whimsey` is reserved. Schema:
[formats/connection.schema.json](formats/connection.schema.json).

`connection_version` is the first 16 hex digits of SHA-256 over the file's
parsed content and the connector's version.

Every connection may set `base_url` (the default is the provider's own) and
`ca_file`. The origin must be one the credential was added with, so changing the
file alone sends nothing anywhere new.

## GitHub (`github`)

**Authentication:** a GitHub App owned by the customer. Whimsey signs a JWT with
the App key (RS256, at most 10 minutes) and asks for an installation token with
`repositories` set to the one repository of the call and `permissions` set to
what the tool needs, never more than `permissions_max`. Tokens are cached in
memory per (repository, permissions) until 5 minutes before expiry. Token text
is treated as opaque: no length or prefix is assumed.

**Host:** `https://api.github.com`, or an operator's own host.

```toml
schema = "whimsey.connection/1"
connector = "github"
credential = "github-app-key"
mode = "shared"
app_id = 123456
installation_id = 7654321

[bounds]
repos = ["acme/support", "acme/docs"]
permissions_max = { issues = "write", contents = "read", pull_requests = "write" }
internal_repos = ["acme/support"]      # private repositories: writes are not external
max_title = 256
max_body = 16000
footer = true                          # "Sent by agent <name> through Whimsey"
```

| Tool | Risk | Provider permission | Effect fields | Returns |
|---|---|---|---|---|
| `get_file` | read | contents:read | repo, path, ref | path, size, text (UTF-8 only) |
| `list_issues` | read | issues:read | repo, state, page | number, title, state, author, updated |
| `get_issue` | read | issues:read | repo, number | number, title, body, state, author, comments |
| `create_issue` | write | issues:write | repo, title, body | number |
| `comment_issue` | write | issues:write | repo, number, body | comment id |
| `get_pull_request` | read | pull_requests:read | repo, number | title, body, state, head, base, author |
| `create_pull_request` | write | pull_requests:write, contents:read | repo, title, body, head, base | number |

There is no delete, merge, force-push, settings or workflow tool. A connection
gets only the tools that `permissions_max` leaves room for. All repositories of
a connection have one owner, because an installation belongs to one account.
`max_title` is 256 and `max_body` 16000 when not set.

The effect holds everything that is sent: the repository in the connection's
spelling, every default (`state` is `open`, `page` is 1, an empty `ref` is the
default branch) and the body with its footer. `Check` turns the effect back into
arguments, renders them on the connection as it is at that moment and accepts
only the same effect.

**Arguments.** `get_file` takes a repository path: its segments are checked and
encoded one by one, and `.`, `..`, `\`, `%` and empty segments are refused.
`ref`, `head` and `base` are git branch names in ASCII, so that no name can pass
for another that looks the same. `head` cannot be `owner:branch`: a pull request
stays inside one repository. A title is one line with no space at either end,
because GitHub trims it.

**Bodies** are Markdown, and a body is refused if a reader on GitHub could see
less of it than the approver did:

- `<` before a letter, `!`, `/` or `?` (HTML, comments, `<link>`);
- images, and links whose text is only spaces and quote markers;
- links with a title: after `](` comes the address, with no space, `(`, `)`,
  `<`, `>` or `\` in it, and then `)`;
- link definitions and footnotes (`[label]:` at the start of a block);
- character references other than `&amp; &lt; &gt; &quot; &apos;`;
- `\` or `%` between two `$` in a paragraph (math can hide text and comments);
- a code fence followed by more than one word, or by a language GitHub draws
  (`math`, `mermaid`, `geojson`, `topojson`, `stl`);
- a table row with more cells than the table, which GitHub drops.

The rules hold inside code too, so that no difference between how Whimsey and
GitHub read code can hide anything. The cost: `vector<int>` must be written
`vector< int >`, `handlers[name](a, b)` as `handlers[name] (a, b)`, an address
with parentheses percent-encoded, and some shell and math snippets are
refused.

**Answers.** `list_issues` leaves pull requests out and says how many;
`get_issue` refuses the number of a pull request, so that `issues:read` alone
does not show one. `comments` is how many there are, not their text. `head` of
a pull request is `owner:branch`, so a fork shows as one. `get_file` refuses
directories, symlinks that leave the repository, submodules, files over
GitHub's content limit and anything that is not UTF-8 text. A write returns
only a number, and its result is not marked as untrusted.

**What this does not do.**

- A token narrowed to one repository still reads any public repository. Only
  the connection's `repos` list keeps a call from one.
- `comment_issue` also comments on a pull request: to GitHub it is an issue,
  and `issues:write` is enough.
- The approval of `create_pull_request` names the branches, not their commits.
  A push to `head` after the approval is part of the pull request.
- A link shows its text on GitHub; the approver reads its address too.
- A comment can start whatever bots and workflows of the repository react to.

## Slack (`slack`)

**Authentication:** a bot token stored as `api-key`.
**Host:** `https://slack.com` (`/api/<method>`).

```toml
schema = "whimsey.connection/1"
connector = "slack"
credential = "slack-bot"
mode = "shared"

[bounds]
channels = ["C0123456789", "C0987654321"]   # IDs, not names
internal_channels = ["C0123456789"]         # others, including Slack Connect, are external
direct_messages = false
max_text = 4000
footer = true
```

A channel ID starts with `C`, or with `G` for an older private channel. A name,
a user ID (`U`, `W`) and a direct message (`D`) are refused in the file and in a
call. `direct_messages = true` does not start. With no `internal_channels`
every write is external. `max_text` is 4000 when not set, and no more.

| Tool | Risk | Bot scope | Slack method | Effect fields | Returns |
|---|---|---|---|---|---|
| `list_channels` | read | channels:read, groups:read | users.conversations | — | the allowed channels the app is in: id, name, topic |
| `read_history` | read | channels:history, groups:history | conversations.history | channel, limit, cursor | user, text, ts, thread_ts; next_cursor |
| `read_thread` | read | channels:history, groups:history | conversations.replies | channel, ts, cursor | user, text, ts; next_cursor |
| `post_message` | write | chat:write | chat.postMessage | channel, text | ts |
| `reply_thread` | write | chat:write | chat.postMessage | channel, thread_ts, text | ts |

`limit` is 1 to 100 and 20 when not given; a thread is read 100 messages at a
time. There is no tool that uploads, searches, edits, deletes, reacts, invites
or opens a conversation.

**What the approver reads is what is posted.** The effect holds the text as a
person in the channel will see it, footer included. It is sent with `&`, `<`
and `>` escaped, so `<!channel>`, `<@U…>`, a link with other words on it and a
date arrive as those characters. `link_names`, `mrkdwn`, `unfurl_links`,
`unfurl_media`, `unfurl_app_links` and `reply_broadcast` are always false, so a
typed `@here` notifies nobody, `~struck~` text is not struck through and Slack
fetches no preview of an address. `blocks`, `attachments`, `username` and icons
are never sent. What is sent, escapes and footer counted, is at most 4000
characters, because Slack may split a longer message.

**Answers.** Slack answers 200 with `ok: false` for errors; the connector maps
`error` codes to Whimsey's codes and drops the text. Where a write's answer
does not say what happened (`fatal_error`, `internal_error`,
`service_unavailable`, or an answer with no readable `ok`), the call is kept as
`outcome_unknown`. History is given oldest first. `&lt;`, `&gt;` and `&amp;` in
what is read become the characters, so the secret search sees them. A direct
message or group direct message is never listed. A write returns only a
timestamp.

**What this does not do.**

- Slack's scopes are for the whole workspace. A stolen bot token is not held to
  the channel list; the app can also be left out of channels it should not see.
- A group direct message has an ID like a private channel's. If one is listed,
  and the app is in it, it is posted to. Grant no `im:` or `mpim:` scope.
- Whimsey does not ask Slack whether a channel is shared. A channel listed in
  `internal_channels` that is, or later becomes, a Slack Connect channel is
  still treated as internal.
- `:name:` is drawn as an emoji, a custom one as its image. An address is
  still a link a person can click, and one spelt with look-alike letters reads
  as the other.
- An app of the workspace that previews its own domains may still be told of
  such an address.
- A `thread_ts` that names no message may be posted as a new message.
- The list of channels and a page of history are one request each. More than one
  page of channels is reported, not followed.
- A number with a fraction anywhere in an answer makes it unreadable, as for
  every provider.
- Nothing here has run against Slack itself: the connector is `early`.

## Google (`gmail`, `gcalendar`)

**Authentication:** the OAuth refresh token of one user, from the customer's own
internal Google Cloud app, stored as `oauth-refresh`. No domain-wide
delegation: it would let the key read every mailbox.
**Hosts:** `https://gmail.googleapis.com`, `https://www.googleapis.com` (Calendar)
and `https://oauth2.googleapis.com` (token and revoke).
**Scopes:** `gmail.readonly`, `gmail.compose`, `gmail.send`, `gmail.modify`
(only if `modify_labels` is used), `calendar.events`.

Both connectors are `mode = "user"` and need `user` and `agents`.

```toml
schema = "whimsey.connection/1"
connector = "gmail"
credential = "gmail-support"
mode = "user"
user = "support@acme.example"
agents = ["support-agent"]

[bounds]
internal_domains = ["acme.example"]
send_to_domains = ["acme.example", "customer.example"]   # required; "*" must be written out
send_to_addresses = []
max_recipients = 5
labels = ["Support/*", "INBOX"]
search_from_labels = ["Support/*"]
max_subject = 200
max_body = 16000
footer = true
```

A Google connection with no recipient bound does not start.

**Addresses.** An address is `local@domain` in ASCII: local part
`[A-Za-z0-9._%+-]` with no leading, trailing or double dot; domain in
letters-digits-hyphen labels. No display names, quotes, comments, groups,
routes, IP literals or non-ASCII (use the punycode form in both the bound and
the call). Comparison is case-insensitive. Domains match exactly; subdomains are
listed separately. `to`, `cc` and `bcc` are separate arrays, and the limit and
allowlist apply to all of them together.

**Messages.** Whimsey writes the MIME itself: `From` is the connection's user,
headers come from the normalised values, the subject is RFC 2047 encoded when
not ASCII, the body is `text/plain; charset=utf-8`. No HTML, no attachments, no
extra headers.

| Tool | Risk | Effect fields | Returns |
|---|---|---|---|
| `search_messages` | read | label (from `search_from_labels`), words, from, newer_than_days, page_cursor | id, from, to, subject, date, snippet |
| `get_message` | read | id | headers above, plain text body, attachment names and sizes (never content) |
| `create_draft` | write | to, cc, bcc, subject, body | draft id |
| `send_message` | write | to, cc, bcc, subject, body, external_recipients | message id |
| `modify_labels` | write | id, add, remove | labels |

`search_messages` builds the query itself from these fields; there is no free
query. `get_message` checks the message carries an allowed label and returns
`not_found` otherwise. A draft obeys the same recipient bounds as a send.

| Tool (`gcalendar`) | Risk | Effect fields | Returns |
|---|---|---|---|
| `list_events` | read | calendar, from, to, page_cursor | id, title, start, end, attendees |
| `get_event` | read | calendar, id | the same, plus description and location |
| `create_event` | write | calendar, title, start, end, description, location, attendees, notify | id |

An invitation is mail: attendees obey the recipient bounds, and an event with an
external attendee is external. Bounds add `calendars = ["primary"]`.

## Generic REST (`openapi`)

**Authentication:** `header`, `bearer` or `basic` with an `api-key` entry, or
OAuth client credentials with an `oauth-client` entry. The token URL is sealed
in that entry and its origin is one of the entry's.

```toml
schema = "whimsey.connection/1"
connector = "openapi"
credential = "billing-api"
mode = "shared"
base_url = "https://api.billing.example"
document = "billing.openapi.json"
auth = { kind = "header", name = "X-Api-Key" }

[[operation]]
id = "getInvoice"
tool = "get_invoice"
fields = ["id", "amount", "status", "customer.name"]

[[operation]]
id = "createRefund"
tool = "create_refund"
external = true
fields = ["id", "status"]
limits = { "body.amount_cents" = { maximum = 5000 } }
```

The document is OpenAPI 3.0 or 3.1 in JSON, at most 16 MiB, at a path taken
from the connection file's directory. `base_url` is needed. `auth` is
`{ kind = "bearer" }`, `{ kind = "header", name = "…" }`,
`{ kind = "basic", username = "…" }` or `{ kind = "client-credentials" }`. A
connection takes no bound, and lists at most 128 operations.

**Operations**

- Only listed operations become tools. `fields` is needed; an empty list shows
  the agent nothing of the answer.
- Risk is `read` for GET and HEAD, `write` for POST, PUT and PATCH,
  `irreversible` for DELETE. `risk` in the file may raise it, never lower it.
- A GET or HEAD that reads as a change does not start until the connection sets
  its `risk`: an operation ID that begins with a verb such as `create` or `send`,
  or an ID or path holding one such as `delete`, `cancel` or `revoke`.
- `external` defaults to true for writes, and says nothing about a read.
- A listed operation that is missing or refused stops the connection. The error
  names every such operation and why (the first 20, then how many more).

**What is refused**

The argument schema is closed. A keyword the importer does not know refuses the
operation, so that nothing is left out unseen.

| Refused | Because |
|---|---|
| `$ref` outside the document, to nothing, back to itself, or with a constraint beside it | it cannot be read one way |
| `oneOf`, `anyOf`, `allOf`, `not`, `discriminator`, `const`, exclusive bounds, `multipleOf` and any other unknown keyword | the subset cannot hold it |
| `additionalProperties` other than `false`, an object with no properties, a list with no items, a schema with no type | it would accept anything |
| a number that is not an integer | no floating point numbers |
| `multipart`, form and other bodies without `application/json`; binary strings; a body on GET or HEAD | only JSON is sent |
| header and cookie parameters; `style` other than the default | no argument is a header |
| text whose format or name is a URL, host, header or path | the provider may follow it |
| a name that reads as a secret's | AgentShield hides it from the approver |
| `_method`, `X-HTTP-Method-Override` and the like | they turn a read into a write |
| a name outside `[A-Za-z_][A-Za-z0-9_-]*`, two that differ only in case, or `external`, `risk`, `tool`, `tool_version` | the effect could not be shown |
| a path with anything but plain segments and whole `{name}` ones | a value could change its shape |
| a summary or description holding a character that cannot be seen | the model would read what a person cannot |

Sizes: 2000 parts for one operation with every `$ref` followed, 1000 entries in
one object, arguments 12 levels deep, 500 values in an enum, patterns of 256
bytes and 200 of them in a connection, 300 characters of a description.

**Arguments and the effect**

Arguments are `{"path": {…}, "query": {…}, "body": …}`, each present only if the
operation has it. The effect holds `operation` (the ID), `endpoint` (method and
path template) and what was given of `path`, `query` and `body`. Records keep
`query` and `body` as a hash and a length.

- A path value is 1 to 256 characters of `[A-Za-z0-9._~@+=-]` with no dot at
  either end. It may not be what another path of the document says at that place,
  listed or not, in any case and with or without a suffix: with `/users/export`
  in the document, `get_user` cannot be given `export`.
- A query value is one line and not empty, and a query list is not empty: a
  provider may read either as no filter. A list sent as one value
  (`explode: false`) takes no value with a comma.
- Text in a body holds no control character but newline and tab, and nothing
  unseen.

`limits` name an argument as `path.id`, `query.status` or
`body.lines.amount_cents`; a list on the way means each item. `maximum`,
`minimum`, `maxLength`, `pattern` and `enum` can only tighten: where the
document is stricter, it holds. A limit that names no argument, sets nothing,
leaves no value or adds a second pattern stops the connection. A pattern must
match the whole value.

**Answers.** `application/json`, and the `+json` types the document lists for a
success. Every answer is marked untrusted, that of a write too.

**What this does not do.**

- `servers`, `security`, `callbacks` and defaults in the document are ignored. A
  parameter that is not given is not sent, and the provider applies its own
  default, which the approver does not see.
- A GET that changes something under a plain name is taken as a read. Raise its
  `risk`.
- An empty list or string in a body is sent as given, and the approver sees it.
  Whether the provider reads it as "all" is the provider's choice.
- Only paths the document has are kept apart. A value the provider treats
  specially without saying, such as `me`, is sent; a `pattern` limit can hold
  values to a form.
- A description is shown to the model as the document words it. Read the tools
  of a connection with `whimsey connector tools NAME` before serving them.
- A number with a fraction anywhere in an answer makes it unreadable, as for
  every provider.
- The provider is not asked to narrow anything: a stolen credential is not held
  to the listed operations.
- Nothing here has run against a real service: the connector is `early`.

## Later connectors

Microsoft 365, Jira and Confluence, AWS and Cloudflare come after v0.1. A new
connector adds a package under `internal/connector/`, a fake in `cmd/fakesaas`,
rows in this table and cases in the attack suite.

## Live self-test

`whimsey selftest --live --connection NAME` runs the connector's read tools, and
with `--write` one write followed by its undo (a comment then removed, a draft
then removed) against a test target named in the connection file under
`[selftest]`. It prints what each call returned in shape only and records the
date. It never runs in normal tests.
