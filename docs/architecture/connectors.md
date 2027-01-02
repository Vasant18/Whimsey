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
| Microsoft 365, delegated (`early`, 0.2) | scopes by kind of data; the person's own reach; nothing on recipients | mailbox, folders, recipients, attendees, calendars, sizes, plain text, rate |
| Microsoft 365, app-only (`early`, 0.2) | tenant-wide unless an Exchange role assignment limits it to some mailboxes | the one mailbox, then the same as delegated |
| Jira and Confluence (`early`, 0.2) | scopes by kind of data and operation, site by cloud ID; **no** project or space in a scope | projects, spaces, issue types, search form, plain documents, no delete, update or transition |
| Amazon S3 and CloudWatch Logs (`early`, 0.3) | a role session with a session policy, 15 minutes or more | buckets, prefixes, log groups, key form, sizes, text only, no replace or delete |
| Cloudflare (`early`, 0.3) | a token with chosen permissions on chosen zones | zones, hosts and paths of a purge, no record changes |

Where the provider cannot narrow, a stolen access token would be broader than
the policy. Whimsey never hands one out, so the narrowing that matters is here.

## Rules for every tool

- A tool declares every effect key it may write. No key matches AgentShield's
  secret-name pattern, which is why a page is chosen with `page_cursor`.
- Arguments are validated against a schema subset: types, `required`, `enum`,
  string length, pattern, integer range, array length. Unknown keys are refused.
  No floating point numbers.
- No argument is a URL, a host, a header or a free path.
- A number in an answer is shown as it was written, fractions, exponents and
  large integers included. One over 64 characters, or with an exponent over 400
  either way, is left out and counted. Arguments and effects take 64-bit
  integers only.
- Outbound text refuses control characters other than newline and tab,
  bidirectional controls and zero-width characters.
- Path values are one segment each and percent-encoded by `egress`; `.`, `..`,
  `/` and `%` are refused in them.
- A tool lists its result fields. Responses are filtered to the listed fields. `untrusted` is true for every
  tool that returns text someone else could have written.
- Only the content types a tool lists are read. A result over its cap (256 KiB
  unless the tool says less) is cut and marked `truncated`. An answer of over
  250,000 values is not read, and one whose listed fields hold over 100,000 is
  refused with that count: millions of small values would take the broker's
  memory. Answers over 256 KiB are read one at a time, for the same reason.
- Besides stored and minted secrets, `respond` replaces text shaped like a
  known token (GitHub, Slack, Google, AWS, Stripe and Cloudflare prefixes, JWTs,
  private key blocks) and counts it in `redactions`.
- Text is cut only after that search, since a part of a token has no shape. A
  connector never shortens text itself: it names the length of a field, and
  `respond` cuts there and counts it in `cut`.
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

A connection may also [lend](leases.md) a new installation token for the
repositories and permissions of a grant. That token is never taken from the
cache or put in it. Only such a connection may name `contents = "write"` in
`permissions_max`: no tool writes contents.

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
- images, and links whose text shows nothing: spaces, quote markers, math that
  draws nothing (`${}$`), and emphasis or strikethrough marks around those;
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
- Nothing here has run against Slack itself: the connector is `early`.

## Google (`gmail`, `gcalendar`)

**Authentication:** the OAuth refresh token of one user, from the customer's own
internal Google Cloud app (a desktop-app client), stored as `oauth-refresh`. No
domain-wide delegation: it would let the key read every mailbox.
**Hosts:** `https://gmail.googleapis.com`, `https://www.googleapis.com` (Calendar)
and `https://oauth2.googleapis.com` (token and revoke). All three are origins of
the credential.
**Scopes:** `gmail.readonly`, `gmail.compose`, `gmail.send`, `gmail.modify`
(only if `modify_labels` is used), `calendar.events`. The sign-in asks for no
others, plus `openid email` to learn who consented.

**Sign-in:** `whimsey cred add` ([CLI](cli.md)). The account named with
`--account` must be the one that consented, exactly the scopes asked must be
granted, and the account is sealed with the credential: a connection whose
`user` is another address is refused before the token is offered.

Both connectors are `mode = "user"` and need `user` and `agents`.

```toml
schema = "whimsey.connection/1"
connector = "gmail"
credential = "google-support"
mode = "user"
user = "support@acme.example"
agents = ["support-agent"]

[bounds]
internal_domains = ["acme.example"]
send_to_domains  = ["acme.example", "customer.example"]   # "*" alone means everyone
send_to_addresses = []
max_recipients = 5
labels = ["INBOX", "UNREAD", "Label_200"]   # may be put on or taken off
search_from_labels = ["Label_100"]          # may be searched and read
max_subject = 200
max_body = 16000
footer = true
```

A Google connection starts only with a recipient bound: `send_to_domains` or
`send_to_addresses` lists someone. `"*"` stands alone in `send_to_domains` and
is never an internal domain. `max_recipients` is 5 when not set, from 1 to 100,
and counts `to`, `cc` and `bcc` (or the attendees) together.

**Addresses.** An address is `local@domain` in ASCII: local part
`[A-Za-z0-9._+-]` with no leading, trailing or double dot; domain of two or more
letters-digits-hyphen labels, the last not a number. No display names, quotes,
comments, groups, routes, IP literals, non-ASCII (use the punycode form in both
the bound and the call), and no `%` or `!`, which some mailers read as another
destination. Comparison ignores case. Domains match exactly; subdomains are
listed separately. An address listed twice in one call is refused.

**Labels** are named by ID, as the Gmail API names them on a message: `INBOX`,
`UNREAD`, or `Label_123` for a label of the user's own (the ID is what
`users.labels.list` shows, not the name). The two lists are separate:

- `search_from_labels`: a message is searched and read only if it has one of
  them. With none, there is no `search_messages` and no `get_message`.
- `labels`: what `modify_labels` may put on or take off. A label of
  `search_from_labels` can never be put on a message, so a change of labels
  never widens what an agent reads. `TRASH`, `SPAM`, `DRAFT`, `SENT` and `CHAT`
  cannot be listed.

**Messages.** Whimsey writes the MIME itself: `From` is the connection's user,
headers come from the checked values, the body is `text/plain; charset=utf-8` in
base64. A subject that is long or not ASCII is written as RFC 2047 encoded
words; one that holds `=?` is refused, since a mail program would decode it. No
HTML, no attachments, no other headers.

| Tool (`gmail`) | Risk | Effect fields | Returns |
|---|---|---|---|
| `search_messages` | read | label, words, from, newer_than_days, page_cursor | message IDs, next_cursor |
| `get_message` | read | id | id, from, to, cc, bcc, date, subject, plain text body, attachment names and sizes (never content) |
| `create_draft` | write | from, to, cc, bcc, subject, body, external_recipients | draft id |
| `send_message` | write | the same | message id |
| `modify_labels` | write | id, add, remove | the message's labels that the connection names |

`search_messages` builds the query itself: the label is a parameter of its own,
each word is quoted and holds no space, quote, bracket or colon, and `from` is
an address or a domain. There is no free query. Gmail answers a search with IDs
only, so a message is read with `get_message`. A message without an allowed
label answers `upstream_not_found`, in the words used for a message that is not
there. Only `text/plain` parts are read; a message with only HTML says so. A
draft obeys the same recipient bounds as a send and is external in the same way.
`footer = true` puts the footer on the body in the effect.

```toml
[bounds]
internal_domains = ["acme.example"]
send_to_domains = ["acme.example", "customer.example"]
calendars = ["primary"]
max_title = 200
max_body = 16000
footer = true
```

| Tool (`gcalendar`) | Risk | Effect fields | Returns |
|---|---|---|---|
| `list_events` | read | calendar, from, to, page_cursor | id, title, start, end, attendees; next_cursor |
| `get_event` | read | calendar, id | the same, plus description and location |
| `create_event` | write | calendar, title, start, end, description, location, attendees, notify, external_attendees | id |

A calendar is one the connection lists, by ID. `start` and `end` are both dates,
or both times with an offset from UTC; `from` and `to` are times at most a year
apart. An invitation is mail: attendees obey the recipient bounds. An event is
external if an attendee is outside `internal_domains`, **whether or not Google
mails them** (`notify`), or if the calendar is not the user's own (`primary` or
their address), since who reads it is not known. `sendUpdates` is always said,
and guests may not invite others, change the event or add themselves. No
recurrence, conference, attachment or reminder is set. A title, description or
location that HTML would show as something else (a tag, a comment, a character
reference) is refused, because Google Calendar may read a description as HTML.

**What this does not do.**

- Google's scopes cover the whole mailbox and every calendar. A stolen token is
  not held to any bound here.
- An address may be a group or an alias that sends on to anyone, and one in an
  internal domain counts as internal. Whimsey does not ask Google who is behind
  it. Where that matters, leave `internal_domains` unset, so that every send and
  invitation asks a person.
- A domain spelt with look-alike ASCII letters reads as another. With `"*"`
  the approver is the only check.
- Two connections of one account do not know each other's labels: a label one
  may put on can be one the other reads.
- `modify_labels` does not check which message it changes; an agent that has
  the ID of a message it may not read can still archive or mark it.
- An event alone on the user's own calendar asks nobody, though others may have
  been given sight of that calendar.
- `notify = false` sends no mail, but Google may still show the event on an
  attendee's calendar.
- Rate limits answered as 403 are reported as `upstream_forbidden`.
- A sign-in that is refused leaves the app's access at Google; remove it in the
  account's settings.
- Nothing here has run against Google itself: both connectors are `early`.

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
- A query value is one line and not blank, and a query list is not empty: a
  provider may read either as no filter. A list sent as one value
  (`explode: false`) takes no value with a comma.
- Text in a body holds no control character but newline and tab, and nothing
  unseen.

`limits` name an argument as `path.id`, `query.status` or
`body.lines.amount_cents`; a list on the way means each item. `maximum`,
`minimum`, `maxLength`, `pattern` and `enum` can only tighten: where the
document is stricter, it holds. A limit that names no argument, sets nothing,
leaves no value or adds a second pattern stops the connection. A pattern must
match the whole value. An argument with a `maximum`, `minimum`, `pattern` or
`enum` has to be given, and a list on the way to it has to hold an item: left
out, it would take the provider's default, which the limit does not hold.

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
- The provider is not asked to narrow anything: a stolen credential is not held
  to the listed operations.
- Nothing here has run against a real service: the connector is `early`.

## Release 0.2: Microsoft 365, Jira and Confluence

Four connectors, each with a page of its own in the form of this one, and each
labelled `early` until a live run has passed. All four are built. What they share is: the guard read, `internal/adf`, the connection and secret keys, and
the two choices in a token request.

| Connector | Page | Provider | Package | Fake |
|---|---|---|---|---|
| `outlook`, `outlookcalendar` | [connectors-microsoft.md](connectors-microsoft.md) | Microsoft Graph, delegated or app-only | `internal/connector/outlook`, `outlookcalendar` | `internal/fakemicrosoft` |
| `jira`, `confluence` | [connectors-atlassian.md](connectors-atlassian.md) | Jira Cloud and Confluence Cloud, by service account, 3LO or scoped API token | `internal/connector/jira`, `confluence`, and the shared `internal/adf` | `internal/fakeatlassian` |

The pages say what each provider can narrow, what Whimsey enforces itself, the
tools, the fake, the tests and the attack scenarios. They are the contract
until the code is merged. What the two have in common, and what they change in
what exists, is here.

### A guard read for a write to something that exists

Most writes name something that Whimsey creates. A few name something that is
already there: a comment on an issue or a page, a page under a parent. Its name
does not say where it lives now: an issue moved to another project is reached
under its old key, and a page ID says nothing of its space. A bound on the name
would pass what it should stop.

A tool may therefore be **guarded**:

```go
package connector

// Guarded is a tool whose call names something that already exists.
type Guarded interface {
	Tool
	// Guard returns the read that says where the thing lives now. It is a GET
	// or HEAD built from the effect alone, and is marked ReadOnly.
	Guard(e model.Effect, c Connection) (model.Request, error)
	// Admit judges the filtered answer. Only nil lets the call go on.
	Admit(r model.Response, e model.Effect, c Connection) error
}
```

- The broker sends the guard after it has recorded the intent and before it
  sends the write, through `egress` and with the credential of the same
  connection, so the network rules, the size limits and the scan of answers are
  those of every request. The guard's answer is judged and never returned to the
  agent.
- A guard that is refused, cannot be read, does not answer 200 or cannot be
  reached sends no write. The call fails with `bound_violation` (the thing is
  not where the bounds say) or `upstream_error` (it could not be found out), and
  says which.
- It runs on resume as well, after the connection's version and the effect have
  been checked again: the thing may have moved while the approval waited. An
  approval can therefore be spent on a call the guard then refuses. That costs a
  person's time and not safety. A guard is a read: it is not counted as a call
  against `calls_per_minute`, but it is one of the requests under way at the
  connection.
- It is recorded as `call.guard`, the one new record kind of release 0.2:
  `call_id`, `host`, `method`, `path_template`, `status`, `outcome`
  (`admitted`, `refused` or `failed`), `response_sha256` and `bytes_in`. The
  code adds it to `record.schema.json` and to the kinds the chain knows in the
  same commit; the test that compares the two fails until it does.
- The call is marked executing before the guard is sent, as it is before the
  write, so a crash between the two ends as `outcome_unknown` and is not run
  again. That is the careful reading; the write may not have been sent.
- The write is still built from the effect alone. The guard adds no field to it.
- The guard is sent under the same rules as the write: a stored secret in its
  address is refused when the call is rendered, and a held secret in its answer
  fails the guard and is recorded as a leak. A guard that does not admit ends
  the call: the intent is closed with a `call.result` of outcome `failed`, status
  0 and the code, so the call is not left open as one that may have been done.
  What the guard answered is hashed and counted in `call.guard` and goes nowhere
  else; the words of a refusal are Whimsey's own.

| Invariant | Test | Where |
|---|---|---|
| A guard is a read built from the effect alone, and a tool that declares one is checked at registration: a guard on a read, or half a guard, is refused | `TestAGuardIsAReadOfTheEffect` | `connector` |
| A guarded write is sent only after its guard admitted it, on the first call and on resume | `TestAGuardedWriteNeedsItsGuardToAdmit` | `broker` |
| A guard that fails, answers wrongly or cannot be read sends no write | `TestAFailedGuardSendsNoWrite` | `broker` |
| The guard is recorded, and the intent is on disk before it goes out | `TestTheGuardIsRecordedAfterTheIntent` | `broker` |

### A filter that knows the call

A tool may also be **shaped**: `FilterFor(r, e)` reads the answer with the effect
the call ran with, where `Filter(r)` has only the answer. Jira and Confluence use
it for what the call asked for (how many comments to show). `Filter` stays whole,
for a caller that has no effect. The broker passes the effect on the first call
and on a resume (`TestAShapedToolIsGivenTheEffectOfItsCall`).

### Sign-in and token requests differ by provider

`cred add` and the minter were written for Google. Three things in them become
a property of the provider, set by `--provider` at sign-in and sealed with the
credential (the keys are in
[formats/secret.schema.json](formats/secret.schema.json)):

| | Google | Microsoft | Atlassian 3LO | Atlassian service account |
|---|---|---|---|---|
| Authorize address | from the client file | `login.microsoftonline.com/<tenant>/oauth2/v2.0/authorize` | `auth.atlassian.com/authorize` with `audience` and `prompt=consent` | none |
| PKCE | yes | yes | none: not documented | none |
| Who consented | the ID token | the ID token's tenant, and `GET /me` | `GET /me` with `read:me`, and the sites the grant reaches | none |
| Code and refresh request | form | form | **JSON** | none |
| Client credentials | not used | form, secret in the body | none | form, secret in the body |
| Refresh token replaced | sometimes | on each use, old one still valid | on each use, old one disabled | none |
| Revoke endpoint | yes | none that Whimsey calls | none | none |

The vault's secret for each stays one of the kinds it has, and no kind is added.
Built: the sealed `body_format` and `client_auth` that the minter follows, a
sign-in that sends a JSON body, no verifier or no revoke address where the
provider has none, and `whimsey revoke` that erases a refresh token with no
revoke endpoint, reports the provider as not reached and exits 1 with the message
that the token may still work. `--provider microsoft` with `--tenant` is built, with the authorize address, the
tenant and account checks and the identity request. So is `--provider atlassian`
with `--cloud-id`: a sign-in that must reach exactly one site and the account that
was named, and a token exchange that may be a GET for `/me` and the list of sites.

### What the code part must keep

- A connection file takes the keys of the four connector names, `tenant`,
  `mailbox`, `cloud_id` and the bounds `read_folders`, `projects`,
  `internal_projects`, `issue_types`, `max_summary`, `spaces` and
  `internal_spaces`, which are in `connection.schema.json` with the matching
  fields of the structs. The five connectors of 0.1 refuse a connection that
  sets `tenant`, `mailbox` or `cloud_id`.
- The effect fields of the new tools are in the tables of their pages, and each
  is a key AgentShield shows: none matches its secret-name pattern, which is why
  a cursor is `page_cursor`.
- A tool that returns text someone else wrote is marked untrusted, as the others.
- The connector registry gets one line for each, merged by hand.

## Release 0.3: AWS, Cloudflare and leases

The pages are the contract for the code. The connectors are built and `early`.
Short leases are built for GitHub and `early`; AWS and Cloudflare leases are not
built.

| Connector | Page | Provider | Package | Fake |
|---|---|---|---|---|
| `awss3`, `awslogs` | [connectors-aws.md](connectors-aws.md) | Amazon S3 and CloudWatch Logs, by a role session | `internal/connector/awss3`, `awslogs`, and the shared `internal/sigv4`, `internal/awsxml` | `internal/fakeaws` |
| `cloudflare` | [connectors-cloudflare.md](connectors-cloudflare.md) | Cloudflare, by a restricted token | `internal/connector/cloudflare` | `internal/fakecloudflare` |

[Short leases](leases.md) are not a connector: they lend a minted credential on a
GitHub, AWS or Cloudflare connection.

What the release changes in what exists:

- `egress` gains a signing credential of three parts next to the one-header one,
  under the same seal of origins.
- A connector may say its credential is attached as `sigv4`, with a service name.
- The vault gains the secret kind `aws-access-key`; a connection the keys
  `region`, `role_arn` and `lease`, and the bounds `s3_read`, `s3_write`,
  `log_groups` and `zones`.
- The chain gains `lease.issued`, `lease.expired` and `lease.revoked`.

## Later connectors

A new connector adds a package under `internal/connector/`, a fake in
`cmd/fakesaas`, rows in this table and cases in the attack suite.

## Live self-test

`whimsey selftest --live --connection NAME --agent-token-file F` runs the
connector's read tools against the target named in the connection file under
`[selftest]`: a repository, a channel ID, a label ID or a calendar. It prints
what each call returned in shape only, with the date. It tries no write: a
person sends one through the API, reads the approval, approves it and checks the
provider. It never runs in normal tests.
