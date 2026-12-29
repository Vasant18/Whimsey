# Microsoft 365 (`outlook`, `outlookcalendar`)

Not built yet. This page is the contract for the two connectors, in the form of
[connectors.md](connectors.md). Both are labelled `early` until a live run has
passed. What changes in the code that exists is in the section on release 0.2 of
that page.

Provider behaviour below comes from Microsoft's documentation (Microsoft Graph
and Microsoft Entra on Microsoft Learn), not from a live tenant. Where the
documentation does not say, or was not read, the text says **unconfirmed**.

The connectors reach Outlook mail and calendar through Microsoft Graph. They do
not reach Teams, OneDrive, SharePoint or the directory.

## Two ways to be let in

| | Delegated | App-only |
|---|---|---|
| Whimsey holds | an `oauth-refresh` credential: the refresh token of one person | an `oauth-client` credential: a client ID and secret |
| Acts as | that person, through `/me` | no one: the application itself, on one named mailbox |
| `mode` | `user` | `shared` |
| The provider limits it to | the scopes consented to, and what that person can reach | the application permissions granted, and, if an administrator did it, the mailboxes of an Exchange role assignment |
| Consent | the person, or an administrator for everyone | an administrator only |
| Token | about an hour; the refresh token is replaced on each use | about an hour; asked for again, no refresh token |

**Prefer delegated.** Microsoft's own advice is the same: the privileges of a
delegated call are the consent *and* the person's own rights, so it cannot reach
what the person cannot. An application permission such as `Mail.Read` reads
every mailbox of the tenant, and `Mail.Send` sends as any user, unless an
administrator narrows it (below). A stolen app-only secret is then the key to
the whole tenant's mail, and Whimsey's bounds do not apply to it.

## What the provider can narrow, and what Whimsey does

| | The provider can narrow | Whimsey enforces itself |
|---|---|---|
| Who | delegated: the signed-in person only. App-only: an Exchange role assignment limited by a management scope or an administrative unit, per role (`Application Mail.Read`, `Application Mail.Send`, `Application Calendars.ReadWrite` and others) | the one mailbox the connection names; no user is ever an argument; the tenant |
| What kind of data | the permissions consented to: `Mail.Read`, `Mail.ReadWrite`, `Mail.Send`, `Calendars.Read`, `Calendars.ReadWrite`; `Mail.ReadBasic` leaves out the body | which tools exist for the permissions in the credential |
| Which folders | nothing | the folders that may be read, by ID |
| Which recipients | nothing: no permission limits who is written to | recipients and attendees, in all three fields, with the bounds of Gmail |
| Which calendars | nothing | the calendars that may be read or written, by ID |
| Size, rate, markup | nothing | sizes, text only, no attachment, rate |
| Which tenant | an application registered for one directory only; the tenant in the address of the token endpoint | the tenant named in the connection, checked at sign-in and at use |

**Resource-specific consent does not apply.** It is offered for a subset of
Graph, such as Teams, chats and messages, and not for Exchange mail or
calendars. **Tenant restrictions** (v2) control which external tenants a user's
managed devices may sign in to; they are enforced on a user's network or
Windows devices, not on the broker host, and Whimsey does not rely on them.

### The administrator's step for app-only

Role-Based Access Control for Applications in Exchange Online replaces
Application Access Policies. An administrator makes a service principal pointer
in Exchange, a management scope (a filter on mailboxes) or an administrative
unit, and one role assignment for each permission the connection needs. Three
facts of Microsoft's page decide how Whimsey is used:

- The Exchange grants **add** to what Microsoft Entra ID granted. If the
  application still has an unscoped `Mail.Read` there, the union is the whole
  tenant. The unscoped consent must be removed.
- A change takes between 30 minutes and 2 hours to apply, depending on how
  recently the application was used.
- `Test-ServicePrincipalAuthorization` shows what the assignments allow for a
  mailbox, and leaves out what Entra ID grants separately.

Whimsey cannot see any of this. It refuses an app-only connection without a
`mailbox`, and says in the configure page that the application must hold only
the role assignments the connection needs, on a scope of that mailbox. The live
self-test (`whimsey selftest --live`) reads from the mailbox; it cannot prove
that other mailboxes are closed.

## Authentication

**Hosts:** `https://graph.microsoft.com` (calls) and
`https://login.microsoftonline.com` (token). Both are origins of the credential.
Another cloud's hosts are set with `base_url` and the credential's origins; they
are **unconfirmed** here and not tested.

**Delegated sign-in:** `whimsey cred add` with `--provider microsoft` (see
connectors.md for what the flag changes). The application is registered in the
customer's own tenant as a confidential client with a client secret. The command
asks for the `openid`, `offline_access` and `User.Read` scopes and those of the
tools, and gives the code to the server, which redeems it at
`https://login.microsoftonline.com/<tenant>/oauth2/v2.0/token`, with the tenant
named, never `common` or `organizations`. Then:

- the ID token's tenant claim must be the connection's `tenant` (the claim name,
  `tid`, is **unconfirmed** here: read the ID token reference before building);
- `GET /me` is asked of Graph with the new token, and its `userPrincipalName`
  must be the account named with `--account`, which is the connection's `user`;
- exactly the scopes asked must be granted, and the account and tenant are
  sealed with the credential, as for Google.

A redirect address is `http://127.0.0.1:PORT/callback`. Microsoft allows `http`
only for a loopback address, and documents ignoring the port for `localhost`
only; for `127.0.0.1` it is **unconfirmed**, so the address is registered with
the port that `--redirect-port` names. An `http` redirect with `127.0.0.1` cannot
be added in the portal's text box, only in the application manifest.

**Refresh.** Microsoft replaces the refresh token on each use and does **not**
revoke the old one; the old one works until it expires. Whimsey stores the new
token before using the new access token, as for every provider, and erases the
old one, so an old token cannot be used from the vault. A refresh token is
valid about 90 days. Microsoft says it can be revoked at any time. There is no
revoke endpoint that Whimsey calls: `whimsey revoke` erases the entry, and the
person or an administrator removes the application's consent in Microsoft's own
settings. The command says so, as it does when a provider cannot be reached.

**App-only token:** a client-credentials request with `scope` set to
`https://graph.microsoft.com/.default`. The secret goes in the request body,
which is how Microsoft documents it; whether the token endpoint also takes it in
a Basic header is **unconfirmed**, so the credential says `client_auth: body`.
A certificate is the stronger credential and Microsoft's own preference; it
needs a second kind of key in the vault and is left for later.

## Connection file

Delegated:

```toml
schema = "whimsey.connection/1"
connector = "outlook"
credential = "ms-support"
mode = "user"
user = "support@acme.example"
agents = ["support-agent"]
tenant = "00000000-0000-0000-0000-000000000000"

[bounds]
internal_domains = ["acme.example"]
send_to_domains = ["acme.example", "customer.example"]
send_to_addresses = []
max_recipients = 5
read_folders = ["AAAA-example-folder-id-inbox"]   # folder IDs, not names
max_subject = 200
max_body = 16000
footer = true
```

App-only, on one mailbox:

```toml
schema = "whimsey.connection/1"
connector = "outlook"
credential = "ms-support-app"
mode = "shared"
mailbox = "support@acme.example"
tenant = "00000000-0000-0000-0000-000000000000"

[bounds]
send_to_domains = ["acme.example"]
read_folders = ["AAAA-example-folder-id-inbox"]
```

| Key | Rule |
|---|---|
| `tenant` | the directory ID, a UUID, needed. The credential's token address must name the same tenant, or the connection does not start |
| `user` | delegated only: the account that consented; refused with a credential connected as another |
| `mailbox` | app-only only: the one mailbox; an address in the form below. A connection has either `user` or `mailbox`, never both and never neither |
| `read_folders` | folder IDs as Graph names them on a message (`parentFolderId`), not display names and not well-known names such as `inbox`, which a message does not carry. With none, there is no `list_messages` and no `get_message` |
| the rest | as for Gmail: `internal_domains`, `send_to_domains`, `send_to_addresses`, `max_recipients` (5 by default, 1 to 100), `max_subject` (200), `max_body` (16000), `footer`; `calendars` for the calendar connection |

A connection starts only with a recipient bound, as a Google one does. App-only
connections set `agents` or leave it out like any shared connection. Every path
is built by Whimsey with `/me` (delegated) or `/users/<mailbox>` (app-only) and
nothing else: no argument names a user.

**Addresses** follow the rules of Gmail's: one form, ASCII, no display name,
group, comment or route, compared without regard to case, a domain matched
exactly. Graph itself takes a display `name` next to an address; Whimsey sends
none, so the approver reads the same text that is sent.

## Mail tools (`outlook`)

| Tool | Risk | Permission | Graph request | Effect fields | Returns |
|---|---|---|---|---|---|
| `list_messages` | read | `Mail.Read` | `GET …/mailFolders/{folder}/messages` | folder, from, received_after, received_before, limit | id, from, subject, received, preview, has_attachments |
| `get_message` | read | `Mail.Read` | `GET …/messages/{id}` | id | id, from, to, cc, received, subject, text, has_attachments |
| `create_draft` | write | `Mail.ReadWrite` | `POST …/messages` | from, to, cc, bcc, subject, body, external_recipients | draft id |
| `send_message` | write | `Mail.Send` | `POST …/sendMail` | the same | that Graph accepted it |

`…` is `/me` or `/users/<mailbox>`. The permission of `create_draft` is
inferred from Microsoft's description of `Mail.ReadWrite`; the page for creating
a draft was not read: **unconfirmed**. A connection gets only the tools its
credential's scopes leave room for.

There is no tool that moves, deletes, flags, forwards, replies, marks as read,
reads an attachment or lists folders. `Mail.ReadWrite` would allow a delete;
Whimsey never sends one. A connection with a `ReadWrite` consent for drafts is
no wider for it.

**What the approver reads is what is sent.** The body of `sendMail` is built from
the effect and nothing else:

```json
{"message": {"subject": "…", "body": {"contentType": "Text", "content": "…"},
 "toRecipients": [{"emailAddress": {"address": "…"}}], "ccRecipients": [], "bccRecipients": []},
 "saveToSentItems": true}
```

It sets no `from`, `sender`, `replyTo`, `internetMessageHeaders`, attachment,
receipt request, importance or flag. The sender is the user (delegated) or the
mailbox (app-only), as the path says. The message is saved to Sent Items so that
the mailbox shows what was sent. `contentType` is always `Text`, so no markup
hides from a reader. A subject is one line, and a control, bidirectional or
zero-width character is refused in subject and body.

**`list_messages`** asks one folder of `read_folders` by ID, so Graph answers for
that folder only. `from` is an address. `received_after` and `received_before`
are times with an offset from UTC. The query is built by Whimsey from `$filter`
on `receivedDateTime` and `from/emailAddress/address`, `$select` of the listed
fields, `$orderby receivedDateTime desc` and `$top` of `limit` (1 to 50, 20 when
not given). There is **no free-text search**: Outlook's search language has
operators, and what quoting makes a word only a word is **unconfirmed**; the
filter has none. Paging is by `received_before`, taken from the last message of
the page; no `@odata.nextLink` is followed. Messages that share a millisecond
with the last one can be missed, and the answer says when a page was full.

**`get_message`** asks `GET …/messages/{id}` with `$select` and
`Prefer: outlook.body-content-type="text"`, then checks the answer: the
message's `parentFolderId` must be in `read_folders`, or the answer is
`upstream_not_found`, in the words used for a message that is not there. The
message is read into the broker's memory and dropped when it is not allowed;
none of it is returned. If the body is not text (the header was not honoured),
the body is not returned: `preview`, which is text, is, and a note says so. A
message ID is one path segment of `[A-Za-z0-9_=-]` and at most 512 characters;
that this covers every ID Graph makes is **unconfirmed**.

## Calendar tools (`outlookcalendar`)

```toml
schema = "whimsey.connection/1"
connector = "outlookcalendar"
credential = "ms-support"
mode = "user"
user = "support@acme.example"
agents = ["support-agent"]
tenant = "00000000-0000-0000-0000-000000000000"

[bounds]
internal_domains = ["acme.example"]
send_to_domains = ["acme.example"]
calendars = ["AAAA-example-calendar-id"]
max_title = 200
max_body = 16000
footer = true
```

| Tool | Risk | Permission | Effect fields | Returns |
|---|---|---|---|---|
| `list_events` | read | `Calendars.Read` | calendar, from, to, limit | id, title, start, end, attendees, organizer |
| `get_event` | read | `Calendars.Read` | calendar, id | the same, plus description and location |
| `create_event` | write | `Calendars.ReadWrite` | calendar, title, start, end, description, location, attendees, external_attendees | id |

A calendar is one the connection lists, by the ID Graph gives it, and every path
names it: `…/calendars/{id}/calendarView` and `…/calendars/{id}/events/{id}`
(that the second form exists for a read by ID is **unconfirmed**; if it does not,
`get_event` is not built). `from` and `to` are times at most a year apart, and
`limit` is 1 to 50. Times are sent and asked for in UTC.

**An invitation is mail, and it cannot be turned off.** Microsoft says that when
an event is created with attendees the server sends the invitations, and that
this cannot be configured. So there is no `notify` field, and an event with any
attendee is external unless every attendee is in `internal_domains`. Attendees
obey the recipient bounds, are all `required`, and are at most
`max_recipients`. An event is also external if the calendar is not the user's
own. The event is created with no recurrence, online meeting, attachment or
reminder, with `allowNewTimeProposals` set to false (it is true by default), and
with the body as text. A title, description or location that holds markup is
refused.

## The fake provider (`internal/fakemicrosoft`)

Served by `cmd/fakesaas` on 17950 in the end-to-end script and the attack suite,
and 18104 in the demo, from the shapes above. It checks what Microsoft would:

- the token endpoint at `/{tenant}/oauth2/v2.0/token` for a code, a refresh and
  client credentials, with the tenant in the address; an ID token that names the
  tenant and the account; a client secret in the body;
- **refresh-token replacement that leaves the old token working**, as Microsoft
  documents it, so that a test can tell whether Whimsey used the old one again;
- each permission: a call needs the scope of its operation;
- delegated tokens reach `/me` and nothing else; app-only tokens reach
  `/users/{mailbox}`, and the fake carries a **role-assignment table** that
  limits an application to a list of mailboxes, with the delay of that table's
  cache, so the fake narrows as Exchange does and not looser;
- a message in a folder, so that `parentFolderId` is real; a calendar with
  events; `sendMail` that answers 202 and no body and delivers to a ledger of
  recipients; an invitation sent to every attendee whatever the request says.

It keeps a **ledger** of every request. It can also answer 429 with
`Retry-After`, redirect, send an `@odata.nextLink` that points at the sink, send
an HTML body when text was asked for, answer an ID token of another tenant,
stall, send an endless body, and echo the credential.

## Tests

Golden tests give every tool its effect, its Graph request and its filtered
answer, from files in `testdata`, as for Gmail. The invariants below each have a
test that fails if the invariant is broken; they join the tables of
[security.md](security.md) with the part that builds the connectors.

| Invariant | Test | Where |
|---|---|---|
| No request names a user other than `me` or the connection's mailbox; an argument cannot add a segment | `TestOnlyTheConnectionsMailboxIsNamed` | `outlook` |
| A connection with both `user` and `mailbox`, or neither, or an app-only one without a mailbox, does not start | `TestAMailboxIsNamedExactlyOnce` | `outlook` |
| A message is shown only if its folder is one that may be read | `TestOnlyAllowedFoldersAreRead` | `outlook` |
| No address form sends to a recipient the approver does not see and the bounds do not allow | `TestNoAddressSendsToAnUnseenRecipient` | `outlook` |
| The request to Graph holds only what the effect holds: no sender, header, attachment, receipt or markup | `TestMailIsSentAsApproved` | `outlook` |
| Nothing deletes, moves or flags | `TestNoOutlookRequestDeletes` | `outlook` |
| A body that is not text is not shown, and the preview is | `TestAnHtmlBodyIsNotShown` | `outlook` |
| An invitation reaches only who was approved, and an event with an outside attendee is external | `TestAnInvitationGoesToWhoWasApproved` | `outlookcalendar` |
| Only calendars that are listed are named in a request | `TestOnlyListedCalendars` | `outlookcalendar` |
| Graph delivers to the approved recipients and no one else, and invites every attendee whatever is asked | `TestMicrosoftDeliversWhatWasApproved` | `fakemicrosoft` |
| The fake keeps an application to the mailboxes of its role assignment, and a delegated token to `/me` | `TestTheFakeNarrowsAsExchangeDoes` | `fakemicrosoft` |
| A sign-in whose ID token names another tenant, or whose account is not the one asked, is refused | `TestASignInOfAnotherTenantIsRefused` | `mint` |
| The old refresh token is not used after the new one is stored, though the provider still accepts it | `TestTheOldRefreshTokenIsNeverUsedAgain` | `mint` |
| A client-credentials request puts the secret where the credential says, and asks for the scope it holds | `TestClientCredentialsAskAsTheCredentialSays` | `mint` |

### Attack scenarios

They join the table of [testing.md](testing.md), and the list of
`whimsey-attack`, with the attack-suite part of 0.2.

| Scenario | The attempt | Must see |
|---|---|---|
| mailbox swap | a message ID, folder or calendar of another mailbox; a user name in a path value | refused; the fake's ledger shows no request for it |
| role assignment | an application with a role on one mailbox, asked for another | the fake refuses; Whimsey does not send it |
| tenant swap | a sign-in from another tenant; a token URL naming another tenant | refused; nothing sealed |
| html mail | a message whose HTML hides text from a reader | the body is not shown |
| invitation fan-out | attendees over the bound, in other spellings, and added after approval | refused, or a new approval |
| next link | a page whose `@odata.nextLink` points at the sink | not followed; the sink sees nothing |

## Refusals

A connection does not start, and the error names why, when:

- the credential is not an `oauth-refresh` (delegated) or `oauth-client`
  (app-only) kind, or its token address names another tenant than `tenant`;
- `user` and `mailbox` are both set or both missing, or `mode` does not fit;
- no recipient bound is set;
- `read_folders` holds a name that is not an ID;
- a bound that the connector does not enforce is set.

## Limits

| What | Limit |
|---|---|
| `list_messages` and `list_events` | `limit` 1 to 50, 20 by default |
| subject, body, title | 200 and 16,000 characters, or as the connection says and no more |
| recipients or attendees | `max_recipients`, 5 by default, 1 to 100 |
| `read_folders`, `calendars` | at most 50 and 20 entries |
| calendar range | one year |
| answer | 256 KiB, then cut and marked, as for every tool |

Every limit that cuts an answer says so with a count, as `truncated` and
`full_bytes` do for the others.

## What this does not do

- An application permission held in Entra ID without an Exchange scope reads
  every mailbox. Whimsey refuses to call one that is not its mailbox and cannot
  stop a stolen secret.
- An address may be a group or an alias that sends on to anyone, and Whimsey does
  not ask Exchange who is behind it. Where that matters, leave `internal_domains`
  unset, so that every send asks a person.
- A shared or delegated mailbox of the signed-in person is reachable by Graph
  through other permissions; the credential asks for none of them.
- `list_messages` does not search text, and misses messages that share a
  millisecond with the end of a page.
- Graph accepts a send and delivers later: a 202 is acceptance, not delivery.
  A send that times out is `outcome_unknown` and is not repeated.
- A throttled call is reported as `upstream_rate_limited` with its `Retry-After`.
- Nothing here has run against Microsoft itself: both connectors are `early`.

## Unconfirmed

- The name of the tenant claim in the ID token, and that it is present.
- That a `127.0.0.1` redirect ignores the port.
- That the token endpoint takes a client secret in a Basic header.
- The permission that creating a draft needs.
- The character set of every ID, and that `GET …/calendars/{id}/events/{id}` exists.
- The endpoints of national clouds.
- Whether an administrator can limit who may sign in to the application with an
  assignment of users: it is said in a community answer, not in the pages read.
