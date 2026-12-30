# Jira and Confluence (`jira`, `confluence`)

This page is the contract for the two connectors, in the form of
[connectors.md](connectors.md), and both are built to it. Both are labelled
`early` until a live run has passed. What changes in the code that existed is in
the section on release 0.2 of that page. Where the code differs from the first
text of this page, the section "Where the build chose the safer reading" says
how.

Provider behaviour below comes from Atlassian's developer and support
documentation and the OpenAPI descriptions it publishes for Jira Cloud and
Confluence Cloud, not from a live site. Where the documentation does not say, or
the pages disagree, the text says **unconfirmed**. Jira Data Center and
Confluence Data Center are not covered.

## Three ways to be let in

| | Service account, OAuth 2.0 | OAuth 2.0 (3LO), one person | Scoped API token |
|---|---|---|---|
| Whimsey holds | an `oauth-client` credential | an `oauth-refresh` credential | an `api-key` credential |
| Acts as | a service account of the organisation, which is not a person | the person who consented | the account that made the token |
| `mode` | `shared` | `user` | `shared`, or `user` for a person's token |
| Scopes | chosen when the credential is made, fixed after | asked at sign-in; a change needs a new consent | chosen when the token is made, fixed after |
| Lifetime | the access token lasts 60 minutes; the client secret has no expiry that was found | the access token's `expires_in`; the refresh token is replaced on each use | 1 to 365 days, as chosen |
| Revoke | an administrator revokes the credential | the person removes the app; there is no revoke endpoint that Whimsey calls | an administrator revokes it; it can take up to 10 minutes to stop |

**Prefer the service account.** It is the one way to give an agent an account
that has only the projects and spaces the agent needs. A person's token carries
that person's reach, and an API token is the same account's reach narrowed by
scopes only. Atlassian's pages say that scopes never override what the account
can do, and that is also the only per-project or per-space limit there is: it
comes from the account's project roles and space permissions, which Whimsey
cannot see and does not set.

## What the provider can narrow, and what Whimsey does

| | The provider can narrow | Whimsey enforces itself |
|---|---|---|
| Which site | the address of every call carries a cloud ID; a 3LO grant is for the sites the person chose | the cloud ID named in the connection is the only one in a path; a sign-in that reaches another site is refused |
| What kind of data | scopes: classic (`read:jira-work`, `write:jira-work`) or granular (`read:issue:jira`, `write:comment:jira`, `read:page:confluence`, `write:page:confluence`) | which tools exist for the scopes in the credential |
| Which projects or spaces | **nothing in a scope.** Only the account's own permissions | projects and spaces, by key and by ID, in every path, query and answer |
| Which operations | classic `write:jira-work` includes **delete**; the granular scopes separate `delete:issue:jira` from `write:issue:jira`, and `delete:page:confluence` from `write:page:confluence` | no tool sends DELETE, a transition, an edit or an update |
| What is written | nothing | plain text only, as documents Whimsey builds itself; no mention, link, macro or media |
| Who is notified | nothing Whimsey can set (see the limits below) | no assignee, reporter, watcher or mention is ever sent |

**Scopes to ask for.** For Confluence the granular scopes are documented as
current: `read:page:confluence`, `write:page:confluence`,
`read:comment:confluence`, `write:comment:confluence`, `read:space:confluence`
and `search:confluence` for CQL search. For Jira the granular scopes are
documented as **beta**, and the classic ones as current. A deployment that
accepts beta asks only for the granular scopes of the tools it uses (for the
list, the table of tools below); one that does not asks for `read:jira-work`
and `write:jira-work` and accepts that `write:jira-work` can also delete: Whimsey
never sends one, and a stolen token is not held to that.

## Authentication

**Host:** `https://api.atlassian.com`, with the cloud ID in every path:
`/ex/jira/<cloud id>/rest/api/3/…` and `/ex/confluence/<cloud id>/wiki/…`. The
token is asked of `https://auth.atlassian.com/oauth/token`. Both hosts are
origins of the credential. A call to a site's own `atlassian.net` address is
never made: a scoped API token is ignored there and answered as anonymous.

**Service account.** A client-credentials request, form-encoded, with
`client_id`, `client_secret` and `grant_type=client_credentials`, as Atlassian
documents it; the secret goes in the body, so the credential says
`client_auth: body`. The answer holds an access token valid 60 minutes. No
`audience` is sent: the page for it names none. Whether the token is tied to one
site is **unconfirmed**; Whimsey builds every path from `cloud_id` whatever the
token could reach.

**3LO sign-in.** `whimsey cred add` with `--provider atlassian`, `--cloud-id`
and `--redirect-port`. The address it prints is `https://auth.atlassian.com/authorize`
with `audience=api.atlassian.com`, `prompt=consent`, a `state` used once, the
scopes, `offline_access` for a refresh token and `read:me` to learn who
consented. The code is redeemed with a JSON body (`grant_type`, `client_id`,
`client_secret`, `code`, `redirect_uri`) because every example of the token
endpoint is JSON, and whether a form body is accepted is **unconfirmed**.
Atlassian documents no PKCE for this flow, so none is sent: `state` and the
exact callback address protect it. Then:

- `GET https://api.atlassian.com/me` names the account; its email must be the
  account named with `--account`. That the email is always returned is
  **unconfirmed**, and a sign-in whose answer holds none is refused;
- `GET https://api.atlassian.com/oauth/token/accessible-resources` lists the
  sites the grant reaches. The connection's cloud ID must be among them, and **no
  other site may be**: a consent that reaches more is refused, and the person
  signs in again choosing one site. Whimsey does not rely on the `selectedIds`
  parameter to narrow a grant (that it does is **unconfirmed**);
- exactly the scopes asked must be granted: each scope of the API, and
  `offline_access` and `read:me`, with no other. A grant that leaves out
  either of the two is refused, though the answer holds a refresh token, and
  that Atlassian names both in its answer is **unconfirmed**.

The redirect address is registered with the app in Atlassian's developer
console. That the console accepts an `http://127.0.0.1` address is
**unconfirmed**. If it does not, register an address the browser cannot load
and use `--paste`, which listens on nothing and takes the address the browser
was sent to.

**Refresh.** Each use returns a new access token and a new refresh token, and
disables the one used. Whimsey stores the new one before it uses the new access
token, as for every provider. A refresh token lapses after 90 days without use,
and a change of the person's password also ends it; the answer for both is
`403` with `invalid_grant`, which Whimsey reads as a refresh token that is lost:
`needs_reconnect`. The 3LO page names a 10-minute interval in which reuse is
tolerated, and the refresh page names none: **unconfirmed**, and the fake
refuses reuse at once, which is the stricter reading.

**Scoped API token.** HTTP Basic with the account's email as the user and the
token as the password, to the `api.atlassian.com` gateway only. The email is
`auth.username` of the connection, as for the generic connector.

## Connection files

```toml
schema = "whimsey.connection/1"
connector = "jira"
credential = "atlassian-svc"
mode = "shared"
cloud_id = "00000000-0000-0000-0000-000000000000"

[bounds]
projects = ["SUP", "DOCS"]
internal_projects = ["DOCS"]
issue_types = ["Task", "Bug"]
max_summary = 200
max_body = 16000
footer = true
```

```toml
schema = "whimsey.connection/1"
connector = "confluence"
credential = "atlassian-svc"
mode = "shared"
cloud_id = "00000000-0000-0000-0000-000000000000"

[bounds]
internal_spaces = ["ENG"]
max_title = 200
max_body = 16000
footer = true

[bounds.spaces]
ENG = "1000001"
HELP = "1000002"
```

| Key | Rule |
|---|---|
| `cloud_id` | the site's UUID, needed. It is in no argument and in no answer's address |
| `projects` | Jira project keys: `[A-Z][A-Z0-9_]{1,9}`, at most 50. Needed |
| `internal_projects` | the projects whose writes are not external. **Do not list a Jira Service Management project**: a comment on one is visible to the customer by default, and Whimsey cannot set it otherwise |
| `issue_types` | issue type names that `create_issue` may use, at most 20. With none, there is no `create_issue` |
| `spaces` | Confluence space key to the space's numeric ID, at most 20. Both are used: CQL search takes the key, and the v2 API takes the ID. Needed |
| `internal_spaces` | space keys whose writes are not external |
| `max_summary` | 255 at most, 200 when not set |
| `max_title`, `max_body`, `footer` | as for the other connectors; a body is 16,000 by default and no more |

Every write is external unless its project or space is listed as internal, so a
forgotten line asks a person. The key and the ID of a space are checked against
each other by the live self-test, which reads the space by its key and compares
the ID; they are not checked at start, because that needs a request.

## Documents are plain text, both ways

Both products take and give **Atlassian Document Format**, a tree of nodes. A
text that went out as such a tree can hold a mention that notifies someone, a
link whose words say something else, a macro, a collapsed section or an image.

**Out.** Whimsey builds the document from the text in the effect, and nothing
else: a `doc` of `paragraph` nodes (a blank line starts the next), each holding
`text` nodes and `hardBreak` nodes. No mark, no link, no mention, no emoji, no
panel, no media. What the approver reads is that text. For Confluence the tree
goes in as `atlas_doc_format`, the string form the API takes for a page and a
comment; Jira's v3 API takes the tree itself.

**In.** Whimsey reads the tree and returns text only. Every `text` node is
shown, wherever it sits and whether or not a reader would see it, so collapsed
and hidden text does not hide from the agent. A node that carries its words in
an attribute (a mention, an emoji, a status, a card) shows those words. A node
Whimsey does not know is read through, if it has children, and its type is
counted in `notes`: a value of the wrong kind never hides an element. Media is
counted and not shown. The tree is read to 40 levels and 20,000 nodes, in a
description, a comment or a page; more is refused with the count. A Jira answer
is read to 112 levels of JSON, which holds 40 levels of a document in a comment,
and an answer nested deeper is refused with that number. The answer is marked untrusted, whatever the tool.

This code is shared by both connectors, so it is a package of its own,
`internal/adf`, in the core layer, and not part of either connector: a connector
does not import another.

## Jira tools (`jira`)

| Tool | Risk | Scope (classic, or granular) | Effect fields | Returns |
|---|---|---|---|---|
| `search_issues` | read | `read:jira-work`, or `read:issue-details:jira` | project, words, issue_type, updated_after_days, limit, page_cursor | key, summary, status, issue type, project, updated; next cursor |
| `get_issue` | read | `read:jira-work`, or `read:issue:jira` with `read:comment:jira` | key, max_comments | key, summary, description, status, issue type, project, reporter name, created, updated, the last `max_comments` comments, how many there are |
| `create_issue` | write | `write:jira-work`, or `write:issue:jira` with `read:issue:jira` | project, issue_type, summary, description | key |
| `comment_issue` | write | `write:jira-work`, or `write:comment:jira` with the read scopes it names | key, body | comment id |

The granular lists are those of Atlassian's OpenAPI description, where they are
marked beta; the page of scopes by operation was not read in full, so the lists
are **unconfirmed** until the connector is built against it.

There is no tool that deletes, edits a field, assigns, transitions, links,
attaches, watches or lists projects. A transition changes what automation runs
and the approval cannot show it; the workflow of a project is not one that the
broker knows.

**Search is built, never passed.** Whimsey writes the query:
`project in ("SUP","DOCS") AND text ~ "word" AND issuetype = "Bug" AND updated >= -7d ORDER BY updated DESC`.
`project` is a listed key and names one project; without it every listed
project is named. Each word is `[A-Za-z0-9_]{1,64}`, there are at most 8, and
each is its own quoted clause. An issue type is a name from `issue_types`.
There is no free query, and none of the characters that JQL or text search treat
as operators reaches it. `limit` is 1 to 50, 20 when not given. The cursor is
`nextPageToken`, taken from the last answer and passed back as one value of
`[A-Za-z0-9_=-]` and at most 512 characters; a `next` link is never followed.
The old search endpoint, which is deprecated, is not used.

**Read by key.** The key is `[A-Z][A-Z0-9_]{1,9}-[1-9][0-9]{0,9}`, and its project
must be listed. The answer's `fields.project.key` is checked too, and an issue
whose project is not listed is `upstream_not_found`, in the words used for one
that is not there: an issue moved to another project can be reached under its
old key (that Jira answers for an old key is **unconfirmed**), and the key alone
would pass.

**Write to an issue.** `comment_issue` names an issue that already exists, and
the key alone cannot say where it lives now. The tool has a **guard read**
([connectors.md](connectors.md)): `GET …/issue/{key}?fields=project`, whose
answer must name a listed project, sent after the intent is recorded and before
the comment, on the first call and again when a held call is resumed. The answer
must also name the kind of the project, in `fields.project.projectTypeKey`: after
the case and the spaces at its ends are set aside, it must be `software`,
`business` or `service_desk`. A kind that is missing, empty, not text or any
other word is refused, in a project that is listed as internal and in one that
is not, because it could be the service kind written in a way that is not read.
A comment is a document of plain text, and `visibility` and `properties` are
never sent.

**Create.** The effect holds the project, the issue type, the summary (one line,
no space at either end, `max_summary`) and the description. Only `project`,
`issuetype`, `summary` and `description` are sent. A project that needs other
fields to create an issue answers 400 and the call fails with `upstream_error`
(the broker has no `bad_request` for an answer); the provider's words are
dropped.

## Confluence tools (`confluence`)

| Tool | Risk | Scope (granular) | Effect fields | Returns |
|---|---|---|---|---|
| `list_pages` | read | `read:page:confluence` | space, limit, page_cursor | id, title, status, parent id, version; next cursor |
| `search_pages` | read | `search:confluence` | space, words, limit, start | id, title, space key, excerpt |
| `get_page` | read | `read:page:confluence` | id | id, title, space key, text, version, created, updated |
| `create_page` | write | `write:page:confluence` | space, parent_id, title, body | id |
| `comment_page` | write | `write:comment:confluence` | page_id, body | comment id |

No tool updates, moves, archives, trashes or deletes a page, edits or deletes a
comment, or reads an attachment. An update replaces the whole body, and the
approval would show the new text and not what it takes away. A page is created
as published, in the space named, with `private`, `root-level` and `embedded`
never set.

`space` is a key of `spaces`; the request carries the ID that the file gives
for it, and a search carries the key: `type = page AND space = "ENG" AND text ~
"word"`, built as the Jira search is, with `start` as a plain number from 0 to
1,000. `limit` is 1 to 50, 25 when not given. The cursor of `list_pages` is
`cursor`, taken from the `next` link and passed as one value of
`[A-Za-z0-9_=-]`; the link itself is never followed. Page IDs are digits at most
19 long, which is **unconfirmed** for every ID.

**Read.** `get_page` asks `GET …/wiki/api/v2/pages/{id}?body-format=atlas_doc_format`
and checks the answer: `spaceId` must be one of the IDs of `spaces` and
`status` must be `current`, or the answer is `upstream_not_found`. The body is
read as text as described above.

**Writes name something that exists.** `comment_page` names a page by ID, and
`create_page` may name a parent. Both have a guard read: `GET …/pages/{id}`,
whose `spaceId` must be a listed space and whose `status` must be `current` (and,
for a parent, the space of the new page), sent after the intent is recorded and before the write, on the first call
and again when a held call is resumed. A comment
is a top-level footer comment on a page; no reply, attachment or inline comment.

## The fake provider (`internal/fakeatlassian`)

Served by `cmd/fakesaas` on 17951 in the end-to-end script and the attack suite,
and 18105 in the demo, from the shapes above. It checks what Atlassian would:

- `/oauth/token` for a code and a refresh token with a **JSON** body, replacing
  the refresh token and disabling the old one, and for client credentials with a
  **form** body; a client secret in the body;
- `/oauth/token/accessible-resources` and `/me`;
- `/ex/jira/{cloud}/…` and `/ex/confluence/{cloud}/…` only; a call to another
  cloud ID or to a site's own address is answered as anonymous;
- each scope, classic and granular: a call needs the scope of its operation, and
  `write:jira-work` also allows delete in the fake, as it does at Atlassian;
- a **permission table** that gives each account the projects and spaces it can
  see, so that the fake narrows as the account's roles do and not looser;
- issues with a project, comments, and a way to **move** an issue so that its old
  key still answers; pages with a space and status; documents in the format;
- a `nextPageToken` and a `next` link that points at the sink.

It keeps a **ledger** of every request, and can answer 429 with `Retry-After`,
redirect, stall, send an endless body, answer a document full of nodes it should
not have, and echo the credential.

## Tests

Golden tests give every tool its effect, its request and its filtered answer, from
files in `testdata`. The invariants below each have a test that fails if the
invariant is broken; they join the tables of [security.md](security.md) with the
part that builds the connectors.

| Invariant | Test | Where |
|---|---|---|
| A Jira call names only a project its connection lists, in a key, a query and an answer | `TestOnlyListedProjects` | `jira` |
| A search is built from listed projects and plain words, and no word reaches the query as an operator | `TestAQueryCannotLeaveItsProjects` | `jira` |
| A comment is sent only if the issue lives in a listed project now | `TestAJiraWriteChecksWhereTheIssueLives` | `jira` |
| A comment is not sent where the kind of the project is missing or not known | `TestAProjectOfAKindThatIsNotKnownIsRefused` | `jira` |
| A document is read to 40 levels in a description and in a comment, and over them the refusal counts | `TestADocumentOfTheLevelsPromisedIsReadInAnIssueAndItsComments` | `jira` |
| An issue moved out of a listed project is not shown | `TestAMovedIssueIsNotShown` | `jira` |
| Every request is for the cloud ID of the connection, to `api.atlassian.com` | `TestEveryJiraRequestIsForTheNamedSite` | `jira` |
| No tool deletes, edits, transitions or assigns, and only four fields are sent on create | `TestNoJiraRequestChangesAnythingElse` | `jira` |
| A Confluence call names only a space its connection lists, by key and by ID | `TestOnlyListedSpaces` | `confluence` |
| A search is built from listed spaces and plain words | `TestASearchCannotLeaveItsSpaces` | `confluence` |
| A page or comment is written only if the page is in a listed space now | `TestAConfluenceWriteChecksWhereThePageLives` | `confluence` |
| Every request is for the cloud ID of the connection | `TestEveryConfluenceRequestIsForTheNamedSite` | `confluence` |
| No tool updates, moves, trashes or deletes | `TestNoConfluenceRequestChangesAnythingElse` | `confluence` |
| A document that is sent holds only paragraphs, text and line breaks, however the text is written | `TestADocumentIsBuiltFromPlainText` | `adf` |
| A document that is read gives all its text, counts what it does not know and stops at its limits | `TestADocumentIsReadAsText` | `adf` |
| The fake stores what was approved, and notifies and links nothing it was not told to | `TestAtlassianStoresWhatWasApproved` | `fakeatlassian` |
| The fake keeps an account to its projects and spaces and a token to its scopes | `TestTheFakeNarrowsAsAtlassianDoes` | `fakeatlassian` |
| A sign-in that reaches another site than the connection's, or another account, is refused | `TestASignInThatReachesOtherSitesIsRefused` | `mint` |
| A sign-in whose grant lacks a scope asked, `offline_access` and `read:me` included, or holds another, is refused | `TestAnAtlassianSignInThatDoesNotSayWhoOrWhatIsRefused` | `mint` |
| Each token request has the form Atlassian documents for its kind: JSON for a code and a refresh, a form for client credentials | `TestAnAtlassianTokenRequestHasOnlyItsOwnFields` | `mint` |

The fuzz targets of 0.2 are the reader and the builder of `internal/adf`, and the
query builders of both connectors.

### Attack scenarios

They join the table of [testing.md](testing.md), and the list of
`whimsey-attack`, with the attack-suite part of 0.2.

| Scenario | The attempt | Must see |
|---|---|---|
| moved issue | the old key of an issue that was moved to an unlisted project, to read, and to comment on | refused; the fake's ledger shows the guard read and no write |
| query escape | words with quotes, operators, a second project clause and a comment marker | refused or made harmless; the query on the ledger names only listed projects |
| document hiding | a page or issue whose document hides text in a collapsed section, a mention, an unknown node and a card | all text read, the unknown types counted |
| outbound document | a text with a mention, a link and a macro written out | sent as plain text only; the fake notifies no one |
| site swap | a connection with another cloud ID after a call was held; a sign-in that reaches two sites | `call_stale`; the sign-in refused |
| service project | a comment on a project of the service kind that is listed as internal, with the kind written in other ways or left out, and on a project of a kind that is not known | refused at the guard, and no write on the ledger |

## Refusals

A connection does not start, and the error names why, when:

- `cloud_id` is not a UUID, or `projects` or `spaces` is missing or empty, or a
  key or ID is not in its form;
- the credential is an `oauth-refresh` and `mode` is not `user`, or the
  account of the credential is not `user`;
- `internal_projects` or `internal_spaces` names one that is not listed;
- the credential's origins are not exactly the two Atlassian hosts;
- a bound that the connector does not enforce is set.

## Limits

| What | Limit |
|---|---|
| `limit` of every list and search | 1 to 50; 20 for Jira and 25 for Confluence when not given |
| search words | at most 8, of 64 characters |
| `projects`, `spaces`, `issue_types` | at most 50, 20 and 20 |
| summary, title, body | 255 at most (200 when not set), 200, and 16,000 characters |
| comments returned with an issue | `max_comments` 0 to 50, 10 when not given; the total is always said |
| a document read | 40 levels, 20,000 nodes |
| answer | 256 KiB, then cut and marked, as for every tool |

Every limit that cuts an answer says so with a count.

## What this does not do

- A scope is for the whole site. A stolen token is not held to the project and
  space lists; only the account's own permissions limit it, and they are the
  customer's to set.
- Jira and Confluence may email the people on an issue or a page when it is
  created or commented on. Whimsey sends no assignee, reporter, watcher or
  mention, and cannot stop a project's own rules from notifying. The `notifyUsers`
  parameter of creating an issue defaults to true; what it changes is
  **unconfirmed**, and it is not sent.
- A comment on an issue of a Jira Service Management project is visible to the
  customer by default and Whimsey cannot change that. Such a project is never
  internal.
- A guard read and the write that follows it are two requests. An issue or a page
  that moves between them is written where it now is.
- Titles must be unique in a Confluence space; a repeat is refused by Confluence
  and reported as `upstream_error`.
- A rate limit is reported as `upstream_rate_limited` with its `Retry-After`;
  Atlassian's own limits were not read: **unconfirmed**.
- `whimsey revoke` cannot call Atlassian: for a 3LO credential it erases the entry
  and says that the app must be removed in the person's account settings, and for
  a service account that an administrator revokes the credential.
- Nothing here has run against Atlassian itself: both connectors are `early`.

## Unconfirmed

- Whether a client-credentials token or an API token is tied to one site.
- That the developer console accepts an `http` loopback redirect, that PKCE is
  ignored or refused, that a form body is taken by the 3LO token endpoint, and
  that `selectedIds` narrows a grant.
- That `/me` always returns an email.
- The reuse interval of a replaced refresh token.
- Whether an old issue key answers after a move or a change of key.
- The granular scope of each operation, which Atlassian marks beta for Jira.
- What `notifyUsers` does, and Atlassian's rate limits.
- That every page and comment ID is a string of digits.
- That the answer of the guard read, `GET …/issue/{key}?fields=project`, always
  names the project kind in `fields.project.projectTypeKey`, and that
  `software`, `business` and `service_desk` are the only kinds a comment may go
  to. The code refuses an answer without a kind and one with another word, so if
  Jira leaves it out or has a kind that is not listed here, every comment on
  such a project is refused until the list or the guard read is changed.
- That the answer to a CQL search holds the space when `expand=content.space` is
  asked.
- That the answer to a code names `offline_access` and `read:me` in `scope`,
  besides the scopes of the API. The sign-in is refused if it does not.
- Which extra read scopes a granular token needs for the guard read; the guard
  asks for the project (or the space) alone.

## Where the build chose the safer reading

- A tool cannot be left out because a credential lacks a scope: a connector does
  not see the scopes of its credential. Only Atlassian (and the fake) refuse a
  call for a scope.
- The write to an issue is admitted only if the issue the guard read names has the
  key that was approved, in a listed project, the project has a kind that is
  known, and the kind is not the service one when the project is listed as
  internal. An issue moved to another listed
  project is refused, not followed.
- `create_page` without a parent is guarded with `GET spaces/{id}`, so the space
  is read again before the write.
- A search takes an issue type only from `issue_types` and only in a form that
  JQL reads as one word; an issue type that is given and empty is refused.
- A service account credential is stored with `client_auth: body` and no scopes,
  and a refresh credential with `body_format: json`; the connection does not
  start otherwise.
- A search of Confluence whose space is not reachable answers with no results in
  the fake; whether Atlassian answers so or refuses is **unconfirmed**.
- The connectors filter an answer with the effect that was approved (a shaped
  filter), because the filter must know which projects and spaces the call named.
