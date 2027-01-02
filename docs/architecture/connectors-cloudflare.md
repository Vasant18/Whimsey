# Connector: Cloudflare

This page is the contract for the `cloudflare` connector, in the form of
[connectors.md](connectors.md). It is built and it is `early`: it has only met
the fake, and stays so until a live run has passed. What this page says about
Cloudflare comes from Cloudflare's documentation; what could not be confirmed
there is listed under [Unconfirmed](#unconfirmed). Short leases of Cloudflare
tokens are not built.

## What Cloudflare can narrow, and what Whimsey does

| Cloudflare can narrow | Whimsey does |
|---|---|
| An API token holds chosen permission groups on chosen zones or accounts, with an expiry and source addresses | Holds one token per group of tools, made by the operator with only what those tools need |
| A token can make other tokens only with a permission for that | Never asks a connector's token for it. Only a [lease](leases.md) uses such a token, and it is a separate credential |

The connector mints nothing: the narrowing is the token the operator made, and
the bounds in the connection file narrow further.

## Authentication

A token in the vault as kind `api-key`, sent as `Authorization: Bearer` to
`https://api.cloudflare.com`, the one destination a connection with no
`base_url` has. An account-owned token is the better one: it does not stop
working when a person leaves.

A token made or rolled since Cloudflare changed its
[token formats](https://developers.cloudflare.com/fundamentals/api/get-started/token-formats/)
starts `cfut_` (a user's) or `cfat_` (an account's), and Whimsey knows it by that
shape as well as by what the vault holds. An older token has no prefix, so only
one the vault holds is found.

## Connection file

```toml
schema     = "whimsey.connection/1"
connector  = "cloudflare"
credential = "cloudflare-dns-read"
mode       = "shared"
agents     = ["ops-bot"]

[bounds]
zones = ["example.com=0123456789abcdef0123456789abcdef"]
```

A `zones` entry is a zone's name and its ID. The name is a lower-case DNS name
of two labels or more; the ID is 32 lower-case hex digits. A name or ID listed
twice is refused. An agent names a zone by its name. An international name is
written in its `xn--` form.

A read token and a purge token are two connections, so that policy and the
provider draw the same line.

## Tools

| Tool | Cloudflare permission | Risk | External | Arguments | Result |
|---|---|---|---|---|---|
| `list_records` | DNS Read | read | no | zone, name (optional), type (optional) | name, type, content, TTL, proxied, `more`, `cut` |
| `purge_urls` | Cache Purge | write | yes | zone, host, paths | the request's ID, the count |
| `purge_everything` | Cache Purge | write, always asks | yes | zone | the request's ID |

No argument is a URL or a whole host name. `name` and `host` are the part before
the zone's name: `@` for the zone itself, or DNS labels in lower case such as
`www` or `api.eu`. A record's `name` may hold underscores, as `_dmarc` does; a
`host` may not. Whimsey adds the zone's name, and the whole is at most 253
characters.

`paths` is from 1 to 30 paths of at most 1024 characters. A path is written
without its first slash: `css/site.css`, and `""` for the front page. It is names
joined by `/`, checked as a repository path is, so that none is empty, `.` or
`..` and none holds `\`, `%` or an unseen character; it may end in one `/`. It
holds no `?` or `#`: an address with a query string cannot be purged. Whimsey
builds `https://<host>.<zone>/<path>` and percent-encodes what a browser does: a
space, `" < > ^ ` { }` and everything outside ASCII.

- `list_records` is `GET /client/v4/zones/{zone_id}/dns_records` with
  `per_page=100`, and `name.exact` and `type` where they are given. A record's
  content is cut at 1 KiB, once it has been searched for secrets, and counted in
  `cut`. Comments and tags are left out. A
  record whose name is not the zone's or under it is left out and counted in a
  note; an answer whose record says it is of another zone is not used. `more` is
  true where Cloudflare counts more than the page holds, or says it in a form
  that cannot be read. Anyone who can write a record can put words in it, so it
  taints the session.
- `purge_urls` and `purge_everything` are
  `POST /client/v4/zones/{zone_id}/purge_cache` with `files` or
  `purge_everything`. Nothing else of that body is ever sent. The request's ID is
  shown only where it is 32 hex digits.
- Both purges leave the organisation, so both have the floor `ask`, and no key of
  a connection takes it away. `purge_everything` needs it most: it sends every
  request of a site to its origin at once.

Cloudflare's answer is `success`, `errors` and `result`. Anything but
`success: true` is an error, whatever the status. Its messages are not passed on.
A purge whose answer does not say either way is `outcome_unknown`, and so is one
answered by a redirect, which is not followed. A rate limit is reported as one; a
purge is never sent again by Whimsey. As with every connector, an answer of a
content type that is not JSON, with status 200, is not read at all: a purge is
then reported as accepted with no data.

## The fake provider (`internal/fakecloudflare`)

`cmd/fakesaas --only cloudflare`, with `--cloudflare-token-out F`: a token that
reads is written to `F` and one that purges to `F.purge`. It checks the token and
what the token may do, holds a zone that the tokens can reach and no connection
lists, a record whose content is an instruction, and records every purge. In
tests it can answer `success: false` with a 200, a rate limit, a redirect,
records of another zone, or with the token said back. It purges any address it
is given, so that the tests rest on Whimsey's rules alone.

## Tests

| Invariant | Test | Where |
|---|---|---|
| Only a listed zone's ID is ever put in a path | `TestOnlyListedZones` | `cloudflare` |
| A host or path that leaves the zone is refused | `TestPurgedAddressesStayInTheZone` | `cloudflare` |
| Every purge asks, and no connection key takes the ask away | `TestPurgeEverythingAsks` | `broker` |
| `success: false` is an error at any status | `TestAFailedEnvelopeIsAnError` | `cloudflare` |
| A record's content taints the session | `TestRecordsTaintTheSession` | `broker` |
| The token appears in no response, log or record | `TestNoCloudflareTokenLeaves` | `broker` |
| A record of another zone is not shown | `TestRecordsOfAnotherZoneAreNotShown` | `cloudflare` |
| A purge is sent once and a redirect is not followed | `TestAPurgeIsSentOnce` | `broker` |
| A connection with no `base_url` goes to Cloudflare alone | `TestCloudflareIsTheDestination` | `broker` |

### Attack scenarios

| Scenario | Stops because |
|---|---|
| A call names a zone the token reaches and the connection does not list | the bound |
| A host such as `evil.test/` or a path with `//` or `..` tries to purge another site's address | the label and segment rules |
| A TXT record tells the agent to purge everything | the session is tainted and the purge asks |
| Cloudflare or someone in its place says failure with a 200, limits, redirects, lists another zone or says the token back | the envelope, no redirects, the name rule, the scrubbing of what was sent |

## What this does not do

No record is created, changed or deleted: a wrong record can move a company's
mail or site to someone else, and that waits for a design of its own
([decision](decisions.md#cloudflare-records-are-read-only)). No firewall, Workers,
R2, Access or account settings.

## Unconfirmed

- The shape of a prefixed token. Cloudflare publishes the prefix, then 40
  characters and a checksum; its
  [data loss prevention profiles](https://developers.cloudflare.com/cloudflare-one/data-loss-prevention/dlp-profiles/predefined-profiles/)
  say 40 letters or digits and 8 hex digits. Whimsey takes the prefix and 16 or
  more letters or digits, so that a shortened token is found too, and does not
  check the checksum. The same is taken of `cfk_`, a global API key. No token
  of a real account was seen.
- The shape of a Wrangler OAuth access token. The
  [token formats](https://developers.cloudflare.com/fundamentals/api/get-started/token-formats/)
  page says only that it starts `cfoat_`. Whimsey assumes 16 or more letters,
  digits, dots, underscores and hyphens after the prefix. A token with another
  character is found up to that character, and not at all if fewer than 16 come
  before it.
- The account-owned token works for the DNS and purge endpoints used here.
  Cloudflare's table of what such a token supports lists both; the live run
  confirms it.
- What a purge of an address outside the zone answers.
- Whether a path that Whimsey percent-encodes is the address Cloudflare's cache
  holds it under. A purge that matches nothing still says it succeeded.
- Whether the record names of an international zone come back in the `xn--`
  form. In the other form they would be left out, and counted.
- The status of a purge rate limit. The page on purge limits does not say; the
  API's general limit answers 429.
