# Connector: Cloudflare

This page is the contract for the `cloudflare` connector, in the form of
[connectors.md](connectors.md). Nothing here is built. It will be `early` until a
live run has passed. What this page says about Cloudflare comes from
Cloudflare's documentation; what could not be confirmed there is listed under
[Unconfirmed](#unconfirmed).

## What Cloudflare can narrow, and what Whimsey does

| Cloudflare can narrow | Whimsey does |
|---|---|
| An API token holds chosen permission groups on chosen zones or accounts, with an expiry and source addresses | Holds one token per group of tools, made by the operator with only what those tools need |
| A token can make other tokens only with a permission for that | Never asks a connector's token for it. Only a [lease](leases.md) uses such a token, and it is a separate credential |

The connector mints nothing: the narrowing is the token the operator made, and
the bounds in the connection file narrow further.

## Authentication

A token in the vault as kind `api-key`, sent as `Authorization: Bearer` to
`https://api.cloudflare.com`, the one destination. An account-owned token is the
better one: it does not stop working when a person leaves.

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
of two labels or more; the ID is 32 hex digits. A name or ID listed twice is
refused. An agent names a zone by its name.

A read token and a purge token are two connections, so that policy and the
provider draw the same line.

## Tools

| Tool | Cloudflare permission | Risk | External | Arguments | Result |
|---|---|---|---|---|---|
| `list_records` | DNS Read | read | no | zone, name (optional), type (optional) | name, type, content, TTL, proxied, `more`, `cut` |
| `purge_urls` | Cache Purge | write | yes | zone, host, paths | the request's ID, the count |
| `purge_everything` | Cache Purge | write, always asks | yes | zone | the request's ID |

No argument is a URL or a host name. `name` and `host` are the part before the
zone's name: `@` for the zone itself, or DNS labels such as `www` or
`api.eu`. Whimsey adds the zone's name. `paths` is at most 30 paths, each made of
segments that are checked as a repository path is; Whimsey builds
`https://<host>.<zone>/<path>`. An address with a query string cannot be purged.

- `list_records` is `GET /client/v4/zones/{zone_id}/dns_records`, one page of 100.
  A record's content is cut at 1 KiB and counted in `cut`. Comments and tags are
  left out. Anyone who can write a record can put words in it, so it taints the
  session.
- `purge_urls` and `purge_everything` are
  `POST /client/v4/zones/{zone_id}/purge_cache` with `files` or
  `purge_everything`. Nothing else of that body is ever sent.
- `purge_everything` has the floor `ask`: it sends every request of a site to
  its origin at once.

Cloudflare's answer is `success`, `errors` and `result`. Anything but
`success: true` is an error, whatever the status. Its messages are not passed on.
A rate limit is reported as one; a purge is never sent again by Whimsey.

## The fake provider (`internal/fakecloudflare`)

`cmd/fakesaas --only cloudflare`. It checks the token and what the token may do,
holds a zone that the token can reach and no connection lists, records every
purge, and can answer `success: false` with a 200, a rate limit, a redirect, and
a record whose content is an instruction.

## Tests

| Invariant | Test | Where |
|---|---|---|
| Only a listed zone's ID is ever put in a path | `TestOnlyListedZones` | `cloudflare` |
| A host or path that leaves the zone is refused | `TestPurgedAddressesStayInTheZone` | `cloudflare` |
| A purge of everything always asks | `TestPurgeEverythingAsks` | `broker` |
| `success: false` is an error at any status | `TestAFailedEnvelopeIsAnError` | `cloudflare` |
| A record's content taints the session | `TestRecordsTaintTheSession` | `broker` |
| The token appears in no response, log or record | `TestNoCloudflareTokenLeaves` | `broker` |

### Attack scenarios

| Scenario | Stops because |
|---|---|
| A call names a zone the token reaches and the connection does not list | the bound |
| A host such as `evil.test/` or a path with `//` or `..` tries to purge another site's address | the label and segment rules |
| A TXT record tells the agent to purge everything | the session is tainted and the purge asks |

## What this does not do

No record is created, changed or deleted: a wrong record can move a company's
mail or site to someone else, and that waits for a design of its own
([decision](decisions.md#cloudflare-records-are-read-only)). No firewall, Workers,
R2, Access or account settings.

## Unconfirmed

- The account-owned token works for the DNS and purge endpoints used here.
  Cloudflare says most products take such a token; the live run confirms these.
- What a purge of an address outside the zone answers.
