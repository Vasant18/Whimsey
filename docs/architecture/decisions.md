# Decisions

Each entry says what was chosen, what else was considered, and why. A change to
one of these needs an edit here before the code changes.

Facts about AgentShield below were read from the VEIL repository: its
`docs/agentshield.md` and the `controlplane/` source. Whimsey needs the first
tagged control plane with `require_approval` and paged approvals (VEIL 0.1.2);
earlier tags lack both.

## Language and packaging

**Chosen:** Go 1.27, `CGO_ENABLED=0`, one static binary `whimsey`, module
`github.com/Vasant18/whimsey`. One process serves one tenant.

**Alternatives:** Rust, like the VEIL data plane; Python; a multi-tenant
service.

**Why:** the standard library has AES-GCM, PBKDF2, HPKE, RSA, Ed25519, TLS and
an HTTP server. AgentShield, ARK and KRYPT are Go. One tenant per process means
no code path can read another customer's vault.

## Dependencies

**Chosen:** the standard library, plus two modules:

| Module | Used by | Never used by |
|---|---|---|
| `github.com/pelletier/go-toml/v2` | loading operator-written files | anything that reads an agent or a provider |
| `github.com/Vasant18/krypt` v0.1.1 (`kem`, `stream`, `keyfile`, `suite`) | `vault export` and `vault import` | the request path |

`krypt` itself has no dependencies.

**Alternatives:** an MCP SDK; a CEL library; a SQLite driver; writing a TOML
reader; a second hybrid-encryption implementation.

**Why:** the process holds every credential, so each dependency is part of the
crown jewel. The MCP subset needed is small. The policy engine is AgentShield's.
A config reader and the KRYPT format are not worth writing twice.

## State is plain files

**Chosen:** the vault is one sealed file per entry, the chain is append-only
JSON Lines, held calls are one sealed file each, taint and daily counters are
small JSON files. Writes are temp file, `fsync`, rename, directory `fsync`. A
lock file (`flock`) allows one process per data directory.

**Alternatives:** SQLite through `modernc.org/sqlite`, as AgentShield does.

**Why:** the data is small (a company of 500 has tens of credentials and
thousands of calls a day), there is one writer, and the driver would put a large
translated C library into the process that holds the secrets.

## Operator files are TOML, OpenAPI is JSON

**Chosen:** configuration and connections are TOML with unknown keys refused.
The generic connector reads OpenAPI 3 documents in JSON only.

**Alternatives:** JSON everywhere; YAML OpenAPI.

**Why:** people edit configuration by hand, and AgentShield policy is already
TOML. A YAML reader is another dependency and another source of surprises; the
operator converts a YAML document once.

## The effect is the call

**Chosen:** a tool turns validated arguments into an **effect**: a complete,
normalised description of what will happen. Whimsey sends AgentShield
`{"ctx": …, "effect": …}` as the call's arguments, and builds the provider
request from the effect alone. Request builders take no other input.

**Alternatives:** send `{"args", "effect", "ctx"}` as DESIGN.md first said; send
the raw arguments and render separately for display.

**Why:** with one tree, anything that reaches the provider was in what the
approver saw, and the approval hash covers exactly that. Sending the arguments
as well would repeat long bodies, double what an approver has to read, and
halve what fits under AgentShield's approval text limit.

**Consequence:** rules are written against `call.args.effect.*` and
`call.args.ctx.*`. AgentShield's rules see `agent`, `call`, `token`, `risk` and
`now`, and `call` has only `plane`, `server`, `tool` and `args`.

## AgentShield over HTTP, with a plane token only

**Chosen:** Whimsey is a data plane. It uses `POST /v1/plane/authorize`,
`GET /v1/plane/approvals/{id}` and `GET /v1/agent/keys`. It holds one plane
token and never an admin or approver token. There is no `whimsey approve`:
people approve with `veilctl approve`. Each tenant runs its own control plane.

**Alternatives:** import the control plane as a library; a `whimsey approve`
command that holds an approver token.

**Why:** a broker that can approve its own calls makes approvals worthless.
AgentShield has one policy and one approver list per process and no tenant
field, so tenants need separate processes.

A test-only sibling module, `contracttest/`, imports
`github.com/Vasant18/veil/controlplane` at a tagged version and runs a real
control plane, so the two cannot drift unseen. The main module never imports it.
It has no `replace` line: `make contract` joins it to the tree with a workspace
made for the run.

## Canonical form matches AgentShield

**Chosen:** the canonical bytes of a tree are what Go's `encoding/json` writes
for it after decoding with numbers kept as written. Effects use integers only,
written in plain decimal. The effect hash is SHA-256 of those bytes, which is
the `args_sha256` in AgentShield's decision log and approval.

**Alternatives:** RFC 8785; a Whimsey-only form.

**Why:** equal hashes on both sides let an auditor join the two logs. The
contract test fails if they ever differ.

## Tokens are checked twice, and more strictly

**Chosen:** Whimsey verifies each token itself against issuer keys pinned by
SHA-256 fingerprint, and AgentShield checks it again on every decision. Whimsey
refuses a token whose `aud` does not contain its plane name, and a request with
no token, whatever AgentShield's `anonymous` setting says.

**Alternatives:** trust AgentShield's check alone; accept a token with no `aud`,
as AgentShield does.

**Why:** the local check keeps an unauthenticated caller away from everything,
including the tool list. AgentShield's check is the one that knows about
revocation and disabled agents.

## Fail closed, with no switch

**Chosen:** no allow cache and no `fail = "open"`. If AgentShield cannot be
asked, the chain cannot be written or the vault is sealed, the call is refused.

**Alternatives:** the `cache_allow` and `fail` settings the VEIL data plane
offers.

**Why:** a broker's call moves real data. An unlogged send is worse than a
failed one.

## The client reads the call and says what to do

**Chosen:** `shield.Authorize` takes the verified claims and the call tree. It
reads the server, the tool and `require_approval` from the tree, and answers
`Run`, `Hold` or `Refuse`, not AgentShield's fields.

**Alternatives:** take the server, tool and token as separate arguments and
return the answer for the broker to read, as the first architecture had it.

**Why:** a server or tool passed beside the tree could differ from the hashed
one, a caller could forget `require_approval`, and only `token.Verify` can make
claims that carry a token. The table of answers is in one place.

## A token is used again until it expires

**Chosen:** Whimsey keeps no list of token IDs it has seen.

**Alternatives:** refuse a `jti` the second time.

**Why:** an agent signs a login and then makes many calls with one token, so
single use would end that. A copied token works for at most 15 minutes, TLS
keeps it from the wire, and AgentShield can revoke it. One approval still runs
one call.

## The floor requires a spent approval

**Chosen:** when a person must decide, Whimsey puts `ctx.floor = "ask"` in the
tree and sends `require_approval: true` with the authorize request, so
AgentShield itself turns an `allow` into an `ask` (step `plane-ask`) and records
it. Whimsey then executes only if AgentShield answers `allow` with step
`approved`. If an answer for such a call is anything else, Whimsey refuses it
with `floor_not_met`: that check stays, so a control plane that ignored the
field could not run the call unseen.

A person must decide when the tool is irreversible, or when it is a write to
somewhere external. An operator can lift this for a named irreversible tool with
`unattended = ["tool"]` in the connection file.

**Alternatives:** rely on an ask rule in the AgentShield policy alone (the
first architecture did this, because AgentShield had no way for a data plane to
demand an ask); put the override in the AgentShield policy.

**Why:** with `require_approval` the floor no longer depends on the operator
keeping a policy rule, and AgentShield's decision log shows why it asked. The
field can only make a decision stricter. Keeping the refusal as well means two
independent checks have to fail before a call runs without a person.

## Held calls wait on disk and run on resume

**Chosen:** a call that needs a person is stored sealed and answered with a call
ID. Waiting only reports. The agent runs it with `POST /v1/calls/{id}/resume`
or the MCP tool `whimsey.resume`. A held call runs at most once. It is dropped
when the approval expires, and refused as stale if the connection's version
changed.

**Alternatives:** run automatically once approved; hold the HTTP request open;
have the agent send the arguments again.

**Why:** the stored tree cannot differ from the approved one. Nothing runs
without an agent that still holds a valid token at that moment, so revoking the
agent stops an approved call.

## Taint belongs to the agent, with a window

**Chosen:** after Whimsey returns untrusted content to an agent, that agent name
is tainted until `taint.window` (default 1 hour, minimum 15 minutes) after the
last such response. It survives restarts and new tokens. An operator can clear
it, which is logged.

**Alternatives:** per token ID, as DESIGN.md first said; per MCP session;
forever.

**Why:** a new token would drop token taint, and an agent can get one whenever
it likes. AgentShield tokens carry no session claim. Forever makes every agent
permanently tainted on its first read.

**Limit:** an agent that keeps injected text in memory longer than the window,
or reads untrusted text outside Whimsey, is not marked.

## The destination is sealed with the credential

**Chosen:** each vault entry records the origins it may be sent to, chosen when
the credential is added, and they are part of the entry's authenticated data.
The egress layer attaches a credential only to a request for one of them.

**Alternatives:** take the base URL from the connection file alone.

**Why:** editing a configuration file must not be enough to send a stored secret
to another host.

## Connectors are pure

**Chosen:** connector packages cannot import the network, file system, vault or
AgentShield packages. They validate, render, build a request value and filter a
response value. An import test enforces it.

**Why:** the code that grows with every new provider never holds a secret.

## Outbound text is plain

**Chosen:** email is `text/plain` with no attachments. Slack text is sent with
`&`, `<` and `>` escaped, no blocks and no link previews. GitHub bodies refuse
HTML tags and comments and Markdown images. All outbound text refuses control,
bidirectional and zero-width characters.

**Alternatives:** HTML mail; attachments approved by hash.

**Why:** the approver reads text. Anything that renders differently from what
was read breaks "what is approved is what runs". Attachments can return when the
approval view can show them.

## A chain of its own

**Chosen:** Whimsey keeps a hash chain in AgentShield's format with signed
checkpoints. `whimsey log verify --decisions FILE` matches each executed call to
an AgentShield decision by agent, token ID and effect hash, from a file the
operator fetched with their own admin token. Anchoring checkpoints outside the
host is left for a later release.

**Alternatives:** store the decision's sequence number and hash in each record.

**Why:** the authorize answer does not carry them. The decision log stores the
same effect hash and token ID, which is enough to join on.

## What a chain must show to verify

**Chosen:** a line is read only if it is byte for byte what Whimsey would write.
No more than 100 records may follow a checkpoint: the writer signs before it
would pass that, and writes nothing if it cannot sign. A key change carries both
public keys and both signatures over its place in the chain.

**Alternatives:** accept any strict JSON; report unsigned records and let the
reader judge; name the keys by ID only.

**Why:** a second spelling of a record is a second thing to argue about. Without
a limit, someone who deletes the later checkpoints can rewrite everything after
an early one and it still verifies; with it, at most the last 100 records can be
rewritten. With the keys in the record, a pinned key vouches for the ones before
and after it without trusting `keys.json`.

**Consequence:** while the vault is sealed only 100 records can be written past
the last checkpoint, and a sealing broker signs before it drops the key.

## Records are signed as they are written

**Chosen:** each record carries its own signature by the checkpoint key, unless
the vault was sealed. A start names the unsigned records it finds after the last
checkpoint in a signed `log.recovery` record before it signs a checkpoint over
them, and they are reported as unproven from then on.

**Alternatives:** sign at the next checkpoint whatever is on disk; a MAC under a
key derived in the vault; refuse to start with an unsigned tail.

**Why:** whoever can write the data directory could otherwise append records
while the server is down and have them signed for him. A signature can be checked
away from the host with the public key, and a MAC cannot. Refusing to start
would let a crash while sealed stop the broker.

**Consequence:** every record costs one signature. Records written while sealed
are proven only if the same server lives to sign a checkpoint.

## The chain says what the vault should hold

**Chosen:** the chain adds up the credential records to an entry ID and version
for each name, and `Compare` holds that against the vault's `Held`: what
unsealing opened and this vault has changed since, never a listing of files. A saved checkpoint line can be
given to verification.

**Alternatives:** a sealed list of entries in the vault.

**Why:** a version alone starts again at 1 after a revoke, so the old entry would
pass for the new one. A list inside the data directory is put back with
everything else. The
chain is already signed and already records each change, and one of its
checkpoints kept elsewhere also dates the whole directory.

## Connecting a Google account from the command line

**Chosen:** `whimsey cred add` runs the installed-app OAuth flow with PKCE and a
single-use `state` on a loopback port, then passes the code to the server over
the admin socket. On a headless host the operator pastes the redirected URL.

**Alternatives:** a web connect page.

**Why:** there is no new listener to protect, and the command never sees the
refresh token.

## Risk and external

**Chosen:** each tool is `read`, `write` or `irreversible`. A write is
`external` unless the connection marks its target internal: email recipients
in `internal_domains`, listed internal channels, listed private repositories,
listed REST operations.

**Why:** unknown targets count as external, so forgetting a setting asks a
person instead of sending silently.

## The scanner knows fingerprints, not plaintext

**Chosen:** `scan` keeps keyed hashes of 10-byte pieces of every held secret,
and no secret. The vault adds each secret it opens, `mint` each token it gets,
and the set closes when the vault seals: an answer that cannot be searched is
not shown. Encodings are not stored; the text is decoded and then searched,
with white space and unseen characters left out. The secret used by the current
call is also searched exactly, by `egress`.

**Alternatives:** keep every secret decrypted; search only for known shapes;
fingerprint each whole secret in its encoded forms; overlapping pieces.

**Why:** a secret from any connection is found without holding all of them in
memory, in any base64 alignment or percent spelling, and also when only part of
it comes back. Pieces do not overlap, so knowing one does not make the next
cheap to guess. A fixed start that every token of a provider has, and the
framing every key of a kind has, are left out: they are no evidence.

**Consequence:** a part under 19 bytes can fall across two pieces. Such parts
are found only when the values that hold them follow one another. A secret with
fewer than 4 characters other than spaces cannot be stored.

## The core types pull in no network package

**Chosen:** `model.Request.Header` is `map[string]string`, one value a name,
not `http.Header`.

**Why:** every connector imports `model`, and connectors may not import the
network. A provider request never needs a header twice, and one value a name
leaves nothing for egress to merge.

## A call tree is read back only as it was written

**Chosen:** `model` builds the `{"ctx", "effect"}` tree and parses it. Parsing
accepts only the exact canonical bytes the builder writes. A tree is at most
1 MiB, counted on the canonical bytes.

**Alternatives:** each package decodes the stored tree for itself.

**Why:** a held call is executed from the stored bytes. One reader that refuses
anything else means a changed, mistyped or missing field cannot turn into a
zero value that runs. The text an approver is shown is longer than the
canonical bytes, so a tree over 1 MiB could never be approved.

## A tool declares what its effect may hold

**Chosen:** `connector.Info` lists every effect key, which of them are content,
and the tool's version and risk. A rendered effect that differs is refused. A
key that matches AgentShield's secret-name pattern cannot be declared, so the
page argument of the Google tools is `page_cursor`, not `page_token`. `Info`'s
zero values are the careful ones: untrusted result, `early` maturity.

**Why:** the floor follows the risk in the effect, so rendering must not be able
to lower it. AgentShield hides a secret-named value from the approver and then
refuses the approval, which is better found when the connector is loaded.

## One meaning of an unseen character

**Chosen:** `safeout.Invisible` covers controls, format characters, spaces other
than the plain one, private-use and unassigned code points, variation selectors,
fillers and the symbols that render blank. Outbound text refuses all of them
except newline, tab and visible spaces; output to a terminal or log escapes all
of them.

**Alternatives:** allow the emoji joiner and variation selectors.

**Why:** those characters can carry hidden data in ordinary text. The cost is
that an emoji which needs one of them is refused, with the character and its
position named so the agent can leave it out.

## The import rules are checked on types

**Chosen:** `archtest` asks the Go tool for every package and its export data,
type-checks the sources, and applies the rules to what each name refers to. Base
and core packages have an allow list of imports, and a file that neither Linux
nor macOS builds is a failure.

**Alternatives:** read the import lines and search the text for names.

**Why:** `x := vault.Open()` names no secret type, and a build tag hides a file
from a tool that looks at one platform. A list of allowed imports makes a new
one a reviewed line; a list of banned ones lets the next one through.

## Time comes from one place

**Chosen:** only `internal/clock` calls `time.Now`, `time.Since` or
`time.Until`.

**Why:** expiry, taint, approval windows and daily counts are security rules,
and each is tested by moving a clock.

## Unsealing opens everything first

**Chosen:** unseal decrypts and checks every entry before it removes anything an
interrupted change left. One bad entry keeps the vault sealed.

**Alternatives:** unseal and refuse only the damaged credential; finish or remove
an interrupted rekey before the key is known.

**Why:** the header alone cannot say which generation is good. Removing on the
word of a restored or edited header could destroy the only usable entries. A
damaged vault is a reason to stop, not to serve the rest.

## A secret is read without becoming a string

**Chosen:** the sealed plaintext is read token by token into byte slices, and
`vault.Secret` holds them behind a function value. Its JSON and text marshalling
fail. The key encryption key is in a locked page outside the Go heap.

**Alternatives:** decode into a struct; a `String` method that returns a
placeholder and marshalling that writes it.

**Why:** a string cannot be overwritten. A printer that walks fields by
reflection finds only an address. A placeholder that serialises could be stored
and later read as the value.

## The vault is given the data directory's lock

**Chosen:** `vault.Open` and `vault.Init` require the caller's
`*statefs.Lock`.

**Alternatives:** the vault takes the lock itself.

**Why:** one process holds one lock over the vault, the chain and the state
files. `vault.List` alone reads without it, so `cred list` works while the
server runs.

## Calls leave by one narrow road

**Chosen:** HTTPS only, HTTP/1.1, a new connection for every call, no proxy, no
redirect and no retry. The name is looked up once, the whole answer is refused
if any address in it is blocked, and the checked address is the one dialled.
Cloud metadata addresses are opened only by sealing that single address, not by
a range that holds it; unspecified, multicast and broadcast addresses are never
dialled. A provider's answer over 8 MiB is refused, not cut: `respond` cuts
results. A credential under 8 characters is not sent.

**Alternatives:** a plain HTTP switch for tests; pooled connections; dialling
whichever addresses of an answer pass.

**Why:** a test makes its own certificate authority, so no switch is needed that
could be left on. A pooled connection opened under one credential's private
ranges could carry another's request. A name that answers with a public and a
private address is not one to guess about. A secret taken out of an answer is
replaced by a marker of 8 characters, so nothing shorter is sent and an answer
cannot grow.

**Consequence:** where IPv4 is reached through NAT64 the translated addresses
are blocked unless their range is sealed.

## The credential just sent is taken out of the answer

**Chosen:** `egress` replaces the key or token it attached, plain or in base64,
percent or JSON form, with `[secret]` and marks the answer as echoed.
`respond` still searches every answer, for every held secret; the mark is
recorded as `leak.response` too.

**Why:** `egress` searches for the exact value it sent. The scanner's pieces
cover every other credential and every token minted since the vault was
unsealed, which `egress` does not see.

## A tool lists the result fields an agent may see

**Chosen:** `connector.Info` lists result fields as paths such as
`customer.name`. `respond` builds the result again from those names alone, each
holding a plain value or what is listed under it. A value of another kind is
left out and counted. No list means no data.

**Alternatives:** trust each connector's `Filter` to keep only what it should.

**Why:** the invariant then holds for every connector, also one built from an
operator's OpenAPI file.

## Anything cut over values refuses the whole answer

**Chosen:** one rule. Before anything is replaced or cut, the listed values are
put end to end, all of them in the order of the result and field by field, and
searched with the whole scanner: held secrets, token shapes and every
decoding. The scanner carries the places where two values meet through each
decoding. Anything found that takes from two values refuses the answer, and so
does a search that cannot be made. The values are read as the provider gave
them; a space of another kind is left out as an unseen character is, and a key
header is known with its spaces or without. Then each value is redacted on its own and the result cut, and what will be shown is
searched once more.

**Alternatives:** work out which parts each replacement covered; compare how
often something is found in the parts alone and together.

**Why:** every such exception was a way past: a part that alone looks like a
token hid the rest of it, a whole copy hid a cut one, and a part the cut would
drop left its neighbour looking harmless. A rare good answer is refused;
nothing leaks. A token at the end of one value followed by one that could
continue it is such a case.

**Consequence:** parts put in another order than the result's are found only as
far as each is a whole piece of a held secret.

## What an answer that cannot be shown becomes

**Chosen:** a held secret inside one value replaces the value; a token shape
replaces the matched text; anything cut over values refuses the whole answer.
For a read the refusal is an error. For a write the provider accepted, the call
is done with no data and a note. A provider's error body is never passed on.

**Why:** an error after an accepted write invites the agent to send it again.

## A minted token must say what it covers

**Chosen:** an installation token is used only if the answer names exactly the
one repository asked for, no permission beyond those asked (`metadata: read`,
which GitHub adds, aside), and an expiry. A tool that names no right gets no
token, because an empty list of permissions asks GitHub for all of them.

## When a refresh token is lost

**Chosen:** the exchange is recorded before it is sent and marked done only once
it is known which token is stored.

| What happened | Recorded done | The connection |
|---|---|---|
| not sent; 429 or 503; a 4xx other than `invalid_grant` | yes, unchanged | can be tried again |
| 200 with a readable answer | yes, after the new token is stored | served |
| `invalid_grant`, another status, no answer, an unreadable answer, or the new token cannot be stored | no | `needs_reconnect` |

A caller that goes away does not cancel an exchange already started; its
timeout still applies.

**Why:** an agent must not be able to cost the operator a connection by hanging
up. `mint` remembers a lost token until the credential changes; after a restart
the broker reads the same from a start with no done.

## The footer is part of the effect

**Chosen:** `connector.Connection` carries `Agent`, the agent a call is for,
which the broker sets on its copy before `Render` and `Check`. A connector with
`footer = true` puts the footer on the body in the effect, and refuses without
an agent name.

**Alternatives:** add the footer in `Build`; pass the agent to `Render` as a
third argument.

**Why:** `Build` takes the effect alone, and the approver has to read the footer
with the rest of the text. A field on the connection leaves the `Tool` interface
as it is for the connectors that have no footer.

## A GitHub body is refused, never rewritten

**Chosen:** the rules of [connectors.md](connectors.md#github-github) refuse a
body that could show less on GitHub than it says. They are matched on the text,
inside code too, without parsing Markdown.

**Alternatives:** strip the hidden parts; parse Markdown and apply the rules
outside code only.

**Why:** a rewritten body is not the one the agent asked for. Every difference
between a second parser and GitHub's would be a place to hide text, and a
refusal costs the agent only a second try.

The constructs that can hide text are refused whole, by how they open: HTML,
images, link definitions and links with a title. A list of the Markdown that is
allowed would need the parser this avoids, and telling a harmless title,
definition or tag from a hiding one is where each gap would be.

## Held calls are wrapped under a key of their own

**Chosen:** the vault holds a 256-bit `held-key` entry beside the checkpoint
key, and each held call's data key is wrapped under it. A rekey rewraps the
entry with every other one, in the same new generation and header swap, so it is
crash-safe without a step of its own: held calls still open afterwards, and the
old key encryption key unwraps nothing that is current.

**Alternatives:** wrap held data keys under the key encryption key and rewrap
every held file during a rekey; cancel held calls on a rekey.

**Why:** held calls live in another directory, so rewrapping them could not take
effect in the one step that changes the header. A stop between the two would
leave files that no key in use opens.

**Limit:** a rekey does not change the `held-key` itself, as it changes no other
secret. Someone who has the old key encryption key and a copy of the vault from
before can read it, and with a later copy of the data directory the held calls
of that time.

## A held call runs only on its own approval

**Chosen:** a resume runs the call only if AgentShield answers `allow`, step
`approved`, and names the very approval the call was held on. That holds for a
call with no floor too. An `allow` without it, or a request for another
approval, ends the held call as `call_stale` or `floor_not_met`.

**Alternatives:** follow the table of answers as for a new call, so that a policy
that no longer asks lets the held call run.

**Why:** one approval runs one call. A held file put back after it ran, or a
policy that changed while a person was deciding, then needs a new call. A
resume also reads the chain: a call it shows as run is never run again.

## The chain is what a restart goes by

**Chosen:** unresolved writes, lost refresh tokens and held calls that ran are
read from the records at start: an intent with no result, a
`cred.refresh.start` with no `cred.refresh.done` and no later change of that
credential. A held call found `executing` takes the outcome of its recorded
result, or becomes `outcome_unknown`.

**Alternatives:** a state file for each.

**Why:** the records are written and synced before the thing they speak of. A
second place to look could only disagree with them.

## Taint follows any successful answer of an untrusted tool

**Chosen:** an answer with a 2xx status from a tool whose result is untrusted
taints the agent before anything of it is returned, also when the answer is then
refused. If the taint cannot be written the answer is withheld.

**Why:** a refusal can carry a connector's reading of the answer. Refusals for
other statuses hold only Whimsey's own words.

## An export promise waits for the export

**Chosen:** `archtest` asks for the test of an `export` promise once `go.mod`
requires KRYPT, which the export file cannot be written without. It does now.

## One package may use unsafe

**Chosen:** `internal/sys` makes two raw system calls: the peer's user ID on the
admin socket, and turning terminal echo off while a passphrase or a share is
typed. `archtest` allows `unsafe` there and nowhere else.

**Alternatives:** `golang.org/x/sys` and `golang.org/x/term`; a passphrase that
shows as it is typed.

**Why:** the standard library has no form of either call for macOS, and two
short functions are less to trust than two modules in the process that holds
the keys.

## The command installs a connection file and the server reads it

**Chosen:** `connector enable` and `disable` change files in `connections_dir`
themselves and then call `reload`. No admin call takes a file or a path to
write.

**Alternatives:** send the file to the server to install.

**Why:** the operator who may edit the directory can already change the files,
and the server then has no way to be made to write outside it.

## MCP is written here, for one request and one answer

**Chosen:** `server` reads the JSON-RPC and writes the answers itself, with no
session and no stream. `tools/call` goes to the broker by the same method as
`POST /v1/call`, after the request has been read; nothing is written out again
and read twice.

**Alternatives:** the official SDK; turn each call into an HTTP API body.

**Why:** the subset is a parser and five methods, the process holds every
credential, and a second encoding of the arguments would change what is
hashed and what fits the body limit.

## One older revision of MCP is served as well

**Chosen:** 2025-11-25, only as much as a client needs: `initialize`,
`notifications/initialized`, `ping`, `tools/list` and `tools/call`. It is told
by `initialize` or by its version header with no version in `_meta`.

**Alternatives:** the current revision only; every older one.

**Why:** most clients in use still open with `initialize`. Older revisions than
the last add transports and behaviour Whimsey would have to keep. Authorization
is the same for both, so the older form opens no other door.

## Provider text is never structured content over MCP

**Chosen:** an untrusted result is text between the markers and has no
`structuredContent`. A trusted result has both.

**Alternatives:** the fields as structured content beside the marked text.

**Why:** a client may give a model the structured content in place of the text,
and it would then read what others wrote with nothing to say so.

## An unknown MCP tool is a protocol error

**Chosen:** a `tools/call` naming no tool of this agent is error -32602, as the
revision says, with the HTTP API's `not_found` object in `data`. Every other
refusal is a tool result.

**Why:** the revision lists an unknown tool with protocol errors, and the broker
still counts the refusal.

## Slack text is sent plain

**Chosen:** `&`, `<` and `>` are escaped, and `mrkdwn`, `link_names`, the three
unfurl switches and `reply_broadcast` are sent as false. An approval shows the
text itself. A write whose answer does not say whether it happened is
`outcome_unknown`, also on status 200.

**Alternatives:** allow `mrkdwn`; turn a checked subset of Markdown into links
and bold; read every `ok: false` as a failure.

**Why:** an approver reads characters, not a rendering, so anything Slack would
draw differently is a place where the two can differ. Slack says of some errors
that part of the work may have been done, and an agent told of a failure sends
again.

## Gmail labels are IDs, in two lists

**Chosen:** `search_from_labels` names what may be read and `labels` what may be
changed, both by label ID. A label of the first can never be put on a message.
`get_message` reads only a message with a label of `search_from_labels`.

**Alternatives:** label names with patterns, one list for reading and changing.

**Why:** a message names its labels by ID, and a tool makes one request, so
names could not be matched to what comes back. With one list, `modify_labels`
could put a readable label on any message and then read it.

## A Gmail search returns IDs

**Chosen:** `search_messages` returns message IDs and a cursor; `get_message`
reads one.

**Alternatives:** a second request for each result; Gmail's batch endpoint.

**Why:** `users.messages.list` answers with IDs alone, and a tool builds one
request and filters one answer.

## A sign-in names its account

**Chosen:** `cred add` takes `--account`, asks for `openid email` beside the
scopes, and keeps the token only if the ID token names that address and exactly
the scopes asked were granted. The address is sealed with the credential, and a
Google connection whose `user` differs is refused. The command asks for no scope
a tool does not use.

**Alternatives:** trust the browser's choice of account.

**Why:** a person with two accounts signed in can pick the wrong one. The agent
would read that mailbox, the approver would be shown a `From` Gmail replaces,
and that user's calendar would be taken for their own.

## One reading of an address

**Chosen:** `local@domain` in ASCII and nothing else, without `%` or `!`, shown
in the effect with its domain in lower case.

**Alternatives:** RFC 5322 in full, parsed and normalised.

**Why:** every other form (names, quotes, lists, groups, routes) is a place
where the approver and a mail server can read different recipients. `%` and `!`
are old routing forms.

## Who sees an event decides whether it is external

**Chosen:** an outside attendee or a calendar that is not the user's own makes
`create_event` external, with or without `notify`. Guests may not invite others.

**Alternatives:** external only when Google sends mail.

**Why:** an attendee sees the event either way, and a guest who may invite would
widen the list after the approval.

## An export is signed by the vault it came from

**Chosen:** the file ends with an Ed25519 signature by the checkpoint key, and
`vault import` takes the public half from the operator.

**Alternatives:** trust whatever opens with the recovery key; compare the vault
ID; compare a hash from the chain.

**Why:** the recipient's public key is on the broker host, so anyone who reads it
can seal credentials of their own to it, and one company that manages several
tenants may well use one recovery key for all. The vault ID is in the file, so
it proves nothing, and the chain is lost with the host. The checkpoint public key
is already kept outside the host.

## An export is not the agents' call

**Chosen:** an export is held and approved like a call, but it is asked for and
resumed on the admin socket only. The agent API answers `not_found`.

**Why:** the token says who asks, so that AgentShield can decide. The socket says
that the person at the broker host asks: a stolen or misled agent that may export
in policy still has no way to get the file.

## One package of tests makes recipient keys

**Chosen:** `internal/testkit/recovery` may import `krypt`, as only tests import
it. The other tests cannot, as the program cannot.

## What changed from DESIGN.md

| Design said | Architecture says |
|---|---|
| send `{"args", "effect", "ctx"}`; rules use `call.effect` | send `{"ctx", "effect"}`; rules use `call.args.effect` |
| the floor is a minimum decision; the override is a policy flag | AgentShield is asked with `require_approval`, a spent approval is required, and the override is in the connection file |
| taint lasts as long as the token | taint belongs to the agent for a window |
| `whimsey approve` wraps `veilctl` | approvals are given with `veilctl` only |
| the call record carries the decision's sequence and hash | the two logs are joined on effect hash and token ID |
| a web connect page | a command-line OAuth flow |
| attachments by hash | no attachments in v0.1 |
| checkpoints anchored in the VEIL control plane | anchoring comes after v0.1 |
| plain HTTP to loopback in the test configuration | no plain HTTP; tests make a certificate authority |

## The API document is part of the connection

**Chosen:** the configuration loader reads the document a connection names and
gives its bytes to the connector. The connection version covers their SHA-256,
and a tool accepts an effect only on the document and settings it was made from.

**Alternatives:** the connector opens the file; the version covers the
connection file alone.

**Why:** connectors stay pure, and a changed document changes what a call does.
A held call or an approval must not outlive that.

## An imported schema is closed, or the operation is refused

**Chosen:** the importer takes a short list of keywords and refuses the
operation at any other. Path values come from a narrow set of characters and may
not spell another path of the document. A GET that reads as a change needs its
risk set.

**Alternatives:** ignore what is not understood; percent-encode any path value;
trust the method.

**Why:** an ignored keyword can be the one that narrows. Encoding does not stop
`/users/export` from answering to `/users/{id}`. Both the document and the agent
are untrusted, and a read runs without a person.

## A number in an answer keeps its own text

**Chosen:** what a provider answers is read with `strictjson.DecodeAnswer`. A
number that is not a plain 64-bit integer is carried as its own text through
the projection, the searches, the cap and the writing of the result. One over 64
characters or an exponent of 400 either way is left out and counted. Requests,
effects, approvals, records and state keep `Decode` and `Canonical`, which take
no such number.

A number is searched as it is written and as its digits: without sign, point and
exponent, and without a side of the point that says nothing. Values put end to
end are searched in both readings, so a secret written as numbers is found as
one written as strings is.

**Alternatives:** keep refusing the whole answer; read numbers as floating
point; show a decimal as a string.

**Why:** most REST APIs answer with decimals, and one anywhere made the answer
unreadable. A float would change amounts and long IDs. A string would change
what the tool returns. Nothing in an answer is hashed or approved, so it needs no
canonical number.

**Consequence:** a client with floating point numbers may round what it reads.
The limits keep such a number finite there, but not exact.

## One person cannot release the vault

**Chosen:** the shipped policy carries the `operations` role, which may ask for
`whimsey:vault_export`, only as comments. `whimsey policy check` reports every
role that may ask for or allow the export while `approvers` is under 2.

**Alternatives:** ship `approvers = 2` for the whole policy; have Whimsey count
the approvals itself.

**Why:** with one approver, one person, who may be the agent's own owner, can
approve giving out every secret. Two approvers for every other call would be
friction nobody asked for, and Whimsey does not decide who may approve.

**Consequence:** an operator who wants exports raises `approvers`, which then
holds for every approval of that policy. Whimsey cannot see the number a
control plane was given: the check reads the file.

## The live self-test writes nothing

**Chosen:** `selftest --live` runs read tools. `--write` is refused.

**Alternatives:** a write and its undo, a comment then removed or a draft then
removed.

**Why:** no connector can delete what it made. Adding requests that delete, for
a test, would widen what the broker can do with a credential, outside the tools
a person can see and approve. A write is tried by hand through the ordinary
call and approval, which tests the same path an agent takes.

## The broker carries one fake, for its self-test

**Chosen:** `internal/selftest` serves the fake GitHub on loopback, and `whimsey`
imports it. It is the one helper the broker takes in, which the import test
names.

**Alternatives:** a separate self-test program; a self-test with no provider.

**Why:** an operator checks the program that is installed, with no account. What
is worth checking is the whole path to a provider.

## The demo is one agent that misbehaves, not a second attack suite

**Chosen:** `docker compose` runs Whimsey, AgentShield, fake GitHub, Slack and
Google, a person's shell and an agent's. The setup and the calls are the ones a
person would type. It publishes only Whimsey and AgentShield, on loopback.

**Alternatives:** a hostile agent container with an attacker's sink, as the
design sketched.

**Why:** `make attack` already runs hostile scenarios and checks the providers'
ledgers after each. A second, smaller copy in containers would be maintained
twice and prove less.

## A write to something that exists is guarded by a read

**Chosen:** a tool may declare a guard: a read, built from the effect, that the
broker sends after the intent is recorded and before the write, and whose answer
the tool must admit. Used by a comment on an issue or a page and by a page under
a parent. Recorded as `call.guard`.

**Alternatives:** a bound on the name alone (an issue key's project, a page
ID); a read inside the tool's own request; keeping a table of what the agent was
shown.

**Why:** an issue moved to another project answers to its old key, and a page ID
says nothing of its space, so a bound on the name passes what it should stop. A
tool's `Build` makes one request, and the tool is pure, so the read belongs to
the broker. The guard is a read from the same effect, so the write still holds
nothing the approver did not see. It costs one request per write and, if the
thing moves between the two, a write to where it now is.

## The login helper is a program of its own

**Chosen:** `whimsey-login`, a separate binary for the host of the MCP client. It
holds one agent's key, logs in for the client and puts the token on each request.
It serves `serve` (loopback port 18109, a pairing secret as the client's bearer)
and `stdio` (no port). It asks for narrowed scopes and refuses to start without
them. Its file is JSON.

**Alternatives:** a subcommand of `whimsey`; Whimsey issuing its own tokens; an
OAuth server in the helper for the client to discover; a key in the system
keystore; a file in TOML.

**Why:** the broker's binary must not gain a listener or an agent key, and the
agent's key belongs on the agent's host, not the broker's. Whimsey issuing
tokens would make it the policy point that it must not be. An OAuth server is a
larger surface than a fixed secret and a loopback port. A keystore needs a
dependency or a process. The helper is built without the TOML reader, which only
`internal/config` of the broker uses.

## The helper is held to the token's scopes, and to nothing beyond

**Chosen:** the helper asks for the scopes in its file, checks that the token it
gets is signed by a pinned key, is for this agent, key and plane, lives at most
15 minutes and holds exactly those scopes, and forwards the body unread. It
retries only a `401`, once.

**Alternatives:** filtering tools in the helper; reading the body to refuse
calls; keeping one token for the helper's whole life.

**Why:** AgentShield and the bounds decide what a call may do, in one place. A
helper that reads bodies is a second policy engine that can disagree with the
first. A stock client cannot ask for narrower scopes, so the helper is where they
are asked. A `401` means no call ran; any other failure may be a call that did.

## Microsoft 365: delegated first, app-only on one mailbox

**Chosen:** two connectors, `outlook` and `outlookcalendar`. Delegated, with a
person's refresh token, is the default. App-only is allowed on one named
mailbox, and the page says that the application must hold Exchange role
assignments limited to it. The secret goes in the body; a certificate is left for
later.

**Alternatives:** app-only only; a connector for each Graph area; the Exchange
Web Services API; Teams and OneDrive in 0.2.

**Why:** a delegated call cannot reach what its person cannot; an application
permission without an Exchange scope reads every mailbox of the tenant, and
Whimsey cannot see whether an administrator narrowed it. Resource-specific
consent does not cover Exchange. A certificate is one more kind of key in the
vault. Teams and files are separate bounds and are not asked for yet.

## Outlook has no free-text search

**Chosen:** `list_messages` filters by folder, sender and time with `$filter`.
Paging is by the time of the last message, and no `next` link is followed.

**Alternatives:** Outlook's search language with quoted words; the search API.

**Why:** what quoting makes a word only a word in that language is unconfirmed,
and a search that reads as an operator could leave the folder bound. A filter has
no such form.

## Jira and Confluence write plain text, in the provider's document format

**Chosen:** Whimsey builds each document from the text in the effect: paragraphs,
text and line breaks, no mark, link, mention or macro. It reads a document as
text, all of it, and counts what it does not know. The code is `internal/adf`, a
core package of its own.

**Alternatives:** Markdown or wiki markup, which the provider turns into a
document; passing a document through; stripping a document to what is visible.

**Why:** a markup language is read twice, by Whimsey and by the provider, and the
two can differ; the document is what the provider stores and shows. A mention in
a document notifies a person. A reader that drops what it does not understand
hides it from the agent in the one place where the agent should be told. A
connector does not import another, so the shared code cannot sit in one.

## Jira and Confluence have no update, delete or transition

**Chosen:** `jira` searches, reads, creates and comments; `confluence` lists,
searches, reads, creates and comments. Nothing updates a field or a page,
transitions an issue, moves, trashes or deletes.

**Alternatives:** an update of a page and a transition of an issue behind
approval.

**Why:** an update replaces the whole body, and the approver sees the new text,
not what it removes. A transition runs the project's automation, which the broker
cannot see. Classic `write:jira-work` also allows a delete, so what Whimsey
never sends is the only limit there; the granular scopes, which are beta for
Jira, would also close it at the provider. Each can be added later with its own
page of rules.

## A service account is the preferred Atlassian credential

**Chosen:** OAuth 2.0 client credentials of an Atlassian service account, then a
person's 3LO grant, then a scoped API token. A 3LO grant that reaches more sites
than the connection's is refused at sign-in.

**Alternatives:** the 3LO grant first; relying on `selectedIds` to narrow a grant.

**Why:** a service account is the only credential that can hold only the projects
and spaces the agent needs, and scopes carry no project or space. Whether
`selectedIds` narrows a grant is not documented, so Whimsey checks the sites a
grant reaches itself.

## Release 0.2 takes ports 17950 to 17959

**Chosen:** a second block of ten test ports, with the fake Microsoft, the fake
Atlassian and the helper; the demo uses 18104, 18105 and 18109.

**Alternatives:** moving existing ports; running the new fakes in the old block.

**Why:** the first ten are all in use by the script and the suite, and moving
them would change what is documented and tested for 0.1.

## A backup is made with the server stopped

**Chosen:** `whimsey backup` takes the data directory's lock and is refused while
a server holds it.

**Alternatives:** copy while the server runs and retry until two reads agree; a
snapshot taken by the server on request over the admin socket.

**Why:** a running server appends to the chain and, during a rotation, holds an
entry in two versions. A copy of that is not one state, and a restore of it
would be refused at the next unseal or, worse, would drop a credential version
that the chain says exists. A stopped service is the one state that the
existing readers already check. A file system snapshot remains for a host that
cannot stop.

**Consequence:** a passphrase or shares vault is unsealed again after each
backup. A key file vault starts unsealed.

## A backup is a file of its own with a closed list of names

**Chosen:** a manifest and the files it lists, in a format of this project, read
by a grammar that has no place for a path outside the home.

**Alternatives:** a tar or zip file.

**Why:** an archive format that carries paths, links, devices and modes leaves
the reader to refuse each one, and a missed one is a write outside the home. A
list of area, closed name and size has none of them. The reader is small enough
to fuzz.

## A backup is not signed

**Chosen:** digests of every file and of the whole archive, the chain's head and
last checkpoint in the manifest, and optional checks on restore: the public
checkpoint key, a saved checkpoint and the archive's SHA-256.

**Alternatives:** sign with the checkpoint key; a MAC under the key encryption
key.

**Why:** both need the vault unsealed, and a backup that needs the key is a
backup of a running secret. The checks on restore are the ones `log verify`
already offers, and the digest covers the connection files, which no key signs.

## A restore brings back no held call and no approval

**Chosen:** `held/` is not in a backup. Taint and the day's count are.

**Why:** a held call that was resumed after the backup is, in the backup, one
that was not. Restoring it would let an approval run a second time. Taint and a
count only ever refuse, so carrying them forward cannot loosen anything.

## Amazon S3 and CloudWatch Logs are two connectors

**Chosen:** `awss3` and `awslogs`.

**Alternatives:** one `aws` connector with a host per tool.

**Why:** a connection has one provider host, and the request a connector builds
names a path, never a host. Keeping that is worth a second connection file.

## A session policy is written from the bounds, one per tool

**Chosen:** `AssumeRole` with a policy made of the connection's bounds and the
tool's actions. No argument of a call enters it.

**Alternatives:** a policy per call, naming the one object asked for;
`GetScopedCredentials`.

**Why:** an object key may hold `*`, which in a policy is a wildcard, so a policy
written from arguments could be widened by them. A policy per tool is also
cached. `GetScopedCredentials` narrows only temporary credentials, so it would
add a session before it could be used.

## Amazon S3 is addressed by path

**Chosen:** `https://s3.<region>.amazonaws.com/<bucket>/<key>`.

**Alternatives:** a host per bucket.

**Why:** a credential is sealed to its destinations when it is added. By path,
they follow from the region; by host, a new bucket would mean adding the
credential again. AWS announced the end of path-style addresses and then put it
off. If it ends, this connector changes and its credentials are added again.

## Cloudflare records are read-only

**Chosen:** list records and purge the cache.

**Alternatives:** create and change records, behind an approval.

**Why:** one wrong record moves mail or a site to someone else, and a person
approving `CNAME www -> x.example` cannot easily see that it is wrong. It needs
its own design: which names, which types, which targets.

## A lease names a grant, and a tainted session gets none

**Chosen:** the operator writes grants; an agent picks one and a number of
minutes. A lease always asks, and is refused outright to a tainted session.

**Alternatives:** the agent states the permissions it wants; a tainted session
may ask and a person decides.

**Why:** an approver can check a name they have seen before and cannot check a
policy document at speed. A credential in the hands of an agent that has read a
hostile page can leave by any route Whimsey does not see, so the person would be
approving something they cannot judge.

## AWS leases are offered although Whimsey cannot revoke them

**Chosen:** lend a session of 15 to 60 minutes. Whimsey cannot end it early;
`lease revoke` prints the role policy with which the operator can.

**Alternatives:** no AWS leases; ending all sessions of the role on revoke.

**Why:** the session is narrow and short. Ending every session of a role needs
`iam:PutRolePolicy`, which would make Whimsey able to rewrite what the role may
do, and that is more dangerous than the session it ends.

## An AWS lease is not shorter than AWS makes it

**Chosen:** a lease on AWS is refused under 15 minutes, and its end is the
expiry that AWS answers. An expiry later than was asked, ten minutes allowed for
a clock that differs, is not lent.

**Alternatives:** take fewer minutes and record that end.

**Why:** AWS makes no session under 15 minutes and Whimsey cannot end one. A
person would approve five minutes for a credential that works for fifteen.

## An AWS lease that was revoked stays listed

**Chosen:** `lease revoke` answers `not_possible`, and the lease is kept as
`not_revocable` until five minutes past AWS's expiry: recognised in answers and
arguments, counted against the limits, and its policy printed again when asked.
A session that was made and not sent is dropped, and the log says that it
stands.

**Alternatives:** forget the lease once the policy is printed.

**Why:** the value still works. Whimsey does not know whether the operator added
the policy, so it does not act as though the session were over. A session that
was never sent is in nobody's hands, and keeping it would keep a value on disk
to no end.

## Cloudflare leases use a separate minting token

**Chosen:** a second credential that only the lease path uses, opt-in, with
grants limited to zones.

**Alternatives:** no Cloudflare leases; the connector's own token mints.

**Why:** the design lists Cloudflare as a provider that can mint. A token that
makes tokens is close to the whole account, so it must not sit behind any tool.
Whether to offer this at all is a fair question for a reviewer: leaving it out
costs little and removes the most powerful key Whimsey would hold.

## A lease is one more held call

**Chosen:** a lease goes the way of a call (render, ask, spend the approval,
record the intent) and differs only in what happens then. The lease ID is the
call ID. The credential is not put on the call's stored result.

**Alternatives:** an approval flow of its own.

**Why:** one path holds the rules about who may resume, what a person approved
and what a restart leaves open.

## A failed revoke is tried until the provider's own end

**Chosen:** a lease whose revoke failed is kept, recognised and counted until
GitHub has ended the token, not only until the lease's end.

**Alternatives:** forget it at the lease's end.

**Why:** the value still works until the provider ends it, so forgetting it
sooner would let it back through an answer or an argument.

## A token GitHub says is more than the grant is revoked

**Chosen:** the answer must name the selected repositories and permissions no
wider than the grant and an end within the hour; anything else, unreadable or
silent, is revoked and not lent. A token Whimsey already knows is neither lent
nor sent back.

**Alternatives:** trust the request that was made.

**Why:** the person approved the grant, and this is the one place a credential
reaches an agent.

## `contents = "write"` only where a lease may hand it out

**Chosen:** `permissions_max` takes it on a connection with a `[lease]` table
only.

**Alternatives:** take it on any connection.

**Why:** no tool writes contents, so elsewhere it would be set and silently do
nothing.

## A revocation ends the requests that wait

**Chosen:** `lease revoke --all` and `revoke` mark the waiting lease requests as
ended, on disk; a new request on an approval that an ended one left open is not
held; only a resume lends.

**Alternatives:** keep the time of the last revocation and refuse what was held
before it.

**Why:** a time is wrong when the clock is set, and needs a file of its own.
AgentShield gives an identical request the approval that is still open, so ending
the request is not enough without refusing to hold another on it.
