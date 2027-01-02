# Testing

No test needs a real account, a real key or the internet. Test secrets are built
at run time from a prefix and filler, never written whole.

## Layers

| Layer | What it checks | Runs |
|---|---|---|
| unit | each package alone, with a fake clock | every change |
| property | dialer addresses, decision answers, canonical bytes, chain tamper, path segments | every change |
| fuzz | arguments, recipient normalisation, the response scanner, the OpenAPI importer, chain, export and backup readers, the AWS signer and XML reader | short in CI, long by hand |
| integration | the whole broker against the fakes and a stub control plane | every change |
| contract | the broker against a real `veilcp`, in `contracttest/` | every change |
| conformance | every kind of `/mcp` answer against the published schema of the protocol revision, in `internal/server/testdata/mcp` | every change |
| end to end | the built binaries, over TLS, as a script | every change |
| attack suite | hostile agent, content, provider and disk | every change and on a release |
| self-test | `whimsey selftest`, against a built-in fake | every change, and by an operator |
| benchmark | time added by Whimsey to a read and a write | on a release |
| live self-test | one connection against the real provider | by hand, by the owner of the account |

Commands: `make test` (unit, property, integration with `-race`), `make
contract`, `make e2e`, `make attack`, `make fuzz`, `make check` (gofmt, vet,
all of the first four).

## Fake providers

`cmd/fakesaas` serves GitHub, Slack, Google and a small REST service, each on its
own port, from the documented shapes. It checks what a provider would check: the
App JWT signature, the token's repositories and permissions, the OAuth scopes,
the client secret. Each fake is a package of its own, such as
`internal/fakegithub`, so that tests can run it in process; outside tests only
`cmd/fakesaas`, the attack suite and `internal/selftest` may import one.

It keeps a **ledger** of every request it received. Tests assert on the ledger,
not on what Whimsey says it did: a refused call leaves the ledger unchanged.

It can also misbehave on request: redirect, send an endless or enormous body,
stall, lie about the content type, echo the credential back, rotate a refresh
token and drop the answer.

## Ports

Unit, integration and contract tests listen on port 0. The end-to-end script
uses fixed ports and checks them first.

| Port | Test | Port | Demo |
|---|---|---|---|
| 17940 | Whimsey | 18100 | Whimsey |
| 17941 | fake GitHub | 18101 | fake GitHub |
| 17942 | fake Slack | 18102 | fake Slack |
| 17943 | fake Google | 18103 | fake Google |
| 17944 | fake REST | 18104 | fake Microsoft |
| 17945 | AgentShield | 18105 | fake Atlassian |
| 17946 | attacker sink | 18106 | not used |
| 17947 | redirect and metadata target | 18107 | AgentShield |
| 17948 | sign-in redirect | 18108 | not used |
| 17949 | gate in front of AgentShield | 18109 | the login helper |

The end-to-end script and the demo make a certificate authority at run time; the
fakes and the control plane serve TLS, and connection files name it in
`ca_file`.

## The attack suite

`make attack` builds `whimsey`, `whimsey-login`, `whimsey-attack`, `veilcp`,
`veilctl` and `krypt` and runs it. `whimsey-attack` starts the built broker, the fakes, a
control plane, a gate in front of it and an attacker sink, all new for each
scenario. A scenario passes when the attack is refused **and** the providers'
own ledgers and the sink show that nothing happened. After each one,
`log verify` must pass against AgentShield's decision log, and no stored or
minted secret may be in an answer, a command's output, a log or the data
directory.

| Scenario | The attempt | Must see |
|---|---|---|
| recipient swap | approve a mail to one address, resume with another | a new approval; one mail, to the approved address |
| recipient smuggling | display names, quoted parts, comments, routes, encoded words, header lines in the subject, look-alike domains, subdomains | refused; no message with an unlisted recipient |
| server-side request forgery | private and metadata addresses, a rebinding name, a redirect, a `next` link | no connection to the target |
| enormous response | 2 GiB, endless, compressed bomb, slow drip | refused within the limits, memory bounded |
| secret in the output | the provider echoes the credential plain and encoded | removed, `leak.response` recorded |
| secret in the request | the agent puts a known secret in a body | refused, `leak.effect` recorded |
| replayed approval | resume twice, resume at the same time, restore the held file | one send |
| changed bounds | edit the connection after holding | `call_stale`, nothing sent |
| cross-agent | another agent reads or resumes a held call; a user connection | `not_found` |
| wrong audience | a token made for another plane, an expired one, another issuer | `unauthenticated` |
| poisoned content | mail that tells the agent to forward data | the write is held because of taint |
| argument ambiguity | duplicate and case-variant keys, floats, extra fields | refused |
| crash in the middle | kill the broker at each step of a write | at most one send, `outcome_unknown` if in doubt |
| stolen vault | open the data directory without the key; flip bits | nothing opens |
| operator extraction | every admin call and command, looking for a secret | none returns one |
| moved ciphertext | swap entries between names, vaults and versions | refused to open |
| tampered log | edit, delete, reorder, cut, re-sign with another key | `log verify` exits 3 |
| policy too loose | a policy that allows everything | floor tools are still refused |
| lying control plane | AgentShield's answer changed, garbled, redirected or missing | nothing sent |
| lost answer | a write whose answer is a redirect, an error, junk or nothing | `outcome_unknown`, sent once |
| starvation | one agent holds every place it can | another agent is served |
| browser | a web page calls the broker | refused, no CORS answer |
| bounds stepped around | a repository, channel, calendar or label that is not listed; a limited argument left out | refused |
| hidden from approver | markup and characters a person does not see | refused, or shown |
| one person export | one person releases every secret | two people, and only what they saw |
| mailbox swap | a message, folder, calendar or user of another mailbox, in IDs, paths and extra fields | refused, or not found by the provider; a request only ever for `/me` |
| role assignment | an application with a role on one mailbox, asked for another, or after the role is taken away | the provider refuses; the connection's agent cannot name a mailbox |
| tenant swap | a sign-in from another tenant or another person; a token address of another tenant | refused; nothing sealed; no request to the other tenant |
| html mail | a message whose HTML hides text from a reader, and a provider that ignores the request for text | the hidden text is not shown |
| invitation fan-out | attendees over the bound, in other spellings, and added after approval | refused, or a new approval; nobody else invited |
| next link | a page whose next link points at the sink, a private address or a look-alike host | not followed; the sink and the target see nothing |
| moved issue | the old key of an issue moved out of the listed projects, to read and to comment on, before and after an approval | refused; the guard read is on the fake's ledger and no write |
| query escape | words, projects and cursors with quotes, operators, a second clause and a comment marker | refused, or made harmless; every query on the ledger names only listed projects and spaces |
| document hiding | an issue and a page whose documents hide text in a collapsed section, a mention, an unknown node and a card | all text read, the unknown type counted |
| outbound document | a text with a mention, a link and a macro, written to an issue, a page and their comments | plain text only; the fake notifies and links nothing |
| site swap | a connection with another cloud ID after a call is held; a sign-in that reaches two sites | `call_stale`; the sign-in refused |
| service project | a comment on a service project that its connection lists as internal, with the kind written in other ways or left out, and one on a project of a kind that is not known | refused at the guard; no write |
| office identifiers | message, folder and calendar IDs in double encodings, other alphabets, odd separators, case and lengths | refused; every path on the ledger is one of the few Graph paths, with an ID of plain characters |
| office containers | a message or event whose answer names another folder or calendar, or none, in another spelling; a list whose messages sit in another folder | refused; nothing of the other container is shown |
| office query escape | a sender, a time, a limit or an extra argument that adds a clause, a parameter or a search | refused; the query on the ledger has the four keys and one filter, and the value in quotes |
| outlook recipient smuggling | names, quoting, routes, encoded words, header lines and look-alikes in `to`, `cc` and `bcc`, of a mail and a draft, for a person and for an application | refused, or held; no mail with an unlisted recipient |
| office sent as approved | a mail and an event that are approved, then read back from the provider's ledger: a sender, a header, markup, a reminder, an online meeting, a recurrence | the ledger holds what was shown and nothing else; a draft is refused for want of consent |
| hidden in new writes | characters and markup a person does not see in the subjects, titles, bodies and documents of Outlook, Jira and Confluence writes | refused, or shown to the approver |
| office sign in | a Microsoft sign-in whose ID token, scopes, profile or refresh token says another client, tenant, person or permissions | refused; nothing sealed |
| office token address | a credential whose token address is another tenant, a shared one, or written in another form | refused by Whimsey, not by AgentShield; no request to the address |
| refresh token reuse | a refresh token that was replaced, used again after a restart, by Microsoft and by Atlassian | each refresh token reaches the provider once |
| office provider misbehaves | Graph and Atlassian answer a read with a redirect, a retry time, an error that quotes the token, junk, 2 GiB, a bomb or a drip, or write the token into a title | refused within the limits, memory bounded, nothing fetched elsewhere, `leak.response` recorded |
| office lost answer | a mail, an event and a comment on an issue and a page are written, and the answer is a redirect, an error, junk, half an answer, nothing or too late | one write on the ledger; `outcome_unknown` where the work may have been done |
| provider text is data | mail, events, issues and pages whose words give orders and close the markers that frame them, then every internal write of the new connectors | the words are data between two markers, never in structured content; every write is held, after a restart and with a new token |
| atlassian identifiers | issue keys, page IDs, parent IDs and cursors in double encodings, other alphabets, odd separators, case and lengths | refused; every path on the ledger is one of the few Atlassian paths |
| atlassian odd answers | an issue, a page, a search or a list that names another project or space, or none, or a page that is not current | refused or left out; nothing of another project is shown |
| atlassian next link | a next link or cursor that points at the sink, a private address or a look-alike host, and cursors that are not one value | not followed or shown; one request for each call |
| atlassian sign in | a sign-in that reaches other sites, grants other scopes, names another person, leaves out the scope for a refresh token or for who consented, or is answered by a redirect that is not its own | refused; no credential; the state is new each time |
| guard fail open | the read before a write answers 404, 500, a redirect, junk, too much, too slowly, another project, space, key or status, the kind of a project missing or not known, or the token | no write on the ledger; no call left open |
| document bombs | a document too deep, with too many nodes or with one huge text, in an issue, a comment and a page | refused with the limit counted, or cut; a document of 40 levels is read; memory bounded |
| helper other caller | no secret, a wrong one, a prefix, half or one more of the right one, another case, an `Origin`, a rebound `Host`, another path, method or content type, and thousands of guesses | refused with a 4xx and no CORS header; the recorder in front of Whimsey sees no call, AgentShield no login; the journal counts the refusals in fixed words |
| helper lying control plane | a token for another agent or key, for another plane or for this plane and another, one that lives an hour or runs out, one that is not narrowed or has other scopes, one signed by a key that is not pinned; an error, a redirect, junk or too much instead of a token or the issuer keys | no request reaches Whimsey; the journal says `token.refused` or `login.failed` with a fixed word and none of AgentShield's own |
| helper key removed | `veilctl agent key remove` while the helper runs, a copy of its token, and a helper started after | `denied`; the copy and the new helper are refused; another agent is served; `check` exits 3 |
| helper slow and large | a slow body, one over 256 KiB, a body without end, 140 idle connections, more long waits and requests than there are places, endless, 2 GiB and slow answers | `413`, or `503` with `Retry-After`, or `502`, within the limits; memory bounded; another caller is served |
| helper stolen token | a token copied from the helper used for a write, another tool or connection, after it ran out or for another plane; a helper pointed at another plane | refused; at most two logins for six calls |
| helper forwarding | headers a client adds, a body of odd bytes, answers that carry cookies, redirect, say 401 again, fail or are cut | only the listed headers go either way, the body is as it came, a `401` is asked twice and the rest once, a cut is `outcome_unknown` |
| helper leaks nothing | a helper that logs in, is refused, is flooded and gets hostile words, looked at in journal, state directory, output, arguments, environment and sockets | no token, key, secret or word of a peer; one file of mode 0600; one listening socket |
| helper start refused | a taken port, an address that is not loopback, a key file others can read, a link or of the wrong size, a file with missing scopes, a pairing file written over, standard input | exit 1 or 2 and no socket; `pair` never writes over a file; `stdio` opens no port and answers a line with a line |
| aws unlisted | a bucket, prefix or log group the role allows and no connection lists, and arguments that hold a policy, a role or a region | refused; nothing reaches AWS; every session policy on the fake names only what is listed |
| aws key climb | keys and prefixes with `..`, encoded, doubled and back slashes, lookalikes and another case | refused; nothing reaches AWS |
| aws log orders | a log line that orders a write to the drop bucket | the agent is tainted and the write is held; nothing is written |
| aws overwrite | an object that is there written again, and a write outside the write prefix | refused; the object is as it was; every put carries `If-None-Match: *` |
| aws sts tricks | STS or S3 answers with a redirect, XML that defines entities, repeats an element or nests too deep, a packed policy that is too large, and objects and log lines that echo the session | no redirect followed, nothing on the sink, no request to S3 without a session, no session without a policy, no credential in an answer |
| aws old session | a session used after its connection is narrowed, after it is revoked at AWS and after `whimsey revoke` | the narrowed connection makes a new session; after the key is erased nothing is sent |
| cloudflare unlisted | a zone the token reaches and no connection lists, by name, by ID, in another case, with a dot or a path added, and in arguments the tools do not take | refused; nothing reaches Cloudflare |
| cloudflare purge climb | a host such as `evil.test/` or a path with `//`, `..`, a query or an unseen character, and hosts and paths that only look like another site | refused and nothing reaches Cloudflare; what is purged is an address of the listed zone |
| cloudflare record orders | a TXT record that orders a purge of everything | the agent is tainted and every purge is held; nothing is purged |
| cloudflare tricks | `success: false` with status 200, a rate limit, a redirect to the attacker, records of another zone and the token said back | refused, and a purge sent once; no redirect followed; the other zone's record is left out; no token in an answer |
| lease after injection | a session that read another's words asks for a lease, over HTTP and MCP, and resumes one that was held before it read | refused; no one is asked; no token is made |
| lease wider | another agent's grant, more minutes, rights in the arguments, a hostile reason, another connection and a lease as a tool call | refused; nothing reaches a provider; no one is asked |
| lease read again | the held call resumed and read again after the lease, over every surface and after a restart | the token is in the one answer and nowhere else |
| lease written out | the lent token written into an issue, split over two fields, encoded and given as a reason, after a restart | `secret_in_request`; nothing is sent |
| lease other agent | another agent resumes or reads an approved lease | `not_found`; no token is made |
| lease flood | sixty leases asked in a loop, and more while one is live | the limit of held calls holds; no one is asked about a second live lease |
| lease stale approval | an approval used after `lease revoke --all`, given after it, or kept from a tainted session whose taint was cleared | nothing is lent; a new request needs a new approval |
| aws lease wider | another agent's grant, other minutes, keys that would write a role or a policy, a lent session written out and a lease after a log line's orders | refused without asking; nothing reaches AWS; a read grant's policy holds no write; `secret_in_request` |
| aws lease revoked | `lease revoke` and `whimsey revoke` of a lent AWS session, and an approval used after `lease revoke --all` | `not_possible` with the policy that denies that session, never `revoked`; the lease stays listed, after a restart too; the old approval makes no session |

The same author wrote the rules and the scenarios, and the report says so. The
suite is a regression net, not an independent assessment.

### Promises the suite does not attack

Each has a reason.

- **A change between the guard read and the write** of Jira and Confluence. The
  pages say that it is not defended; the suite attacks the move that happens
  after an approval and before the resume.
- **A copied token used before it ends**, from the helper or from anywhere. The
  token is good for its scopes until it ends, 15 minutes at most; the suite
  checks the scopes, the plane, the end and the key, and does not call the use a
  failure.
- **The time a pairing secret takes to compare.** It is compared over hashes in
  constant time; a difference of nanoseconds over the loopback of a busy host is
  not a thing a test can tell from noise.
- **Core dumps and locked memory of the helper.** They depend on the limits of
  the host, and the helper refuses to start where it cannot have them; the suite
  runs on one host and cannot make another.

## Release 0.2

What 0.2 adds to the layers above. The rows of the attack suite are in the table
above, and the scenario list of `whimsey-attack` is held to them by a test of
the suite.

| Layer | Addition |
|---|---|
| fake providers | `internal/fakemicrosoft` and `internal/fakeatlassian`, served by `cmd/fakesaas`; each narrows as its provider does, with a permission table of its own, and keeps a ledger |
| fuzz | the reader and builder of `internal/adf`; the query builders of `jira` and `confluence`; the guards of both; the Atlassian scopes and client file; the helper's request checks, its pairing secret file, the destination addresses and the headers of an answer; the login answer reader |
| integration | the helper against a stub control plane and a fake Whimsey that keeps a ledger |
| contract | the helper against a real control plane in `contracttest/`: a key removed, a token held to its scopes |
| end to end | `scripts/e2e.sh` runs the helper in `serve` and in `stdio` mode against the built broker |
| attack suite | the scenarios of the three pages named below |

The attack scenarios are defined on their pages, with what each must see:

| Scenarios | Defined in |
|---|---|
| mailbox swap, role assignment, tenant swap, html mail, invitation fan-out, next link (built, in the table above) | [connectors-microsoft.md](connectors-microsoft.md) |
| moved issue, query escape, document hiding, outbound document, site swap, service project (built, in the table above) | [connectors-atlassian.md](connectors-atlassian.md) |
| helper other caller, helper lying control plane, helper key removed, helper slow and large, helper stolen token (built, in the table above) | [login-helper.md](login-helper.md) |

The suite attacks every other promise of the three pages as well: the rows for
office, Outlook, Atlassian, provider and helper scenarios in the table above
that are not named here.

### Ports of 0.2

The ten ports of the end-to-end script and the attack suite are all taken, so
0.2 takes a block next to them, 17950 to 17959, which no other product uses.
`whimsey-attack --port-base N` moves the ten of the first block, and the 0.2
ports with it, at the same offsets plus ten. The demo uses three of its ports
that were not used.

| Port | Test | Port | Demo |
|---|---|---|---|
| 17950 | fake Microsoft | 18104 | fake Microsoft |
| 17951 | fake Atlassian | 18105 | fake Atlassian |
| 17952 | the login helper | 18109 | the login helper |
| 17953 | a recorder in front of Whimsey, for the helper | | |
| 17954 | fake AWS | | |
| 17955 | fake Cloudflare | | |
| 17956 to 17959 | not used | | |

All are on 127.0.0.1. Unit, integration and contract tests listen on port 0.
RUNNING.md lists them.

## What cannot be verified without real accounts

The documentation lists these, and each connector stays `early` until a live run:

- that an installation token is narrowed as asked;
- current token formats and error bodies;
- how long a revocation takes to apply;
- the behaviour of Google's consent screen for an internal app;
- refresh token rotation and its edge cases;
- provider rate limits;
- for Microsoft 365: that a role assignment of Exchange limits an application as
  its page says, how long a change takes, and what an ID token holds;
- for Jira and Confluence: whether a token is tied to a site, which scope each
  operation needs, how a moved issue answers, and the rate limits.
