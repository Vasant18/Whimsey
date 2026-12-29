# Testing

No test needs a real account, a real key or the internet. Test secrets are built
at run time from a prefix and filler, never written whole.

## Layers

| Layer | What it checks | Runs |
|---|---|---|
| unit | each package alone, with a fake clock | every change |
| property | dialer addresses, decision answers, canonical bytes, chain tamper, path segments | every change |
| fuzz | arguments, recipient normalisation, the response scanner, the OpenAPI importer, chain and export readers | short in CI, long by hand |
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
| 17944 | fake REST | 18104 | reserved (Microsoft) |
| 17945 | AgentShield | 18105 | reserved (Atlassian) |
| 17946 | attacker sink | 18106 | fake REST |
| 17947 | redirect and metadata target | 18107 | AgentShield |
| 17948 | sign-in redirect | 18108 | attacker sink |
| 17949 | gate in front of AgentShield | 18109 | demo agent |

The end-to-end script and the demo make a certificate authority at run time; the
fakes and the control plane serve TLS, and connection files name it in
`ca_file`.

## The attack suite

`make attack` builds `whimsey`, `whimsey-attack`, `veilcp`, `veilctl` and
`krypt` and runs it. `whimsey-attack` starts the built broker, the fakes, a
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

The same author wrote the rules and the scenarios, and the report says so. The
suite is a regression net, not an independent assessment.

## What cannot be verified without real accounts

The documentation lists these, and each connector stays `early` until a live run:

- that an installation token is narrowed as asked;
- current token formats and error bodies;
- how long a revocation takes to apply;
- the behaviour of Google's consent screen for an internal app;
- refresh token rotation and its edge cases;
- provider rate limits.
