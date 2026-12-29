# Security policy

Whimsey holds the credentials of a company's accounts. A flaw in it matters,
and reports are welcome.

## Reporting a vulnerability

Please do not open a public issue for a security problem.

Use the repository's **Security** tab, then **Report a vulnerability**. That
opens a private advisory that only the maintainer can see.

If that is not available, write to vasantspujar018@gmail.com with "Whimsey
security" in the subject.

Include:

- the version (`whimsey --version`) and the operating system;
- the steps that show the problem;
- what you expected and what happened;
- whether a secret was reached, a call ran that should not have, or a record
  was changed without `log verify` noticing.

Do not send real credentials or a real data directory. Reproduce it with the
demo or `make attack`, which use fake providers.

You will get an answer within a few days. Please allow time for a fix before
you describe the problem in public. You will be credited unless you ask not to
be.

## Supported versions

| Version | Security fixes |
|---|---|
| 0.1.x | yes |

This is an early release. No independent security review has been done, and no
connector has been run against a real provider.

## What is in scope

- A stored or minted secret reaching an agent, a log, a record or an error.
- A call reaching a provider that policy, a connection's bounds or an approver
  did not allow, or something other than what the approver was shown.
- One approval running more than once.
- A request reaching an address or a host that the credential is not sealed for.
- An edit of the records that `log verify`, with a pinned key and a saved
  checkpoint, does not find.
- A way to open the vault without its external key.
- Input from an agent or a provider that crashes the broker, hangs it or uses
  memory without limit.

What Whimsey does not defend against is listed in
[docs/threat-model.md](docs/threat-model.md).
