# Contributing

## Build and test

Go 1.27 or later, on Linux or macOS. There are two dependencies: a TOML reader
and [KRYPT](https://github.com/Vasant18/KRYPT), for break-glass exports.

```
make check          # gofmt, vet and every test, with the race detector
make contract       # against a real AgentShield control plane
make e2e            # the built programs end to end, over TLS
make attack         # the attack suite, about five minutes
make fuzz           # each fuzz target for FUZZTIME (10s)
make reproducible   # two builds of the release archives, compared
make demo           # the Docker demo; make demo-down removes it
```

No test needs a real account or the internet once the modules are downloaded.
[RUNNING.md](RUNNING.md) lists the tools and ports the scripts need, and
[testing](docs/architecture/testing.md) says what each layer proves.

## Working on Whimsey and Veil together

`go.mod` files name tagged versions, with no `replace` lines. To work against a
local checkout of a sibling, make a workspace file, which git ignores:

```
go work init . ../Veil/controlplane ./contracttest
```

## Rules that a change must keep

- Fail closed. A limit reports itself and is never a silent miss.
- Whimsey has no way to approve a call, and no way to read a stored secret back.
- Everything from an agent, a provider or a file is hostile input.
- Text from outside reaches a terminal or a log only through `internal/safeout`.
- Network code stays in the packages the architecture names, and a new package
  goes into the layer table in `internal/archtest/rules_test.go`.
- Each promise in [security.md](docs/architecture/security.md) has a named test.
  A new promise needs a new line and a new test.
- No secret, real or realistic, in code or tests: build test values when the
  test runs, from a prefix and filler.
- Write the test first, and see it fail.
- A change to the contract in [docs/architecture](docs/architecture/overview.md)
  is recorded in [decisions.md](docs/architecture/decisions.md).

## Commits

Sign commits (`git commit -S`). Write the subject in the imperative, saying what
changes for a user or a reader, such as "Refuse a query value of blanks".

## Adding a connector

A connector is a package under `internal/connector/`, a fake of the provider,
golden tests of every effect and request, rows in
[connectors.md](docs/architecture/connectors.md) and cases in the attack suite.
It is labelled `early` until every tool has run against the real service.
