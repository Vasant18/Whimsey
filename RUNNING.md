# Running and testing

Go 1.27 on Linux or macOS. No test needs a real account, a real key or the
internet.

| Command | What it does |
|---|---|
| `make check` | gofmt, vet and every test of this module, with the race detector |
| `make contract` | the client and token checks against a real AgentShield control plane |
| `make e2e` | `scripts/e2e.sh`: the built programs end to end, over TLS; needs curl, jq, openssl and lsof |
| `make fuzz` | each fuzz target for `FUZZTIME` |

## Ports

Unit, integration and contract tests listen on port 0, on 127.0.0.1. The
end-to-end script uses fixed ports, checks that they are free first and stops
everything it started.

| Port | `make e2e` |
|---|---|
| 17940 | Whimsey |
| 17941 | fake GitHub |
| 17942 | fake Slack |
| 17943 | fake Google |
| 17944 | fake billing API |
| 17945 | AgentShield |
| 17948 | the sign-in redirect |

The other ports of 17940 to 17949 are kept for later tests, and 18100 to 18109
for the demo. All are listed in [docs/architecture/testing.md](docs/architecture/testing.md).

The script keeps its files, keys and certificate authority in a directory of its
own under `/tmp` and removes it when it ends.
