# Running and testing

Go 1.27 on Linux or macOS. No test needs a real account, a real key or the
internet.

| Command | What it does |
|---|---|
| `make check` | gofmt, vet and every test of this module, with the race detector |
| `make contract` | the client and token checks against a real AgentShield control plane |
| `make e2e` | `scripts/e2e.sh`: the built programs end to end, over TLS; needs curl, jq, openssl and lsof |
| `make attack` | the attack suite against the built broker; `ATTACK="--scenario NAME"` for one, `--list` for their names; needs ps |
| `make fuzz` | each fuzz target for `FUZZTIME` |
| `whimsey selftest` | the built program against a fake GitHub on a port of the system's choice |
| `make build` | every package, and `bin/whimsey` with its version stamped |
| `make dist` | release archives for Linux and macOS and `SHA256SUMS`, in `dist/` |
| `make reproducible` | `dist` twice, the second from a fresh clone with an empty cache, compared; needs a clean tree |
| `make demo` | the Docker demo, from `docker-compose.yml`; `make demo-down` removes it; needs Docker with compose |

## Ports

Unit, integration and contract tests listen on port 0, on 127.0.0.1. The
end-to-end script and the attack suite use fixed ports, check that they are free
and stop everything they started. They cannot run at the same time.

| Port | `make e2e` | `make attack` |
|---|---|---|
| 17940 | Whimsey | Whimsey |
| 17941 | fake GitHub | fake GitHub |
| 17942 | fake Slack | fake Slack |
| 17943 | fake Google | fake Google |
| 17944 | fake billing API | fake billing API |
| 17945 | AgentShield | AgentShield |
| 17946 | | attacker sink |
| 17947 | | redirect and private address target |
| 17948 | the sign-in redirect | the sign-in redirect |
| 17949 | | a gate in front of AgentShield |
| 17950 | fake Microsoft | fake Microsoft |
| 17951 | fake Atlassian | fake Atlassian |
| 17952 | the login helper | the login helper |
| 17953 | | a recorder in front of Whimsey, for the helper |
| 17954 | fake AWS | fake AWS |
| 17955 | fake Cloudflare | fake Cloudflare |

`whimsey-attack --port-base N` moves the ten ports and, ten to fifteen above the
first, those of Microsoft, Atlassian, the helper, the recorder, AWS and Cloudflare. All are listed in
[docs/architecture/testing.md](docs/architecture/testing.md).

The demo keeps to 18100 to 18109. Check they are free before you start it
(`lsof -nP -iTCP:18100-18109 -sTCP:LISTEN`), and remove it when you are done.

| Port | `make demo` | Published on 127.0.0.1 |
|---|---|---|
| 18100 | Whimsey | yes |
| 18101 | fake GitHub | no, inside the compose network |
| 18102 | fake Slack | no |
| 18103 | fake Google | no |
| 18104 | fake Microsoft | no |
| 18105 | fake Atlassian | no |
| 18107 | AgentShield control plane | yes |
| 18109 | the login helper | no: it listens on 127.0.0.1 inside the agent's container, which no other container or the host can reach |

Ports 18104, 18105 and 18109 are served by the demo as of 0.2. 18106 and 18108
are not used.

Both keep their files, keys and certificate authority in a directory of their
own under `/tmp` and remove it when they end.
