# Operate

The commands here are written without it, but on an installed host run each as
the `whimsey` user (`sudo -u whimsey whimsey …`): commands that read the data
directory refuse one that another user owns.

## Health

| Check | Answer |
|---|---|
| `GET /healthz` | 200 while the process is up |
| `GET /readyz` | 200, or 503 with `reason`: `sealed`, `chain_unavailable`, `control_plane_unavailable` or `control_plane_refused` |
| `whimsey status` | sealed or not, AgentShield, held and unresolved calls, records, connections, warnings |

Watch `/readyz`. A sealed broker is alive and refuses everything.

## Logs

The server writes lines that start `whimsey:` to standard error, which systemd
keeps in the journal (`journalctl -u whimsey`). They report starting, stopping,
an unpinned issuer key, a file or record that could not be written and requests
that failed. They hold no secret and no content. There is no access log: the
record of calls is the chain. There is no metrics endpoint.

## Every day

```
whimsey status
whimsey calls --unresolved     # writes whose outcome is not known
whimsey calls --pending        # waiting for a person
whimsey taint list
```

A write that was sent and got no clear answer is `outcome_unknown`. Whimsey
never sends it again. Look at the provider, then close it with
`whimsey calls resolve CALL_ID --sent` or `--not-sent`.

## Check the records

```
whimsey log verify --key checkpoint.pub --decisions decisions.json
```

`checkpoint.pub` holds the line `init` printed, kept off this host.
`decisions.json` is the answer of AgentShield's `GET /v1/decisions` (with the
admin token); with it, every recorded call must have a decision that allowed it.

`log verify` prints a `last checkpoint` line. Save it off the host after each
run and give it to the next one with `--checkpoint FILE`: without a saved one,
someone who can write to the data directory can cut the newest records or put
the whole directory back to an earlier day. While the server runs, the records
since the last checkpoint are reported as cuttable; that is expected.

`UNPROVEN` ranges are records written while the vault was sealed and never
signed. Look at them with `whimsey log show`; once you understand them, pass the
`--accept-unproven FROM-TO:HASH` value that the report prints.

## Credentials

| Task | Command |
|---|---|
| list, with last use | `whimsey cred list` |
| replace a secret | `whimsey cred rotate NAME`, make one call, then `whimsey cred rotate NAME --confirm` |
| erase one no connection uses | `whimsey cred remove NAME` |
| cut off a connection | `whimsey revoke --connection NAME` |
| cut off everything | `whimsey revoke --all` |
| change the passphrase, shares or key file | `whimsey vault rekey --key passphrase` |
| new record signing key | `whimsey log rotate-key` |

`revoke` asks the provider to revoke where it has a way to, then erases. If the
provider is not reached it says so and exits 1: revoke there by hand. GitHub
App keys and Slack tokens are also removed in the provider's own settings.

## Stop an agent

Revoke it in AgentShield. To stop all agents at once, `whimsey seal`: the keys
are dropped and every call is refused until someone unseals.

## Back up and restore

Back up the whole `data_dir` as it is, with the configuration and connection
files. Everything secret in it is sealed. Keep what opens it (the passphrase,
the shares or the key file) somewhere else. A backup and that key together are
the whole vault. There is no backup command yet: stop the service, or take a
file system snapshot.

```
sudo systemctl stop whimsey
sudo tar -C /var/lib -czf whimsey-data.tar.gz whimsey
sudo systemctl start whimsey
sudo whimsey unseal
```

Drill, on a spare host or folder, at least twice a year:

```
sudo install -d -o whimsey -g whimsey -m 700 /tmp/drill
sudo tar -C /tmp/drill -xzf whimsey-data.tar.gz
sed 's|^data_dir = .*|data_dir = "/tmp/drill/whimsey"|' /etc/whimsey/whimsey.toml |
  sudo tee /etc/whimsey/drill.toml >/dev/null
sudo -u whimsey whimsey --config /etc/whimsey/drill.toml log verify --key checkpoint.pub
sudo -u whimsey whimsey --config /etc/whimsey/drill.toml cred list
sudo rm -rf /tmp/drill /etc/whimsey/drill.toml
```

This shows that the records verify and the credentials are there. To show that
the key still opens the vault, serve the copy on a spare host and unseal it.
Restore into an empty folder, never over newer files.

## Break glass

For the day the host is lost. Set it up before you need it:

1. On another machine: `krypt keygen recipient -out break-glass.key`. Keep the
   private file offline.
2. Copy `break-glass.key.pub` to the broker and set `[export]` with the key ID
   that `keygen` printed. Restart and unseal.
3. In the AgentShield policy set `approvers = 2` or more and give one agent,
   used only by the operator, the permission `whimsey:vault_export`.

To export, the operator runs:

```
whimsey vault export --agent-token-file ops.token -out vault.wxp    # exit 6: held
# two approvers check the recipient's key ID, then: veilctl approve APPROVAL_ID
whimsey vault export --agent-token-file ops.token -out vault.wxp --resume CALL_ID
```

The export is written by the user that runs the command, so give `-out` a place
that user can write. On the new host, with no server running:

```
whimsey init --key passphrase
whimsey vault import vault.wxp -key break-glass.key --from checkpoint.pub
```

Connection files are not in an export; keep them in your configuration backup.
An export holds every secret: delete it once it is imported. See
[vault and keys](architecture/vault.md#break-glass-export).

## Upgrade

1. Read [CHANGELOG.md](../CHANGELOG.md).
2. Back up.
3. Install the new program over the old and restart. The vault starts sealed.
4. `whimsey unseal`, then `whimsey selftest` and `whimsey status`.

A file format that a release does not know is refused, never converted
silently. A release that changes a format will say how to move.

To go back, install the old program. If the new one changed a format, restore
the backup from step 2.

## Disk

The record chain is one file, `chain/000001.jsonl`, and grows with every call
(two records for a call that ran). There is no rotation yet. Watch the space of
`data_dir`: if a record cannot be written, calls are refused.

## When something fails

| You see | Cause | Do |
|---|---|---|
| `sealed` | a restart, or `whimsey seal` | `whimsey unseal` |
| `control_plane_unavailable` | AgentShield is down or unreachable | restore it; nothing runs meanwhile |
| `control_plane_refused` | wrong plane token, unpinned issuer key, or an answer Whimsey cannot use | read the log; check `issuer_keys` and the planes file |
| `floor_not_met` | the control plane allowed a call that needs a person without asking one | upgrade the control plane; check the policy |
| `denied` | the policy | `step` and `rule` in the answer name the reason |
| `bound_violation` | outside the connection file | `field` names what; widen the file only if you mean to |
| `needs_reconnect` | a refresh token was lost or revoked | `whimsey cred rotate NAME` with the sign-in flags |
| `call_stale` | the connection changed while a call was held | the agent asks again |
| `rate_limited` | a Whimsey limit | wait, or raise it in `[limits]` |
| `chain_unavailable` | the record cannot be written | free disk space, fix permissions, restart |
| `serve` refuses a connection | it cannot enforce what the file says | the message names the key or operation |
| socket path too long | `data_dir` is deep | use a shorter path |

Every code is in the [API](architecture/api.md#errors), every exit code in the
[CLI](architecture/cli.md).
