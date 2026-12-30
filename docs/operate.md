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

`whimsey backup` writes one file with the sealed vault, the chain, the taint and
daily-count files and the connection files (with the CA and API document files
they name). It holds no key and no plain secret: it never asks for the
passphrase, shares or key file, and it stops if a connection file or a file one
names looks like it holds a token or a private key. It does not hold
`whimsey.toml`, the plane token, the TLS key, held calls or anything in memory.
Those come from your configuration and secret stores. A backup and the key that
opens the vault are together the whole vault: keep them apart. What is in the
file and how it is checked: [backup and restore](architecture/backup.md).

### Back up

The server must be stopped, so that the files are one state:

```
sudo systemctl stop whimsey
sudo -u whimsey whimsey backup --out /var/backups/whimsey/$(date +%F).bak
sudo systemctl start whimsey
sudo -u whimsey whimsey unseal        # a key file vault is unsealed by the start
```

The command never writes over a file and makes the new one mode 0600. If a
server still runs it exits 1 and writes nothing; if the chain does not verify
it exits 3. It prints the file's SHA-256, the chain's head and the last
checkpoint. Keep the SHA-256 and the checkpoint line **off this host**, with the
public checkpoint key that `init` printed: they are what makes a restore prove
something against someone who can write the backup. Copy the file off the host
too. Back up again after every `vault rekey`: the key that opens an archive is
the one that was current when it was made.

### Restore drill

Do it at least twice a year, on a spare host or folder, and again after every
upgrade of the file formats. You need: the backup, the same or a newer whimsey,
the saved SHA-256 and checkpoint line, `checkpoint.pub`, the key source of the
vault (the passphrase, the shares, or the key file) and a `whimsey.toml` for the
spare host. A restored host holds your real credentials and can reach the real
providers: use a host you trust, and stop it when the drill is done.

1. Restore into a folder that does not exist or is empty:

   ```
   whimsey restore 2027-01-05.bak --home /srv/whimsey-drill \
     --key checkpoint.pub --checkpoint last-checkpoint.txt --sha256 <the saved SHA-256>
   ```

   It builds the folder beside `/srv/whimsey-drill`, checks every digest, the
   vault and the chain, and only then moves it in. It exits 2 if the archive is
   cut or changed, the home is not empty, or a connection is not one this
   release serves, and 3 if the chain does not verify or does not hold the
   checkpoint you saved. A refusal leaves nothing behind. It prints the
   `data_dir` and `connections_dir` to use. It never unseals.
2. Put the lines it printed into the spare host's `whimsey.toml`, with its own
   `listen` port, its plane token and issuer keys. Put the key where the vault
   needs it:

   | The vault is opened by | On the spare host |
   |---|---|
   | `passphrase` | nothing now; you type it at `unseal` |
   | `shamir` | nothing now; you give the threshold's number of shares at `unseal --share` |
   | `keyfile` | the key file, mode 0600, outside the data directory, at the path `[key] file` names |

3. Check the records: `whimsey --config spare.toml log verify --key checkpoint.pub`.
   The `head` line must be the one `backup` printed.
4. Start it: `whimsey --config spare.toml serve`. With a key file it unseals at
   once. A key file that is missing or wrong makes `serve` exit 1 and open
   nothing; with a passphrase or shares, `whimsey --config spare.toml unseal`
   exits 1 on a wrong key and the vault stays sealed.
5. Check that it serves what production serves: `whimsey --config spare.toml
   status` lists the same connections with the same credentials and versions,
   `cred list` the same names and versions, and for a connection you can read
   from, `whimsey --config spare.toml selftest --live --connection NAME
   --agent-token-file F` exits 0.
6. Stop the spare host and remove what you made: the folder, the spare
   configuration and any copy of the key.

A new host after a real loss is the same, except that you keep it: point the
service at the restored folders (or move them where the old ones were) and start
it. Restore only into an empty folder, never over newer files. The restored
chain goes on from the head the backup printed; records written after the backup
are not in it, and an older archive restored over a newer state shows as cut
records to `log verify --checkpoint`.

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

Connection files are not in an export; `whimsey backup` holds them.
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
the backup you made.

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
