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

### Microsoft 365, Jira and Confluence

All four connectors are `early`. What to watch:

| Connection | What ends a sign-in | Do |
|---|---|---|
| `outlook`, `outlookcalendar`, one person | the refresh token lapses after about 90 days, or the person or an administrator removes the consent | `needs_reconnect`: `whimsey cred rotate NAME` with the same sign-in flags |
| `jira`, `confluence`, one person (3LO) | the refresh token lapses after 90 days of no use, or the person changes the password | the same |
| `jira`, `confluence`, service account | an administrator revokes the credential; the client secret has no expiry that was found | make a new credential, `whimsey cred rotate NAME`, remove the old one in Atlassian |
| `outlook`, application on one mailbox | an administrator removes the role assignment | check the Exchange role assignment; a change takes 30 minutes to 2 hours |

`whimsey revoke` erases the entry. Neither Microsoft nor Atlassian has a revoke
call that Whimsey makes, so the command says so: remove the application's
consent in Microsoft's or Atlassian's own settings as well. A sign-in that
reaches another tenant or another site than the connection names is refused at
the sign-in and at every use, so a credential made for one cannot be pointed at
the other.

## The login helper

`whimsey-login` runs on the host of an MCP client, not on the broker's host.
Setup is in [deploy.md](deploy.md#the-login-helper-for-mcp-clients). It has no
health endpoint and no log: it has an exit code and a journal.

| Task | Command or place |
|---|---|
| prove the whole path | `whimsey-login check --config FILE`: logs in once, checks the token, asks Whimsey for its tools; exit 3 for a login or token that is refused, 4 for a destination it cannot reach |
| run it | `whimsey-login serve --config FILE` (one loopback port, `127.0.0.1:18109` unless the file says another) or `whimsey-login stdio --config FILE`, which the client starts and which ends when its input closes |
| see what it did | `state_dir/journal.jsonl`, one record a line |
| new pairing secret | `whimsey-login pair --config FILE` refuses an existing file: remove `client_secret_file`, run `pair`, put the new secret in the client's configuration, restart the helper |
| stop a lost key | `veilctl agent key remove`: every token made with that key ends at the next call, and its next login is refused |

**The journal** says what the helper did: when it started and stopped, each
login (token ID, issue and end time, key ID), each login that failed and the
reason, each token it refused, the key file it refused, and how many requests
it served or refused, once a minute. It holds no token, key, pairing secret or
text of a request or an answer. It is not chained or signed, and the user who
runs the helper can change it, so it is an account, not evidence: the evidence
is Whimsey's own record and AgentShield's decision log, which see every call.
The file has no size limit and grows by about 13 lines a minute at its worst.

**The key file** is the agent's private key. Keep it apart from other keys,
mode 0600 in a folder only its user reaches, and give the agent only the roles
its client needs. Whoever reads the file can log in as that agent, for any scope
its roles grant, until you remove the key at AgentShield. A stolen key of an
agent with read roles can read, and anything it can write waits for a person.
Move to a new key with `veilctl agent keygen`, `veilctl agent add`, a new
`key_file` and a restart; then remove the old key.

**The pairing secret** lets the client use a running helper from this host and
nothing else. Anyone who can read the client's configuration has it. Run the
helper for as long as the client runs: it serves anyone with the secret, and
logs in again for the next request. In `stdio` mode it ends with its input.

**The clock.** AgentShield refuses a login more than 60 seconds off its own
clock. The helper says so in the journal and waits 60 seconds. Fix the host's
time.

## Stop an agent

Revoke it in AgentShield. To stop all agents at once, `whimsey seal`: the keys
are dropped and every call is refused until someone unseals. To stop the
helper's agent alone, remove its key (`veilctl agent key remove`) or stop the
helper.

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
2. Back up. `v0.1.0` has no `backup` command: from it, stop the server and copy
   the data directory, the connections directory and `whimsey.toml`.
3. Install the new program over the old and restart. The vault starts sealed.
4. `whimsey unseal`, then `whimsey selftest` and `whimsey status`.

A file format that a release does not know is refused, never converted
silently. A release that changes a format will say how to move.

To go back, install the old program. If the new one changed a format, restore
the backup or the copy you made: see [going back](support.md#going-back). A
backup file is restored by the program that has `restore`, not by `v0.1.0`.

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
| the helper exits 2 at start | its file, key file or pairing secret is refused: unknown key, readable by others, a link, no scopes and no `all_scopes`, a listen address that is not `127.0.0.1`, no locked memory | read the message and the journal's `key.refused`; fix the file |
| the helper exits 1 at start | its port is taken | free `127.0.0.1:18109`, or name another port in the file and in the client |
| a client gets `unauthenticated` from the helper | the pairing secret is wrong or missing, or Whimsey answers 401 twice | pair again and update the client; run `whimsey-login check` |
| a client gets `denied` for a tool it should have | the tool is not in the helper's `scopes`, or the agent's roles do not grant it | add the scope to the file and restart; check the roles |
| a client gets `control_plane_unavailable` or `control_plane_refused` from the helper | AgentShield cannot be reached, refuses the login (a removed key, a clock off by more than 60 seconds), or its token was not the one asked for | `whimsey-login check`; read the journal's `login.failed` and `token.refused` |
| a client gets `upstream_error` or `outcome_unknown` | Whimsey cannot be reached, or the connection ended after a request went out | for a write, look at the provider before you ask again; the helper never sends a request twice except after a plain 401 |
| a client gets `busy` | more than 8 requests at once, or 4 long waits | slow the client down |
| socket path too long | `data_dir` is deep | use a shorter path |

Every code is in the [API](architecture/api.md#errors), every exit code in the
[CLI](architecture/cli.md).
