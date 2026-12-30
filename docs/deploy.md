# Deploy

One Whimsey serves one organisation. It needs an AgentShield control plane,
which decides each call and holds the approvals.

## Requirements

| What | Notes |
|---|---|
| a host | Linux (amd64 or arm64); macOS works for trying it |
| AgentShield | `veilcp` from [Veil](https://github.com/Vasant18/Veil), control plane 0.1.2 or newer, started with `-issuer-key` and `-approvers` |
| TLS | a certificate for the name agents use to reach Whimsey; plain HTTP is served on loopback only |
| outbound HTTPS | to the providers you connect, and to AgentShield |
| a key custodian | the person (or people, with shares) who unseals after a restart |
| an approver | someone with an approver token and `veilctl` |

The agent should run on another host, or at least as another user. Whoever is
root on the Whimsey host can read its memory.

## Sizing

Measured in the Docker demo on one Apple-silicon laptop, with a fake provider
on the same machine: about 20 MiB of memory after 50 calls, and a median of
28 ms (95th percentile 41 ms) for a read through Whimsey and AgentShield. The
default limits (60 calls a minute per agent and connection, 200 held calls)
suit a company of about 50 people. The smallest virtual machine your provider
offers has room to spare.

The record of calls is one file that only grows. See
[operate.md](operate.md#disk).

## Get the program

Download the archive for the machine and `SHA256SUMS` from the
[v0.1.0 release](https://github.com/Vasant18/Whimsey/releases/tag/v0.1.0), then
check and unpack it. Nothing is needed to run it. The same archives can be built
from a clone of the tag with `make dist` (Go 1.27).

```
sha256sum -c SHA256SUMS --ignore-missing
tar -xzf whimsey-v0.1.0-linux-amd64.tar.gz
cd whimsey-v0.1.0-linux-amd64
sudo install -m 755 whimsey /usr/local/bin/whimsey
whimsey --version
```

On Linux arm64 take the `linux-arm64` archive. The commands below are run from
inside the unpacked folder.

The archives of release 0.2 and later hold a second program, `whimsey-login`,
the [helper for MCP clients](#the-login-helper-for-mcp-clients). It goes on the
host of the client, not on the broker's host, so install it there:
`sudo install -m 755 whimsey-login /usr/local/bin/whimsey-login`. It has no
container image.

## Install with systemd

### 1. A user and the folders

```
sudo useradd --system --home-dir /var/lib/whimsey --shell /usr/sbin/nologin whimsey
sudo install -d -m 755 /etc/whimsey /etc/whimsey/connections /etc/whimsey/tls
sudo install -d -m 700 /etc/whimsey/secrets
sudo install -d -o whimsey -g whimsey -m 700 /var/lib/whimsey
sudo install -m 644 examples/company/whimsey.toml /etc/whimsey/whimsey.toml
sudo install -m 644 examples/company/connections/*.toml /etc/whimsey/connections/
```

Put your certificate in `/etc/whimsey/tls/cert.pem` and its key in `key.pem`,
readable by the `whimsey` group only:

```
sudo install -m 644 cert.pem /etc/whimsey/tls/cert.pem
sudo install -g whimsey -m 640 key.pem /etc/whimsey/tls/key.pem
```

### 2. Join AgentShield

Make a token for this data plane. Give it to AgentShield as a line
`whimsey <token>` in its planes file (and restart `veilcp`), and to Whimsey as a
file that only root reads:

```
openssl rand -hex 32 | sudo install -m 600 /dev/stdin /etc/whimsey/secrets/plane-token
sudo sed 's/^/whimsey /' /etc/whimsey/secrets/plane-token   # the line for planes.txt
```

Pin AgentShield's issuer key. Whimsey takes a token only if a pinned key signed
it, so read the fingerprint over a connection you trust:

```
curl -sS --cacert shield-ca.pem https://shield.acme.example:8790/v1/agent/keys |
  jq -r '.[0].public' | openssl base64 -d -A | openssl dgst -sha256 -r | cut -d' ' -f1
```

In `/etc/whimsey/whimsey.toml` set `[agentshield] url`, and put
`sha256:<that fingerprint>` in `issuer_keys`. If AgentShield's certificate is
from your own authority (`shield-ca.pem` above), copy that file into
`/etc/whimsey` and set `ca_file = "shield-ca.pem"`; with a public certificate
leave out `--cacert` and `ca_file`.

### 3. Say what may be reached

Edit the files in `/etc/whimsey/connections/`: your repositories, channel IDs,
mail domains and labels. Remove the files for what you do not use. Set up each
provider as below, then check the policy and load it into AgentShield:

```
whimsey --config /etc/whimsey/whimsey.toml policy check examples/company/policy.toml
veilctl authz push examples/company/policy.toml -activate
```

`push` replaces the whole AgentShield policy. If you already have one, merge the
roles and the three rules into it. `whimsey policy print` shows the rules.

Register each agent with a role from the policy:

```
veilctl agent keygen -out support-agent.key      # on the agent's host
veilctl agent add support-agent -owner alice -role support-agent -key support-agent.key.pub
```

### 4. Make the vault and start

```
sudo -u whimsey whimsey init --key passphrase
sudo install -m 644 examples/systemd/whimsey.service /etc/systemd/system/whimsey.service
sudo systemctl daemon-reload
sudo systemctl enable --now whimsey
sudo -u whimsey whimsey unseal
sudo -u whimsey whimsey status
```

`init` prints a public checkpoint key. **Keep it somewhere else**: it is what
`log verify` and a vault import check against.

**Run every `whimsey` command as the `whimsey` user.** The operator's socket
also takes root, but commands that read the data directory (`cred list`,
`cred rotate`, `log verify`, `log show` and the Google sign-in) refuse a
directory that another user owns.

Which key source:

| `init --key` | After a restart | Use it when |
|---|---|---|
| `passphrase` | a person runs `whimsey unseal` | one custodian |
| `shamir --shares 3 --threshold 2` | two of three people unseal | no single person may open it |
| `keyfile --key-file F` | starts by itself | unattended restarts matter more; the key file is as sensitive as the vault |

With shares, `init` prints them once, and each custodian runs
`whimsey unseal --share`.

For a key file, `init` as the `whimsey` user cannot write into the root-only
`secrets` folder, so make the key aside and move it there:

```
sudo install -d -o whimsey -g whimsey -m 700 /run/whimsey-setup
sudo -u whimsey whimsey init --key keyfile --key-file /run/whimsey-setup/kek
sudo install -m 600 /run/whimsey-setup/kek /etc/whimsey/secrets/kek
sudo rm -r /run/whimsey-setup
```

Then uncomment `LoadCredential=kek:…` in the unit and add to `whimsey.toml`
(`init` also prints a note about this, naming the temporary path):

```
[key]
file = "/run/credentials/whimsey.service/kek"
```

The unit file passes `systemd-analyze verify`. It has not been run under a
booted systemd by us, so watch `journalctl -u whimsey` on the first start.

## Set up each provider

Nothing here has been run against the real providers. All connectors are
`early`: try each on a test repository, channel and mailbox first.

### GitHub

Create a GitHub App that your organisation owns. Repository permissions:
Issues read and write, Contents read, Pull requests read (write only if agents
open pull requests). Install it on the listed repositories only, generate a
private key, and put the App ID and installation ID in `github.toml`.

```
sudo -u whimsey whimsey cred add github-app --kind app-key \
  --origin https://api.github.com < app.private-key.pem
shred -u app.private-key.pem
```

### Slack

Create a Slack app with the bot scopes `channels:read`, `groups:read`,
`channels:history`, `groups:history` and `chat:write`, and no `im:` or `mpim:`
scope. Install it, invite it to the listed channels, and paste the bot token
when asked (it is not shown):

```
sudo -u whimsey whimsey cred add slack-bot --kind api-key --origin https://slack.com
```

### Gmail and Calendar

In your own Google Cloud project, make the consent screen **Internal**, enable
the Gmail and Calendar APIs, create an OAuth client of type *Desktop app* and
download its file. On a server with no browser, `--paste` prints an address to
open on your own machine and asks for the address the browser ends up at:

```
sudo install -o whimsey -m 600 client_secret.json /tmp/client.json
sudo -u whimsey whimsey cred add google-support --kind oauth-refresh \
  --origin https://gmail.googleapis.com --origin https://www.googleapis.com \
  --origin https://oauth2.googleapis.com \
  --account support@acme.example \
  --scope gmail.readonly --scope gmail.compose --scope gmail.send \
  --scope gmail.modify --scope calendar.events \
  --file /tmp/client.json --paste
sudo rm /tmp/client.json
```

Sign in as the named account. Ask for fewer scopes if you remove tools from the
connection.

### Microsoft 365: Outlook mail and calendar

Early: it has only met a fake Microsoft, never a real tenant. Try it on a test
mailbox first. Prefer the delegated way, in which Whimsey acts as one person
and can reach only what that person can. The connection files are in
[examples/microsoft-atlassian](../examples/microsoft-atlassian).

1. In your own Microsoft Entra tenant, register an application for **accounts
   in this directory only**, and make a client secret.
2. Under API permissions add the *delegated* Microsoft Graph permissions the
   tools need and no more: `Mail.Read` (list and read), `Mail.Send` (send),
   `Mail.ReadWrite` (drafts only), `Calendars.Read` or `Calendars.ReadWrite`.
   Consent for them, as the person or as an administrator. Whimsey asks for
   `openid`, `offline_access` and `User.Read` besides.
3. Add the redirect address `http://127.0.0.1:PORT/callback`, with the port you
   will give `--redirect-port`. The portal's text box does not take an `http`
   address for `127.0.0.1`; edit it in the application manifest.
4. Write the client file, `{"client_id": "...", "client_secret": "..."}`, and give
   the directory ID (the tenant) in lower case:

```
sudo install -o whimsey -m 600 ms-client.json /tmp/ms-client.json
sudo -u whimsey whimsey cred add ms-support --kind oauth-refresh \
  --origin https://graph.microsoft.com --origin https://login.microsoftonline.com \
  --provider microsoft --tenant 00000000-0000-0000-0000-000000000000 \
  --account support@acme.example \
  --scope Mail.Read --scope Mail.Send --scope Calendars.ReadWrite \
  --file /tmp/ms-client.json --paste
sudo rm /tmp/ms-client.json
```

Sign in as the named account. The sign-in is refused, and nothing is sealed, if
the ID token names another tenant, another application or another person, or if
other scopes are granted than the ones asked.

In `outlook.toml` and `outlookcalendar.toml` name the `tenant`, and list what
the agent may reach, by the IDs Microsoft Graph gives (`GET /me/mailFolders` and
`GET /me/calendars` in Graph Explorer show them; a name such as `inbox` is
refused):

| Allow list | Key | Effect of leaving it out |
|---|---|---|
| folders the agent may read | `read_folders` | nothing is read |
| calendars | `calendars` | the calendar connection does not start |
| recipients and attendees | `send_to_domains`, `send_to_addresses`, `internal_domains` | the connection does not start |

Every calendar invitation waits for a person: Microsoft mails each attendee and
cannot be told not to. The other way, an application on one mailbox
(`mode = "shared"`, an `oauth-client` credential), needs an Exchange
administrator to limit the application to that mailbox, and a stolen secret
otherwise reads every mailbox of the tenant. Read
[connectors-microsoft.md](architecture/connectors-microsoft.md) before you use it.

### Jira and Confluence Cloud

Early: they have only met a fake Atlassian. Use a **service account**: it is
the one way to give an agent an account that has only the projects and spaces it
needs. A scope does not limit a project or a space; the account's own roles do,
and Whimsey's lists are the second limit.

1. In Atlassian Administration make a service account and give it product
   access to Jira and Confluence on the one site. Add it to the listed projects
   and spaces only, with the narrowest role that works.
2. Make an OAuth 2.0 credential for it and note the client ID and secret.
   Scopes for Confluence: `read:page:confluence`, `write:page:confluence`,
   `read:comment:confluence`, `write:comment:confluence`,
   `read:space:confluence` and `search:confluence`. For Jira, `read:jira-work`
   and `write:jira-work`: the second also allows a delete, which Whimsey never
   sends but a stolen token is not held to. Granular Jira scopes are narrower
   and are marked beta by Atlassian.
3. Find the site's `cloud_id` (the UUID shown by
   `https://api.atlassian.com/oauth/token/accessible-resources` for that
   account's token, or by the site's own `/_edge/tenant_info`), and the numeric
   ID of each space (`GET /wiki/api/v2/spaces?keys=ENG`).
4. Write the credential file and give it to Whimsey:

```
{"client_id": "...", "client_secret": "...", "token_url": "https://auth.atlassian.com/oauth/token", "client_auth": "body"}
```

```
sudo -u whimsey whimsey cred add atlassian-svc --kind oauth-client \
  --origin https://api.atlassian.com --origin https://auth.atlassian.com < atlassian-service.json
shred -u atlassian-service.json
```

In `jira.toml` and `confluence.toml` name the `cloud_id` and list what the agent
may reach:

| Allow list | Key | Effect of leaving it out |
|---|---|---|
| Jira projects | `projects` | the connection does not start |
| issue types a new issue may have | `issue_types` | no `create_issue` tool |
| Confluence spaces, key to ID | `[bounds.spaces]` | the connection does not start |
| projects and spaces that count as internal | `internal_projects`, `internal_spaces` | every write waits for a person |

Do not list a Jira Service Management project as internal: a comment on one is
visible to the customer. A person's own sign-in (`--provider atlassian --cloud-id
UUID`, OAuth 2.0 3LO) also works; it reaches one site only, and a consent that
reaches another site is refused. No tool edits, moves, transitions or deletes
anything. See
[connectors-atlassian.md](architecture/connectors-atlassian.md).

### A REST API with an OpenAPI document

See [Generic REST](architecture/connectors.md#generic-rest-openapi) for the
connection file. Then:

```
sudo -u whimsey whimsey cred add billing-api --kind api-key --origin https://api.billing.example
sudo -u whimsey whimsey connector tools billing    # what the agent will be shown
```

## Point an agent at it

The agent asks AgentShield for a token with `aud` `whimsey`, then either calls
`POST /v1/call` or uses `https://<host>:<port>/mcp` as an MCP server, with
`Authorization: Bearer <token>`. A token lasts at most 15 minutes, so the agent
must be able to renew the header. See the [API](architecture/api.md) and the
[walkthrough](../examples/walkthrough.md).

### The login helper for MCP clients

A stock MCP client cannot sign a login or set a fresh header for each request.
`whimsey-login` does both for it, on the client's own host. It holds one agent
key, logs in to AgentShield when a request needs a token, checks the token, and
forwards the client's request to Whimsey's `/mcp`. It adds no way into Whimsey
and holds no provider credential. Which stock clients work with it is
**unconfirmed**: it has been run against its own tests and a real AgentShield
control plane, and with `curl` as the client, and not against a stock client.

1. **Make the helper an agent of its own**, with its own key and only the roles
   the client needs, so that removing its key ends its tokens and nothing else:

```
veilctl agent keygen -out agent.key
veilctl agent add desktop-client -owner alice -role support-readonly -key agent.key.pub
```

   Put `agent.key` on the client's host, where only its user can read it (mode
   0600, in a folder of its own). A key that others can read is refused.

2. **Write `whimsey-login.json`** from
   [docs/examples/whimsey-login.json](examples/whimsey-login.json): the agent
   and the key, the control plane and its `issuer_keys` (the same fingerprints
   as Whimsey's), Whimsey's address and plane, and the **scopes**: the tools the
   client may call. A stock client cannot ask for a narrower token, so the
   helper does, and it refuses to start with no scopes unless the file says
   `"all_scopes": true`. List read tools for a client that only reads.
3. **Pair the client with the helper.** The pairing secret is the one thing the
   client holds:

```
whimsey-login pair --config ~/.config/whimsey-login/whimsey-login.json
```

   It writes the secret to `client_secret_file` (mode 0600, never over a file
   that exists) and prints it once. Put it in the client's configuration, and
   nowhere else.
4. **Check the path** without a client: `whimsey-login check --config FILE` logs
   in once, checks the token, asks Whimsey for its tools and prints how many came
   back, the token's ID, its scopes and its end time.
5. **Start it**, or let the client start it:
   - `whimsey-login stdio --config FILE`: the client starts the program and
     talks to it on standard input and output. No port is opened. Prefer this
     where the client allows it.
   - `whimsey-login serve --config FILE`: listens on `127.0.0.1:18109` only, and
     the client connects to `http://127.0.0.1:18109/mcp` with
     `Authorization: Bearer <pairing secret>`.

Example configurations for several clients are in
[docs/examples](examples/README.md). All say how far they are confirmed. The
helper is for the plain `/mcp` path only; a client of the HTTP API holds its own
key. How to run it day to day is in
[operate.md](operate.md#the-login-helper).

## Install with Docker

No image is published; build it from a clone.

```
make docker        # whimsey:0.1.0, runs as user 65532
```

Put `whimsey.toml`, `connections/`, the TLS files and the plane token in one
folder that user 65532 can read, with the token and the TLS key readable by it
alone. In `whimsey.toml` point `plane_token_file` at that file
(`plane_token_file = "plane-token"`).

```
sudo chown -R 65532:65532 etc
sudo chmod 600 etc/plane-token etc/key.pem
docker volume create whimsey-data
docker run --rm -i -v "$PWD/etc:/etc/whimsey:ro" -v whimsey-data:/var/lib/whimsey \
  whimsey:0.1.0 init --key passphrase
docker run -d --name whimsey --restart unless-stopped --read-only --cap-drop ALL \
  --security-opt no-new-privileges --tmpfs /tmp \
  -v "$PWD/etc:/etc/whimsey:ro" -v whimsey-data:/var/lib/whimsey \
  -p 18100:18100 whimsey:0.1.0
docker exec -it whimsey whimsey unseal
docker exec whimsey whimsey status
```

`init` asks for the passphrase on standard input. Back up the volume as
[operate.md](operate.md#back-up-and-restore) says.

## Several customers (for a service provider)

Run one Whimsey for each customer: its own user, configuration, data directory,
port, AgentShield control plane and key custodian. Nothing is shared, so one
customer's compromise opens no other vault. There is no tool that manages the
set yet.
