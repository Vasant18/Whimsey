# Threat model

Whimsey holds a company's credentials, so it is the thing an attacker wants.
This page says what it assumes, what it stops and what it does not.

## What is protected

- The stored secrets: provider keys and refresh tokens.
- What is done with them: which account, which action, which recipient.
- The record of what was done.

## Who is trusted

| Trusted | For |
|---|---|
| the Whimsey host and its root user | everything Whimsey holds while unsealed |
| AgentShield and its administrator | who an agent is and what policy says |
| an approver | that the call they approved should run |
| the key custodian | opening the vault |

Not trusted: agents, everything an agent reads, providers' answers, the network,
and anyone who only has a copy of the data directory.

## Attackers, and what they get at most

| Attacker | Holds | Gets at most |
|---|---|---|
| a misled or hostile agent | its own key | what its roles, the connection's bounds and the approvers allow; data it may read it can repeat elsewhere |
| hostile content in mail, issues or messages | text the agent reads | a write that waits for a person, because the agent is tainted |
| a stolen agent token | a bearer token | that agent's rights until it expires (15 minutes at most) or is revoked |
| a network attacker | the wire | nothing over TLS |
| a provider, real or fake | its answers | bounded, filtered text marked as data |
| a copy of the data directory | sealed files | names, kinds, origins and times |
| an operator with the admin socket | add, rotate, revoke, seal | no secret back and no approval |

## How it was tested

Each promise in [security.md](architecture/security.md) has a named test, and a
test fails the build if a listed one is missing. `make attack` runs 25 hostile
scenarios against the built broker, a real AgentShield control plane and fake
providers, and after each one checks the providers' own ledgers, the records
and that no secret appears anywhere. All 25 were stopped.

The same author wrote the rules and the scenarios. It is a regression net, not
an independent assessment. No outside review has been done, and no connector
has been run against a real provider.

## What Whimsey does not protect against

- **Root on the broker host.** It can read memory or the key file, or replace
  the program. A key file protects a copied data directory, not a controlled
  host.
- **AgentShield's host or a careless approver.** Whoever decides the policy or
  answers the approval decides what runs.
- **A person approving an exfiltration that looks normal.** Whimsey shows
  exactly what will happen; it cannot judge it.
- **Prompt injection itself.** It limits what an injected agent can reach.
- **What an agent may already read.** Data returned to an agent is not followed,
  and reads are not approved one by one.
- **Writes that are internal.** A write to a place the connection calls internal
  runs without a person unless the agent is tainted or the policy asks.
- **An irreversible tool listed in `unattended`.** It runs without a person.
- **A secret the provider disguises.** Answers are searched for stored and
  minted secrets in a few encodings. A provider that reverses, compresses or
  encrypts one gets it past.
- **Cutting the newest records, or rolling the directory back,** unless a
  checkpoint was saved off the host. Nothing anchors checkpoints automatically.
- **Provider rights wider than the bounds.** Slack and Google scopes cover the
  whole workspace or mailbox. A token that leaks by another road is not held to
  anything here.
- **Memory after use.** Secrets are overwritten and the key page is locked and
  kept out of core dumps, but Go may copy memory, so erasure is not guaranteed.
- **Denial of service by the host or network.** Whimsey fails closed.

## Assumptions

- The clock is right: tokens and approvals expire by it.
- TLS certificates given in `ca_file` belong to who they name.
- The policy keeps the floor rule that `whimsey policy check` looks for.
- The agent does not run as the Whimsey user or on a host that controls it.
