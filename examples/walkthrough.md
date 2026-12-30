# Walkthrough with curl

Run `make demo` first: it leaves the demo running, with fake GitHub, Slack,
Google, Microsoft and Atlassian. Then work through these from the repository's top folder. You need
`curl` and `jq` on your machine.

## A token

An agent holds only its own AgentShield key. It trades that key for a token that
lasts a few minutes, and sends the token to Whimsey.

```
docker compose cp operator:/etc/operator/ca.pem demo-ca.pem
TOKEN=$(docker compose exec -T agent veilctl agent token -agent support-agent \
  -key /etc/agent/agent.key -aud whimsey 2>/dev/null)
W=https://127.0.0.1:18100
```

## What the agent may call

```
curl -sS --cacert demo-ca.pem -H "Authorization: Bearer $TOKEN" $W/v1/tools |
  jq -c '[.tools[] | .connection + ":" + .tool]'
```

## A read, over MCP

```
curl -sS --cacert demo-ca.pem -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
  -H 'MCP-Protocol-Version: 2025-11-25' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"github.get_issue",
       "arguments":{"repo":"acme/support","number":1}}}' \
  $W/mcp | jq -r '.result.content[].text'
```

The text that someone else wrote comes between two markers that say it is data.

## A mail that waits for a person

```
curl -sS --cacert demo-ca.pem -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"connection":"gmail","tool":"send_message","args":{"to":["pat@customer.example"],
       "subject":"Your refund","body":"On its way."}}' \
  $W/v1/call | tee held.json

docker compose exec operator op approvals
docker compose exec operator op approve "$(jq -r .approval held.json)"
curl -sS --cacert demo-ca.pem -H "Authorization: Bearer $TOKEN" \
  -X POST "$W/v1/calls/$(jq -r .call_id held.json)/resume"
```

The approver sees every recipient, the subject and the text. Without the
`resume` nothing is sent.

## The operator's view

```
docker compose exec whimsey whimsey status
docker compose exec whimsey whimsey calls
docker compose exec whimsey whimsey taint list
docker compose exec whimsey whimsey log show
```

## Test a connection's reads

```
printf '%s\n' "$TOKEN" | docker compose exec -T whimsey sh -c 'umask 077; cat >/tmp/agent.token'
docker compose exec whimsey whimsey selftest --live --connection github \
  --agent-token-file /tmp/agent.token
```

## A client that holds no token, through the helper

The demo runs `whimsey-login` in the agent's network, as the agent `desktop-client`
with read tools only. The script `mcp-client` stands in for an MCP client: plain
`curl`, with the pairing secret as its bearer token. It is not a stock client.

```
docker compose exec agent mcp-client tools/list
docker compose exec agent mcp-client tools/call \
  '{"name":"jira.search_issues","arguments":{"project":"SUP","words":["login"]}}' jira.search_issues
```

The first lists the tools the helper's scopes allow. The second is a Jira search,
made by the helper's token through Whimsey to the fake Atlassian. A write the
scopes do not name is refused, and so is a wrong pairing secret.

## Clean up

```
rm demo-ca.pem held.json
docker compose down -v
```
