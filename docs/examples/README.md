# Example configurations for MCP clients

These files connect a stock MCP client to Whimsey through `whimsey-login`, the
helper that signs the login and keeps a fresh token for a client that cannot.
How to set the helper up is in [deploy](../deploy.md#the-login-helper-for-mcp-clients).

**Not confirmed with the stock clients.** The helper has been run against its
own tests, against a real AgentShield control plane and with `curl` as the
client. No file here has been loaded by Claude Code, Claude Desktop, Cursor or
Visual Studio Code. Each file follows that client's published configuration
format, and a test checks that it is valid JSON and names the helper's
program or port. A client that reads it differently, or sends an `initialize`
the helper does not expect, will fail: tell the maintainers which.

Every path, address and name in the files is a placeholder. Change them to your
own before you use a file.

## The two ways to connect

| Way | How the client reaches the helper | Prefer it when |
|---|---|---|
| `stdio` | the client starts `whimsey-login stdio` and talks to it on standard input and output; no port is opened | the client can start a program |
| loopback HTTP | the client connects to `http://127.0.0.1:18109/mcp` with the pairing secret as a bearer token; the helper runs on its own | the client can only connect to a URL |

The `stdio` files hold no secret: the helper reads its own configuration and key
file. The HTTP files need the pairing secret, which they take from the
environment or a prompt, so that it is not in the file.

## The files

| File | Client | Way |
|---|---|---|
| [whimsey-login.json](whimsey-login.json) | the helper's own configuration | |
| [clients/claude-code-stdio.mcp.json](clients/claude-code-stdio.mcp.json) | Claude Code, `.mcp.json` | stdio |
| [clients/claude-code-http.mcp.json](clients/claude-code-http.mcp.json) | Claude Code, `.mcp.json` | HTTP, `${WHIMSEY_PAIRING}` from the environment |
| [clients/claude-desktop-stdio.json](clients/claude-desktop-stdio.json) | Claude Desktop, `claude_desktop_config.json` | stdio |
| [clients/cursor-stdio.mcp.json](clients/cursor-stdio.mcp.json) | Cursor, `mcp.json` | stdio |
| [clients/cursor-http.mcp.json](clients/cursor-http.mcp.json) | Cursor, `mcp.json` | HTTP, `${env:WHIMSEY_PAIRING}` |
| [clients/vscode-stdio.mcp.json](clients/vscode-stdio.mcp.json) | Visual Studio Code, `.vscode/mcp.json` | stdio |
| [clients/vscode-http.mcp.json](clients/vscode-http.mcp.json) | Visual Studio Code, `.vscode/mcp.json` | HTTP, `${input:whimsey-pairing}` asked for once |

Claude Desktop has no file for the HTTP way here: it starts local programs, so
use the `stdio` file.

## Two rules

- **Keep the pairing secret out of any file you commit.** It is the one thing a
  client holds. Whoever has it can use the helper's narrow set of tools until you
  [change it](../operate.md#the-login-helper).
- **List only the tools the client needs** in `scopes` in the helper's file. A
  stock client cannot ask for a narrower token, so the helper does.
