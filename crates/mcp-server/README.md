# mailbox-mcp

An [MCP](https://modelcontextprotocol.io) server (stdio) that gives an AI agent
one mailbox of a [simple-smtp-server](../../README.md) instance, through an
API token. See [docs/agents.md](../../docs/agents.md) to get a token.

## Install

```bash
cargo install --git https://github.com/canatac/reimagined-guide mailbox-mcp
```

## Configure

Two environment variables:

- `MAILBOX_API_URL`: the server, e.g. `https://mail.example.org`
- `MAILBOX_API_TOKEN`: the token, `mbx_...`

Claude Code:

```bash
claude mcp add mailbox \
  -e MAILBOX_API_URL=https://mail.example.org \
  -e MAILBOX_API_TOKEN=mbx_xxxxxxxx_xxxxxxxx \
  -- mailbox-mcp
```

Claude Desktop and other clients (`mcpServers` in their JSON config):

```json
{
  "mcpServers": {
    "mailbox": {
      "command": "mailbox-mcp",
      "env": {
        "MAILBOX_API_URL": "https://mail.example.org",
        "MAILBOX_API_TOKEN": "mbx_xxxxxxxx_xxxxxxxx"
      }
    }
  }
}
```

## Tools

| Tool | Scope | What it does |
|---|---|---|
| `whoami` | any | Address, scopes, expiry, allowed domains, use left today |
| `list_emails` | read | Newest first; filter by folder, text, date |
| `read_email` | read | One email, with the links and numeric codes found in it |
| `wait_for_email` | read | Polls every 5 s until a matching email arrives (sign-up, password reset, invitation flows) |
| `create_draft` | draft | Saves a draft for a person to review; nothing is sent |
| `send_email` | send | Sends from the token's mailbox, within the token's quotas |

When the token does not allow something, the tool returns the server's reason
(`SCOPE_MISSING`, `DAILY_SEND_QUOTA_EXCEEDED`, `TOKEN_EXPIRED`...), so the agent
can tell the user instead of retrying.
