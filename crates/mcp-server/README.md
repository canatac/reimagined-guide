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
- `MAILBOX_ATTACH_DIRS` (optional): the folders whose files may be attached,
  as a path list (`:`-separated, `;` on Windows). Default: the folder the
  server is started in (for Claude Code, the project). Set it for Claude
  Desktop, whose working folder is not your project.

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
| `create_draft` | draft | Saves a draft, with attachments, in the Drafts folder; returns the link that opens it in the webmail. Nothing is sent |
| `send_email` | send | Sends from the token's mailbox, with attachments, within the token's quotas |

### Following up on replies

`create_draft` and `send_email` take `reply_tag`, a case reference such as an
invoice number: the email is sent from `name+TAG@domain`, and the replies come
back carrying it. `list_emails` or `wait_for_email` with `query: "TAG"` find
them later, in this conversation or another one.

### Attachments

`create_draft` and `send_email` take `attachments`, a list of local file paths
(relative to the first allowed folder, or absolute): for instance the PDF or
Word file the agent just generated. At most 10 files and 10 MB in all.

Only files inside the allowed folders are read, and never hidden files or
folders (`.env`, `.ssh`, `.git`...): an agent cannot be talked into mailing
your secrets. Drafts are the default: the person opens the link, checks the
message and its files, and sends it.

When the token does not allow something, the tool returns the server's reason
(`SCOPE_MISSING`, `DAILY_SEND_QUOTA_EXCEEDED`, `TOKEN_EXPIRED`...), so the agent
can tell the user instead of retrying.
