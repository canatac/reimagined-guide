# Mailboxes for AI agents

The server gives an AI agent (or a script, or a test suite) **one mailbox**
through an **API token**. The token decides what the agent may do, until when,
and how much per day. Every use is counted.

- HTTP: `/api/agent/v1/*` — spec in [`ops/openapi/agent-v1.yaml`](../ops/openapi/agent-v1.yaml),
  also served at `/api/agent/v1/openapi.yaml`.
- MCP: [`mailbox-mcp`](../crates/mcp-server/README.md), a small stdio server for
  Claude Code, Claude Desktop and other MCP clients.

## 1. Enrol a user

A token belongs to an existing mailbox. Create the account as usual (sign-up in
the webmail, or the admin console), or use a dedicated mailbox per agent, e.g.
`support-agent` or `ci-tests`.

Mail sent to `name+anything@your-domain` is delivered to `name`: a test run can
use a fresh address (`ci-tests+run-1234@...`) and wait for the email sent to it.

## 2. Issue a token

Run the command where the API runs; it uses the same MongoDB settings:

```bash
docker compose exec email-api email_api tokens create \
  --user ci-tests --label "signup e2e tests" \
  --scopes read --days 30 --requests-per-day 2000
```

| Option | Default | Meaning |
|---|---|---|
| `--user` | required | Mailbox local part (`alice`, not `alice@domain`) |
| `--label` | required | Who or what holds the token; shown in lists and logs |
| `--scopes` | `read` | Comma list of `read` (list, read), `draft` (save drafts), `send` |
| `--days` | `30` | Validity, 1 to 365 days |
| `--requests-per-day` | `500` | All calls, reset at 00:00 UTC |
| `--sends-per-day` | `0` | Required above 0 with the `send` scope |
| `--allow-domain` | none | Repeat to restrict recipients to these domains |

The full token (`mbx_<id>_<secret>`) is printed **once**. Only a SHA-256 hash
of the secret is stored, so a lost token cannot be shown again: revoke it and
issue another. Give it to its holder over a private channel (a password
manager, a CI secret), never in a ticket, a chat or a repository.

Start narrow: `read` or `draft` first, `send` only when needed, with a small
daily send quota and `--allow-domain` when the recipients are known.

### Or let users create their own

Signed in to the webmail, a user creates, lists and revokes the tokens of their
own mailbox (**Account & security → Agent access**), within limits the
operator sets in the API's environment:

| Variable | Default | Meaning |
|---|---|---|
| `AGENT_TOKENS_SELF_SERVICE` | on | `0` leaves token creation to the admin CLI |
| `AGENT_TOKENS_MAX_DAYS` | `90` | Longest validity a user may choose |
| `AGENT_TOKENS_MAX_REQUESTS_PER_DAY` | `1000` | Highest request quota |
| `AGENT_TOKENS_MAX_SENDS_PER_DAY` | `0` | Highest send quota; `0` keeps `send` out of self-service |
| `AGENT_TOKENS_MAX_ACTIVE` | `5` | Active tokens per user |

The routes (`GET`/`POST /api/agent-tokens`, `DELETE /api/agent-tokens/{id}`,
`GET /api/agent-tokens/{id}/usage`) need a webmail session: an agent token
cannot create other tokens. They are refused while `TRUST_CLIENT_USER_HEADERS`
is on. The new token is shown once, with the `claude mcp add` command to paste.

## 3. Monitor and limit

```bash
email_api tokens list [--user ci-tests]   # id, state, user, scopes, expiry, label
email_api tokens usage <token-id>         # requests and sends per day (last 14 days)
email_api tokens revoke <token-id>        # refused from the next request on
```

- **Time:** a token stops working at its expiry date; issue a new one to renew.
- **Volume:** over a daily quota the API answers `429` with
  `DAILY_REQUEST_QUOTA_EXCEEDED` or `DAILY_SEND_QUOTA_EXCEEDED` until 00:00 UTC.
- **Trace:** every accepted or refused call is logged by the API with the token
  id, user, scope and route (`agent api: token=... user=... scope=...`);
  daily counters live in the `api_token_usage` collection (kept 180 days).
- The holder sees its own limits and use with `GET /api/agent/v1/me` (MCP: `whoami`).

## 4. Attachments

Drafts and sends take attachments (`attachments: [{filename, contentType,
contentBase64}]`, 10 files and 10 MB in all). A draft is saved in the
mailbox's Drafts folder, so the webmail and IMAP clients show it with its
files; the answer's `webPath` opens it in the webmail.

With `mailbox-mcp`, the agent gives file paths; only files in the allowed
folders are read, never hidden ones (see its README).

## 5. Following up on replies

Give a message a `replyTag` (an invoice or order number) and it is sent from
`name+TAG@your-domain`. The SMTP server delivers mail for `name+anything` to
`name`, so the replies land in the same mailbox and carry the reference in
their recipient, whatever the subject becomes: `GET /emails?q=TAG` (MCP:
`list_emails` or `wait_for_email` with `query`) finds them. Only the tag is
the agent's choice; the address stays the token's mailbox. A draft keeps its
tagged sender when a person sends it from the webmail.

## 6. What a token can never do

- Read or write another mailbox: the mailbox is the token's, whatever the request says.
- Choose the sender: mail is always sent from the token's mailbox.
- Send blind copies: there is no `bcc`.
- Use the webmail or admin routes: tokens are accepted on `/api/agent/v1/*` only.
