//! `mailbox-mcp`: an MCP server over stdio that gives an AI agent one mailbox,
//! through the agent API (`/api/agent/v1`) of the mail server.
//!
//! Configuration (environment):
//! - `MAILBOX_API_URL`: base URL of the server, e.g. `https://mail.example.org`
//! - `MAILBOX_API_TOKEN`: an API token (`mbx_...`) issued with `email_api tokens create`
//! - `MAILBOX_ATTACH_DIRS` (optional): folders whose files may be attached;
//!   default: the folder the server is started in
//!
//! The token decides what the agent may do (read, draft, send), until when,
//! and how much per day. This program holds no other secret.

mod api;
mod extract;
mod files;
mod protocol;
mod tools;

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let api = match api::Api::from_env() {
        Ok(api) => api,
        Err(msg) => {
            eprintln!("mailbox-mcp: {msg}");
            std::process::exit(2);
        }
    };
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    let mut stdout = tokio::io::stdout();
    while let Ok(Some(line)) = lines.next_line().await {
        if line.trim().is_empty() {
            continue;
        }
        if let Some(reply) = protocol::handle_line(&line, &api).await {
            let mut out = reply.to_string();
            out.push('\n');
            if stdout.write_all(out.as_bytes()).await.is_err() || stdout.flush().await.is_err() {
                break;
            }
        }
    }
}
