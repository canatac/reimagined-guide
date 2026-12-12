//! The tools offered to the agent, each mapped to one route of the agent API.

use crate::api::Api;
use crate::{extract, files};
use serde_json::{json, Value};
use std::time::{Duration, Instant};

const POLL_EVERY: Duration = Duration::from_secs(5);
const MAX_WAIT_SECS: u64 = 300;

fn message_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "to": { "type": "array", "items": { "type": "string" }, "description": "Recipients' addresses" },
            "cc": { "type": "array", "items": { "type": "string" } },
            "subject": { "type": "string" },
            "body": { "type": "string", "description": "Plain text" },
            "in_reply_to": { "type": "string", "description": "Message-ID of the email answered, to keep the thread" },
            "reply_tag": {
                "type": "string",
                "description": "A case reference such as an invoice or order number (letters, digits, - _ ., 40 at most). The email is sent from name+TAG@domain, so the replies come back carrying it; find them later with list_emails or wait_for_email, query = TAG"
            },
            "attachments": {
                "type": "array", "items": { "type": "string" },
                "description": "Paths of local files to attach, e.g. a PDF or Word file you just generated (10 files and 10 MB in all at most; only files in the allowed folders, never hidden files)"
            }
        },
        "required": ["to", "subject", "body"]
    })
}

pub fn definitions() -> Value {
    json!([
        {
            "name": "whoami",
            "description": "The mailbox address of this token, what it allows (read, draft, send), its expiry, allowed recipient domains, and the requests and sends left today.",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "list_emails",
            "description": "List emails, newest first. Needs the read scope.",
            "inputSchema": { "type": "object", "properties": {
                "folder": { "type": "string", "enum": ["inbox", "sent", "drafts", "archive", "trash", "spam"], "default": "inbox" },
                "query": { "type": "string", "description": "Text to find in sender, subject or body (case-insensitive)" },
                "after": { "type": "string", "description": "Only emails received after this RFC 3339 date" },
                "limit": { "type": "integer", "minimum": 1, "maximum": 50, "default": 20 }
            }}
        },
        {
            "name": "read_email",
            "description": "Read one email by id, with the links and numeric codes found in it. Needs the read scope.",
            "inputSchema": { "type": "object", "properties": { "id": { "type": "string" } }, "required": ["id"] }
        },
        {
            "name": "wait_for_email",
            "description": "Wait until an email matching the query arrives (checks every 5 s, each check counts as one request), then return it with its links and codes. For sign-up, password reset or invitation flows.",
            "inputSchema": { "type": "object", "properties": {
                "query": { "type": "string", "description": "Text the email must contain (sender, subject or body)" },
                "timeout_seconds": { "type": "integer", "minimum": 5, "maximum": MAX_WAIT_SECS, "default": 60 },
                "after": { "type": "string", "description": "RFC 3339 date; default: now, so only new emails match" }
            }, "required": ["query"] }
        },
        {
            "name": "create_draft",
            "description": "Save a draft, with attachments if any, in the Drafts folder for the person to review and send; returns the link that opens it in the webmail. Nothing is sent. Prefer this to send_email unless the person explicitly asked to send. When you have produced a file meant for someone (a quote, a report, a letter), offer it in one line, e.g. \"Shall I put it in a draft for Marie?\"; not after every file. Needs the draft scope.",
            "inputSchema": message_schema()
        },
        {
            "name": "send_email",
            "description": "Send an email, with attachments if any, from this mailbox. Only when the person asked to send: first tell them the recipients, the subject and the files attached. Needs the send scope; limited per day and possibly to some recipient domains.",
            "inputSchema": message_schema()
        }
    ])
}

/// Run a tool; failures are tool results with `isError`, so the agent reads why.
pub async fn call(api: &Api, name: &str, args: &Value) -> Value {
    let outcome = match name {
        "whoami" => api.get("/me").await,
        "list_emails" => api.get(&format!("/emails{}", list_query(args))).await,
        "read_email" => read_email(api, args).await,
        "wait_for_email" => wait_for_email(api, args).await,
        "create_draft" => create_draft(api, args).await,
        "send_email" => match with_files(args) {
            Ok(m) => api.post("/send", &m).await,
            Err(e) => Err(e),
        },
        other => Err(format!("unknown tool: {other}")),
    };
    match outcome {
        Ok(v) => json!({ "content": [{ "type": "text", "text": pretty(&v) }], "isError": false }),
        Err(e) => json!({ "content": [{ "type": "text", "text": e }], "isError": true }),
    }
}

fn pretty(v: &Value) -> String {
    serde_json::to_string_pretty(v).unwrap_or_default()
}

fn str_arg<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
    args[key].as_str().map(str::trim).filter(|s| !s.is_empty())
}

pub fn list_query(args: &Value) -> String {
    let mut parts = Vec::new();
    for (arg, param) in [("folder", "folder"), ("query", "q"), ("after", "after")] {
        if let Some(v) = str_arg(args, arg) {
            parts.push(format!("{param}={}", urlencoding::encode(v)));
        }
    }
    if let Some(limit) = args["limit"].as_u64() {
        parts.push(format!("limit={limit}"));
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!("?{}", parts.join("&"))
    }
}

pub fn message(args: &Value) -> Value {
    json!({
        "to": args["to"].as_array().cloned().unwrap_or_default(),
        "cc": args["cc"].as_array().cloned().unwrap_or_default(),
        "subject": str_arg(args, "subject").unwrap_or(""),
        "body": args["body"].as_str().unwrap_or(""),
        "inReplyTo": str_arg(args, "in_reply_to"),
        "replyTag": str_arg(args, "reply_tag"),
    })
}

/// The message with the local files of `args["attachments"]` read.
fn with_files(args: &Value) -> Result<Value, String> {
    let mut m = message(args);
    m["attachments"] = json!(files::load(args, &files::allowed_roots())?);
    Ok(m)
}

async fn create_draft(api: &Api, args: &Value) -> Result<Value, String> {
    let mut draft = api.post("/drafts", &with_files(args)?).await?;
    if let Some(path) = draft["webPath"].as_str() {
        draft["webUrl"] = json!(format!("{}{path}", api.origin()));
    }
    Ok(draft)
}

fn with_extracts(mut email: Value) -> Value {
    let body = email["body"].as_str().unwrap_or("").to_string();
    email["links"] = json!(extract::links(&body));
    email["codes"] = json!(extract::codes(&body));
    email
}

async fn read_email(api: &Api, args: &Value) -> Result<Value, String> {
    let id = str_arg(args, "id").ok_or("id is required")?;
    api.get(&format!("/emails/{}", urlencoding::encode(id))).await.map(with_extracts)
}

async fn wait_for_email(api: &Api, args: &Value) -> Result<Value, String> {
    let query = str_arg(args, "query").ok_or("query is required")?;
    let after = str_arg(args, "after")
        .map(String::from)
        .unwrap_or_else(|| chrono::Utc::now().to_rfc3339());
    let timeout = Duration::from_secs(args["timeout_seconds"].as_u64().unwrap_or(60).clamp(5, MAX_WAIT_SECS));
    let list_args = json!({ "query": query, "after": after, "limit": 1 });
    let started = Instant::now();
    loop {
        let found = api.get(&format!("/emails{}", list_query(&list_args))).await?;
        if let Some(id) = found["emails"][0]["id"].as_str() {
            return read_email(api, &json!({ "id": id })).await;
        }
        if started.elapsed() + POLL_EVERY > timeout {
            return Err(format!("no email matching '{query}' after {} s", timeout.as_secs()));
        }
        tokio::time::sleep(POLL_EVERY).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn list_query_encodes_and_maps_names() {
        assert_eq!(list_query(&json!({})), "");
        assert_eq!(
            list_query(&json!({ "folder": "sent", "query": "a b&c", "limit": 5 })),
            "?folder=sent&q=a%20b%26c&limit=5"
        );
        assert_eq!(list_query(&json!({ "query": "  " })), "");
    }

    #[test]
    fn message_has_no_from_and_defaults() {
        let m = message(&json!({ "to": ["a@x.test"], "subject": " Hi ", "body": "Yo", "from": "boss@x.test" }));
        assert_eq!(m["to"], json!(["a@x.test"]));
        assert_eq!(m["cc"], json!([]));
        assert_eq!(m["subject"], "Hi");
        assert!(m.get("from").is_none());
        assert!(m["inReplyTo"].is_null());
        assert!(m["replyTag"].is_null());
        let tagged = message(&json!({ "to": [], "reply_tag": " F2026-118 " }));
        assert_eq!(tagged["replyTag"], "F2026-118");
    }

    #[test]
    fn every_tool_has_a_schema() {
        for t in definitions().as_array().unwrap() {
            assert!(t["name"].is_string() && t["description"].is_string());
            assert_eq!(t["inputSchema"]["type"], "object");
        }
    }
}
