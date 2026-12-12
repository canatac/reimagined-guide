//! The part of MCP this server needs: JSON-RPC 2.0 over stdio, one message
//! per line, with `initialize`, `tools/list`, `tools/call` and `ping`.

use crate::api::Api;
use crate::tools;
use serde_json::{json, Value};

const PROTOCOL_VERSION: &str = "2025-06-18";

fn result(id: &Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

fn error(id: &Value, code: i64, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}

/// Answer one line from the client; `None` for notifications.
pub async fn handle_line(line: &str, api: &Api) -> Option<Value> {
    let msg: Value = match serde_json::from_str(line) {
        Ok(v) => v,
        Err(_) => return Some(error(&Value::Null, -32700, "Parse error")),
    };
    let id = msg.get("id")?.clone();
    let method = msg["method"].as_str().unwrap_or("");
    let params = &msg["params"];
    Some(match method {
        "tools/call" => {
            let name = params["name"].as_str().unwrap_or("");
            let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            result(&id, tools::call(api, name, &args).await)
        }
        _ => handle_static(&id, method, params),
    })
}

/// The methods that need no call to the mail server.
fn handle_static(id: &Value, method: &str, params: &Value) -> Value {
    match method {
        "initialize" => {
            let version = params["protocolVersion"].as_str().unwrap_or(PROTOCOL_VERSION);
            result(
                id,
                json!({
                    "protocolVersion": version,
                    "capabilities": { "tools": {} },
                    "serverInfo": { "name": "mailbox-mcp", "version": env!("CARGO_PKG_VERSION") },
                    "instructions": "One mailbox, through an API token. Use whoami first to see \
                        the address, what the token allows and the quotas left today. Prefer \
                        create_draft to send_email when a person should review the message.",
                }),
            )
        }
        "tools/list" => result(id, json!({ "tools": tools::definitions() })),
        "ping" => result(id, json!({})),
        _ => error(id, -32601, "Method not found"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initialize_echoes_the_client_version() {
        let r = handle_static(&json!(1), "initialize", &json!({ "protocolVersion": "2025-03-26" }));
        assert_eq!(r["id"], 1);
        assert_eq!(r["result"]["protocolVersion"], "2025-03-26");
        assert!(r["result"]["capabilities"]["tools"].is_object());
    }

    #[test]
    fn tools_list_and_unknown_methods() {
        let r = handle_static(&json!("a"), "tools/list", &Value::Null);
        assert!(r["result"]["tools"].as_array().is_some_and(|t| t.len() == 6));
        let r = handle_static(&json!(2), "resources/list", &Value::Null);
        assert_eq!(r["error"]["code"], -32601);
    }
}
