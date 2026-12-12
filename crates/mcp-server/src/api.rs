//! Client of the agent API.

use serde_json::Value;

pub struct Api {
    origin: String,
    base: String,
    token: String,
    http: reqwest::Client,
}

impl Api {
    pub fn from_env() -> Result<Api, String> {
        let base = std::env::var("MAILBOX_API_URL").map_err(|_| "MAILBOX_API_URL is not set")?;
        let token = std::env::var("MAILBOX_API_TOKEN").map_err(|_| "MAILBOX_API_TOKEN is not set")?;
        if !token.starts_with("mbx_") {
            return Err("MAILBOX_API_TOKEN must be a token issued by `email_api tokens create` (mbx_...)".into());
        }
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(60))
            .user_agent(concat!("mailbox-mcp/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| format!("HTTP client: {e}"))?;
        let origin = base.trim_end_matches('/').to_string();
        Ok(Api {
            base: format!("{origin}/api/agent/v1"),
            origin,
            token,
            http,
        })
    }

    /// The server's URL, which also serves the webmail.
    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// GET `path` (with an already encoded query string, if any).
    pub async fn get(&self, path: &str) -> Result<Value, String> {
        let req = self.http.get(format!("{}{}", self.base, path));
        self.send(req).await
    }

    pub async fn post(&self, path: &str, body: &Value) -> Result<Value, String> {
        let req = self.http.post(format!("{}{}", self.base, path)).json(body);
        self.send(req).await
    }

    /// Send a request; an error carries the server's code and message, which
    /// tell the agent what to do (wrong scope, quota reached, expired token...).
    async fn send(&self, req: reqwest::RequestBuilder) -> Result<Value, String> {
        let resp = req
            .bearer_auth(&self.token)
            .send()
            .await
            .map_err(|e| format!("cannot reach the mail server: {e}"))?;
        let status = resp.status();
        let body: Value = resp.json().await.unwrap_or(Value::Null);
        if status.is_success() {
            Ok(body)
        } else {
            let code = body["code"].as_str().unwrap_or("");
            let message = body["message"].as_str().unwrap_or("request failed");
            Err(format!("HTTP {} {code} {message}", status.as_u16()).replace("  ", " "))
        }
    }
}
