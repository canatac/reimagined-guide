//! Tokens a signed-in user creates for their own mailbox, within the limits
//! the operator sets (environment variables, read at each request).

use super::{valid_user_id, Scope, TokenSpec};
use serde::Deserialize;

/// The operator's limits on tokens created by users themselves.
#[derive(Debug, Clone, PartialEq)]
pub struct Caps {
    pub enabled: bool,
    pub max_days: i64,
    pub max_requests_per_day: u32,
    /// 0: the `send` scope cannot be chosen.
    pub max_sends_per_day: u32,
    /// Active (not revoked, not expired) tokens per user.
    pub max_active: u64,
}

impl Default for Caps {
    fn default() -> Self {
        Caps { enabled: true, max_days: 90, max_requests_per_day: 1000, max_sends_per_day: 0, max_active: 5 }
    }
}

fn env_num<T: std::str::FromStr>(name: &str, default: T) -> T {
    std::env::var(name).ok().and_then(|v| v.trim().parse().ok()).unwrap_or(default)
}

impl Caps {
    /// `AGENT_TOKENS_SELF_SERVICE` (on by default), `AGENT_TOKENS_MAX_DAYS`,
    /// `AGENT_TOKENS_MAX_REQUESTS_PER_DAY`, `AGENT_TOKENS_MAX_SENDS_PER_DAY`,
    /// `AGENT_TOKENS_MAX_ACTIVE`.
    pub fn from_env() -> Caps {
        let d = Caps::default();
        let enabled = !matches!(
            std::env::var("AGENT_TOKENS_SELF_SERVICE").unwrap_or_default().trim().to_ascii_lowercase().as_str(),
            "0" | "false" | "no" | "off"
        );
        Caps {
            enabled,
            max_days: env_num("AGENT_TOKENS_MAX_DAYS", d.max_days).clamp(1, 365),
            max_requests_per_day: env_num("AGENT_TOKENS_MAX_REQUESTS_PER_DAY", d.max_requests_per_day),
            max_sends_per_day: env_num("AGENT_TOKENS_MAX_SENDS_PER_DAY", d.max_sends_per_day),
            max_active: env_num("AGENT_TOKENS_MAX_ACTIVE", d.max_active),
        }
    }
}

/// What the user asks for, as the web app sends it.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Request {
    pub label: String,
    pub scopes: Vec<String>,
    pub days: i64,
    pub requests_per_day: u32,
    #[serde(default)]
    pub sends_per_day: u32,
    #[serde(default)]
    pub allowed_domains: Vec<String>,
}

/// Why a request is refused: a code for the app, a message for the user.
#[derive(Debug, Clone, PartialEq)]
pub struct Refusal {
    pub code: &'static str,
    pub message: String,
}

fn refuse(code: &'static str, message: impl Into<String>) -> Refusal {
    Refusal { code, message: message.into() }
}

fn valid_domain(d: &str) -> bool {
    d.contains('.') && !d.starts_with('.') && d.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
}

fn scopes_of(req: &Request, caps: &Caps) -> Result<Vec<Scope>, Refusal> {
    let mut scopes = Vec::new();
    for raw in &req.scopes {
        let scope = Scope::parse(raw).ok_or_else(|| refuse("SCOPE_UNKNOWN", format!("Unknown scope: {raw}")))?;
        if !scopes.contains(&scope) {
            scopes.push(scope);
        }
    }
    if scopes.is_empty() {
        return Err(refuse("SCOPE_REQUIRED", "Choose at least one permission"));
    }
    if scopes.contains(&Scope::Send) && caps.max_sends_per_day == 0 {
        return Err(refuse("SEND_NOT_OFFERED", "Sending is not offered for tokens you create yourself"));
    }
    Ok(scopes)
}

/// Check a request against the caps and turn it into a token spec.
pub fn validate(req: &Request, caps: &Caps, user_id: &str, active: u64) -> Result<TokenSpec, Refusal> {
    if !caps.enabled {
        return Err(refuse("SELF_SERVICE_OFF", "Tokens can only be issued by the administrator"));
    }
    if !valid_user_id(user_id) {
        return Err(refuse("MAILBOX_NOT_SUPPORTED", "This mailbox name cannot have tokens"));
    }
    if active >= caps.max_active {
        return Err(refuse("TOO_MANY_TOKENS", format!("At most {} active tokens: revoke one first", caps.max_active)));
    }
    let label = req.label.trim();
    if label.is_empty() || label.chars().count() > 80 {
        return Err(refuse("LABEL_REQUIRED", "Give the token a name of 1 to 80 characters"));
    }
    let scopes = scopes_of(req, caps)?;
    if !(1..=caps.max_days).contains(&req.days) {
        return Err(refuse("DAYS_OUT_OF_RANGE", format!("Validity: 1 to {} days", caps.max_days)));
    }
    if !(1..=caps.max_requests_per_day).contains(&req.requests_per_day) {
        return Err(refuse("REQUESTS_OUT_OF_RANGE", format!("Requests per day: 1 to {}", caps.max_requests_per_day)));
    }
    let sends = if scopes.contains(&Scope::Send) { req.sends_per_day } else { 0 };
    if scopes.contains(&Scope::Send) && !(1..=caps.max_sends_per_day).contains(&sends) {
        return Err(refuse("SENDS_OUT_OF_RANGE", format!("Sends per day: 1 to {}", caps.max_sends_per_day)));
    }
    let domains: Vec<String> = req.allowed_domains.iter().map(|d| d.trim().to_ascii_lowercase()).filter(|d| !d.is_empty()).collect();
    if let Some(bad) = domains.iter().find(|d| !valid_domain(d)) {
        return Err(refuse("DOMAIN_INVALID", format!("Not a domain: {bad}")));
    }
    Ok(TokenSpec {
        user_id: user_id.to_string(),
        label: label.to_string(),
        scopes,
        valid_days: req.days,
        daily_requests: req.requests_per_day,
        daily_sends: sends,
        allowed_domains: domains,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(scopes: &[&str]) -> Request {
        Request {
            label: " Claude Code ".into(),
            scopes: scopes.iter().map(|s| s.to_string()).collect(),
            days: 30,
            requests_per_day: 500,
            sends_per_day: 5,
            allowed_domains: vec![],
        }
    }

    fn code(r: Result<TokenSpec, Refusal>) -> &'static str {
        r.err().map_or("OK", |e| e.code)
    }

    #[test]
    fn a_read_and_draft_token_within_the_caps() {
        let spec = validate(&req(&["read", "draft", "read"]), &Caps::default(), "alice", 0).unwrap();
        assert_eq!(spec.scopes, vec![Scope::Read, Scope::Draft]);
        assert_eq!((spec.label.as_str(), spec.valid_days, spec.daily_requests, spec.daily_sends), ("Claude Code", 30, 500, 0));
    }

    #[test]
    fn send_only_when_the_operator_offers_it() {
        assert_eq!(code(validate(&req(&["send"]), &Caps::default(), "alice", 0)), "SEND_NOT_OFFERED");
        let caps = Caps { max_sends_per_day: 10, ..Caps::default() };
        let spec = validate(&req(&["read", "send"]), &caps, "alice", 0).unwrap();
        assert_eq!(spec.daily_sends, 5);
        let mut too_many = req(&["send"]);
        too_many.sends_per_day = 11;
        assert_eq!(code(validate(&too_many, &caps, "alice", 0)), "SENDS_OUT_OF_RANGE");
    }

    #[test]
    fn refusals() {
        let caps = Caps::default();
        assert_eq!(code(validate(&req(&["read"]), &Caps { enabled: false, ..caps.clone() }, "alice", 0)), "SELF_SERVICE_OFF");
        assert_eq!(code(validate(&req(&["read"]), &caps, "alice", 5)), "TOO_MANY_TOKENS");
        assert_eq!(code(validate(&req(&["read"]), &caps, "al+ice", 0)), "MAILBOX_NOT_SUPPORTED");
        assert_eq!(code(validate(&req(&[]), &caps, "alice", 0)), "SCOPE_REQUIRED");
        assert_eq!(code(validate(&req(&["admin"]), &caps, "alice", 0)), "SCOPE_UNKNOWN");
        let mut r = req(&["read"]);
        r.days = 91;
        assert_eq!(code(validate(&r, &caps, "alice", 0)), "DAYS_OUT_OF_RANGE");
        let mut r = req(&["read"]);
        r.requests_per_day = 0;
        assert_eq!(code(validate(&r, &caps, "alice", 0)), "REQUESTS_OUT_OF_RANGE");
        let mut r = req(&["read"]);
        r.label = "  ".into();
        assert_eq!(code(validate(&r, &caps, "alice", 0)), "LABEL_REQUIRED");
        let mut r = req(&["read"]);
        r.allowed_domains = vec!["example.org".into(), "not a domain".into()];
        assert_eq!(code(validate(&r, &caps, "alice", 0)), "DOMAIN_INVALID");
    }

    #[test]
    fn request_reads_the_web_app_json() {
        let r: Request = serde_json::from_value(serde_json::json!({
            "label": "x", "scopes": ["read"], "days": 7, "requestsPerDay": 100
        }))
        .unwrap();
        assert_eq!((r.days, r.requests_per_day, r.sends_per_day), (7, 100, 0));
    }
}
