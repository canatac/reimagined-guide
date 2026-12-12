//! API tokens for agents and scripts (`Authorization: Bearer mbx_...`).
//!
//! A token belongs to one mailbox user, carries scopes (`read`, `draft`,
//! `send`), expires at a fixed date, and has daily quotas (requests and
//! sends). Only the SHA-256 of the secret part is stored: the full token is
//! shown once, when it is created.
//!
//! Format: `mbx_<token_id>_<secret>`. The id is public (it appears in logs and
//! in the admin CLI), the secret never leaves the holder.

pub mod self_service;
pub mod store;

use chrono::{DateTime, Utc};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const TOKEN_PREFIX: &str = "mbx_";
pub const TOKENS_COLL: &str = "api_tokens";
pub const USAGE_COLL: &str = "api_token_usage";

/// What a token may do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// List and read emails.
    Read,
    /// Create drafts (nothing leaves the server).
    Draft,
    /// Send emails, counted against the daily send quota.
    Send,
}

impl Scope {
    pub fn as_str(self) -> &'static str {
        match self {
            Scope::Read => "read",
            Scope::Draft => "draft",
            Scope::Send => "send",
        }
    }

    pub fn parse(raw: &str) -> Option<Scope> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "read" => Some(Scope::Read),
            "draft" => Some(Scope::Draft),
            "send" => Some(Scope::Send),
            _ => None,
        }
    }
}

/// A token as stored in MongoDB (`api_tokens`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ApiToken {
    pub token_id: String,
    /// Hex SHA-256 of the secret part.
    pub token_hash: String,
    /// Mailbox owner: the local part, as used by the mailbox storage.
    pub user_id: String,
    /// Free text: who or what holds the token ("support agent", "CI tests").
    pub label: String,
    pub scopes: Vec<String>,
    #[serde(with = "bson::serde_helpers::chrono_datetime_as_bson_datetime")]
    pub created_at: DateTime<Utc>,
    #[serde(with = "bson::serde_helpers::chrono_datetime_as_bson_datetime")]
    pub expires_at: DateTime<Utc>,
    #[serde(default)]
    pub revoked: bool,
    pub daily_requests: u32,
    pub daily_sends: u32,
    /// Recipients' domains a `send` may target; empty means any domain.
    #[serde(default)]
    pub allowed_domains: Vec<String>,
}

/// Why a request with a token is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenError {
    Missing,
    Malformed,
    Unknown,
    Revoked,
    Expired,
    MissingScope,
    RequestQuota,
    SendQuota,
    RecipientNotAllowed,
}

impl TokenError {
    pub fn http_status(self) -> u16 {
        match self {
            TokenError::Missing
            | TokenError::Malformed
            | TokenError::Unknown
            | TokenError::Revoked
            | TokenError::Expired => 401,
            TokenError::MissingScope | TokenError::RecipientNotAllowed => 403,
            TokenError::RequestQuota | TokenError::SendQuota => 429,
        }
    }

    pub fn code(self) -> &'static str {
        match self {
            TokenError::Missing => "TOKEN_MISSING",
            TokenError::Malformed => "TOKEN_MALFORMED",
            TokenError::Unknown => "TOKEN_UNKNOWN",
            TokenError::Revoked => "TOKEN_REVOKED",
            TokenError::Expired => "TOKEN_EXPIRED",
            TokenError::MissingScope => "SCOPE_MISSING",
            TokenError::RequestQuota => "DAILY_REQUEST_QUOTA_EXCEEDED",
            TokenError::SendQuota => "DAILY_SEND_QUOTA_EXCEEDED",
            TokenError::RecipientNotAllowed => "RECIPIENT_DOMAIN_NOT_ALLOWED",
        }
    }

    pub fn message(self) -> &'static str {
        match self {
            TokenError::Missing => "Send the token as 'Authorization: Bearer mbx_...'",
            TokenError::Malformed => "The token does not look like 'mbx_<id>_<secret>'",
            TokenError::Unknown => "Unknown token",
            TokenError::Revoked => "This token was revoked",
            TokenError::Expired => "This token has expired: ask for a new one",
            TokenError::MissingScope => "This token does not allow this operation",
            TokenError::RequestQuota => "Daily request quota reached, retry tomorrow (UTC)",
            TokenError::SendQuota => "Daily send quota reached, retry tomorrow (UTC)",
            TokenError::RecipientNotAllowed => "A recipient's domain is not allowed for this token",
        }
    }
}

/// A new token: the record to store and the full token to hand over once.
pub struct IssuedToken {
    pub record: ApiToken,
    pub token: String,
}

/// What an administrator asks for when issuing a token.
pub struct TokenSpec {
    pub user_id: String,
    pub label: String,
    pub scopes: Vec<Scope>,
    pub valid_days: i64,
    pub daily_requests: u32,
    pub daily_sends: u32,
    pub allowed_domains: Vec<String>,
}

fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    rand::thread_rng().fill_bytes(&mut buf);
    hex::encode(buf)
}

pub fn hash_secret(secret: &str) -> String {
    hex::encode(Sha256::digest(secret.as_bytes()))
}

/// Create a token from a spec. Nothing is stored here.
pub fn issue(spec: &TokenSpec, now: DateTime<Utc>) -> IssuedToken {
    let token_id = random_hex(6);
    let secret = random_hex(24);
    let record = ApiToken {
        token_id: token_id.clone(),
        token_hash: hash_secret(&secret),
        user_id: spec.user_id.clone(),
        label: spec.label.clone(),
        scopes: spec.scopes.iter().map(|s| s.as_str().to_string()).collect(),
        created_at: now,
        expires_at: now + chrono::Duration::days(spec.valid_days),
        revoked: false,
        daily_requests: spec.daily_requests,
        daily_sends: spec.daily_sends,
        allowed_domains: spec.allowed_domains.iter().map(|d| d.to_ascii_lowercase()).collect(),
    };
    IssuedToken {
        token: format!("{TOKEN_PREFIX}{token_id}_{secret}"),
        record,
    }
}

/// Split `mbx_<id>_<secret>` into its id and secret.
pub fn parse(token: &str) -> Result<(&str, &str), TokenError> {
    let rest = token.trim().strip_prefix(TOKEN_PREFIX).ok_or(TokenError::Malformed)?;
    let (id, secret) = rest.split_once('_').ok_or(TokenError::Malformed)?;
    if id.is_empty() || secret.is_empty() {
        return Err(TokenError::Malformed);
    }
    Ok((id, secret))
}

/// Read the token of an `Authorization` header value.
pub fn from_authorization(header: Option<&str>) -> Result<&str, TokenError> {
    let value = header.ok_or(TokenError::Missing)?.trim();
    let token = value
        .strip_prefix("Bearer ")
        .or_else(|| value.strip_prefix("bearer "))
        .ok_or(TokenError::Missing)?;
    Ok(token.trim())
}

/// Check a stored token against the secret presented, the time and a scope
/// (`None`: any valid token). Quotas are checked once the use is counted.
pub fn check(
    record: &ApiToken,
    secret: &str,
    scope: Option<Scope>,
    now: DateTime<Utc>,
) -> Result<(), TokenError> {
    let presented = hash_secret(secret);
    if !constant_time_eq::constant_time_eq(presented.as_bytes(), record.token_hash.as_bytes()) {
        return Err(TokenError::Unknown);
    }
    if record.revoked {
        return Err(TokenError::Revoked);
    }
    if now >= record.expires_at {
        return Err(TokenError::Expired);
    }
    if let Some(scope) = scope {
        if !record.scopes.iter().any(|s| s == scope.as_str()) {
            return Err(TokenError::MissingScope);
        }
    }
    Ok(())
}

/// Use of a token on one UTC day (`api_token_usage`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct DailyUsage {
    pub token_id: String,
    pub day: String,
    #[serde(default)]
    pub requests: u32,
    #[serde(default)]
    pub sends: u32,
}

/// Check the counters after this request has been counted.
pub fn check_quota(record: &ApiToken, usage: &DailyUsage, is_send: bool) -> Result<(), TokenError> {
    if usage.requests > record.daily_requests {
        return Err(TokenError::RequestQuota);
    }
    if is_send && usage.sends > record.daily_sends {
        return Err(TokenError::SendQuota);
    }
    Ok(())
}

/// Every recipient must be in one of the allowed domains, if any are set.
pub fn check_recipients(record: &ApiToken, recipients: &[String]) -> Result<(), TokenError> {
    if record.allowed_domains.is_empty() {
        return Ok(());
    }
    let allowed = |addr: &String| {
        addr.rsplit_once('@')
            .map(|(_, d)| d.trim().trim_end_matches('>').to_ascii_lowercase())
            .is_some_and(|d| record.allowed_domains.contains(&d))
    };
    if recipients.iter().all(allowed) {
        Ok(())
    } else {
        Err(TokenError::RecipientNotAllowed)
    }
}

pub fn day_key(now: DateTime<Utc>) -> String {
    now.format("%Y-%m-%d").to_string()
}

/// A mailbox user id is a plain local part: letters, digits, `.`, `_`, `-`.
pub fn valid_user_id(user_id: &str) -> bool {
    !user_id.is_empty()
        && user_id.len() <= 64
        && user_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

#[cfg(test)]
mod tests;
