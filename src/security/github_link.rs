//! The rules of the explicit link of a GitHub account to a mailbox (#909).
//!
//! Decision of the operator of 29/11/2026 (misfits-web#1360): the sign-in
//! with GitHub opened an account of its own, `gh<id>@github.oauth.misfits.ai`,
//! without any mailbox. Now a GitHub account opens only the mailbox linked to
//! it, from a session opened with the password of that mailbox; never linked
//! automatically, neither by the e-mail of GitHub nor by its login.
//!
//! In the library, so that `tests/github_link.rs` proves them: the unit tests
//! of the `email_api` binary do not compile on master (#847, #848).

use chrono::{DateTime, Duration, Utc};

/// The domain of the addresses of the accounts the sign-in with GitHub used
/// to create (#736): such an account has no mailbox.
pub const GITHUB_ACCOUNT_DOMAIN: &str = "github.oauth.misfits.ai";
/// A link started lasts at most the cookie of its `state` (10 minutes).
pub const LINK_STATE_TTL_SECS: i64 = 600;

/// What the return of a link does, given the mailbox already linked to that
/// GitHub id.
#[derive(Debug, PartialEq, Eq)]
pub enum LinkDecision {
    /// No mailbox linked: the link is stored.
    Link,
    /// Already linked to this mailbox: nothing changes.
    Already,
    /// Linked to another mailbox: refused, nothing changes.
    Conflict,
}

pub fn link_decision(linked_email: Option<&str>, email: &str) -> LinkDecision {
    match linked_email {
        None => LinkDecision::Link,
        Some(linked) if linked.trim().eq_ignore_ascii_case(email.trim()) => LinkDecision::Already,
        Some(_) => LinkDecision::Conflict,
    }
}

/// The mailbox a sign-in with GitHub opens: the one linked, else none, and
/// the code the site shows.
pub fn login_email(linked_email: Option<&str>) -> Result<String, &'static str> {
    linked_email
        .map(str::trim)
        .filter(|e| !e.is_empty())
        .map(str::to_string)
        .ok_or("github_not_linked")
}

/// The mailbox of a session that may link GitHub: a real mailbox, never an
/// account of the old sign-in with GitHub, which has none.
pub fn mailbox_of_session(session_email: &str) -> Result<String, &'static str> {
    let email = session_email.trim();
    if email.is_empty() || email.to_ascii_lowercase().ends_with(&format!("@{}", GITHUB_ACCOUNT_DOMAIN)) {
        return Err("MAILBOX_REQUIRED");
    }
    Ok(email.to_string())
}

/// The expiry of a link started at NOW, in RFC 3339.
pub fn link_expiry(now: DateTime<Utc>) -> String {
    (now + Duration::seconds(LINK_STATE_TTL_SECS)).to_rfc3339()
}

/// A link started is valid until its expiry; an unreadable one never.
pub fn link_valid(expires_at: &str, now: DateTime<Utc>) -> bool {
    DateTime::parse_from_rfc3339(expires_at)
        .map(|exp| now <= exp.with_timezone(&Utc))
        .unwrap_or(false)
}

/// The page of the site where a link comes back: `linked`, or the refusal.
pub fn web_link_url(frontend_base: &str, outcome: &str) -> String {
    format!("{}/settings/security?github={}", frontend_base.trim_end_matches('/'), outcome)
}

/// The code of a failure of the sign-in the site shows: the ones it knows,
/// else `oauth_failed`.
pub fn site_error_code(error: &str) -> &'static str {
    match error {
        "access_denied" => "access_denied",
        "github_not_linked" => "github_not_linked",
        "github_already_linked" => "github_already_linked",
        _ => "oauth_failed",
    }
}
