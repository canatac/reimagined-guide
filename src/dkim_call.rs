//! The rules of the call of email-api to the DKIM service (#857).
//!
//! The DKIM service signs the message, then sends it: when it answers late,
//! or with an error of its own, the message may already be on its way. A new
//! try would send it again. Only a call that never reached the service (its
//! connection refused) or that it turned away before any work (429) is tried
//! again.
//!
//! In the library, so that `tests/dkim_call.rs` proves them: the unit tests
//! of the `email_api` binary do not compile on master (#847, #848).

use std::future::Future;
use std::time::Duration;

/// The variable that sets the timeout of a call, in seconds.
pub const DKIM_TIMEOUT_ENV: &str = "DKIM_TIMEOUT_SECS";
/// The timeout of a call by default: the worst budget of a delivery of the
/// SMTP client (DNS 3 s, port 25 3 s, connection 10 s, banner 5 s, EHLO 5 s,
/// STARTTLS 5 s, TLS 10 s, MAIL FROM 5 s, RCPT TO 7 s, DATA 10 s, body 20 s,
/// QUIT 3 s: 86 s), rounded up.
pub const DKIM_TIMEOUT_DEFAULT_SECS: u64 = 90;
/// The bounds of the variable; out of them, the default.
pub const DKIM_TIMEOUT_MIN_SECS: u64 = 5;
pub const DKIM_TIMEOUT_MAX_SECS: u64 = 300;
/// Tries of a call at most, and the base of the backoff between them.
pub const DKIM_MAX_TRIES: u32 = 3;
pub const DKIM_RETRY_BASE_MS: u64 = 200;

/// How a call to the DKIM service failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DkimFailure {
    /// No answer within the timeout: the message may have been sent.
    Timeout,
    /// The connection was refused or could not be made: nothing was sent.
    Refused,
    /// 429: turned away before any work.
    Busy,
    /// 5xx: the service failed, maybe after its send.
    ServerError(u16),
    /// 4xx but 429: the request is wrong.
    Rejected(u16),
    /// Anything else (an answer that cannot be read).
    Other,
}

/// May the call be tried again after FAILURE without the risk of a second
/// send? Only when the service did no work.
pub fn may_retry(failure: DkimFailure) -> bool {
    matches!(failure, DkimFailure::Refused | DkimFailure::Busy)
}

/// The failure of an answer of status STATUS (not a success).
pub fn failure_of_status(status: u16) -> DkimFailure {
    match status {
        429 => DkimFailure::Busy,
        500..=599 => DkimFailure::ServerError(status),
        400..=499 => DkimFailure::Rejected(status),
        _ => DkimFailure::Other,
    }
}

/// The timeout of a call, from the value of `DKIM_TIMEOUT_SECS`: whole
/// seconds within the bounds, else the default.
pub fn dkim_timeout(value: Option<&str>) -> Duration {
    let secs = value
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|s| (DKIM_TIMEOUT_MIN_SECS..=DKIM_TIMEOUT_MAX_SECS).contains(s))
        .unwrap_or(DKIM_TIMEOUT_DEFAULT_SECS);
    Duration::from_secs(secs)
}

/// The message of a call without answer within SECS seconds: a timeout,
/// never "unreachable", and why it is not tried again.
pub fn timeout_message(secs: u64) -> String {
    format!(
        "DKIM service timeout: no answer within {} s; the message may have been sent, \
         so it is not sent again (#857)",
        secs
    )
}

/// CALL tried at most MAX times, again only after a failure `may_retry`
/// allows, with a backoff of BASE_MS doubled each time; the first result
/// that is a success or a failure not to retry, else the last failure.
pub async fn with_retries<T, F, Fut>(max: u32, base_ms: u64, mut call: F) -> Result<T, (DkimFailure, String)>
where
    F: FnMut(u32) -> Fut,
    Fut: Future<Output = Result<T, (DkimFailure, String)>>,
{
    let mut last = (DkimFailure::Other, "no try".to_string());
    for attempt in 0..max.max(1) {
        if attempt > 0 {
            tokio::time::sleep(Duration::from_millis(base_ms.saturating_mul(1 << (attempt - 1).min(16)))).await;
        }
        match call(attempt).await {
            Ok(value) => return Ok(value),
            Err((failure, message)) if !may_retry(failure) => return Err((failure, message)),
            Err(failed) => last = failed,
        }
    }
    Err(last)
}
