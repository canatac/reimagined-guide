//! What email-api sends to the DKIM service for a message (#867).
//!
//! The DKIM service requires a subject and a text that are not empty (HTTP
//! 400 "Missing required fields"). Decision of the operator of 28/11/2026
//! (misfits-web#1308): send anyway, as the usual mail clients do: an empty
//! subject becomes "(sans objet)", an empty body a line break.
//!
//! In the library, so that `tests/dkim_payload.rs` proves them: the unit
//! tests of the `email_api` binary do not compile on master (#847, #848).

/// The subject sent for a subject empty or made of spaces only.
pub const EMPTY_SUBJECT: &str = "(sans objet)";
/// The body sent for an empty body: a line break, never empty.
pub const EMPTY_BODY: &str = "\r\n";

/// The subject sent to the DKIM service: SUBJECT as it is, or
/// `EMPTY_SUBJECT` when it is empty or made of spaces only.
pub fn dkim_subject(subject: &str) -> String {
    if subject.trim().is_empty() {
        EMPTY_SUBJECT.to_string()
    } else {
        subject.to_string()
    }
}

/// The text and the html sent to the DKIM service: BODY as it is, or
/// `EMPTY_BODY` when it is empty.
pub fn dkim_body(body: &str) -> String {
    if body.is_empty() {
        EMPTY_BODY.to_string()
    } else {
        body.to_string()
    }
}
