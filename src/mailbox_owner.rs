//! The key under which a user's messages are kept (#934).
//!
//! The SMTP server delivers an incoming message under the local part of the
//! recipient, in lower case; the webmail reads under the local part of its
//! session address. A session authenticated with the full address (IMAP,
//! SMTP submission) reads and keeps its messages under the same key, or it
//! sees empty folders and keeps its copies where the webmail never looks.

/// The local part of USERNAME, in lower case; a name without `@` is itself.
pub fn mailbox_owner(username: &str) -> String {
    username.trim().split('@').next().unwrap_or_default().trim().to_lowercase()
}
