//! The copy of a message sent through email-api, kept in its sender's Sent
//! (#923).
//!
//! email-api counted on the SMTP server to keep it, and the SMTP server
//! skips the submissions of email-api so as not to keep two: no copy was
//! ever kept, while the answer said `storedInSent: true`. email-api keeps
//! it itself, once the message is sent, and says whether it could.
//!
//! In the library, so that `tests/sent_copy.rs` proves it: the unit tests
//! of the `email_api` binary do not compile on master (#847, #848).

use crate::entities::Email;
use crate::logic::Logic;

/// The mailbox of the copies.
pub const SENT_MAILBOX: &str = "sent";
/// The flag that marks the copy read: one's own message is not news.
pub const SEEN_FLAG: &str = "\\Seen";
/// The warning of an answer whose copy could not be kept (the text
/// email-api already had for it).
pub const SENT_COPY_WARNING: &str = "Message sent but failed to persist Sent mailbox copy";

/// What became of the copy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SentCopy {
    /// Kept in the Sent mailbox of the sender.
    pub persisted: bool,
    /// The warning to answer when it was not.
    pub warning: Option<&'static str>,
}

/// The copy of `email` as kept: the same message, marked read.
pub fn sent_copy_of(email: &Email) -> Email {
    let mut copy = email.clone();
    if !copy.flags.iter().any(|f| f == SEEN_FLAG) {
        copy.flags.push(SEEN_FLAG.to_string());
    }
    copy
}

/// Where the copy is kept: the mailboxes of the users.
#[async_trait::async_trait]
pub trait MailboxStore {
    async fn store_in(&self, user_id: &str, mailbox: &str, email: &Email) -> Result<(), String>;
}

#[async_trait::async_trait]
impl MailboxStore for Logic {
    async fn store_in(&self, user_id: &str, mailbox: &str, email: &Email) -> Result<(), String> {
        self.store_email(user_id, mailbox, email)
            .await
            .map_err(|e| e.to_string())
    }
}

/// Keeps the copy of a sent message in the Sent mailbox of `user_id`.
/// A failure does not undo the send: it is reported, never hidden.
pub async fn keep_sent_copy<S: MailboxStore + ?Sized>(
    store: &S,
    user_id: &str,
    email: &Email,
) -> SentCopy {
    match store
        .store_in(user_id, SENT_MAILBOX, &sent_copy_of(email))
        .await
    {
        Ok(()) => SentCopy { persisted: true, warning: None },
        Err(e) => {
            eprintln!("Failed to keep the Sent copy of {}: {}", email.id, e);
            SentCopy { persisted: false, warning: Some(SENT_COPY_WARNING) }
        }
    }
}
