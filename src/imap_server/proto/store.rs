//! The port of the IMAP server to the messages (#932): the protocol only
//! sees mailboxes, messages with a stable UID, their flags and their RFC 822
//! bytes. MongoDatabaseAdapter implements it; the tests use a memory store.
use chrono::{DateTime, Utc};

pub type StoreResult<T> = Result<T, String>;

/// One message of a mailbox, without its content.
#[derive(Debug, Clone, PartialEq)]
pub struct MessageMeta {
    /// The key of the message in the store, opaque to the protocol.
    pub key: String,
    pub uid: u32,
    pub flags: Vec<String>,
    /// The size of the RFC 822 bytes the store gives for this message.
    pub size: u64,
    pub internal_date: DateTime<Utc>,
}

/// A mailbox opened: its UIDVALIDITY, its next UID and its messages, by UID.
#[derive(Debug, Clone, PartialEq)]
pub struct MailboxView {
    pub uid_validity: u32,
    pub uid_next: u32,
    pub messages: Vec<MessageMeta>,
}

/// The mailbox names are the internal ones (`inbox`, `sent`, a folder of the
/// user); proto::names maps them to and from IMAP.
#[async_trait::async_trait]
pub trait ImapStore: Send + Sync {
    /// The canonical name of the user whose credentials match, if any.
    async fn authenticate(&self, username: &str, password: &str) -> StoreResult<Option<String>>;
    /// The mailboxes of the user: those holding messages and those created.
    async fn mailboxes(&self, user: &str) -> StoreResult<Vec<String>>;
    /// The mailbox with its messages sorted by UID, UIDs assigned to the new
    /// ones; None when the mailbox does not exist and holds no message.
    async fn open(&self, user: &str, mailbox: &str) -> StoreResult<Option<MailboxView>>;
    /// The RFC 822 bytes of a message.
    async fn message(&self, user: &str, key: &str) -> StoreResult<Option<Vec<u8>>>;
    async fn set_flags(&self, user: &str, key: &str, flags: &[String]) -> StoreResult<()>;
    async fn delete(&self, user: &str, keys: &[String]) -> StoreResult<()>;
    async fn copy(&self, user: &str, keys: &[String], target: &str) -> StoreResult<()>;
    async fn append(
        &self,
        user: &str,
        mailbox: &str,
        raw: &[u8],
        flags: &[String],
        date: Option<DateTime<Utc>>,
    ) -> StoreResult<()>;
    async fn create(&self, user: &str, mailbox: &str) -> StoreResult<()>;
    async fn remove(&self, user: &str, mailbox: &str) -> StoreResult<()>;
    async fn rename(&self, user: &str, from: &str, to: &str) -> StoreResult<()>;
}
