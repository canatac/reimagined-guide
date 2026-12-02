//! The IMAP server of the mailboxes (#932): the connections and their TLS
//! (conn, connection, #927), and the protocol (proto) on the messages of a
//! store (proto::store::ImapStore, implemented by MongoDatabaseAdapter).
use std::sync::Arc;

pub mod conn;
mod connection;
pub mod proto;

pub use conn::{ImapConn, TlsSettings};
pub use connection::{loggable_imap_command, parse_plain};
pub use proto::store::{ImapStore, MailboxView, MessageMeta, StoreResult};

#[derive(Clone)]
pub struct ImapServer {
    store: Arc<dyn ImapStore>,
    tls: TlsSettings,
}

impl ImapServer {
    pub fn new(store: Arc<dyn ImapStore>) -> Self {
        ImapServer { store, tls: TlsSettings::default() }
    }

    /// The TLS of the server: the acceptor and whether LOGIN needs it.
    pub fn with_tls(mut self, tls: TlsSettings) -> Self {
        self.tls = tls;
        self
    }
}
