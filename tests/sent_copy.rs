//! The copy of a message sent through email-api is kept in the Sent mailbox
//! of its sender (#923).
//!
//! An integration test: the unit tests of the library and of the binary do
//! not compile on master.

use simple_smtp_server::entities::Email;
use simple_smtp_server::sent_copy::{
    keep_sent_copy, sent_copy_of, MailboxStore, SentCopy, SENT_COPY_WARNING,
};
use std::sync::Mutex;

/// A store that records what it is given, or refuses it.
struct FakeStore {
    refuse: bool,
    kept: Mutex<Vec<(String, String, Email)>>,
}

impl FakeStore {
    fn new(refuse: bool) -> Self {
        FakeStore { refuse, kept: Mutex::new(Vec::new()) }
    }
}

#[async_trait::async_trait]
impl MailboxStore for FakeStore {
    async fn store_in(&self, user_id: &str, mailbox: &str, email: &Email) -> Result<(), String> {
        if self.refuse {
            return Err("store refused".to_string());
        }
        self.kept
            .lock()
            .unwrap()
            .push((user_id.to_string(), mailbox.to_string(), email.clone()));
        Ok(())
    }
}

fn sent_email() -> Email {
    Email::new("id-1", "me@misfits.ai", "you@example.org", "Hello", "Body")
}

/// AC1: the copy goes to the sender's "sent" mailbox, the same message, read.
#[tokio::test]
async fn keeps_the_copy_in_the_sent_mailbox_of_the_sender_marked_read() {
    let store = FakeStore::new(false);

    let copy = keep_sent_copy(&store, "alice", &sent_email()).await;

    assert_eq!(copy, SentCopy { persisted: true, warning: None });
    let kept = store.kept.lock().unwrap();
    assert_eq!(kept.len(), 1);
    let (user, mailbox, email) = &kept[0];
    assert_eq!(user, "alice");
    assert_eq!(mailbox, "sent");
    assert_eq!(email.id, "id-1");
    assert_eq!(email.to, "you@example.org");
    assert_eq!(email.subject, "Hello");
    assert_eq!(email.body, "Body");
    assert_eq!(email.flags, vec!["\\Seen".to_string()]);
}

/// AC2: a copy that cannot be kept is told, with the warning.
#[tokio::test]
async fn says_so_when_the_copy_cannot_be_kept() {
    let store = FakeStore::new(true);

    let copy = keep_sent_copy(&store, "alice", &sent_email()).await;

    assert!(!copy.persisted);
    assert_eq!(copy.warning, Some(SENT_COPY_WARNING));
    assert_eq!(SENT_COPY_WARNING, "Message sent but failed to persist Sent mailbox copy");
}

/// The copy is marked read once, whatever flags it had.
#[test]
fn the_copy_is_marked_read_once() {
    let mut seen = sent_email();
    seen.flags.push("\\Seen".to_string());
    assert_eq!(sent_copy_of(&seen).flags, vec!["\\Seen".to_string()]);
    let mut flagged = sent_email();
    flagged.flags.push("\\Flagged".to_string());
    assert_eq!(
        sent_copy_of(&flagged).flags,
        vec!["\\Flagged".to_string(), "\\Seen".to_string()]
    );
}

fn finalize_source() -> String {
    std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/src/bin/email_api_dir/mailbox/send_finalize.rs"
    ))
    .unwrap()
}

/// AC1, AC2: the send of email-api keeps the copy once sent, and answers
/// what became of it, never a `storedInSent` written in advance.
#[test]
fn the_send_of_email_api_keeps_the_copy_and_tells_it() {
    let source = finalize_source();
    assert!(!source.contains("let sent_copy_persisted = true;"));
    let ok_arm = source.find("Ok(_) => {").expect("the arm of a send that succeeded");
    let err_arm = source[ok_arm..]
        .find("Err(e) => {")
        .map(|i| ok_arm + i)
        .expect("the arm of a send that failed");
    let keep = source.find("keep_sent_copy(").expect("the copy kept");
    // AC4: only in the arm of a send that succeeded.
    assert!(ok_arm < keep && keep < err_arm);
    assert_eq!(source.matches("keep_sent_copy(").count(), 1);
    assert!(source.contains("\"storedInSent\": sent_copy_persisted"));
    assert!(source.contains("\"warning\": sent_copy.warning"));
}

/// AC3: the SMTP server still skips the submissions of email-api: no copy
/// is kept twice.
#[test]
fn the_smtp_server_still_skips_the_submissions_of_email_api() {
    let source = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/src/bin/smtp_server_dir/session_helpers.rs"
    ))
    .unwrap();
    assert!(source.contains("X-Source-App: misfits-email-api"));
    assert!(source.contains("if !is_email_api_submission {"));
}
