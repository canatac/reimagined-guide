//! The key under which a session authenticated with its full address reads
//! and keeps its messages (#934): the local part, in lower case, as the
//! SMTP delivery and the webmail.
#[path = "support/memory_store.rs"]
mod memory_store;

use std::sync::Arc;

use memory_store::MemoryStore;
use simple_smtp_server::imap_server::{ImapConn, ImapServer, TlsSettings};
use simple_smtp_server::mailbox_owner::mailbox_owner;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

/// AC1: the local part in lower case; a name without `@` is itself.
#[test]
fn the_owner_is_the_local_part_in_lower_case() {
    assert_eq!(mailbox_owner("Alice.Martin@Misfits.ai"), "alice.martin");
    assert_eq!(mailbox_owner(" bob@misfits.ai "), "bob");
    assert_eq!(mailbox_owner("Admin"), "admin");
    assert_eq!(mailbox_owner(""), "");
}

async fn ask(client: &mut BufReader<TcpStream>, tag: &str, command: &str) -> String {
    client.get_mut().write_all(format!("{tag} {command}\r\n").as_bytes()).await.unwrap();
    let mut out = String::new();
    loop {
        let mut line = String::new();
        if client.read_line(&mut line).await.unwrap() == 0 {
            return out;
        }
        out.push_str(&line);
        if line.starts_with(&format!("{tag} ")) {
            return out;
        }
    }
}

/// AC2: an IMAP session opened with the full address reads the folders of
/// its local part, where the SMTP server delivers.
#[tokio::test]
async fn an_imap_session_reads_the_folders_of_the_local_part() {
    let password = memory_store::test_password();
    let store = Arc::new(MemoryStore::with_user("Alice.Martin@Misfits.ai", &password));
    store.deliver("inbox", b"From: bob@example.test\r\nSubject: Hi\r\n\r\nHi\r\n", &[]);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
    let (socket, _) = listener.accept().await.unwrap();
    tokio::spawn(ImapServer::new(store.clone()).with_tls(TlsSettings::default()).serve(ImapConn::Plain(socket)));
    let mut c = BufReader::new(client);
    let mut greeting = String::new();
    c.read_line(&mut greeting).await.unwrap();

    assert!(ask(&mut c, "1", &format!("LOGIN Alice.Martin@Misfits.ai {password}")).await.contains("1 OK"));
    assert!(ask(&mut c, "2", "LIST \"\" \"*\"").await.contains("2 OK"));
    assert!(ask(&mut c, "3", "SELECT INBOX").await.contains("* 1 EXISTS"));
    let asked = store.users_asked();
    assert!(!asked.is_empty());
    assert!(asked.iter().all(|u| u == "alice.martin"), "{asked:?}");
}

/// AC3: the Sent copy of an authenticated SMTP submission, and its event,
/// are kept under the local part, where the webmail reads.
#[test]
fn the_smtp_sent_copy_is_kept_under_the_local_part() {
    let source = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/bin/smtp_server_dir/session_helpers.rs")).unwrap();
    let owner = source
        .find("let sender_user = simple_smtp_server::mailbox_owner::mailbox_owner(&sender_user);")
        .expect("the sender reduced to the owner of its mailbox");
    let username = source.find("let Some(sender_user) = session_manager.get_username(session_id)").unwrap();
    let copy = source.find("logic.store_email(&sender_user, \"sent\"").expect("the Sent copy");
    assert!(username < owner && owner < copy);
}
