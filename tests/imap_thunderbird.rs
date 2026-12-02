//! A synchronisation of the kind Thunderbird makes, over a loopback socket,
//! on a memory store (#932): LOGIN, LIST, SELECT INBOX, UID FETCH of the
//! flags, the headers, the structure and the parts of a message with an
//! attachment, STORE, SEARCH, NOOP with a new message, MOVE to Trash,
//! EXPUNGE, STATUS, APPEND to Sent, the folders of the user, LOGOUT.
#[path = "support/memory_store.rs"]
mod memory_store;

use std::sync::Arc;

use memory_store::MemoryStore;
use simple_smtp_server::imap_server::{ImapConn, ImapServer, TlsSettings};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

const USER: &str = "alice@example.test";

fn password() -> String {
    memory_store::test_password()
}

const PLAIN: &str = "From: Bob <bob@example.test>\r\nTo: alice@example.test\r\nSubject: Hello\r\nDate: Wed, 2 Dec 2026 10:00:00 +0000\r\nMessage-ID: <m1@example.test>\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nHello Alice,\r\nsee you.\r\n";

const WITH_ATTACHMENT: &str = "From: Carol <carol@example.test>\r\nTo: alice@example.test\r\nSubject: The report\r\nDate: Wed, 2 Dec 2026 11:00:00 +0000\r\nMessage-ID: <m2@example.test>\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"XYZ\"\r\n\r\n--XYZ\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nThe report is attached.\r\n--XYZ\r\nContent-Type: application/pdf; name=\"report.pdf\"\r\nContent-Disposition: attachment; filename=\"report.pdf\"\r\nContent-Transfer-Encoding: base64\r\n\r\nJVBERi0xLjQKJcfsj6IK\r\n--XYZ--\r\n";

async fn connect(store: Arc<MemoryStore>) -> BufReader<TcpStream> {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
    let (socket, _) = listener.accept().await.unwrap();
    let server = ImapServer::new(store).with_tls(TlsSettings::default());
    tokio::spawn(server.serve(ImapConn::Plain(socket)));
    let mut client = BufReader::new(client);
    let mut greeting = String::new();
    client.read_line(&mut greeting).await.unwrap();
    assert!(greeting.starts_with("* OK"), "{greeting}");
    client
}

/// Sends a command; the response up to its tagged line, literals included.
async fn ask(client: &mut BufReader<TcpStream>, tag: &str, command: &str) -> String {
    client.get_mut().write_all(format!("{tag} {command}\r\n").as_bytes()).await.unwrap();
    read_until_tagged(client, tag).await
}

async fn read_until_tagged(client: &mut BufReader<TcpStream>, tag: &str) -> String {
    let mut out = String::new();
    loop {
        let mut line = String::new();
        if client.read_line(&mut line).await.unwrap() == 0 {
            return out;
        }
        out.push_str(&line);
        if let Some(size) = line.trim_end().strip_suffix('}').and_then(|l| l.rsplit_once('{')).and_then(|(_, n)| n.parse::<usize>().ok()) {
            let mut literal = vec![0u8; size];
            client.read_exact(&mut literal).await.unwrap();
            out.push_str(&String::from_utf8_lossy(&literal));
            continue;
        }
        if line.starts_with(&format!("{tag} ")) {
            return out;
        }
    }
}

fn store() -> Arc<MemoryStore> {
    let store = MemoryStore::with_user(USER, &password());
    store.deliver("inbox", PLAIN.as_bytes(), &[]);
    store.deliver("inbox", WITH_ATTACHMENT.as_bytes(), &[]);
    store.deliver("sent", b"From: alice@example.test\r\nTo: bob@example.test\r\nSubject: Earlier\r\n\r\nHi\r\n", &["\\Seen"]);
    Arc::new(store)
}

#[tokio::test]
async fn thunderbird_synchronises_reads_and_files_its_mail() {
    let store = store();
    let mut c = connect(store.clone()).await;

    assert!(ask(&mut c, "1", "CAPABILITY").await.contains("IDLE NAMESPACE UNSELECT MOVE SPECIAL-USE"));
    assert!(ask(&mut c, "2", "SELECT INBOX").await.starts_with("2 NO Not authenticated"));
    let login = ask(&mut c, "3", &format!("LOGIN {USER} {}", password())).await;
    assert!(login.starts_with("3 OK [CAPABILITY IMAP4rev1 IDLE"), "{login}");
    ask(&mut c, "4", "ID (\"name\" \"Thunderbird\")").await;
    assert!(ask(&mut c, "5", "NAMESPACE").await.contains("* NAMESPACE ((\"\" \"/\")) NIL NIL"));

    // The folders: the standard ones with their special use, INBOX first.
    let list = ask(&mut c, "6", "LIST \"\" \"*\"").await;
    for line in [
        "* LIST (\\HasNoChildren) \"/\" \"INBOX\"",
        "* LIST (\\HasNoChildren \\Sent) \"/\" \"Sent\"",
        "* LIST (\\HasNoChildren \\Drafts) \"/\" \"Drafts\"",
        "* LIST (\\HasNoChildren \\Trash) \"/\" \"Trash\"",
        "* LIST (\\HasNoChildren \\Junk) \"/\" \"Junk\"",
        "* LIST (\\HasNoChildren \\Archive) \"/\" \"Archive\"",
    ] {
        assert!(list.contains(line), "{line} missing in {list}");
    }
    assert!(ask(&mut c, "7", "LSUB \"\" \"*\"").await.contains("* LSUB (\\HasNoChildren) \"/\" \"INBOX\""));
    assert!(ask(&mut c, "8", "LIST \"\" \"\"").await.contains("* LIST (\\Noselect) \"/\" \"\""));

    // SELECT, the name quoted and in any case.
    let select = ask(&mut c, "9", "SELECT \"inbox\"").await;
    for part in ["* 2 EXISTS", "* OK [UIDVALIDITY 1700000000]", "* OK [UIDNEXT 3]", "* OK [UNSEEN 1]", "9 OK [READ-WRITE] SELECT completed"] {
        assert!(select.contains(part), "{part} missing in {select}");
    }

    // The flags, then the headers of the list of messages.
    let flags = ask(&mut c, "10", "UID fetch 1:* (FLAGS)").await;
    assert!(flags.contains("* 1 FETCH (UID 1 FLAGS ())") && flags.contains("* 2 FETCH (UID 2 FLAGS ())"), "{flags}");
    let headers = ask(&mut c, "11", "UID fetch 1:* (UID RFC822.SIZE FLAGS BODY.PEEK[HEADER.FIELDS (From To Subject Date Message-ID)])").await;
    assert!(headers.contains(&format!("* 1 FETCH (UID 1 RFC822.SIZE {} FLAGS () BODY[HEADER.FIELDS (From To Subject Date Message-ID)] {{", PLAIN.len())), "{headers}");
    assert!(headers.contains("Subject: Hello\r\n") && headers.contains("Subject: The report\r\n"));
    assert!(!headers.contains("Content-Type"), "only the fields asked for: {headers}");

    // A message with an attachment: its structure, its parts, nothing \Seen.
    let structure = ask(&mut c, "12", "UID fetch 2 (UID RFC822.SIZE BODYSTRUCTURE)").await;
    assert!(structure.contains("BODYSTRUCTURE ((\"TEXT\" \"PLAIN\" (\"CHARSET\" \"utf-8\") NIL NIL \"7BIT\""), "{structure}");
    assert!(structure.contains("(\"APPLICATION\" \"PDF\" (\"NAME\" \"report.pdf\") NIL NIL \"BASE64\" 22 NIL (\"ATTACHMENT\" (\"FILENAME\" \"report.pdf\")) NIL NIL) \"MIXED\""), "{structure}");
    let part1 = ask(&mut c, "13", "UID fetch 2 (UID BODY.PEEK[1])").await;
    assert!(part1.contains("BODY[1] {25}\r\nThe report is attached.\r\n"), "{part1}");
    let part2 = ask(&mut c, "14", "UID fetch 2 (UID BODY.PEEK[2.MIME] BODY.PEEK[2])").await;
    assert!(part2.contains("Content-Disposition: attachment; filename=\"report.pdf\"") && part2.contains("JVBERi0xLjQKJcfsj6IK"), "{part2}");
    let partial = ask(&mut c, "15", "UID fetch 2 (BODY.PEEK[]<0.4>)").await;
    assert!(partial.contains("BODY[]<0> {4}\r\nFrom"), "{partial}");
    assert!(ask(&mut c, "16", "UID fetch 2 (FLAGS)").await.contains("FLAGS ()"), "PEEK leaves it unseen");

    // Reading the whole message sets \Seen; RFC822.SIZE is its size.
    let body = ask(&mut c, "17", "UID fetch 1 (UID RFC822.SIZE BODY[])").await;
    assert!(body.contains(&format!("RFC822.SIZE {} BODY[] {{{}}}\r\n{}", PLAIN.len(), PLAIN.len(), PLAIN)), "{body}");
    assert!(body.contains("FLAGS (\\Seen)"), "{body}");
    assert_eq!(store.messages("inbox")[0].flags, vec!["\\Seen".to_string()]);
    assert!(ask(&mut c, "18", "FETCH 1:2 (ENVELOPE)").await.contains("(\"Bob\" NIL \"bob\" \"example.test\")"));

    // STORE and SEARCH.
    assert!(ask(&mut c, "19", "UID STORE 1 +FLAGS (\\Flagged)").await.contains("* 1 FETCH (FLAGS (\\Seen \\Flagged) UID 1)"));
    let silent = ask(&mut c, "20", "UID STORE 2 +FLAGS.SILENT (\\Deleted)").await;
    assert_eq!(silent, "20 OK STORE completed\r\n");
    assert!(ask(&mut c, "21", "UID SEARCH UNSEEN").await.contains("* SEARCH 2\r\n"));
    assert!(ask(&mut c, "22", "UID SEARCH UNDELETED").await.contains("* SEARCH 1\r\n"));
    assert!(ask(&mut c, "23", "SEARCH SUBJECT report").await.contains("* SEARCH 2\r\n"));
    assert!(ask(&mut c, "24", "UID SEARCH OR FLAGGED DELETED").await.contains("* SEARCH 1 2\r\n"));

    // A message arrives: NOOP tells it.
    store.deliver("inbox", b"From: dan@example.test\r\nSubject: New\r\n\r\nNew one\r\n", &[]);
    assert!(ask(&mut c, "25", "NOOP").await.contains("* 3 EXISTS"));

    // MOVE to the trash, EXPUNGE the deleted one.
    let moved = ask(&mut c, "26", "UID MOVE 1 \"Trash\"").await;
    assert!(moved.contains("* 1 EXPUNGE") && moved.contains("26 OK UID MOVE completed"), "{moved}");
    let expunged = ask(&mut c, "27", "EXPUNGE").await;
    assert!(expunged.contains("* 1 EXPUNGE"), "message 2 became 1: {expunged}");
    assert_eq!(store.messages("inbox").len(), 1);
    assert_eq!(store.messages("trash").len(), 1);
    let status = ask(&mut c, "28", "STATUS \"Trash\" (MESSAGES UIDNEXT UNSEEN)").await;
    assert!(status.contains("* STATUS \"Trash\" (MESSAGES 1 UIDNEXT 2 UNSEEN 0)"), "{status}");

    // APPEND to Sent, with a literal.
    let sent = "From: alice@example.test\r\nTo: bob@example.test\r\nSubject: Copy\r\n\r\nThanks\r\n";
    c.get_mut().write_all(format!("29 APPEND \"Sent\" (\\Seen) {{{}}}\r\n", sent.len()).as_bytes()).await.unwrap();
    let mut go_ahead = String::new();
    c.read_line(&mut go_ahead).await.unwrap();
    assert!(go_ahead.starts_with("+ "), "{go_ahead}");
    c.get_mut().write_all(format!("{sent}\r\n").as_bytes()).await.unwrap();
    assert_eq!(read_until_tagged(&mut c, "29").await, "29 OK APPEND completed\r\n");
    assert_eq!(store.messages("sent").len(), 2);
    assert!(ask(&mut c, "30", "APPEND \"Nowhere\" {2+}\r\nhi").await.contains("NO [TRYCREATE]"));

    // The folders of the user.
    assert!(ask(&mut c, "31", "CREATE \"Projects\"").await.starts_with("31 OK"));
    assert!(ask(&mut c, "32", "LIST \"\" \"%\"").await.contains("\"Projects\""));
    assert!(ask(&mut c, "33", "RENAME \"Projects\" \"Work\"").await.starts_with("33 OK"));
    assert!(ask(&mut c, "34", "DELETE \"Work\"").await.starts_with("34 OK"));
    assert!(ask(&mut c, "35", "DELETE \"INBOX\"").await.starts_with("35 NO"));
    assert!(ask(&mut c, "36", "SELECT \"Nowhere\"").await.contains("NO [NONEXISTENT]"));

    assert!(ask(&mut c, "37", "EXAMINE Sent").await.contains("37 OK [READ-ONLY]"));
    assert!(ask(&mut c, "38", "UID STORE 1 +FLAGS (\\Deleted)").await.contains("NO [READ-ONLY]"));
    assert!(ask(&mut c, "39", "LOGOUT").await.contains("* BYE"));
}

#[tokio::test]
async fn wrong_credentials_and_commands_before_login_are_refused() {
    let mut c = connect(store()).await;
    let refused = ask(&mut c, "1", &format!("LOGIN {USER} wrong{}", password())).await;
    assert!(refused.starts_with("1 NO [AUTHENTICATIONFAILED]"), "{refused}");
    assert!(ask(&mut c, "2", "LIST \"\" \"*\"").await.starts_with("2 NO Not authenticated"));
    assert!(ask(&mut c, "3", "FROB").await.starts_with("3 NO Not authenticated"));
    let login = ask(&mut c, "4", &format!("LOGIN \"{USER}\" \"{}\"", password())).await;
    assert!(login.starts_with("4 OK"), "{login}");
    assert!(ask(&mut c, "5", "FETCH 1 (FLAGS)").await.starts_with("5 BAD No mailbox selected"));
    assert!(ask(&mut c, "6", "FROB").await.starts_with("6 BAD Command not recognized"));
}

#[tokio::test]
async fn idle_reports_a_new_message_and_ends_on_done() {
    let store = store();
    let mut c = connect(store.clone()).await;
    ask(&mut c, "1", &format!("LOGIN {USER} {}", password())).await;
    ask(&mut c, "2", "SELECT INBOX").await;
    c.get_mut().write_all(b"3 IDLE\r\n").await.unwrap();
    let mut line = String::new();
    c.read_line(&mut line).await.unwrap();
    assert_eq!(line, "+ idling\r\n");
    store.deliver("inbox", b"Subject: During idle\r\n\r\nx\r\n", &[]);
    c.get_mut().write_all(b"DONE\r\n").await.unwrap();
    let done = read_until_tagged(&mut c, "3").await;
    assert!(done.contains("* 3 EXISTS") && done.contains("3 OK IDLE terminated"), "{done}");
}
