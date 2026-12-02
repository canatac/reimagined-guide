//! The pure parts of the IMAP protocol (#932): the RFC 822 bytes rendered
//! from a stored message, the names of the folders, the sets, the tokens.
use chrono::{TimeZone, Utc};
use simple_smtp_server::imap_server::proto::mime::{header_fields, render, section, Fallback};
use simple_smtp_server::imap_server::proto::names::{matches, special_use, to_imap, to_internal};
use simple_smtp_server::imap_server::proto::parse::{literal_size, parse_set, tokenize, Part, Token};

fn fallback() -> Fallback {
    Fallback {
        id: "<abc@misfits.ai>".to_string(),
        from: "alice@example.test".to_string(),
        to: "bob@example.test".to_string(),
        subject: "Hi".to_string(),
        date: Utc.with_ymd_and_hms(2026, 12, 2, 10, 0, 0).unwrap(),
    }
}

#[test]
fn a_stored_message_is_rendered_with_its_headers_and_crlf_lines() {
    let headers = vec![("From".to_string(), "Bob <bob@example.test>".to_string()), ("Subject".to_string(), "Hello".to_string())];
    let raw = render(&headers, "line one\nline two\r\nthree\n", &fallback());
    assert_eq!(String::from_utf8(raw).unwrap(), "From: Bob <bob@example.test>\r\nSubject: Hello\r\n\r\nline one\r\nline two\r\nthree\r\n");
}

#[test]
fn a_message_stored_without_headers_gets_them_and_a_content_type() {
    let text = String::from_utf8(render(&[], "Hello\n", &fallback())).unwrap();
    assert!(text.starts_with("From: alice@example.test\r\nTo: bob@example.test\r\nSubject: Hi\r\nDate: Wed, 2 Dec 2026 10:00:00 +0000\r\nMessage-ID: <abc@misfits.ai>\r\n"), "{text}");
    assert!(text.contains("Content-Type: text/plain; charset=utf-8\r\n\r\nHello\r\n"));
    let html = String::from_utf8(render(&[], "<p>Hello</p>", &fallback())).unwrap();
    assert!(html.contains("Content-Type: text/html; charset=utf-8"));
    let multipart = String::from_utf8(render(&[], "--b1\nContent-Type: text/plain\n\nx\n--b1--\n", &fallback())).unwrap();
    assert!(multipart.contains("Content-Type: multipart/mixed; boundary=\"b1\""), "{multipart}");
    assert_eq!(section(multipart.as_bytes(), "1").unwrap(), b"x\r\n");
}

#[test]
fn header_fields_keep_folded_lines_and_the_blank_line() {
    let header = b"Subject: a long\r\n subject\r\nX-Other: 1\r\nFrom: a@b\r\n\r\n";
    assert_eq!(header_fields(header, &["subject".into(), "FROM".into()], false), b"Subject: a long\r\n subject\r\nFrom: a@b\r\n\r\n");
    assert_eq!(header_fields(header, &["Subject".into()], true), b"X-Other: 1\r\nFrom: a@b\r\n\r\n");
}

#[test]
fn the_folders_have_their_imap_names_and_special_uses() {
    assert_eq!(to_imap("inbox"), "INBOX");
    assert_eq!(to_imap("spam"), "Junk");
    assert_eq!(to_internal("Inbox"), "inbox");
    assert_eq!(to_internal("JUNK"), "spam");
    assert_eq!(to_internal("Projects"), "Projects");
    assert_eq!(special_use("sent"), "\\Sent");
    assert!(matches("*", "Sent") && matches("%", "Sent") && matches("inbox", "INBOX"));
    assert!(matches("Work/*", "Work/2026") && !matches("%", "Work/2026") && !matches("Sent", "Drafts"));
}

#[test]
fn sets_and_tokens() {
    assert_eq!(parse_set("1:*", 5), Some(vec![(1, 5)]));
    assert_eq!(parse_set("7:*", 5), Some(vec![(5, 7)]));
    assert_eq!(parse_set("2,4:3", 9), Some(vec![(2, 2), (3, 4)]));
    assert_eq!(parse_set("0", 9), None);
    assert_eq!(literal_size("a APPEND Sent {120}"), Some(120));
    assert_eq!(literal_size("a APPEND Sent {12+}"), Some(12));
    assert_eq!(literal_size("a NOOP"), None);
    let tokens = tokenize(&[Part::Text("a FETCH 1 (UID BODY.PEEK[HEADER.FIELDS (From To)]<0.10>) \"x \\\"y\\\"\"".into()), Part::Literal(b"raw".to_vec())]).unwrap();
    assert_eq!(tokens[3], Token::Open);
    assert_eq!(tokens[5], Token::Atom("BODY.PEEK[HEADER.FIELDS (From To)]<0.10>".into()));
    assert_eq!(tokens[7], Token::Quoted("x \"y\"".into()));
    assert_eq!(tokens[8], Token::Literal(b"raw".to_vec()));
}
