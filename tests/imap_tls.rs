//! TLS of the IMAP server over a loopback socket (#927): STARTTLS on the
//! clear port, implicit TLS (IMAPS), LOGIN and AUTHENTICATE refused in clear,
//! AUTHENTICATE PLAIN, and credentials kept out of the logs.
//!
//! The store is the memory store of the tests (#932): once the connection
//! is encrypted, the credentials reach it and the login succeeds; in clear
//! they are refused before it (PRIVACYREQUIRED).
use std::sync::Arc;

use base64::{engine::general_purpose, Engine as _};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use simple_smtp_server::imap_server::{loggable_imap_command, parse_plain, ImapConn, ImapServer, TlsSettings};
#[path = "support/memory_store.rs"]
mod memory_store;

const USER: &str = "alice@example.test";

/// A self-signed certificate for "localhost": the acceptor and the client.
fn tls_pair() -> (TlsAcceptor, TlsConnector) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let der = CertificateDer::from(cert.cert.der().to_vec());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()));
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let server = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![der.clone()], key)
        .unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(der).unwrap();
    let client = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    (TlsAcceptor::from(Arc::new(server)), TlsConnector::from(Arc::new(client)))
}

/// A server on a store that never answers (no MongoDB in the tests).
async fn server(tls: TlsSettings) -> ImapServer {
    ImapServer::new(Arc::new(memory_store::MemoryStore::with_user(USER, &memory_store::test_password()))).with_tls(tls)
}

fn required(acceptor: &TlsAcceptor) -> TlsSettings {
    TlsSettings { acceptor: Some(Arc::new(acceptor.clone())), require: true }
}

async fn loopback() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
    let (server, _) = listener.accept().await.unwrap();
    (server, client)
}

/// Sends a command, returns the lines up to the tagged one.
async fn ask<S: AsyncRead + AsyncWrite + Unpin>(client: &mut BufReader<S>, tag: &str, command: &str) -> String {
    client.get_mut().write_all(format!("{tag} {command}\r\n").as_bytes()).await.unwrap();
    let mut out = String::new();
    loop {
        let mut line = String::new();
        client.read_line(&mut line).await.unwrap();
        out.push_str(&line);
        if line.starts_with(&format!("{tag} ")) || line.is_empty() {
            return out;
        }
    }
}

async fn greeting<S: AsyncRead + Unpin>(client: &mut BufReader<S>) {
    let mut line = String::new();
    client.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("* OK"), "{line}");
}

#[tokio::test]
async fn starttls_on_the_clear_port_before_any_login() {
    let (acceptor, connector) = tls_pair();
    let (socket, client) = loopback().await;
    tokio::spawn(server(required(&acceptor)).await.serve(ImapConn::Plain(socket)));
    let mut clear = BufReader::new(client);
    greeting(&mut clear).await;

    let caps = ask(&mut clear, "a1", "CAPABILITY").await;
    assert_eq!(caps, "* CAPABILITY IMAP4rev1 STARTTLS LOGINDISABLED IDLE NAMESPACE UNSELECT MOVE SPECIAL-USE ID\r\na1 OK CAPABILITY completed\r\n");
    let login = ask(&mut clear, "a2", &format!("LOGIN {USER} {}", memory_store::test_password())).await;
    assert!(login.starts_with("a2 NO [PRIVACYREQUIRED]"), "{login}");
    let plain = ask(&mut clear, "a3", "AUTHENTICATE PLAIN").await;
    assert!(plain.starts_with("a3 NO [PRIVACYREQUIRED]"), "{plain}");
    assert_eq!(ask(&mut clear, "a4", "STARTTLS").await, "a4 OK Begin TLS negotiation now\r\n");

    let tls = connector.connect(ServerName::try_from("localhost").unwrap(), clear.into_inner()).await.unwrap();
    let mut tls = BufReader::new(tls);
    let caps = ask(&mut tls, "a5", "CAPABILITY").await;
    assert_eq!(caps, "* CAPABILITY IMAP4rev1 AUTH=PLAIN IDLE NAMESPACE UNSELECT MOVE SPECIAL-USE ID\r\na5 OK CAPABILITY completed\r\n");
    // Encrypted: the credentials reach the store, which does not answer here.
    let login = ask(&mut tls, "a6", &format!("LOGIN {USER} {}", memory_store::test_password())).await;
    assert!(login.starts_with("a6 OK [CAPABILITY IMAP4rev1 IDLE"), "{login}");
    assert!(ask(&mut tls, "a7", "STARTTLS").await.starts_with("a7 BAD Already in TLS"));
}

#[tokio::test]
async fn implicit_tls_and_authenticate_plain_with_a_continuation() {
    let (acceptor, connector) = tls_pair();
    let (socket, client) = loopback().await;
    let imaps = server(required(&acceptor)).await;
    tokio::spawn(async move {
        let conn = ImapConn::Plain(socket).into_tls(&acceptor).await.unwrap();
        imaps.serve(conn).await;
    });
    let tls = connector.connect(ServerName::try_from("localhost").unwrap(), client).await.unwrap();
    let mut tls = BufReader::new(tls);
    greeting(&mut tls).await;
    let caps = ask(&mut tls, "b0", "CAPABILITY").await;
    assert!(caps.contains("AUTH=PLAIN") && !caps.contains("STARTTLS"), "{caps}");

    tls.get_mut().write_all(b"b1 AUTHENTICATE PLAIN\r\n").await.unwrap();
    let mut line = String::new();
    tls.read_line(&mut line).await.unwrap();
    assert_eq!(line, "+ \r\n");
    let response = general_purpose::STANDARD.encode(format!("\0{USER}\0{}", memory_store::test_password()));
    tls.get_mut().write_all(format!("{response}\r\n").as_bytes()).await.unwrap();
    let mut done = String::new();
    tls.read_line(&mut done).await.unwrap();
    assert!(done.starts_with("b1 OK [CAPABILITY IMAP4rev1 IDLE"), "{done}");

    assert!(ask(&mut tls, "b2", "AUTHENTICATE PLAIN %%%").await.starts_with("b2 BAD Invalid PLAIN response"));
    assert!(ask(&mut tls, "b3", "AUTHENTICATE CRAM-MD5").await.starts_with("b3 NO Unsupported"));
    tls.get_mut().write_all(b"b4 AUTHENTICATE PLAIN\r\n").await.unwrap();
    let mut line = String::new();
    tls.read_line(&mut line).await.unwrap();
    assert_eq!(line, "+ \r\n");
    tls.get_mut().write_all(b"*\r\n").await.unwrap();
    let mut cancelled = String::new();
    tls.read_line(&mut cancelled).await.unwrap();
    assert_eq!(cancelled, "b4 BAD AUTHENTICATE cancelled\r\n");
}

#[tokio::test]
async fn without_tls_required_the_clear_port_behaves_as_before() {
    let (socket, client) = loopback().await;
    tokio::spawn(server(TlsSettings::default()).await.serve(ImapConn::Plain(socket)));
    let mut clear = BufReader::new(client);
    greeting(&mut clear).await;
    assert_eq!(
        ask(&mut clear, "c1", "CAPABILITY").await,
        "* CAPABILITY IMAP4rev1 AUTH=PLAIN IDLE NAMESPACE UNSELECT MOVE SPECIAL-USE ID\r\nc1 OK CAPABILITY completed\r\n"
    );
    assert!(ask(&mut clear, "c2", &format!("LOGIN {USER} {}", memory_store::test_password())).await.starts_with("c2 OK"));
    assert_eq!(ask(&mut clear, "c3", "STARTTLS").await, "c3 NO STARTTLS unavailable\r\n");
}

#[test]
fn credentials_never_reach_the_logs() {
    assert_eq!(loggable_imap_command("a1 LOGIN alice@example.test s3cret\r\n"), "a1 LOGIN [redacted]");
    assert_eq!(loggable_imap_command("a2 login \"alice\" \"p w\""), "a2 LOGIN [redacted]");
    assert_eq!(loggable_imap_command("a3 AUTHENTICATE PLAIN AGFsaWNlAHMz"), "a3 AUTHENTICATE PLAIN [redacted]");
    assert_eq!(loggable_imap_command("a4 SELECT INBOX"), "a4 SELECT INBOX");
}

#[test]
fn plain_responses_are_decoded() {
    let data = general_purpose::STANDARD.encode(format!("\0{USER}\0{}", memory_store::test_password()));
    assert_eq!(parse_plain(&data), Some((USER.to_string(), memory_store::test_password())));
    assert_eq!(parse_plain("%%%"), None);
    assert_eq!(parse_plain(&general_purpose::STANDARD.encode("no-separator")), None);
}

#[test]
fn tls_settings_require_tls_by_default_and_need_a_certificate() {
    std::env::remove_var("CERT_PATH");
    std::env::remove_var("KEY_PATH");
    std::env::remove_var("IMAP_REQUIRE_STARTTLS");
    let settings = TlsSettings::from_env();
    assert!(settings.require && settings.acceptor.is_none());
    std::env::set_var("IMAP_REQUIRE_STARTTLS", "false");
    assert!(!TlsSettings::from_env().require);
    std::env::remove_var("IMAP_REQUIRE_STARTTLS");
}
