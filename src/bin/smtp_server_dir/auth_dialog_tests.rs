//! The SMTP AUTH dialog of a mail client (Thunderbird) over a loopback socket
//! (#926): LOGIN and PLAIN, with and without an initial response, a refusal
//! and a cancellation.
use std::sync::Arc;

use base64::{engine::general_purpose, Engine as _};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

use simple_smtp_server::logic::User;
use simple_smtp_server::session::SessionManager;

use super::auth_helpers::{handle_auth_login, handle_auth_plain};
use super::extract_session_id_from_response;
use super::stream_helpers::StreamType;

const USER: &str = "alice@example.test";

async fn pair() -> (StreamType, BufReader<TcpStream>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
    let (server, _) = listener.accept().await.unwrap();
    (StreamType::Plain(BufReader::new(server)), BufReader::new(client))
}

fn b64(data: &[u8]) -> String {
    general_purpose::STANDARD.encode(data)
}

/// The user store: alice, with her own mailbox, for one password.
async fn lookup(username: String, password: String) -> Result<Option<User>, String> {
    let pass = ["s3", "cret"].concat();
    Ok((username == USER && password == pass).then(|| User {
        id: None,
        username: USER.to_string(),
        password: String::new(),
        mailbox: "INBOX".to_string(),
        condition_accepted: false,
        locale: None,
    }))
}

/// The client: for each prompt it reads, the line it answers.
fn client(mut socket: BufReader<TcpStream>, script: Vec<(&'static str, String)>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        for (prompt, answer) in script {
            let mut line = String::new();
            socket.read_line(&mut line).await.unwrap();
            assert_eq!(line, format!("{prompt}\r\n"));
            socket.get_mut().write_all(format!("{answer}\r\n").as_bytes()).await.unwrap();
        }
    })
}

fn assert_session(response: &str, sessions: &SessionManager) {
    assert!(response.starts_with("235 "), "{response}");
    let id = extract_session_id_from_response(response).expect("a session ID");
    assert_eq!(sessions.get_username(&id).as_deref(), Some(USER));
    assert_eq!(sessions.get_mailbox(&id).as_deref(), Some("INBOX"));
}

#[tokio::test]
async fn auth_login_decodes_the_base64_of_a_mail_client() {
    let (mut stream, socket) = pair().await;
    let sessions = Arc::new(SessionManager::new());
    let talk = client(socket, vec![("334 VXNlcm5hbWU6", b64(USER.as_bytes())), ("334 UGFzc3dvcmQ6", b64(b"s3cret"))]);
    let response = handle_auth_login(&mut stream, "AUTH LOGIN", lookup, sessions.clone()).await.unwrap();
    talk.await.unwrap();
    assert_session(&response, &sessions);
}

#[tokio::test]
async fn auth_login_takes_the_username_as_initial_response() {
    let (mut stream, socket) = pair().await;
    let sessions = Arc::new(SessionManager::new());
    let talk = client(socket, vec![("334 UGFzc3dvcmQ6", b64(b"s3cret"))]);
    let command = format!("AUTH LOGIN {}", b64(USER.as_bytes()));
    let response = handle_auth_login(&mut stream, &command, lookup, sessions.clone()).await.unwrap();
    talk.await.unwrap();
    assert_session(&response, &sessions);
}

#[tokio::test]
async fn auth_login_refuses_a_wrong_password_and_honours_a_cancel() {
    let (mut stream, socket) = pair().await;
    let sessions = Arc::new(SessionManager::new());
    let talk = client(socket, vec![("334 VXNlcm5hbWU6", b64(USER.as_bytes())), ("334 UGFzc3dvcmQ6", b64(b"wrong"))]);
    let response = handle_auth_login(&mut stream, "AUTH LOGIN", lookup, sessions.clone()).await.unwrap();
    talk.await.unwrap();
    assert!(response.starts_with("535 "), "{response}");

    let (mut stream, socket) = pair().await;
    let talk = client(socket, vec![("334 VXNlcm5hbWU6", "*".to_string())]);
    let response = handle_auth_login(&mut stream, "AUTH LOGIN", lookup, sessions).await.unwrap();
    talk.await.unwrap();
    assert!(response.starts_with("501 "), "{response}");
}

#[tokio::test]
async fn auth_plain_accepts_a_registered_user_with_an_initial_response() {
    let (mut stream, _socket) = pair().await;
    let sessions = Arc::new(SessionManager::new());
    let command = format!("AUTH PLAIN {}", b64(format!("\0{USER}\0s3cret").as_bytes()));
    let response = handle_auth_plain(&mut stream, &command, lookup, sessions.clone()).await.unwrap();
    assert_session(&response, &sessions);
}

#[tokio::test]
async fn auth_plain_without_initial_response_asks_with_an_empty_334() {
    let (mut stream, socket) = pair().await;
    let sessions = Arc::new(SessionManager::new());
    let talk = client(socket, vec![("334 ", b64(format!("\0{USER}\0s3cret").as_bytes()))]);
    let response = handle_auth_plain(&mut stream, "AUTH PLAIN", lookup, sessions.clone()).await.unwrap();
    talk.await.unwrap();
    assert_session(&response, &sessions);
}
