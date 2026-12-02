//! The listeners and the loop of an IMAP connection: the clear port with
//! STARTTLS, the IMAPS port in implicit TLS (#927); commands read by line
//! with their literals, run by proto::session (#932); AUTHENTICATE PLAIN and
//! IDLE, which read the connection; command lines safe for the logs.
use std::time::Duration;

use base64::{engine::general_purpose, Engine as _};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

use super::conn::ImapConn;
use super::proto::parse::{literal_size, tokenize, Part, Token};
use super::proto::session::{Outcome, Session};
use super::ImapServer;

/// A line of command, a literal: bounds of what a client may send.
const MAX_LINE: usize = 64 * 1024;
const MAX_LITERAL: usize = 64 * 1024 * 1024;
/// IDLE: the mailbox read again every 30 s, the idling ended after 29 min.
const IDLE_POLL: Duration = Duration::from_secs(30);
const IDLE_MAX: Duration = Duration::from_secs(29 * 60);

/// A command line safe for the logs: the credentials of LOGIN and of
/// AUTHENTICATE never written.
pub fn loggable_imap_command(line: &str) -> String {
    let mut words = line.split_whitespace();
    let tag = words.next().unwrap_or("");
    match words.next().map(|v| v.to_ascii_uppercase()) {
        Some(verb) if verb == "LOGIN" => format!("{} LOGIN [redacted]", tag),
        Some(verb) if verb == "AUTHENTICATE" => match words.next() {
            Some(mechanism) if words.next().is_some() => format!("{} AUTHENTICATE {} [redacted]", tag, mechanism),
            _ => line.trim().to_string(),
        },
        _ => line.trim().to_string(),
    }
}

/// The username and the password of a PLAIN response (RFC 4616).
pub fn parse_plain(b64: &str) -> Option<(String, String)> {
    let decoded = general_purpose::STANDARD.decode(b64.trim()).ok()?;
    let parts: Vec<&[u8]> = decoded.split(|&b| b == 0).collect();
    if parts.len() != 3 {
        return None;
    }
    Some((String::from_utf8(parts[1].to_vec()).ok()?, String::from_utf8(parts[2].to_vec()).ok()?))
}

type Reader = BufReader<ImapConn>;

async fn send(reader: &mut Reader, bytes: &[u8]) -> std::io::Result<()> {
    let conn = reader.get_mut();
    conn.write_all(bytes).await?;
    conn.flush().await
}

/// One line, its CRLF removed; None at the end of the connection.
async fn read_line(reader: &mut Reader) -> std::io::Result<Option<String>> {
    let mut line = Vec::new();
    let n = (&mut *reader).take(MAX_LINE as u64).read_until(b'\n', &mut line).await?;
    if n == 0 {
        return Ok(None);
    }
    if !line.ends_with(b"\n") {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "line too long"));
    }
    Ok(Some(String::from_utf8_lossy(&line).trim_end_matches(['\r', '\n']).to_string()))
}

/// One command: its lines and the literals they announce, a continuation
/// sent for each synchronizing literal. The text for the logs leaves the
/// literals out.
async fn read_command(reader: &mut Reader) -> std::io::Result<Option<(Vec<Part>, String)>> {
    let mut parts = Vec::new();
    let mut logged = String::new();
    loop {
        let Some(line) = read_line(reader).await? else { return Ok(None) };
        match literal_size(&line) {
            Some(size) if size <= MAX_LITERAL => {
                let open = line.rfind('{').unwrap_or(line.len());
                logged.push_str(&line[..open]);
                logged.push_str(&format!("{{{} bytes}} ", size));
                parts.push(Part::Text(line[..open].to_string()));
                if !line.ends_with("+}") {
                    send(reader, b"+ Ready for literal data\r\n").await?;
                }
                let mut literal = vec![0u8; size];
                reader.read_exact(&mut literal).await?;
                parts.push(Part::Literal(literal));
            }
            Some(_) => return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "literal too large")),
            None => {
                logged.push_str(&line);
                parts.push(Part::Text(line));
                return Ok(Some((parts, logged)));
            }
        }
    }
}

impl ImapServer {
    /// The clear port (IMAP_SERVER): STARTTLS when a certificate is set.
    pub async fn run(&mut self, addr: &str) -> std::io::Result<()> {
        self.accept_loop(addr, false).await
    }

    /// The IMAPS port (IMAPS_SERVER): implicit TLS, only with a certificate.
    pub async fn run_tls(&mut self, addr: &str) -> std::io::Result<()> {
        if self.tls.acceptor.is_none() {
            return Err(std::io::Error::new(std::io::ErrorKind::NotFound, "IMAPS needs CERT_PATH and KEY_PATH"));
        }
        self.accept_loop(addr, true).await
    }

    async fn accept_loop(&mut self, addr: &str, implicit_tls: bool) -> std::io::Result<()> {
        let listener = TcpListener::bind(addr).await?;
        println!("IMAP Server listening on {}{}", addr, if implicit_tls { " (TLS)" } else { "" });
        loop {
            let (socket, peer_addr) = listener.accept().await?;
            println!("New IMAP client connected from {}", peer_addr);
            let server = self.clone();
            tokio::spawn(async move {
                let mut conn = ImapConn::Plain(socket);
                if implicit_tls {
                    let Some(acceptor) = server.tls.acceptor.clone() else { return };
                    conn = match conn.into_tls(&acceptor).await {
                        Ok(conn) => conn,
                        Err(e) => {
                            eprintln!("IMAPS handshake failed; err = {:?}", e);
                            return;
                        }
                    };
                }
                server.serve(conn).await;
            });
        }
    }

    /// One connection, from the greeting to its end.
    pub async fn serve(self, conn: ImapConn) {
        let mut session = Session::new(self.store.clone(), self.tls.clone(), conn.is_tls());
        let mut reader = BufReader::new(conn);
        if send(&mut reader, b"* OK IMAP4rev1 Service Ready\r\n").await.is_err() {
            return;
        }
        loop {
            let (parts, logged) = match read_command(&mut reader).await {
                Ok(Some(command)) => command,
                Ok(None) => return,
                Err(e) => {
                    let _ = send(&mut reader, format!("* BYE {}\r\n", e).as_bytes()).await;
                    return;
                }
            };
            println!("Received command: {}", loggable_imap_command(&logged));
            let tokens = match tokenize(&parts) {
                Ok(tokens) => tokens,
                Err(e) => {
                    let _ = send(&mut reader, format!("* BAD {}\r\n", e).as_bytes()).await;
                    continue;
                }
            };
            let Some(tag) = tokens.first().and_then(Token::text) else { continue };
            let Some(mut command) = tokens.get(1).and_then(Token::text).map(|c| c.to_ascii_uppercase()) else {
                let _ = send(&mut reader, format!("{} BAD Missing command\r\n", tag).as_bytes()).await;
                continue;
            };
            let mut args = &tokens[2..];
            if command == "UID" {
                if let Some(sub) = args.first().and_then(Token::text) {
                    command = format!("UID {}", sub.to_ascii_uppercase());
                    args = &args[1..];
                }
            }
            let outcome = match command.as_str() {
                "STARTTLS" => {
                    match starttls(&mut session, &tag, reader).await {
                        Some(upgraded) => reader = upgraded,
                        None => return,
                    }
                    continue;
                }
                "AUTHENTICATE" => {
                    let response = authenticate(&mut session, &tag, args, &mut reader).await;
                    Outcome { response: response.into_bytes(), logout: false }
                }
                "IDLE" if session.user.is_some() => match idle(&mut session, &tag, &mut reader).await {
                    Ok(response) => Outcome { response: response.into_bytes(), logout: false },
                    Err(_) => return,
                },
                _ => session.execute(&tag, &command, args).await,
            };
            if send(&mut reader, &outcome.response).await.is_err() || outcome.logout {
                return;
            }
        }
    }
}

/// STARTTLS (RFC 3501 6.2.1): OK, then the handshake on the same socket; a
/// refusal keeps the connection in clear. None ends the connection.
async fn starttls(session: &mut Session, tag: &str, mut reader: Reader) -> Option<Reader> {
    let refusal = match (&session.tls.acceptor, session.tls_active) {
        (_, true) => Some(format!("{} BAD Already in TLS\r\n", tag)),
        (None, false) => Some(format!("{} NO STARTTLS unavailable\r\n", tag)),
        (Some(_), false) => None,
    };
    if let Some(refusal) = refusal {
        return send(&mut reader, refusal.as_bytes()).await.ok().map(|_| reader);
    }
    let acceptor = session.tls.acceptor.clone()?;
    send(&mut reader, format!("{} OK Begin TLS negotiation now\r\n", tag).as_bytes()).await.ok()?;
    let conn = reader.into_inner();
    match conn.into_tls(&acceptor).await {
        Ok(conn) => {
            session.tls_active = true;
            Some(BufReader::new(conn))
        }
        Err(e) => {
            eprintln!("STARTTLS handshake failed; err = {:?}", e);
            None
        }
    }
}

/// AUTHENTICATE PLAIN (RFC 3501 6.2.2, RFC 4616), with an initial response
/// or after a "+" continuation.
async fn authenticate(session: &mut Session, tag: &str, args: &[Token], reader: &mut Reader) -> String {
    if session.login_disabled() {
        return Session::privacy_required(tag);
    }
    if !args.first().and_then(Token::text).is_some_and(|m| m.eq_ignore_ascii_case("PLAIN")) {
        return format!("{} NO Unsupported authentication mechanism\r\n", tag);
    }
    let data = match args.get(1).and_then(Token::text) {
        Some(data) => data,
        None => {
            if send(reader, b"+ \r\n").await.is_err() {
                return format!("{} NO AUTHENTICATE failed\r\n", tag);
            }
            match read_line(reader).await {
                Ok(Some(line)) => line.trim().to_string(),
                _ => return format!("{} NO AUTHENTICATE failed\r\n", tag),
            }
        }
    };
    if data == "*" {
        return format!("{} BAD AUTHENTICATE cancelled\r\n", tag);
    }
    let Some((username, password)) = parse_plain(&data) else {
        return format!("{} BAD Invalid PLAIN response\r\n", tag);
    };
    session.login(tag, &username, &password, "AUTHENTICATE").await
}

/// IDLE (RFC 2177): "+ idling", the mailbox read again every 30 s and its
/// changes sent, until DONE or 29 minutes.
async fn idle(session: &mut Session, tag: &str, reader: &mut Reader) -> std::io::Result<String> {
    send(reader, b"+ idling\r\n").await?;
    let started = tokio::time::Instant::now();
    loop {
        match tokio::time::timeout(IDLE_POLL, read_line(reader)).await {
            Ok(Ok(Some(line))) => {
                let updates = session.refresh().await.unwrap_or_default();
                return Ok(if line.trim().eq_ignore_ascii_case("DONE") {
                    format!("{}{} OK IDLE terminated\r\n", updates, tag)
                } else {
                    format!("{}{} BAD Expected DONE\r\n", updates, tag)
                });
            }
            Ok(Ok(None)) => return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "closed")),
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                let updates = session.refresh().await.unwrap_or_default();
                if !updates.is_empty() {
                    send(reader, updates.as_bytes()).await?;
                }
                if started.elapsed() >= IDLE_MAX {
                    return Ok(format!("{} OK IDLE timed out\r\n", tag));
                }
            }
        }
    }
}
