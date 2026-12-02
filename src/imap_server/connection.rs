//! The listeners and the loop of an IMAP connection (#927): the clear port
//! with STARTTLS, the IMAPS port in implicit TLS, AUTHENTICATE PLAIN (the
//! capability announced), and command lines safe for the logs.
use base64::{engine::general_purpose, Engine as _};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::conn::ImapConn;
use super::*;

type Sessions = Arc<Mutex<HashMap<String, String>>>;

/// A command line safe for the logs: the credentials of LOGIN and of
/// AUTHENTICATE never written.
pub fn loggable_imap_command(line: &str) -> String {
    let parts = parse_imap_command_line(line);
    match parts.get(1).map(|verb| verb.to_ascii_uppercase()) {
        Some(verb) if verb == "LOGIN" => format!("{} LOGIN [redacted]", parts[0]),
        Some(verb) if verb == "AUTHENTICATE" && parts.len() > 3 => {
            format!("{} AUTHENTICATE {} [redacted]", parts[0], parts[2])
        }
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

impl ImapServer {
    /// The TLS of the server: the acceptor and whether LOGIN needs it.
    pub fn with_tls(mut self, tls: TlsSettings) -> Self {
        self.tls = tls;
        self
    }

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
    pub async fn serve(mut self, mut conn: ImapConn) {
        self.tls_active = conn.is_tls();
        if let Err(e) = conn.write_all(b"* OK IMAP4rev1 Service Ready\r\n").await {
            eprintln!("Failed to send greeting; err = {:?}", e);
            return;
        }
        let sessions = self.sessions.clone();
        let mut session_id = None;
        let mut buffer = [0; 1024];
        loop {
            let n = match conn.read(&mut buffer).await {
                Ok(0) => {
                    println!("Connection closed by client");
                    return;
                }
                Ok(n) => n,
                Err(e) => {
                    eprintln!("Failed to read from socket; err = {:?}", e);
                    return;
                }
            };
            let line = String::from_utf8_lossy(&buffer[..n]).to_string();
            println!("Received command: {}", loggable_imap_command(&line));
            let parts = parse_imap_command_line(&line);
            let verb = parts.get(1).map(|v| v.to_ascii_uppercase());
            let response = match verb.as_deref() {
                Some("STARTTLS") if !self.expecting_message => match self.starttls(&parts[0], conn).await {
                    Ok(upgraded) => {
                        conn = upgraded;
                        continue;
                    }
                    Err(()) => return,
                },
                Some("AUTHENTICATE") if !self.expecting_message => {
                    self.authenticate(&parts, &sessions, &mut session_id, &mut conn).await
                }
                _ => self.process_imap_command(&buffer[..n], &sessions, &mut session_id, &mut conn).await,
            };
            if let Err(e) = conn.write_all(response.as_bytes()).await {
                eprintln!("Failed to write to socket; err = {:?}", e);
                return;
            }
        }
    }

    /// STARTTLS (RFC 3501 §6.2.1): OK, then the handshake on the same socket;
    /// a refusal keeps the connection in clear. Err ends the connection.
    async fn starttls(&mut self, tag: &str, mut conn: ImapConn) -> Result<ImapConn, ()> {
        let refusal = match (&self.tls.acceptor, self.tls_active) {
            (_, true) => Some(format!("{} BAD Already in TLS\r\n", tag)),
            (None, false) => Some(format!("{} NO STARTTLS unavailable\r\n", tag)),
            (Some(_), false) => None,
        };
        if let Some(refusal) = refusal {
            return conn.write_all(refusal.as_bytes()).await.map(|_| conn).map_err(|_| ());
        }
        let acceptor = self.tls.acceptor.clone().ok_or(())?;
        let ok = format!("{} OK Begin TLS negotiation now\r\n", tag);
        conn.write_all(ok.as_bytes()).await.map_err(|_| ())?;
        conn.flush().await.map_err(|_| ())?;
        let conn = conn.into_tls(&acceptor).await.map_err(|e| eprintln!("STARTTLS handshake failed; err = {:?}", e))?;
        self.tls_active = true;
        Ok(conn)
    }

    /// AUTHENTICATE PLAIN (RFC 3501 §6.2.2, RFC 4616), with an initial
    /// response or after a "+" continuation.
    async fn authenticate(
        &mut self,
        parts: &[String],
        sessions: &Sessions,
        session_id: &mut Option<String>,
        conn: &mut ImapConn,
    ) -> String {
        let tag = parts[0].as_str();
        if self.login_disabled() {
            return Self::privacy_required(tag);
        }
        if !parts.get(2).is_some_and(|m| m.eq_ignore_ascii_case("PLAIN")) {
            return format!("{} NO Unsupported authentication mechanism\r\n", tag);
        }
        let data = match parts.get(3) {
            Some(data) => data.clone(),
            None => {
                let mut buffer = [0; 1024];
                if conn.write_all(b"+ \r\n").await.is_err() {
                    return format!("{} NO AUTHENTICATE failed\r\n", tag);
                }
                match conn.read(&mut buffer).await {
                    Ok(n) if n > 0 => String::from_utf8_lossy(&buffer[..n]).trim().to_string(),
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
        match self.open_session(&username, &password, sessions, session_id).await {
            Ok(true) => format!("{} OK AUTHENTICATE completed\r\n", tag),
            Ok(false) => format!("{} NO AUTHENTICATE failed: Invalid credentials\r\n", tag),
            Err(()) => format!("{} NO AUTHENTICATE failed: Internal error\r\n", tag),
        }
    }
}
