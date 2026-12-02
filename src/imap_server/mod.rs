use crate::entities::Email;
use crate::logic::Logic;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::sleep;
use uuid::Uuid;

mod commands;
pub mod conn;
mod connection;
mod parser;
mod trace;

pub use conn::{ImapConn, TlsSettings};
pub use connection::{loggable_imap_command, parse_plain};

fn parse_imap_command_line(command: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;

    for ch in command.trim().chars() {
        match ch {
            '"' => {
                in_quotes = !in_quotes;
                current.push(ch);
            }
            c if c.is_whitespace() && !in_quotes => {
                if !current.is_empty() {
                    parts.push(std::mem::take(&mut current));
                }
            }
            _ => current.push(ch),
        }
    }

    if !current.is_empty() {
        parts.push(current);
    }

    parts
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_imap_command_line_simple() {
        let parts = parse_imap_command_line("A1 LOGIN user pass");
        assert_eq!(parts, vec!["A1", "LOGIN", "user", "pass"]);
    }

    #[test]
    fn parse_imap_command_line_with_quotes() {
        let parts = parse_imap_command_line(r#"A1 LOGIN "user name""password""#);
        assert_eq!(parts, vec!["A1", "LOGIN", "\"user name\"", "\"password\""]);
    }

    #[test]
    fn parse_imap_command_line_empty() {
        let parts = parse_imap_command_line("");
        assert!(parts.is_empty());
    }

    #[test]
    fn parse_imap_command_line_whitespace_only() {
        let parts = parse_imap_command_line("   ");
        assert!(parts.is_empty());
    }

    #[test]
    fn parse_imap_command_line_single_token() {
        let parts = parse_imap_command_line("NOOP");
        assert_eq!(parts, vec!["NOOP"]);
    }

    #[test]
    fn parse_imap_command_line_trailing_whitespace() {
        let parts = parse_imap_command_line("A1 LOGOUT  ");
        assert_eq!(parts, vec!["A1", "LOGOUT"]);
    }

    #[test]
    fn parse_imap_command_line_multiple_spaces() {
        let parts = parse_imap_command_line("A1  LOGIN   user   pass");
        assert_eq!(parts, vec!["A1", "LOGIN", "user", "pass"]);
    }
}

#[derive(Clone)]
pub struct ImapServer {
    logic: Arc<Logic>,
    sessions: Arc<Mutex<HashMap<String, String>>>, // Track active sessions with user info
    tag: String,
    expecting_message: bool, // Flag to indicate if we are expecting a message
    message_size: usize,     // Store the expected message size
    mailbox: String,         // Store the mailbox name
    tls: TlsSettings,        // #927: the acceptor and whether LOGIN needs TLS
    tls_active: bool,        // #927: this connection is encrypted
}

impl ImapServer {
    pub fn new(logic: Arc<Logic>) -> Self {
        ImapServer {
            logic,
            sessions: Arc::new(Mutex::new(HashMap::new())),
            tag: String::new(),
            expecting_message: false,
            message_size: 0,
            mailbox: String::new(),
            tls: TlsSettings::default(),
            tls_active: false,
        }
    }

    async fn process_imap_command(
        &mut self,
        command: &[u8],
        sessions: &Arc<Mutex<HashMap<String, String>>>,
        session_id: &mut Option<String>,
        socket: &mut ImapConn,
    ) -> String {
        let command_str = String::from_utf8_lossy(command);
        println!("Processing command: {}", connection::loggable_imap_command(&command_str));
        println!("expecting_message: {}", self.expecting_message);
        println!("message_size: {}", self.message_size);
        println!("mailbox: {}", self.mailbox);
        if self.expecting_message {
            return self.handle_append_data(command, sessions, session_id).await;
        }

        let command_parts_owned = parse_imap_command_line(&command_str);
        if command_parts_owned.is_empty() {
            return "BAD Command not recognized\r\n".to_string();
        }
        let command_parts: Vec<&str> = command_parts_owned.iter().map(|s| s.as_str()).collect();
        if command_parts.len() < 2 {
            return "BAD Command not recognized\r\n".to_string();
        }

        // IDLE requires special handling — send + idling, then wait for DONE
        if command_parts[1].to_uppercase() == "IDLE" {
            return self.handle_idle(command_parts[0], sessions, session_id, socket).await;
        }

        self.dispatch_command(&command_parts, sessions, session_id).await
    }

    /// Handle IMAP IDLE command (RFC 2177).
    /// Sends `+ idling`, then waits for `DONE` from client or timeout.
    async fn handle_idle(
        &mut self,
        tag: &str,
        _sessions: &Arc<Mutex<HashMap<String, String>>>,
        _session_id: &mut Option<String>,
        socket: &mut ImapConn,
    ) -> String {
        // Send continuation response
        let idling = format!("+ idling\r\n");
        if let Err(e) = socket.write_all(idling.as_bytes()).await {
            eprintln!("Failed to send IDLE continuation: {}", e);
            return format!("{} NO IDLE failed\r\n", tag);
        }

        // Wait for DONE or timeout (29 minutes per RFC 2177)
        let mut buffer = [0; 1024];
        let timeout = std::time::Duration::from_secs(29 * 60);
        
        match tokio::time::timeout(timeout, socket.read(&mut buffer)).await {
            Ok(Ok(0)) => {
                // Client disconnected
                format!("{} OK IDLE completed\r\n", tag)
            }
            Ok(Ok(n)) => {
                let response = String::from_utf8_lossy(&buffer[..n]);
                let trimmed = response.trim();
                if trimmed.eq_ignore_ascii_case("DONE") {
                    format!("{} OK IDLE completed\r\n", tag)
                } else {
                    format!("{} BAD Expected DONE\r\n", tag)
                }
            }
            Ok(Err(e)) => {
                eprintln!("Error reading from socket during IDLE: {}", e);
                format!("{} NO IDLE failed\r\n", tag)
            }
            Err(_) => {
                // Timeout — graceful completion
                format!("{} OK IDLE timed out\r\n", tag)
            }
        }
    }
}
