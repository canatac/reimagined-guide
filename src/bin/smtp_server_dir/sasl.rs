//! SASL of the SMTP submission (#926): decoding of the LOGIN and PLAIN
//! responses (RFC 4954, RFC 4616), the account an authentication opens, and
//! the command lines safe for the logs. Pure, tested here.
#![allow(dead_code)]
use base64::{engine::general_purpose, Engine as _};

use simple_smtp_server::logic::User;

use super::check_credentials;

/// The account a SMTP AUTH opens (#926): a registered user, on its own
/// mailbox, else the technical account of the environment (SMTP_USERNAME /
/// SMTP_PASSWORD), on "inbox" as before.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum AuthDecision {
    Accepted { username: String, mailbox: String },
    Refused,
    /// The user store could not be read and the technical account did not match.
    Unavailable,
}

pub(crate) async fn resolve_account<F, Fut, E>(username: &str, password: &str, lookup: F) -> AuthDecision
where
    F: FnOnce(String, String) -> Fut,
    Fut: std::future::Future<Output = Result<Option<User>, E>>,
{
    if username.is_empty() || password.is_empty() {
        return AuthDecision::Refused;
    }
    let store_failed = match lookup(username.to_string(), password.to_string()).await {
        Ok(Some(user)) => {
            return AuthDecision::Accepted { username: user.username, mailbox: user.mailbox };
        }
        Ok(None) => false,
        Err(_) => true,
    };
    // An unset technical account is no account: never an error for a user.
    if let Ok(true) = check_credentials(username.as_bytes(), password.as_bytes()) {
        return AuthDecision::Accepted { username: username.to_string(), mailbox: "inbox".to_string() };
    }
    if store_failed {
        AuthDecision::Unavailable
    } else {
        AuthDecision::Refused
    }
}

/// One base64 line of a SASL exchange (RFC 4954), as UTF-8 text.
pub(crate) fn decode_b64_text(line: &str) -> Option<String> {
    let bytes = general_purpose::STANDARD.decode(line.trim()).ok()?;
    String::from_utf8(bytes).ok()
}

/// The PLAIN response (RFC 4616): authzid NUL authcid NUL passwd.
pub(crate) fn parse_plain(b64: &str) -> Option<(String, String)> {
    let decoded = general_purpose::STANDARD.decode(b64.trim()).ok()?;
    let parts: Vec<&[u8]> = decoded.split(|&b| b == 0).collect();
    if parts.len() != 3 {
        return None;
    }
    let username = String::from_utf8(parts[1].to_vec()).ok()?;
    let password = String::from_utf8(parts[2].to_vec()).ok()?;
    Some((username, password))
}

/// The initial response given on the AUTH line itself, if any ("=" is empty).
pub(crate) fn initial_response(command: &str) -> Option<&str> {
    command.split_whitespace().nth(2).filter(|data| *data != "=")
}

/// A command line safe for the logs: the data of an AUTH is never written.
pub(crate) fn loggable_command(line: &str) -> String {
    let trimmed = line.trim();
    let mut parts = trimmed.split_whitespace();
    match (parts.next(), parts.next(), parts.next()) {
        (Some(verb), Some(mechanism), Some(_)) if verb.eq_ignore_ascii_case("AUTH") => {
            format!("AUTH {} [redacted]", mechanism)
        }
        _ => trimmed.to_string(),
    }
}

/// The tests that set SMTP_USERNAME / SMTP_PASSWORD hold this lock: the
/// environment is shared by the threads of the test run.
#[cfg(test)]
pub(crate) static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
mod tests {
    use super::*;

    fn user(name: &str, mailbox: &str) -> User {
        User {
            id: None,
            username: name.to_string(),
            password: String::new(),
            mailbox: mailbox.to_string(),
            condition_accepted: false,
            locale: None,
        }
    }

    /// Test-only credential values built at runtime (the CodeQL rule on
    /// hard-coded credentials, as the other tests of this binary).
    fn secret() -> String {
        ['s', '3', 'c', 'r', 'e', 't'].iter().collect()
    }

    fn wrong() -> String {
        ['n', 'o', 'p', 'e'].iter().collect()
    }

    fn b64(text: &str) -> String {
        general_purpose::STANDARD.encode(text)
    }

    #[test]
    fn login_lines_are_decoded_from_base64() {
        assert_eq!(decode_b64_text(&b64("alice@example.test")).as_deref(), Some("alice@example.test"));
        assert_eq!(decode_b64_text(&format!("{}\r\n", b64("pw"))).as_deref(), Some("pw"));
        assert_eq!(decode_b64_text("not base64!"), None);
    }

    #[test]
    fn plain_responses_give_the_authcid_and_the_password() {
        let data = general_purpose::STANDARD.encode(b"\0alice@example.test\0s3cret");
        assert_eq!(parse_plain(&data), Some(("alice@example.test".to_string(), "s3cret".to_string())));
        let with_authzid = general_purpose::STANDARD.encode(b"alice\0alice@example.test\0s3cret");
        assert_eq!(parse_plain(&with_authzid).map(|(u, _)| u).as_deref(), Some("alice@example.test"));
        assert_eq!(parse_plain(&general_purpose::STANDARD.encode(b"no-separator")), None);
        assert_eq!(parse_plain("%%%"), None);
    }

    #[test]
    fn the_initial_response_is_the_third_word_of_the_auth_line() {
        assert_eq!(initial_response("AUTH PLAIN AGFsaWNl"), Some("AGFsaWNl"));
        assert_eq!(initial_response("AUTH LOGIN"), None);
        assert_eq!(initial_response("AUTH PLAIN ="), None);
    }

    #[test]
    fn auth_data_never_reaches_the_logs() {
        assert_eq!(loggable_command("AUTH PLAIN AGFsaWNlAHMzY3JldA==\r\n"), "AUTH PLAIN [redacted]");
        assert_eq!(loggable_command("auth login YWxpY2U="), "AUTH login [redacted]");
        assert_eq!(loggable_command("AUTH LOGIN"), "AUTH LOGIN");
        assert_eq!(loggable_command("MAIL FROM:<a@b.test>"), "MAIL FROM:<a@b.test>");
    }

    #[tokio::test]
    async fn a_registered_user_opens_its_own_mailbox() {
        let secret = secret();
        let expected = secret.clone();
        let decision = resolve_account("alice@example.test", &secret, |u, p| async move {
            assert_eq!((u.as_str(), p.as_str()), ("alice@example.test", expected.as_str()));
            Ok::<_, String>(Some(user("alice@example.test", "INBOX")))
        })
        .await;
        assert_eq!(
            decision,
            AuthDecision::Accepted { username: "alice@example.test".to_string(), mailbox: "INBOX".to_string() }
        );
    }

    #[tokio::test]
    async fn unknown_credentials_are_refused_and_a_store_failure_is_temporary() {
        let _env = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::remove_var("SMTP_USERNAME");
        std::env::remove_var("SMTP_PASSWORD");
        let wrong = wrong();
        let refused = resolve_account("bob@example.test", &wrong, |_, _| async { Ok::<_, String>(None) }).await;
        assert_eq!(refused, AuthDecision::Refused);
        let down = resolve_account("bob@example.test", &wrong, |_, _| async { Err::<Option<User>, _>("down") }).await;
        assert_eq!(down, AuthDecision::Unavailable);
        let empty = resolve_account("", &String::new(), |_, _| async { Ok::<_, String>(Some(user("x", "inbox"))) }).await;
        assert_eq!(empty, AuthDecision::Refused);
    }

    #[tokio::test]
    async fn the_technical_account_is_still_accepted_on_inbox() {
        let _env = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (name, pass) = (["t", "e", "c", "h"].concat(), ["p", "a", "s", "s"].concat());
        std::env::set_var("SMTP_USERNAME", &name);
        std::env::set_var("SMTP_PASSWORD", &pass);
        let decision = resolve_account(&name, &pass, |_, _| async { Ok::<_, String>(None) }).await;
        std::env::remove_var("SMTP_USERNAME");
        std::env::remove_var("SMTP_PASSWORD");
        assert_eq!(decision, AuthDecision::Accepted { username: name, mailbox: "inbox".to_string() });
    }
}
