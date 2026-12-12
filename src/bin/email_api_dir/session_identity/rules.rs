//! Pure rules of the session identity (no I/O), unit-tested on their own.

/// Routes whose handlers act on "the current user's" data: they need a valid
/// session, and the user is the session's, never what the client claims.
const USER_SCOPED_PREFIXES: &[&str] = &[
    "/api/agent-tokens",
    "/api/analytics/personal",
    "/api/calendar",
    "/api/drafts",
    "/api/emails",
    "/api/events",
    "/api/external-accounts",
    "/api/external-messages",
    "/api/external-sync-runs",
    "/api/hermes",
    "/api/newsletters",
    "/api/notifications",
    "/api/search",
    "/api/send",
    "/api/tags",
    "/api/templates",
    "/api/unified",
    "/api/user",
    "/api/v1/drafts",
    "/api/v1/e2e",
    "/api/v1/import",
    "/api/v1/retention",
];

pub(crate) fn is_user_scoped(path: &str) -> bool {
    USER_SCOPED_PREFIXES.iter().any(|p| {
        path == *p || path.strip_prefix(p).is_some_and(|rest| rest.starts_with('/'))
    })
}

/// The mailbox key of a session email, as the webmail has always sent it in
/// `x-user-id`: the local part, unchanged.
pub(crate) fn mailbox_user_of(email: &str) -> String {
    let email = email.trim();
    email.split('@').next().unwrap_or(email).to_string()
}

/// The address in `Name <addr>` or `addr`, in lower case.
pub(crate) fn bare_address(raw: &str) -> String {
    let raw = raw.trim();
    let addr = match (raw.rfind('<'), raw.rfind('>')) {
        (Some(start), Some(end)) if start < end => &raw[start + 1..end],
        _ => raw,
    };
    addr.trim().to_ascii_lowercase()
}

/// `name+tag@domain` as `name@domain`: the mailbox a subaddress belongs to.
fn untagged(address: &str) -> String {
    match address.rsplit_once('@') {
        Some((local, domain)) => format!("{}@{domain}", local.split('+').next().unwrap_or(local)),
        None => address.to_string(),
    }
}

/// May a user whose own addresses are `owned` send as `from`? A tagged
/// form of one of them (`name+F2026-118@domain`, as an agent's draft has)
/// is theirs too: the SMTP server delivers it to the same mailbox.
pub(crate) fn owns_sender(from: &str, owned: &[String]) -> bool {
    let from = untagged(&bare_address(from));
    !from.is_empty() && owned.iter().any(|a| untagged(&bare_address(a)) == from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_scoped_routes() {
        for p in ["/api/emails", "/api/emails/42", "/api/send", "/api/send/undo", "/api/v1/e2e/status",
                  "/api/external-accounts/x/oauth2/start", "/api/user/locale", "/api/calendar/events", "/api/agent-tokens",
                  "/api/agent-tokens/abc"] {
            assert!(is_user_scoped(p), "{p}");
        }
        for p in ["/api/auth/login", "/api/health/live", "/api/sendx", "/api/emailsx", "/api/agent/v1/me",
                  "/api/monitoring/summary", "/api/openapi.json", "/", "/api/users"] {
            assert!(!is_user_scoped(p), "{p}");
        }
    }

    #[test]
    fn mailbox_user_is_the_local_part_unchanged() {
        assert_eq!(mailbox_user_of("qa.Admin@example.org"), "qa.Admin");
        assert_eq!(mailbox_user_of(" admin "), "admin");
    }

    #[test]
    fn sender_must_be_owned() {
        let owned = vec!["alice@example.org".to_string(), "al@example.org".to_string()];
        assert!(owns_sender("alice@example.org", &owned));
        assert!(owns_sender("Alice <AL@Example.org>", &owned));
        assert!(!owns_sender("ceo@example.org", &owned));
        assert!(!owns_sender("Alice <ceo@example.org>", &owned));
        assert!(!owns_sender("", &owned));
        assert!(owns_sender("alice+F2026-118@example.org", &owned));
        assert!(owns_sender("Alice <al+x@example.org>", &owned));
        assert!(!owns_sender("ceo+alice@example.org", &owned));
        assert!(!owns_sender("alice+x@evil.test", &owned));
    }
}
