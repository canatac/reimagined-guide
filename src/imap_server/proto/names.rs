//! Mailbox names (#932): the internal names of the messages (`inbox`, `sent`,
//! `drafts`, `trash`, `spam`, `archive`, as email-api writes them) and the
//! IMAP names, with their SPECIAL-USE attributes (RFC 6154).

/// (internal, IMAP, special-use attribute)
const STANDARD: [(&str, &str, &str); 6] = [
    ("inbox", "INBOX", ""),
    ("sent", "Sent", "\\Sent"),
    ("drafts", "Drafts", "\\Drafts"),
    ("trash", "Trash", "\\Trash"),
    ("spam", "Junk", "\\Junk"),
    ("archive", "Archive", "\\Archive"),
];

pub const DELIMITER: char = '/';

/// The mailboxes every user has, internal names.
pub fn standard() -> Vec<String> {
    STANDARD.iter().map(|(internal, _, _)| internal.to_string()).collect()
}

pub fn to_imap(internal: &str) -> String {
    STANDARD
        .iter()
        .find(|(name, _, _)| name.eq_ignore_ascii_case(internal))
        .map(|(_, imap, _)| imap.to_string())
        .unwrap_or_else(|| internal.to_string())
}

/// INBOX in any case is the inbox (RFC 3501 5.1); a standard IMAP name is
/// its internal one; "junk" is also the spam folder; another name is kept.
pub fn to_internal(imap: &str) -> String {
    if imap.eq_ignore_ascii_case("junk") {
        return "spam".to_string();
    }
    STANDARD
        .iter()
        .find(|(_, name, _)| name.eq_ignore_ascii_case(imap))
        .map(|(internal, _, _)| internal.to_string())
        .unwrap_or_else(|| imap.to_string())
}

pub fn special_use(internal: &str) -> &'static str {
    STANDARD
        .iter()
        .find(|(name, _, _)| name.eq_ignore_ascii_case(internal))
        .map(|(_, _, attr)| *attr)
        .unwrap_or("")
}

/// LIST pattern (RFC 3501 6.3.8): `*` matches anything, `%` anything but
/// the delimiter; INBOX matched in any case.
pub fn matches(pattern: &str, name: &str) -> bool {
    fn go(p: &[char], n: &[char]) -> bool {
        match p.first() {
            None => n.is_empty(),
            Some('*') => (0..=n.len()).any(|i| go(&p[1..], &n[i..])),
            Some('%') => {
                (0..=n.len()).take_while(|i| *i == 0 || n[i - 1] != DELIMITER).any(|i| go(&p[1..], &n[i..]))
            }
            Some(c) => n.first() == Some(c) && go(&p[1..], &n[1..]),
        }
    }
    let (pattern, name) = if name == "INBOX" {
        (pattern.to_ascii_uppercase(), name.to_string())
    } else {
        (pattern.to_string(), name.to_string())
    };
    go(&pattern.chars().collect::<Vec<_>>(), &name.chars().collect::<Vec<_>>())
}
