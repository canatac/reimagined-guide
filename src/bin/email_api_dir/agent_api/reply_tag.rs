//! A case reference in the sender's address: `name+TAG@domain`.
//!
//! An agent sending invoice F2026-118 from `billing@...` sends it from
//! `billing+F2026-118@...`: the replies come back to that address, which the
//! SMTP server delivers to `billing` (subaddressing), and carry the reference
//! whatever the subject becomes. The sender stays the token's mailbox: only
//! the tag is the agent's choice, so replies cannot be sent anywhere else.
//! It is the sender, not a Reply-To header, because the signing service
//! that may deliver the message does not carry extra headers.

pub(crate) const MAX_TAG_LEN: usize = 40;

/// The address `address` with `tag` after its local part, or `address` as
/// is without a tag. Refuses a tag that is not a short reference.
pub(crate) fn tagged(address: &str, tag: Option<&str>) -> Result<String, &'static str> {
    let Some(tag) = tag.map(str::trim).filter(|t| !t.is_empty()) else {
        return Ok(address.to_string());
    };
    let valid = tag.len() <= MAX_TAG_LEN
        && tag.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    if !valid {
        return Err("replyTag: up to 40 letters, digits, '-', '_' or '.'");
    }
    let (local, domain) = address.rsplit_once('@').ok_or("the mailbox has no address")?;
    let local = local.split('+').next().unwrap_or(local);
    if local.len() + 1 + tag.len() > 64 {
        return Err("replyTag: too long for this mailbox's address");
    }
    Ok(format!("{local}+{tag}@{domain}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_tag_goes_after_the_local_part() {
        assert_eq!(tagged("billing@example.org", Some("F2026-118")).unwrap(), "billing+F2026-118@example.org");
        assert_eq!(tagged("billing@example.org", Some(" ")).unwrap(), "billing@example.org");
        assert_eq!(tagged("billing@example.org", None).unwrap(), "billing@example.org");
        assert_eq!(tagged("billing+old@example.org", Some("new")).unwrap(), "billing+new@example.org");
    }

    #[test]
    fn only_a_short_reference() {
        let long = "x".repeat(41);
        for bad in ["a@evil.test", "x y", "a\r\nBcc: z", "été", long.as_str()] {
            assert!(tagged("billing@example.org", Some(bad)).is_err(), "{bad:?}");
        }
        assert!(tagged(&format!("{}@example.org", "b".repeat(40)), Some(&"t".repeat(30))).is_err());
    }
}
