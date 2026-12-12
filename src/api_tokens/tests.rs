use super::*;
use chrono::{DateTime, TimeZone, Utc};

fn now() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 1, 15, 10, 0, 0).unwrap()
}

fn spec() -> TokenSpec {
    TokenSpec {
        user_id: "alice".into(),
        label: "test agent".into(),
        scopes: vec![Scope::Read, Scope::Draft],
        valid_days: 30,
        daily_requests: 3,
        daily_sends: 1,
        allowed_domains: vec!["Example.org".into()],
    }
}

fn issued() -> (ApiToken, String) {
    let t = issue(&spec(), now());
    let (_, secret) = parse(&t.token).unwrap();
    let secret = secret.to_string();
    (t.record, secret)
}

#[test]
fn issued_token_parses_back_to_its_id() {
    let t = issue(&spec(), now());
    assert!(t.token.starts_with("mbx_"));
    let (id, secret) = parse(&t.token).unwrap();
    assert_eq!(id, t.record.token_id);
    assert_eq!(hash_secret(secret), t.record.token_hash);
    assert_ne!(t.record.token_hash, secret, "only the hash is stored");
}

#[test]
fn issued_token_expires_after_the_valid_days() {
    let t = issue(&spec(), now());
    assert_eq!(t.record.expires_at, now() + chrono::Duration::days(30));
    assert_eq!(t.record.allowed_domains, vec!["example.org".to_string()]);
}

#[test]
fn two_tokens_differ() {
    assert_ne!(issue(&spec(), now()).token, issue(&spec(), now()).token);
}

#[test]
fn malformed_tokens_are_refused() {
    for bad in ["", "abc", "mbx_", "mbx_abc", "mbx__secret", "mbx_id_", "xyz_id_secret"] {
        assert_eq!(parse(bad), Err(TokenError::Malformed), "{bad}");
    }
}

#[test]
fn authorization_header_needs_bearer() {
    assert_eq!(from_authorization(Some("Bearer mbx_a_b")), Ok("mbx_a_b"));
    assert_eq!(from_authorization(Some("bearer  mbx_a_b ")), Ok("mbx_a_b"));
    assert_eq!(from_authorization(Some("Basic xyz")), Err(TokenError::Missing));
    assert_eq!(from_authorization(None), Err(TokenError::Missing));
}

#[test]
fn check_accepts_a_valid_secret_and_scope() {
    let (record, secret) = issued();
    assert_eq!(check(&record, &secret, Some(Scope::Read), now()), Ok(()));
    assert_eq!(check(&record, &secret, Some(Scope::Draft), now()), Ok(()));
    assert_eq!(check(&record, &secret, None, now()), Ok(()));
}

#[test]
fn check_refuses_wrong_secret_missing_scope_revoked_expired() {
    let (mut record, secret) = issued();
    assert_eq!(check(&record, "wrong", Some(Scope::Read), now()), Err(TokenError::Unknown));
    assert_eq!(check(&record, &secret, Some(Scope::Send), now()), Err(TokenError::MissingScope));
    let later = now() + chrono::Duration::days(30);
    assert_eq!(check(&record, &secret, Some(Scope::Read), later), Err(TokenError::Expired));
    record.revoked = true;
    assert_eq!(check(&record, &secret, Some(Scope::Read), now()), Err(TokenError::Revoked));
}

#[test]
fn quota_counts_include_the_current_request() {
    let (record, _) = issued();
    let mut usage = DailyUsage { requests: 3, sends: 1, ..Default::default() };
    assert_eq!(check_quota(&record, &usage, true), Ok(()));
    usage.requests = 4;
    assert_eq!(check_quota(&record, &usage, false), Err(TokenError::RequestQuota));
    usage.requests = 2;
    usage.sends = 2;
    assert_eq!(check_quota(&record, &usage, true), Err(TokenError::SendQuota));
    assert_eq!(check_quota(&record, &usage, false), Ok(()));
}

#[test]
fn recipients_must_be_in_allowed_domains() {
    let (mut record, _) = issued();
    let ok = vec!["Bob <bob@EXAMPLE.org>".to_string(), "carol@example.org".to_string()];
    let ko = vec!["bob@example.org".to_string(), "eve@elsewhere.net".to_string()];
    assert_eq!(check_recipients(&record, &ok), Ok(()));
    assert_eq!(check_recipients(&record, &ko), Err(TokenError::RecipientNotAllowed));
    record.allowed_domains.clear();
    assert_eq!(check_recipients(&record, &ko), Ok(()));
}

#[test]
fn errors_map_to_http_statuses() {
    assert_eq!(TokenError::Expired.http_status(), 401);
    assert_eq!(TokenError::MissingScope.http_status(), 403);
    assert_eq!(TokenError::SendQuota.http_status(), 429);
    assert_eq!(TokenError::SendQuota.code(), "DAILY_SEND_QUOTA_EXCEEDED");
}

#[test]
fn scopes_and_user_ids() {
    assert_eq!(Scope::parse(" SEND "), Some(Scope::Send));
    assert_eq!(Scope::parse("admin"), None);
    assert!(valid_user_id("alice.b-2_x"));
    assert!(!valid_user_id("alice@example.org"));
    assert!(!valid_user_id("a$b"));
    assert!(!valid_user_id(""));
    assert_eq!(day_key(now()), "2026-01-15");
}

#[test]
fn record_round_trips_through_bson() {
    let (record, _) = issued();
    let doc = bson::to_document(&record).unwrap();
    assert!(doc.get_datetime("expires_at").is_ok(), "dates are BSON dates");
    let back: ApiToken = bson::from_document(doc).unwrap();
    assert_eq!(back, record);
}
