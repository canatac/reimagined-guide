//! The explicit link of a GitHub account to a mailbox (#909, decision of the
//! operator of 29/11/2026, misfits-web#1360).
//!
//! An integration test: the unit tests of the `email_api` binary do not
//! compile on master (#847, #848).

use chrono::{Duration, Utc};
use simple_smtp_server::security::github_link::{
    link_decision, link_expiry, link_valid, login_email, mailbox_of_session, site_error_code, web_link_url,
    LinkDecision, GITHUB_ACCOUNT_DOMAIN, LINK_STATE_TTL_SECS,
};

#[test]
fn a_github_id_linked_to_no_mailbox_is_linked_to_this_one() {
    assert_eq!(link_decision(None, "me@misfits.ai"), LinkDecision::Link);
}

#[test]
fn a_github_id_linked_to_this_mailbox_changes_nothing() {
    assert_eq!(link_decision(Some(" Me@Misfits.ai "), "me@misfits.ai"), LinkDecision::Already);
}

#[test]
fn a_github_id_linked_to_another_mailbox_is_refused() {
    // AC2: 409 for the API, "github_already_linked" for the site, nothing changes.
    assert_eq!(link_decision(Some("other@misfits.ai"), "me@misfits.ai"), LinkDecision::Conflict);
    assert_eq!(site_error_code("github_already_linked"), "github_already_linked");
}

#[test]
fn a_linked_github_id_opens_its_mailbox() {
    // AC3: the session is the one of the mailbox, its address.
    assert_eq!(login_email(Some("me@misfits.ai")), Ok("me@misfits.ai".to_string()));
}

#[test]
fn an_unlinked_github_id_opens_no_session_and_says_so() {
    // AC4: no session, no account created: the code the site shows.
    assert_eq!(login_email(None), Err("github_not_linked"));
    assert_eq!(login_email(Some("   ")), Err("github_not_linked"));
    assert_eq!(site_error_code("github_not_linked"), "github_not_linked");
}

#[test]
fn only_a_session_of_a_mailbox_links_github() {
    // AC1: a real mailbox; never an account of the old sign-in with GitHub.
    assert_eq!(mailbox_of_session("me@misfits.ai"), Ok("me@misfits.ai".to_string()));
    assert_eq!(mailbox_of_session(&format!("gh42@{}", GITHUB_ACCOUNT_DOMAIN)), Err("MAILBOX_REQUIRED"));
    assert_eq!(mailbox_of_session(&format!("GH42@{}", GITHUB_ACCOUNT_DOMAIN.to_uppercase())), Err("MAILBOX_REQUIRED"));
    assert_eq!(mailbox_of_session(""), Err("MAILBOX_REQUIRED"));
}

#[test]
fn a_link_started_is_valid_for_the_ten_minutes_of_its_state_cookie() {
    let now = Utc::now();
    let expiry = link_expiry(now);
    assert!(link_valid(&expiry, now + Duration::seconds(LINK_STATE_TTL_SECS - 1)));
    assert!(!link_valid(&expiry, now + Duration::seconds(LINK_STATE_TTL_SECS + 1)));
    assert!(!link_valid("not a date", now));
}

#[test]
fn a_link_comes_back_to_the_security_settings_of_the_site() {
    assert_eq!(
        web_link_url("https://mail.example.com/", "linked"),
        "https://mail.example.com/settings/security?github=linked"
    );
}

#[test]
fn any_other_failure_is_oauth_failed() {
    assert_eq!(site_error_code("access_denied"), "access_denied");
    assert_eq!(site_error_code("server_error"), "oauth_failed");
    assert_eq!(site_error_code(""), "oauth_failed");
}
