//! The call of email-api to the DKIM service (#857): a timeout is told as a
//! timeout, and nothing that may have been sent is tried again.
//!
//! An integration test: the unit tests of the binary do not compile on master.

use simple_smtp_server::dkim_call::{
    dkim_timeout, failure_of_status, may_retry, timeout_message, with_retries, DkimFailure, DKIM_MAX_TRIES,
    DKIM_TIMEOUT_DEFAULT_SECS,
};
use simple_smtp_server::smtp_client::MX_PORTS;
use std::cell::Cell;
use std::time::Duration;

/// The tries CALLS returns one after the other, and how many were made.
async fn tries(answers: Vec<Result<&'static str, DkimFailure>>) -> (Result<&'static str, DkimFailure>, u32) {
    let made = Cell::new(0u32);
    let outcome = with_retries(DKIM_MAX_TRIES, 200, |attempt| {
        made.set(made.get() + 1);
        let answer = answers[(attempt as usize).min(answers.len() - 1)];
        async move { answer.map_err(|failure| (failure, format!("{:?}", failure))) }
    })
    .await;
    (outcome.map_err(|(failure, _)| failure), made.get())
}

#[tokio::test(start_paused = true)]
async fn ac2_a_timeout_is_never_tried_again() {
    // The service may have sent the message: a second try would send it twice.
    assert_eq!(tries(vec![Err(DkimFailure::Timeout)]).await, (Err(DkimFailure::Timeout), 1));
}

#[tokio::test(start_paused = true)]
async fn ac2_an_error_of_the_service_is_never_tried_again() {
    // Production, 28/11: three calls for one message after "HTTP 500", three sends tried.
    assert_eq!(tries(vec![Err(DkimFailure::ServerError(500))]).await, (Err(DkimFailure::ServerError(500)), 1));
    assert_eq!(tries(vec![Err(DkimFailure::Rejected(400))]).await, (Err(DkimFailure::Rejected(400)), 1));
}

#[tokio::test(start_paused = true)]
async fn ac2_a_refused_connection_is_tried_up_to_three_times() {
    // Nothing reached the service: nothing was sent.
    assert_eq!(tries(vec![Err(DkimFailure::Refused)]).await, (Err(DkimFailure::Refused), 3));
    assert_eq!(tries(vec![Err(DkimFailure::Busy)]).await, (Err(DkimFailure::Busy), 3));
    assert_eq!(tries(vec![Err(DkimFailure::Refused), Ok("signed")]).await, (Ok("signed"), 2));
    // Refused, then a timeout: it stops there.
    assert_eq!(tries(vec![Err(DkimFailure::Refused), Err(DkimFailure::Timeout)]).await, (Err(DkimFailure::Timeout), 2));
}

#[test]
fn ac2_only_what_never_reached_the_service_may_be_tried_again() {
    assert!(may_retry(DkimFailure::Refused));
    assert!(may_retry(DkimFailure::Busy));
    for failure in [DkimFailure::Timeout, DkimFailure::ServerError(502), DkimFailure::Rejected(422), DkimFailure::Other] {
        assert!(!may_retry(failure), "{:?}", failure);
    }
    assert_eq!(failure_of_status(429), DkimFailure::Busy);
    assert_eq!(failure_of_status(503), DkimFailure::ServerError(503));
    assert_eq!(failure_of_status(404), DkimFailure::Rejected(404));
}

#[test]
fn ac1_a_timeout_is_told_as_a_timeout_never_unreachable() {
    let message = timeout_message(90);
    assert!(message.contains("timeout"), "{}", message);
    assert!(!message.contains("unreachable"), "{}", message);
    assert!(message.contains("90 s"), "{}", message);
}

#[test]
fn ac3_the_timeout_is_configurable_and_covers_a_delivery() {
    // At least the 12 s of the DNS and the ports of the scenario of the QA,
    // and the whole budget of a delivery by default.
    assert_eq!(dkim_timeout(None), Duration::from_secs(DKIM_TIMEOUT_DEFAULT_SECS));
    assert!(DKIM_TIMEOUT_DEFAULT_SECS >= 86);
    assert_eq!(dkim_timeout(Some("45")), Duration::from_secs(45));
    assert_eq!(dkim_timeout(Some(" 120 ")), Duration::from_secs(120));
    for wrong in ["", "x", "-5", "0", "4", "301", "1.5"] {
        assert_eq!(dkim_timeout(Some(wrong)), Duration::from_secs(DKIM_TIMEOUT_DEFAULT_SECS), "{:?}", wrong);
    }
}

#[test]
fn ac4_the_delivery_to_an_mx_probes_port_25_only() {
    assert_eq!(MX_PORTS, [25]);
}
