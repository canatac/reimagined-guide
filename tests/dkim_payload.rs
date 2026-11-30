//! What email-api sends to the DKIM service (#867; decision of the operator
//! of 28/11/2026, misfits-web#1308): never an empty subject nor body.
//!
//! An integration test: the unit tests of the binary do not compile on master.

use simple_smtp_server::dkim_payload::{dkim_body, dkim_subject, EMPTY_BODY, EMPTY_SUBJECT};

#[test]
fn ac1_an_empty_subject_is_sent_as_sans_objet() {
    for empty in ["", " ", "   ", "\t", " \r\n "] {
        assert_eq!(dkim_subject(empty), "(sans objet)", "{:?}", empty);
    }
    assert_eq!(EMPTY_SUBJECT, "(sans objet)");
}

#[test]
fn ac2_an_empty_body_is_sent_as_a_line_break() {
    assert_eq!(dkim_body(""), EMPTY_BODY);
    assert!(!dkim_body("").trim_matches(' ').is_empty());
}

#[test]
fn ac3_a_subject_and_a_body_not_empty_are_sent_unchanged() {
    assert_eq!(dkim_subject("Bonjour"), "Bonjour");
    assert_eq!(dkim_subject("  Re: devis  "), "  Re: devis  ");
    assert_eq!(dkim_body("Hello\nworld"), "Hello\nworld");
    assert_eq!(dkim_body(" "), " ");
}
