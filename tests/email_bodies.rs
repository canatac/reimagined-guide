//! The bodies of the emails too big for one MongoDB document (#930): the
//! bound and the document that keeps the reference of the GridFS file.
#[path = "../src/logic/mongo_adapter/email_bodies_pure.rs"]
mod pure;

use mongodb::bson::{doc, oid::ObjectId, Bson};
use pure::*;

/// One test for the bound: it reads the environment, shared by the threads.
#[test]
fn a_body_above_the_bound_is_moved_out_and_the_bound_never_exceeds_15_mib() {
    std::env::remove_var("EMAIL_BODY_INLINE_MAX_BYTES");
    assert_eq!(inline_max(), 8 * 1024 * 1024);
    assert!(!needs_external(&"a".repeat(8 * 1024 * 1024)));
    assert!(needs_external(&"a".repeat(8 * 1024 * 1024 + 1)));
    std::env::set_var("EMAIL_BODY_INLINE_MAX_BYTES", "10");
    assert_eq!(inline_max(), 10);
    assert!(needs_external("eleven char"));
    std::env::set_var("EMAIL_BODY_INLINE_MAX_BYTES", "999999999");
    assert_eq!(inline_max(), 15 * 1024 * 1024);
    std::env::set_var("EMAIL_BODY_INLINE_MAX_BYTES", "nope");
    assert_eq!(inline_max(), 8 * 1024 * 1024);
    std::env::remove_var("EMAIL_BODY_INLINE_MAX_BYTES");
}

#[test]
fn the_document_keeps_the_file_and_the_size_not_the_body() {
    let id = Bson::ObjectId(ObjectId::new());
    let document = externalized(doc! { "id": "m1", "body": "x".repeat(100), "subject": "s" }, id.clone(), 100);
    assert_eq!(document.get_str("body").unwrap(), "");
    assert_eq!(document.get(BODY_REF), Some(&id));
    assert_eq!(document.get_i64(BODY_SIZE).unwrap(), 100);
    assert_eq!(document.get_str("subject").unwrap(), "s");
    assert_eq!(body_ref(&document), Some(id));
    assert_eq!(body_ref(&doc! { "body": "inline" }), None);
    assert_eq!(body_ref(&doc! { BODY_REF: Bson::Null }), None);
}
