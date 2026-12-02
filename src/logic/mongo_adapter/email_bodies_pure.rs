//! The pure part of the email bodies moved to GridFS (#930): the bound, and
//! the document that keeps the reference of the file instead of the body.
//! Tested in tests/email_bodies.rs.
use mongodb::bson::{Bson, Document};

pub const BUCKET: &str = "email_bodies";
pub const BODY_REF: &str = "body_ref";
pub const BODY_SIZE: &str = "body_size";
/// 8 MiB: the rest of the document (headers, fields) stays far below 16 MiB.
const DEFAULT_INLINE_MAX: usize = 8 * 1024 * 1024;

/// The largest body kept inline (EMAIL_BODY_INLINE_MAX_BYTES, for the tests
/// and the operator; 8 MiB by default, never above 15 MiB).
pub fn inline_max() -> usize {
    std::env::var("EMAIL_BODY_INLINE_MAX_BYTES")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|v| *v > 0)
        .map(|v| v.min(15 * 1024 * 1024))
        .unwrap_or(DEFAULT_INLINE_MAX)
}

pub fn needs_external(body: &str) -> bool {
    body.len() > inline_max()
}

/// The document with its body moved out: empty body, the file and its size.
pub fn externalized(mut document: Document, file_id: Bson, size: usize) -> Document {
    document.insert("body", "");
    document.insert(BODY_REF, file_id);
    document.insert(BODY_SIZE, size as i64);
    document
}

/// The GridFS file of a document whose body was moved out, if any.
pub fn body_ref(document: &Document) -> Option<Bson> {
    match document.get(BODY_REF) {
        Some(Bson::Null) | None => None,
        Some(id) => Some(id.clone()),
    }
}
