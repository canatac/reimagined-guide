//! Attachments of the drafts and sends of the agent API: checked here (count,
//! size, name, type, base64) before they reach the MIME builder of the web app.

use base64::Engine;
use serde::Deserialize;

pub(crate) const MAX_FILES: usize = 10;
/// Decoded bytes of all the attachments of one message.
pub(crate) const MAX_TOTAL_BYTES: usize = 10 * 1024 * 1024;
/// JSON body limit of the draft and send routes: the attachments in base64,
/// plus room for the text of the message.
pub(crate) const MAX_BODY_BYTES: usize = MAX_TOTAL_BYTES / 3 * 4 + 1024 * 1024;

/// An attachment as an agent sends it.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AgentAttachment {
    pub filename: String,
    #[serde(default)]
    pub content_type: String,
    pub content_base64: String,
}

/// An attachment once checked: a safe name, a valid type, its size.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Checked {
    pub filename: String,
    pub content_type: String,
    pub size: usize,
    /// Standard base64, without whitespace.
    pub data_base64: String,
}

/// Why attachments are refused: code, HTTP status, message.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Refused {
    pub code: &'static str,
    pub status: u16,
    pub message: String,
}

fn refused(code: &'static str, status: u16, message: impl Into<String>) -> Refused {
    Refused { code, status, message: message.into() }
}

/// The last component of a path, without control characters or quotes.
fn safe_name(raw: &str) -> Option<String> {
    let name = raw.rsplit(['/', '\\']).next().unwrap_or("").trim();
    let name: String = name.chars().filter(|c| !c.is_control() && *c != '"').collect();
    let name = name.trim().trim_start_matches('.').to_string();
    (!name.is_empty() && name.chars().count() <= 200).then_some(name)
}

/// The type of a file from its extension, for agents that do not give one.
pub(crate) fn guess_type(filename: &str) -> &'static str {
    let ext = filename.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default();
    match ext.as_str() {
        "pdf" => "application/pdf",
        "doc" => "application/msword",
        "docx" => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "xls" => "application/vnd.ms-excel",
        "xlsx" => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "ppt" => "application/vnd.ms-powerpoint",
        "pptx" => "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        "odt" => "application/vnd.oasis.opendocument.text",
        "csv" => "text/csv",
        "txt" => "text/plain",
        "md" => "text/markdown",
        "html" | "htm" => "text/html",
        "json" => "application/json",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "svg" => "image/svg+xml",
        "zip" => "application/zip",
        _ => "application/octet-stream",
    }
}

/// `type/subtype`, nothing else: the value goes into a MIME header.
fn valid_type(t: &str) -> bool {
    let ok = |s: &str| !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || "!#$&^_.+-".contains(c));
    matches!(t.split_once('/'), Some((a, b)) if ok(a) && ok(b))
}

pub(crate) fn check(list: &[AgentAttachment]) -> Result<Vec<Checked>, Refused> {
    if list.len() > MAX_FILES {
        return Err(refused("ATTACHMENTS_TOO_MANY", 400, format!("At most {MAX_FILES} attachments")));
    }
    let mut total = 0usize;
    let mut out = Vec::with_capacity(list.len());
    for a in list {
        let filename = safe_name(&a.filename)
            .ok_or_else(|| refused("ATTACHMENT_INVALID", 400, "Each attachment needs a file name (200 characters at most)"))?;
        let given = a.content_type.trim().to_ascii_lowercase();
        let content_type = if given.is_empty() { guess_type(&filename).to_string() } else { given };
        if !valid_type(&content_type) {
            return Err(refused("ATTACHMENT_INVALID", 400, format!("{filename}: content type must be type/subtype")));
        }
        let raw: String = a.content_base64.chars().filter(|c| !c.is_whitespace()).collect();
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(&raw)
            .map_err(|_| refused("ATTACHMENT_INVALID", 400, format!("{filename}: content is not valid base64")))?;
        if bytes.is_empty() {
            return Err(refused("ATTACHMENT_INVALID", 400, format!("{filename}: the file is empty")));
        }
        total += bytes.len();
        if total > MAX_TOTAL_BYTES {
            return Err(refused(
                "ATTACHMENTS_TOO_LARGE",
                413,
                format!("Attachments over {} MB in all", MAX_TOTAL_BYTES / (1024 * 1024)),
            ));
        }
        out.push(Checked { filename, content_type, size: bytes.len(), data_base64: raw });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn att(name: &str, ty: &str, data: &[u8]) -> AgentAttachment {
        AgentAttachment {
            filename: name.into(),
            content_type: ty.into(),
            content_base64: base64::engine::general_purpose::STANDARD.encode(data),
        }
    }

    fn code(r: Result<Vec<Checked>, Refused>) -> &'static str {
        r.err().map_or("OK", |e| e.code)
    }

    #[test]
    fn names_types_and_sizes() {
        let c = check(&[att("/home/me/out/devis.PDF", "", b"%PDF-1.7"), att("a.bin", "Application/X-Thing", b"x")]).unwrap();
        assert_eq!((c[0].filename.as_str(), c[0].content_type.as_str(), c[0].size), ("devis.PDF", "application/pdf", 8));
        assert_eq!(c[1].content_type, "application/x-thing");
        assert_eq!(safe_name("..\\..\\x\"y\r\n.txt").as_deref(), Some("xy.txt"));
        assert_eq!(safe_name(".env").as_deref(), Some("env"));
        assert_eq!(guess_type("report.docx"), "application/vnd.openxmlformats-officedocument.wordprocessingml.document");
        assert_eq!(guess_type("noext"), "application/octet-stream");
    }

    #[test]
    fn refusals() {
        assert_eq!(code(check(&[att("", "", b"x")])), "ATTACHMENT_INVALID");
        assert_eq!(code(check(&[att("a.txt", "text/plain\r\nBcc: x@y", b"x")])), "ATTACHMENT_INVALID");
        assert_eq!(code(check(&[att("a.txt", "", b"")])), "ATTACHMENT_INVALID");
        let bad = AgentAttachment { filename: "a".into(), content_type: String::new(), content_base64: "@@".into() };
        assert_eq!(code(check(&[bad])), "ATTACHMENT_INVALID");
        let many: Vec<_> = (0..=MAX_FILES).map(|i| att(&format!("{i}.txt"), "", b"x")).collect();
        assert_eq!(code(check(&many)), "ATTACHMENTS_TOO_MANY");
        let big = vec![0u8; MAX_TOTAL_BYTES / 2 + 1];
        let r = check(&[att("a", "", &big), att("b", "", &big)]).unwrap_err();
        assert_eq!((r.code, r.status), ("ATTACHMENTS_TOO_LARGE", 413));
    }

    #[test]
    fn the_body_limit_fits_the_largest_message() {
        assert!(MAX_BODY_BYTES > MAX_TOTAL_BYTES.div_ceil(3) * 4);
    }
}
