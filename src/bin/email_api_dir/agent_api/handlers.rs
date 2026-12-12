//! Handlers of the agent API. Each one authorizes first, then reuses the
//! mailbox logic of the web app with the token's user.

use actix_web::{web, HttpRequest, HttpResponse};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use simple_smtp_server::api_tokens::{self, Scope};
use simple_smtp_server::entities::Email;
use simple_smtp_server::logic::Logic;
use std::sync::Arc;

use super::attachments::{self, AgentAttachment};
use super::reply_tag;
use super::{authenticate, authorize, count_use, refuse};
use crate::{
    apply_dkim_signature, build_body_with_attachments, build_email_and_message_id, decoded_mail_body_for_ui, dispatch_and_finalize, email_to_detail_dto,
    email_to_list_dto, folder_to_mailboxes, from_address_for_user, maybe_enqueue_for_undo,
    validate_send_request_for, ComposeSendRequest, EventBus,
};

type Mongo = web::Data<Arc<mongodb::Client>>;

macro_rules! authorized {
    ($req:expr, $mongo:expr, $scope:expr) => {
        match authorize(&$req, $mongo.get_ref(), $scope).await {
            Ok(caller) => caller,
            Err(resp) => return resp,
        }
    };
}

/// GET /api/agent/v1/me — the token's mailbox, scopes, limits and use today.
pub(crate) async fn me(req: HttpRequest, mongo: Mongo) -> HttpResponse {
    let caller = authorized!(req, mongo, None);
    let t = &caller.token;
    HttpResponse::Ok().json(serde_json::json!({
        "address": from_address_for_user(&t.user_id),
        "tokenId": t.token_id,
        "label": t.label,
        "scopes": t.scopes,
        "expiresAt": t.expires_at.to_rfc3339(),
        "allowedDomains": t.allowed_domains,
        "limits": { "requestsPerDay": t.daily_requests, "sendsPerDay": t.daily_sends },
        "usedToday": { "requests": caller.usage.requests, "sends": caller.usage.sends },
    }))
}

#[derive(Deserialize)]
pub(crate) struct ListQuery {
    #[serde(default = "inbox")]
    folder: String,
    /// Case-insensitive text to find in the sender, recipients, subject or decoded body.
    #[serde(default)]
    q: Option<String>,
    /// Only emails received after this date (RFC 3339).
    #[serde(default)]
    after: Option<DateTime<Utc>>,
    #[serde(default = "default_limit")]
    limit: u32,
}

fn inbox() -> String {
    "inbox".to_string()
}
fn default_limit() -> u32 {
    20
}

fn matches(email: &Email, q: Option<&str>, after: Option<DateTime<Utc>>) -> bool {
    let recent = after.is_none_or(|a| email.internal_date > a);
    let found = q.is_none_or(|q| {
        let q = q.to_lowercase();
        let (body, _, _) = decoded_mail_body_for_ui(email);
        [&email.from, &email.to, &email.subject, &body]
            .iter()
            .any(|field| field.to_lowercase().contains(&q))
    });
    recent && found
}

/// GET /api/agent/v1/emails?folder=inbox&q=invoice&after=...&limit=20
pub(crate) async fn list_emails(
    req: HttpRequest,
    query: web::Query<ListQuery>,
    logic: web::Data<Arc<Logic>>,
    mongo: Mongo,
) -> HttpResponse {
    let caller = authorized!(req, mongo, Some(Scope::Read));
    let user_id = &caller.token.user_id;
    let folder = query.folder.trim().to_ascii_lowercase();
    let limit = query.limit.clamp(1, 50) as usize;
    let q = query.q.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let mut found: Vec<Email> = Vec::new();
    for mailbox in folder_to_mailboxes(&folder) {
        match logic.get_emails_page(user_id, &mailbox, 200, 0).await {
            Ok(batch) => found.extend(batch.into_iter().filter(|e| matches(e, q, query.after))),
            Err(e) => eprintln!("agent api: list {mailbox} failed: {e}"),
        }
    }
    found.sort_by(|a, b| b.internal_date.cmp(&a.internal_date));
    found.dedup_by(|a, b| !a.id.is_empty() && a.id == b.id);
    found.truncate(limit);
    let emails: Vec<_> = found.iter().map(|e| email_to_list_dto(e, &folder)).collect();
    HttpResponse::Ok().json(serde_json::json!({ "emails": emails, "count": emails.len() }))
}

/// GET /api/agent/v1/emails/{id}
pub(crate) async fn get_email(
    req: HttpRequest,
    path: web::Path<String>,
    logic: web::Data<Arc<Logic>>,
    mongo: Mongo,
) -> HttpResponse {
    let caller = authorized!(req, mongo, Some(Scope::Read));
    match logic.fetch_email(&caller.token.user_id, &path.into_inner()).await {
        Ok(Some(email)) => HttpResponse::Ok().json(email_to_detail_dto(&email, "inbox")),
        Ok(None) => HttpResponse::NotFound().json(serde_json::json!({ "message": "Email not found" })),
        Err(e) => {
            eprintln!("agent api: fetch email failed: {e}");
            HttpResponse::InternalServerError().json(serde_json::json!({ "message": "Failed to fetch email" }))
        }
    }
}

/// Body of a draft or a send: plain addresses, no `from` (it is always the
/// token's mailbox) and no `bcc` (every recipient is visible).
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AgentMessage {
    to: Vec<String>,
    #[serde(default)]
    cc: Vec<String>,
    #[serde(default)]
    subject: String,
    #[serde(default)]
    body: String,
    #[serde(default)]
    in_reply_to: Option<String>,
    #[serde(default)]
    attachments: Vec<AgentAttachment>,
    /// A case reference: the message is sent from `name+TAG@domain`, and
    /// the replies come back there (see `reply_tag`).
    #[serde(default)]
    reply_tag: Option<String>,
}

impl AgentMessage {
    fn recipients(&self) -> Vec<String> {
        self.to.iter().chain(&self.cc).map(|a| a.trim().to_string()).filter(|a| !a.is_empty()).collect()
    }
}

/// The plain text of an agent as the HTML body the web app shows.
fn text_to_html(text: &str) -> String {
    let escaped = text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
    escaped.replace("\r\n", "\n").replace('\n', "<br>\n")
}

fn refuse_attachments(r: attachments::Refused) -> HttpResponse {
    let status = actix_web::http::StatusCode::from_u16(r.status).unwrap_or(actix_web::http::StatusCode::BAD_REQUEST);
    HttpResponse::build(status).json(serde_json::json!({ "code": r.code, "message": r.message }))
}

/// The sender of this message: the token's mailbox, tagged if asked.
fn sender(user_id: &str, m: &AgentMessage) -> Result<String, HttpResponse> {
    reply_tag::tagged(&from_address_for_user(user_id), m.reply_tag.as_deref()).map_err(|e| {
        HttpResponse::BadRequest().json(serde_json::json!({ "code": "REPLY_TAG_INVALID", "message": e }))
    })
}

/// The request of the web app's send pipeline for this message.
fn compose_request(m: &AgentMessage, files: &[attachments::Checked], from: &str) -> Option<ComposeSendRequest> {
    let as_objects = |list: &[String]| list.iter().map(|a| serde_json::json!({ "email": a })).collect::<Vec<_>>();
    let files: Vec<_> = files
        .iter()
        .map(|f| {
            serde_json::json!({
                "filename": f.filename, "contentType": f.content_type, "size": f.size, "dataBase64": f.data_base64,
            })
        })
        .collect();
    serde_json::from_value(serde_json::json!({
        "to": as_objects(&m.to),
        "cc": as_objects(&m.cc),
        "subject": m.subject,
        "body": text_to_html(&m.body),
        "inReplyTo": m.in_reply_to,
        "attachments": files,
        "from": from,
    }))
    .ok()
}

/// POST /api/agent/v1/drafts — saved in the user's Drafts folder, with its
/// attachments: the web app and IMAP clients show it, nothing is sent.
pub(crate) async fn create_draft(
    req: HttpRequest,
    body: web::Json<AgentMessage>,
    logic: web::Data<Arc<Logic>>,
    mongo: Mongo,
) -> HttpResponse {
    let caller = authorized!(req, mongo, Some(Scope::Draft));
    let m = body.into_inner();
    let files = match attachments::check(&m.attachments) {
        Ok(f) => f,
        Err(r) => return refuse_attachments(r),
    };
    let user_id = &caller.token.user_id;
    let from = match sender(user_id, &m) {
        Ok(f) => f,
        Err(resp) => return resp,
    };
    let Some(compose) = compose_request(&m, &files, &from) else {
        return HttpResponse::BadRequest().json(serde_json::json!({ "message": "Invalid message" }));
    };
    let (mime_body, content_type) = match build_body_with_attachments(&compose.body, &compose.attachments) {
        Ok(v) => v,
        Err(e) => return HttpResponse::BadRequest().json(serde_json::json!({ "code": "ATTACHMENT_INVALID", "message": e })),
    };
    let draft = draft_email(&from, &m, mime_body, content_type);
    if let Err(e) = logic.store_email(user_id, "drafts", &draft).await {
        eprintln!("agent api: store draft failed: {e}");
        return HttpResponse::InternalServerError().json(serde_json::json!({ "message": "Could not save the draft" }));
    }
    let files: Vec<_> = files
        .iter()
        .map(|f| serde_json::json!({ "filename": f.filename, "contentType": f.content_type, "size": f.size }))
        .collect();
    HttpResponse::Created().json(serde_json::json!({
        "id": draft.id,
        "folder": "drafts",
        "from": from,
        "to": m.to,
        "cc": m.cc,
        "subject": m.subject,
        "attachments": files,
        "webPath": format!("/compose?draft={}", draft.id),
    }))
}

/// The draft as a message of the Drafts folder.
fn draft_email(from: &str, m: &AgentMessage, mime_body: String, content_type: String) -> Email {
    let id = uuid::Uuid::new_v4().to_string();
    let domain = from.rsplit_once('@').map_or("localhost", |(_, d)| d);
    let mut headers = vec![
        ("Message-ID".to_string(), format!("<{id}@{domain}>")),
        ("Date".to_string(), Utc::now().to_rfc2822()),
        ("MIME-Version".to_string(), "1.0".to_string()),
        ("Content-Type".to_string(), content_type),
    ];
    let cc = m.cc.iter().map(|a| a.trim()).filter(|a| !a.is_empty()).collect::<Vec<_>>().join(", ");
    if !cc.is_empty() {
        headers.push(("Cc".to_string(), cc));
    }
    if let Some(r) = m.in_reply_to.as_deref().map(str::trim).filter(|r| !r.is_empty()) {
        headers.push(("In-Reply-To".to_string(), r.to_string()));
    }
    let to = m.to.iter().map(|a| a.trim()).filter(|a| !a.is_empty()).collect::<Vec<_>>().join(", ");
    let mut email = Email::new(&id, from, &to, &m.subject, &mime_body);
    email.headers = headers;
    email.flags = vec!["\\Draft".to_string(), "\\Seen".to_string()];
    email
}

/// POST /api/agent/v1/send — same pipeline as the web app (DKIM, undo window,
/// sent copy), limited to the token's send quota and allowed domains.
pub(crate) async fn send(
    req: HttpRequest,
    body: web::Json<AgentMessage>,
    logic: web::Data<Arc<Logic>>,
    bus: web::Data<EventBus>,
    mongo: Mongo,
) -> HttpResponse {
    let m = body.into_inner();
    // Recipients are checked before counting: a refused send costs nothing.
    let token = match authenticate(&req, mongo.get_ref(), Some(Scope::Send)).await {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    if let Err(e) = api_tokens::check_recipients(&token, &m.recipients()) {
        return refuse(e);
    }
    let files = match attachments::check(&m.attachments) {
        Ok(f) => f,
        Err(r) => return refuse_attachments(r),
    };
    let from = match sender(&token.user_id, &m) {
        Ok(f) => f,
        Err(resp) => return resp,
    };
    let caller = match count_use(&req, mongo.get_ref(), token, Some(Scope::Send)).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let Some(compose) = compose_request(&m, &files, &from) else {
        return HttpResponse::BadRequest().json(serde_json::json!({ "message": "Invalid message" }));
    };
    let validated = match validate_send_request_for(&compose, caller.token.user_id.clone()) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let dkim = match apply_dkim_signature(&validated).await {
        Ok(d) => d,
        Err(resp) => return resp,
    };
    let (email, id, message_id) = build_email_and_message_id(&validated, &dkim);
    if let Some(resp) = maybe_enqueue_for_undo(&validated, &dkim, &email, &id, &message_id, &mongo).await {
        return resp;
    }
    dispatch_and_finalize(&validated, &dkim, &email, &id, &message_id, &logic, &bus, &mongo).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn email(subject: &str, from: &str, minutes_ago: i64) -> Email {
        let mut e = Email::new("id-1", from, "me@x.test", subject, "body");
        e.internal_date = Utc::now() - chrono::Duration::minutes(minutes_ago);
        e
    }

    #[test]
    fn filter_by_text_and_date() {
        let e = email("Your code is 123456", "noreply@service.test", 5);
        assert!(matches(&e, None, None));
        assert!(matches(&e, Some("YOUR CODE"), None));
        assert!(matches(&e, Some("service.test"), None));
        assert!(matches(&e, Some("me@x"), None), "recipients are searched");
        assert!(!matches(&e, Some("invoice"), None));
        assert!(matches(&e, None, Some(Utc::now() - chrono::Duration::minutes(10))));
        assert!(!matches(&e, None, Some(Utc::now())));
    }

    #[test]
    fn recipients_skip_blanks() {
        let m: AgentMessage = serde_json::from_value(serde_json::json!({
            "to": ["a@x.test", " "], "cc": ["b@y.test"]
        }))
        .unwrap();
        assert_eq!(m.recipients(), vec!["a@x.test", "b@y.test"]);
    }
}
