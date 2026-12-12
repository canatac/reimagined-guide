// send_endpoints.rs — 4 handlers HTTP extraits de send_handlers.rs (Cycle 6 finish)
#![allow(unused_imports)]
use super::*;
use super::send_pipeline::*;

pub(crate) async fn api_send(
    body: web::Json<ComposeSendRequest>,
    req: actix_web::HttpRequest,
    logic: web::Data<Arc<Logic>>,
    bus: web::Data<EventBus>,
    mongo: web::Data<Arc<mongodb::Client>>,
) -> impl Responder {
    if let Some(resp) =
        crate::session_identity::reject_foreign_sender(&req, mongo.get_ref(), body.from.as_deref()).await
    {
        return resp;
    }
    let validated = match validate_send_request(&body, &req) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let dkim = match apply_dkim_signature(&validated).await {
        Ok(d) => d,
        Err(resp) => return resp,
    };
    let (email, id, message_id) = build_email_and_message_id(&validated, &dkim);

    if let Some(resp) =
        maybe_enqueue_for_undo(&validated, &dkim, &email, &id, &message_id, &mongo).await
    {
        return resp;
    }

    dispatch_and_finalize(
        &validated, &dkim, &email, &id, &message_id, &logic, &bus, &mongo,
    )
    .await
}

// --- Send undo (POST /api/send/undo) ---

pub(crate) async fn api_send_undo(
    body: web::Json<UndoSendRequest>,
    req: actix_web::HttpRequest,
    mongo: web::Data<Arc<mongodb::Client>>,
) -> impl Responder {
    let user_id = resolve_user_id(&req);
    let db = mongo_db_name();
    let coll = mongo
        .database(&db)
        .collection::<bson::Document>(SEND_QUEUE_COLL);

    let now = bson::DateTime::from_millis(Utc::now().timestamp_millis());
    match coll
        .update_one(
            doc! {
                "id": &body.id,
                "user_id": &user_id,
                "status": "pending",
                "send_after": { "$gt": now },
            },
            doc! { "$set": { "status": "cancelled" } },
        )
        .await
    {
        Ok(r) if r.matched_count > 0 => {
            HttpResponse::Ok().json(serde_json::json!({ "cancelled": true, "id": &body.id }))
        }
        Ok(_) => HttpResponse::NotFound().json(serde_json::json!({
            "cancelled": false,
            "reason": "Email not found, already sent, or undo window has passed"
        })),
        Err(e) => {
            HttpResponse::InternalServerError().json(serde_json::json!({ "error": e.to_string() }))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schedule_send_body_deserializes() {
        let json = serde_json::json!({
            "to": [{"email": "<EMAIL>"}],
            "subject": "Test",
            "body": "Hello",
            "sendAt": "2026-12-31T23:59:59Z"
        });
        let body: ScheduleSendBody = serde_json::from_value(json).unwrap();
        assert_eq!(body.to.len(), 1);
        assert_eq!(body.subject, "Test");
        assert_eq!(body.send_at, "2026-12-31T23:59:59Z");
    }

    #[test]
    fn schedule_send_body_defaults() {
        let json = serde_json::json!({
            "to": [{"email": "<EMAIL>"}],
            "subject": "Test",
            "body": "Hello",
            "sendAt": "2026-12-31T23:59:59Z"
        });
        let body: ScheduleSendBody = serde_json::from_value(json).unwrap();
        assert_eq!(body.cc.len(), 0);
        assert_eq!(body.bcc.len(), 0);
        assert_eq!(body.attachments.len(), 0);
    }

    #[test]
    fn undo_send_request_deserializes() {
        let json = serde_json::json!({ "id": "send-1" });
        let req: UndoSendRequest = serde_json::from_value(json).unwrap();
        assert_eq!(req.id, "send-1");
    }
}

// --- Send schedule (POST /api/send/schedule) ---

pub(crate) async fn api_send_schedule(
    body: web::Json<ScheduleSendBody>,
    req: actix_web::HttpRequest,
    mongo: web::Data<Arc<mongodb::Client>>,
) -> impl Responder {
    if let Some(resp) =
        crate::session_identity::reject_foreign_sender(&req, mongo.get_ref(), body.from.as_deref()).await
    {
        return resp;
    }
    let user_id = resolve_user_id(&req);

    let to = join_recipients(&body.to);
    if to.is_empty() {
        return HttpResponse::BadRequest().json(serde_json::json!({
            "error": "At least one recipient (to) is required"
        }));
    }

    let send_at = match chrono::DateTime::parse_from_rfc3339(&body.send_at) {
        Ok(dt) => dt,
        Err(_) => {
            return HttpResponse::BadRequest()
                .json(serde_json::json!({ "error": "Invalid send_at: use ISO 8601 format" }))
        }
    };
    if send_at.timestamp() <= Utc::now().timestamp() {
        return HttpResponse::BadRequest()
            .json(serde_json::json!({ "error": "send_at must be in the future" }));
    }

    let from = body
        .from
        .as_ref()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| from_address_for_user(&user_id));
    let cc = join_recipients(&body.cc);
    let bcc = join_recipients(&body.bcc);
    let in_reply_to = body
        .in_reply_to
        .as_deref()
        .and_then(canonical_message_id);
    let references = body
        .references
        .iter()
        .filter_map(|r| canonical_message_id(r))
        .collect::<Vec<_>>();
    let attachments = body
        .attachments
        .iter()
        .filter(|a| !a.filename.trim().is_empty() && !a.data_base64.trim().is_empty())
        .cloned()
        .collect::<Vec<_>>();
    let (smtp_body, content_type_header) = match build_body_with_attachments(&body.body, &attachments) {
        Ok(v) => v,
        Err(e) => {
            return HttpResponse::BadRequest().json(serde_json::json!({
                "error": e,
            }))
        }
    };

    let id = Uuid::new_v4().to_string();
    let db = mongo_db_name();
    let coll = mongo
        .database(&db)
        .collection::<bson::Document>(SEND_QUEUE_COLL);

    match coll
        .insert_one(doc! {
            "id": &id,
            "user_id": &user_id,
            "from": &from,
            "to": &to,
            "cc": &cc,
            "bcc": &bcc,
            "subject": &body.subject,
            "body": &smtp_body,
            "content_type": &content_type_header,
            "dkim_signature": "",
            "message_id": format!("<{}@{}>", &id, domain_from_env()),
            "in_reply_to": in_reply_to.as_deref().unwrap_or(""),
            "references": &references,
            "status": "scheduled",
            "send_after": bson::DateTime::from_millis(send_at.timestamp_millis()),
            "created_at": bson::DateTime::from_millis(Utc::now().timestamp_millis()),
        })
        .await
    {
        Ok(_) => HttpResponse::Ok().json(serde_json::json!({
            "queued": true, "id": id, "sendAt": body.send_at
        })),
        Err(e) => {
            HttpResponse::InternalServerError().json(serde_json::json!({ "error": e.to_string() }))
        }
    }
}

