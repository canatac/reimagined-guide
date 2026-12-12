//! `/api/agent-tokens`: a signed-in user lists, creates and revokes the API
//! tokens of their own mailbox, within the operator's limits
//! (`api_tokens::self_service::Caps`).
//!
//! These routes are session routes (see `session_identity`): the user is the
//! session's, never a token's, and an agent token cannot create tokens.

use actix_web::{web, HttpRequest, HttpResponse};
use chrono::Utc;
use simple_smtp_server::api_tokens::{self, self_service, store, ApiToken, DailyUsage};
use std::sync::Arc;

use crate::mongo_db_name;
use crate::session_identity::trust_client_headers;

type Mongo = web::Data<Arc<mongodb::Client>>;

/// Tokens shown in the list, newest first.
const LIST_LIMIT: usize = 20;
/// Days of history returned by the usage route.
const USAGE_DAYS: i64 = 30;

pub(crate) fn register_self_service_routes(cfg: &mut web::ServiceConfig) {
    cfg.route("/api/agent-tokens", web::get().to(list))
        .route("/api/agent-tokens", web::post().to(create))
        .route("/api/agent-tokens/{id}", web::delete().to(revoke))
        .route("/api/agent-tokens/{id}/usage", web::get().to(usage));
}

fn error(status: actix_web::http::StatusCode, code: &str, message: &str) -> HttpResponse {
    HttpResponse::build(status).json(serde_json::json!({ "code": code, "message": message }))
}

fn store_error(e: mongodb::error::Error) -> HttpResponse {
    eprintln!("agent tokens: store error: {e}");
    error(actix_web::http::StatusCode::SERVICE_UNAVAILABLE, "TOKEN_STORE_UNAVAILABLE", "Retry later")
}

/// The session's mailbox user, set by the `session_identity` middleware.
/// Refused while client identity headers are trusted: they would let anyone
/// mint tokens for any mailbox.
fn session_user(req: &HttpRequest) -> Result<String, HttpResponse> {
    if trust_client_headers() {
        return Err(error(
            actix_web::http::StatusCode::SERVICE_UNAVAILABLE,
            "SELF_SERVICE_UNAVAILABLE",
            "Token self-service needs session identity (TRUST_CLIENT_USER_HEADERS is on)",
        ));
    }
    req.headers()
        .get("x-user-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|u| !u.is_empty())
        .map(str::to_string)
        .ok_or_else(|| error(actix_web::http::StatusCode::UNAUTHORIZED, "AUTH_REQUIRED", "Sign in first"))
}

macro_rules! try_resp {
    ($e:expr) => {
        match $e {
            Ok(v) => v,
            Err(resp) => return resp,
        }
    };
}

fn view(t: &ApiToken, today: Option<&DailyUsage>) -> serde_json::Value {
    let now = Utc::now();
    let state = if t.revoked {
        "revoked"
    } else if t.expires_at <= now {
        "expired"
    } else {
        "active"
    };
    serde_json::json!({
        "tokenId": t.token_id,
        "label": t.label,
        "scopes": t.scopes,
        "createdAt": t.created_at.to_rfc3339(),
        "expiresAt": t.expires_at.to_rfc3339(),
        "state": state,
        "requestsPerDay": t.daily_requests,
        "sendsPerDay": t.daily_sends,
        "allowedDomains": t.allowed_domains,
        "usedToday": {
            "requests": today.map_or(0, |u| u.requests),
            "sends": today.map_or(0, |u| u.sends),
        },
    })
}

fn limits(caps: &self_service::Caps) -> serde_json::Value {
    serde_json::json!({
        "enabled": caps.enabled,
        "maxDays": caps.max_days,
        "maxRequestsPerDay": caps.max_requests_per_day,
        "maxSendsPerDay": caps.max_sends_per_day,
        "maxActive": caps.max_active,
    })
}

/// GET /api/agent-tokens — the user's tokens, their use today, and the limits.
async fn list(req: HttpRequest, mongo: Mongo) -> HttpResponse {
    let user = try_resp!(session_user(&req));
    let db = mongo_db_name();
    let mut tokens = try_resp!(store::list(&mongo, &db, Some(&user)).await.map_err(store_error));
    tokens.truncate(LIST_LIMIT);
    let ids: Vec<String> = tokens.iter().map(|t| t.token_id.clone()).collect();
    let day = api_tokens::day_key(Utc::now());
    let today = try_resp!(store::usage_on(&mongo, &db, &ids, &day).await.map_err(store_error));
    let views: Vec<_> = tokens
        .iter()
        .map(|t| view(t, today.iter().find(|u| u.token_id == t.token_id)))
        .collect();
    HttpResponse::Ok().json(serde_json::json!({ "tokens": views, "limits": limits(&self_service::Caps::from_env()) }))
}

/// POST /api/agent-tokens — create a token; the full token is in this
/// response only.
async fn create(req: HttpRequest, mongo: Mongo, body: web::Json<self_service::Request>) -> HttpResponse {
    let user = try_resp!(session_user(&req));
    let db = mongo_db_name();
    let now = Utc::now();
    let active = try_resp!(store::count_active(&mongo, &db, &user, now).await.map_err(store_error));
    let spec = match self_service::validate(&body, &self_service::Caps::from_env(), &user, active) {
        Ok(spec) => spec,
        Err(r) => return error(actix_web::http::StatusCode::UNPROCESSABLE_ENTITY, r.code, &r.message),
    };
    let issued = api_tokens::issue(&spec, now);
    try_resp!(store::insert(&mongo, &db, &issued.record).await.map_err(store_error));
    eprintln!("agent tokens: user={} created token={}", user, issued.record.token_id);
    HttpResponse::Created().json(serde_json::json!({
        "token": issued.token,
        "tokenInfo": view(&issued.record, None),
    }))
}

/// DELETE /api/agent-tokens/{id} — revoke one of the user's tokens.
async fn revoke(req: HttpRequest, mongo: Mongo, path: web::Path<String>) -> HttpResponse {
    let user = try_resp!(session_user(&req));
    let id = path.into_inner();
    match store::revoke_owned(&mongo, &mongo_db_name(), &id, &user).await {
        Ok(true) => {
            eprintln!("agent tokens: user={user} revoked token={id}");
            HttpResponse::NoContent().finish()
        }
        Ok(false) => error(actix_web::http::StatusCode::NOT_FOUND, "TOKEN_NOT_FOUND", "No such token"),
        Err(e) => store_error(e),
    }
}

/// GET /api/agent-tokens/{id}/usage — daily counters of the last 30 days.
async fn usage(req: HttpRequest, mongo: Mongo, path: web::Path<String>) -> HttpResponse {
    let user = try_resp!(session_user(&req));
    let id = path.into_inner();
    let db = mongo_db_name();
    match store::find(&mongo, &db, &id).await {
        Ok(Some(t)) if t.user_id == user => {}
        Ok(_) => return error(actix_web::http::StatusCode::NOT_FOUND, "TOKEN_NOT_FOUND", "No such token"),
        Err(e) => return store_error(e),
    }
    let days = try_resp!(store::usage_history(&mongo, &db, &id, USAGE_DAYS).await.map_err(store_error));
    let days: Vec<_> = days
        .iter()
        .map(|u| serde_json::json!({ "day": u.day, "requests": u.requests, "sends": u.sends }))
        .collect();
    HttpResponse::Ok().json(serde_json::json!({ "tokenId": id, "days": days }))
}
