//! Agent API: `/api/agent/v1/*`, authenticated by API tokens
//! (`Authorization: Bearer mbx_...`, see `simple_smtp_server::api_tokens`).
//!
//! Unlike the routes of the web app, these never read `x-user-id`: the
//! mailbox is the one the token was issued for. Each request is counted in
//! `api_token_usage` and refused once a daily quota is reached.

mod attachments;
mod cli;
mod handlers;
mod reply_tag;
mod self_service;

pub(crate) use cli::run_token_cli;
pub(crate) use self_service::register_self_service_routes;

use actix_web::{web, HttpRequest, HttpResponse};
use chrono::Utc;
use simple_smtp_server::api_tokens::{self, ApiToken, DailyUsage, Scope, TokenError};
use std::sync::Arc;

use crate::mongo_db_name;

pub(crate) fn register_agent_routes(cfg: &mut web::ServiceConfig) {
    cfg.route("/api/agent/v1/me", web::get().to(handlers::me))
        .route("/api/agent/v1/emails", web::get().to(handlers::list_emails))
        .route("/api/agent/v1/emails/{id}", web::get().to(handlers::get_email))
        .route("/api/agent/v1/openapi.yaml", web::get().to(openapi))
        .service(
            web::resource("/api/agent/v1/drafts")
                .app_data(message_json_config())
                .route(web::post().to(handlers::create_draft)),
        )
        .service(
            web::resource("/api/agent/v1/send")
                .app_data(message_json_config())
                .route(web::post().to(handlers::send)),
        );
}

/// Drafts and sends carry attachments in base64: a larger body than the
/// default, and JSON errors an agent can read.
fn message_json_config() -> web::JsonConfig {
    web::JsonConfig::default()
        .limit(attachments::MAX_BODY_BYTES)
        .error_handler(|err, _req| {
            let too_large = matches!(
                err,
                actix_web::error::JsonPayloadError::Overflow { .. }
                    | actix_web::error::JsonPayloadError::OverflowKnownLength { .. }
            );
            let resp = if too_large {
                HttpResponse::PayloadTooLarge().json(serde_json::json!({
                    "code": "ATTACHMENTS_TOO_LARGE",
                    "message": format!("Attachments over {} MB in all", attachments::MAX_TOTAL_BYTES / (1024 * 1024)),
                }))
            } else {
                HttpResponse::BadRequest().json(serde_json::json!({
                    "code": "INVALID_JSON",
                    "message": err.to_string(),
                }))
            };
            actix_web::error::InternalError::from_response(err, resp).into()
        })
}

/// GET /api/agent/v1/openapi.yaml — public, so agents can discover the API.
async fn openapi() -> HttpResponse {
    HttpResponse::Ok()
        .content_type("application/yaml")
        .body(include_str!("../../../../ops/openapi/agent-v1.yaml"))
}

/// The caller of an agent route, once its token is accepted.
pub(crate) struct AgentCaller {
    pub token: ApiToken,
    pub usage: DailyUsage,
}

pub(crate) fn refuse(err: TokenError) -> HttpResponse {
    let status = actix_web::http::StatusCode::from_u16(err.http_status())
        .unwrap_or(actix_web::http::StatusCode::UNAUTHORIZED);
    HttpResponse::build(status).json(serde_json::json!({
        "code": err.code(),
        "message": err.message(),
    }))
}

fn server_error() -> HttpResponse {
    HttpResponse::InternalServerError().json(serde_json::json!({
        "code": "TOKEN_STORE_UNAVAILABLE",
        "message": "Could not check the token, retry later",
    }))
}

/// Check the token of the request for `scope` (`None`: any valid token),
/// then count the request.
pub(crate) async fn authorize(
    req: &HttpRequest,
    mongo: &Arc<mongodb::Client>,
    scope: Option<Scope>,
) -> Result<AgentCaller, HttpResponse> {
    let token = authenticate(req, mongo, scope).await?;
    count_use(req, mongo, token, scope).await
}

/// Check the token of the request for `scope`, without counting it yet.
pub(crate) async fn authenticate(
    req: &HttpRequest,
    mongo: &Arc<mongodb::Client>,
    scope: Option<Scope>,
) -> Result<ApiToken, HttpResponse> {
    let header = req
        .headers()
        .get(actix_web::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    let (token_id, secret) = api_tokens::from_authorization(header)
        .and_then(api_tokens::parse)
        .map_err(refuse)?;
    let record = match api_tokens::store::find(mongo, &mongo_db_name(), token_id).await {
        Ok(Some(r)) => r,
        Ok(None) => return Err(refuse(TokenError::Unknown)),
        Err(e) => {
            eprintln!("agent api: token lookup failed: {e}");
            return Err(server_error());
        }
    };
    api_tokens::check(&record, secret, scope, Utc::now()).map_err(|e| {
        eprintln!("agent api: token {} refused: {}", record.token_id, e.code());
        refuse(e)
    })?;
    Ok(record)
}

/// Count this request (and a send for the send scope), then check the quotas.
pub(crate) async fn count_use(
    req: &HttpRequest,
    mongo: &Arc<mongodb::Client>,
    token: ApiToken,
    scope: Option<Scope>,
) -> Result<AgentCaller, HttpResponse> {
    let is_send = scope == Some(Scope::Send);
    let day = api_tokens::day_key(Utc::now());
    let usage = match api_tokens::store::record_use(mongo, &mongo_db_name(), &token.token_id, &day, is_send).await {
        Ok(u) => u,
        Err(e) => {
            eprintln!("agent api: usage count failed: {e}");
            return Err(server_error());
        }
    };
    api_tokens::check_quota(&token, &usage, is_send).map_err(|e| {
        eprintln!("agent api: token {} over quota: {}", token.token_id, e.code());
        refuse(e)
    })?;
    eprintln!(
        "agent api: token={} user={} scope={} {} {}",
        token.token_id,
        token.user_id,
        scope.map_or("any", Scope::as_str),
        req.method(),
        req.path()
    );
    Ok(AgentCaller { token, usage })
}
