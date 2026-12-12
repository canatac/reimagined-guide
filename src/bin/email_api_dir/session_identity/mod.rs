//! The user of a request comes from its session, not from what the client says.
//!
//! The webmail sends `x-user-id` / `x-user-email` with each call, and the
//! handlers pick the mailbox from them. This middleware makes those headers
//! trustworthy: with a valid session (`Authorization: Bearer`, or the session
//! cookie) it overwrites them with the session's identity; without one it
//! removes them, and the routes that act on a user's data answer 401.
//!
//! `TRUST_CLIENT_USER_HEADERS=1` turns it off (previous behaviour), as a
//! temporary escape hatch only.

pub(crate) mod rules;

use actix_web::body::{EitherBody, MessageBody};
use actix_web::dev::{ServiceRequest, ServiceResponse};
use actix_web::http::header::{HeaderName, HeaderValue};
use actix_web::middleware::Next;
use actix_web::{web, Error, HttpResponse};
use mongodb::bson::doc;
use std::sync::Arc;

use crate::admin_auth;
use crate::mongo_db_name;

const USER_ID: HeaderName = HeaderName::from_static("x-user-id");
const USER_EMAIL: HeaderName = HeaderName::from_static("x-user-email");

pub(crate) fn trust_client_headers() -> bool {
    matches!(
        std::env::var("TRUST_CLIENT_USER_HEADERS").unwrap_or_default().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

fn unauthorized(code: &str, message: &str) -> HttpResponse {
    HttpResponse::Unauthorized().json(serde_json::json!({ "code": code, "message": message }))
}

/// The email of the request's valid session, if any.
async fn session_email(req: &ServiceRequest) -> Option<String> {
    let token = admin_auth::extract_token(req.request())?;
    let mongo = req.app_data::<web::Data<Arc<mongodb::Client>>>()?;
    let session = admin_auth::lookup_session(mongo.get_ref(), &mongo_db_name(), &token).await?;
    Some(session.email).filter(|e| !e.trim().is_empty())
}

fn set_identity(req: &mut ServiceRequest, email: &str) -> bool {
    let (Ok(id), Ok(mail)) = (
        HeaderValue::from_str(&rules::mailbox_user_of(email)),
        HeaderValue::from_str(email.trim()),
    ) else {
        return false;
    };
    let headers = req.headers_mut();
    headers.insert(USER_ID, id);
    headers.insert(USER_EMAIL, mail);
    true
}

pub(crate) async fn session_identity<B: MessageBody + 'static>(
    mut req: ServiceRequest,
    next: Next<B>,
) -> Result<ServiceResponse<EitherBody<B>>, Error> {
    if trust_client_headers() || req.method() == actix_web::http::Method::OPTIONS {
        return next.call(req).await.map(ServiceResponse::map_into_left_body);
    }
    let scoped = rules::is_user_scoped(req.path());
    let claims = req.headers().contains_key(USER_ID) || req.headers().contains_key(USER_EMAIL);
    let email = if scoped || claims { session_email(&req).await } else { None };
    req.headers_mut().remove(USER_ID);
    req.headers_mut().remove(USER_EMAIL);
    let refusal = match email {
        Some(email) if set_identity(&mut req, &email) => None,
        Some(_) => Some(unauthorized("AUTH_INVALID", "Session identity is not a valid header value")),
        None if scoped && admin_auth::extract_token(req.request()).is_some() => {
            Some(unauthorized("AUTH_INVALID", "Session token unknown or expired"))
        }
        None if scoped => Some(unauthorized("AUTH_REQUIRED", "Sign in to use this route")),
        None => None,
    };
    match refusal {
        Some(resp) => Ok(req.into_response(resp).map_into_right_body()),
        None => next.call(req).await.map(ServiceResponse::map_into_left_body),
    }
}

/// The addresses the user of the request may send as: its session address,
/// its mailbox address and its aliases.
async fn owned_addresses(req: &actix_web::HttpRequest, mongo: &mongodb::Client) -> Vec<String> {
    let header = |name: &HeaderName| req.headers().get(name).and_then(|v| v.to_str().ok()).map(str::to_string);
    let mut owned: Vec<String> = Vec::new();
    if let Some(email) = header(&USER_EMAIL) {
        owned.push(email);
    }
    if let Some(id) = header(&USER_ID) {
        owned.push(crate::from_address_for_user(&id));
    }
    let users = std::env::var("MONGODB_USERS_COLLECTION").unwrap_or_else(|_| "users".to_string());
    if let Some(email) = owned.first() {
        if let Ok(Some(user)) = mongo
            .database(&mongo_db_name())
            .collection::<mongodb::bson::Document>(&users)
            .find_one(doc! { "username": email })
            .await
        {
            if let Ok(aliases) = user.get_array("aliases") {
                owned.extend(aliases.iter().filter_map(|a| a.as_str().map(str::to_string)));
            }
        }
    }
    owned
}

/// A `from` set by the client must be one of the user's own addresses.
pub(crate) async fn reject_foreign_sender(
    req: &actix_web::HttpRequest,
    mongo: &mongodb::Client,
    from: Option<&str>,
) -> Option<HttpResponse> {
    let from = from.map(str::trim).filter(|f| !f.is_empty())?;
    if rules::owns_sender(from, &owned_addresses(req, mongo).await) {
        return None;
    }
    eprintln!("send refused: sender not owned by the session user");
    Some(HttpResponse::Forbidden().json(serde_json::json!({
        "sent": false,
        "code": "SENDER_NOT_ALLOWED",
        "message": "You can only send from your own address or aliases",
    })))
}
