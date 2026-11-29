// github_link.rs — La liaison explicite d'un compte GitHub à une boîte (#909).
//
// Décision de l'opérateur du 29/11/2026 (misfits-web#1360) : la connexion
// GitHub ouvrait un compte à part, `gh<id>@github.oauth.misfits.ai`, sans
// boîte de messagerie. Désormais :
// - connecté avec le mot de passe de sa boîte, l'utilisateur lie son compte
//   GitHub (POST /api/auth/oauth/github/link, puis l'aller-retour GitHub) ;
// - la connexion GitHub ouvre la boîte liée à l'identifiant numérique de
//   GitHub, qui ne change pas ;
// - un compte GitHub non lié n'ouvre aucune session et ne crée aucun compte.
// Jamais de liaison automatique, ni par l'e-mail GitHub, ni par le login.
#![allow(unused_imports, dead_code)]
use super::super::*;
use super::oauth::{callback_base, github_authorize_url, state_cookie};
use chrono::{DateTime, Duration, Utc};

fn db_name() -> String {
    env::var("MONGODB_DATABASE").unwrap_or_else(|_| "mailserver".to_string())
}

/// Les liaisons : un identifiant GitHub, une boîte.
pub(crate) const LINKS_COLL: &str = "github_links";
/// Les liaisons commencées, par leur `state`, le temps de l'aller-retour.
pub(crate) const LINK_STATES_COLL: &str = "github_link_states";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub(crate) struct GithubLink {
    pub github_id: i64,
    pub email: String,
    pub linked_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub(crate) struct LinkState {
    pub state: String,
    pub email: String,
    pub expires_at: String,
}

pub(crate) use simple_smtp_server::security::github_link::{
    link_decision, link_expiry, link_valid, login_email, mailbox_of_session, web_link_url, LinkDecision,
};

pub(crate) fn state_valid(state: &LinkState, now: DateTime<Utc>) -> bool {
    link_valid(&state.expires_at, now)
}

pub(crate) fn new_link_state(state: &str, email: &str, now: DateTime<Utc>) -> LinkState {
    LinkState { state: state.to_string(), email: email.to_string(), expires_at: link_expiry(now) }
}

/// L'utilisateur d'une session valide, toujours exigée : sans le repli
/// `AuthUser::system()` de `require_auth` quand le RBAC est coupé, car une
/// liaison ne vaut que pour une boîte réelle.
async fn session_email(req: &HttpRequest, mongo: &mongodb::Client) -> Result<String, HttpResponse> {
    let unauthorized = |code: &str| {
        HttpResponse::Unauthorized().json(serde_json::json!({ "code": code, "message": "A session is required." }))
    };
    let token = super::super::admin_auth::extract_token(req).ok_or_else(|| unauthorized("AUTH_REQUIRED"))?;
    let session = super::super::admin_auth::lookup_session(mongo, &db_name(), &token)
        .await
        .ok_or_else(|| unauthorized("AUTH_INVALID"))?;
    // Une session d'un ancien compte GitHub sans boîte ne lie rien.
    mailbox_of_session(&session.email).map_err(|code| {
        HttpResponse::Forbidden().json(serde_json::json!({
            "code": code,
            "message": "Sign in with the address and the password of your mailbox to link GitHub."
        }))
    })
}

fn links(mongo: &mongodb::Client) -> mongodb::Collection<GithubLink> {
    mongo.database(&db_name()).collection::<GithubLink>(LINKS_COLL)
}

fn link_states(mongo: &mongodb::Client) -> mongodb::Collection<LinkState> {
    mongo.database(&db_name()).collection::<LinkState>(LINK_STATES_COLL)
}

/// La boîte liée à cet identifiant GitHub, s'il y en a une.
pub(crate) async fn linked_email(mongo: &mongodb::Client, github_id: u64) -> Result<Option<String>, String> {
    links(mongo)
        .find_one(doc! { "github_id": github_id as i64 })
        .await
        .map(|found| found.map(|l| l.email))
        .map_err(|e| format!("github link lookup failed: {}", e))
}

/// La liaison commencée par ce `state`, retirée à sa lecture (un seul usage).
pub(crate) async fn take_link_state(mongo: &mongodb::Client, state: &str) -> Result<Option<LinkState>, String> {
    link_states(mongo)
        .find_one_and_delete(doc! { "state": state })
        .await
        .map_err(|e| format!("link state lookup failed: {}", e))
}

/// Enregistre la liaison décidée ; Err avec le code du refus.
pub(crate) async fn store_link(mongo: &mongodb::Client, github_id: u64, email: &str) -> Result<(), &'static str> {
    let current = linked_email(mongo, github_id).await.map_err(|e| {
        eprintln!("github link: {}", e);
        "oauth_failed"
    })?;
    match link_decision(current.as_deref(), email) {
        LinkDecision::Already => Ok(()),
        LinkDecision::Conflict => Err("github_already_linked"),
        LinkDecision::Link => {
            // Une boîte n'a qu'un compte GitHub : l'ancienne liaison s'en va.
            let _ = links(mongo).delete_many(doc! { "email": email }).await;
            links(mongo)
                .insert_one(GithubLink {
                    github_id: github_id as i64,
                    email: email.to_string(),
                    linked_at: Utc::now().to_rfc3339(),
                })
                .await
                .map(|_| ())
                .map_err(|e| {
                    eprintln!("github link: insert failed: {}", e);
                    "oauth_failed"
                })
        }
    }
}

/// POST /api/auth/oauth/github/link : démarre la liaison de la boîte de la
/// session ; répond l'URL de GitHub où aller, et pose le cookie du `state`.
pub(crate) async fn api_github_link_start(
    req: HttpRequest,
    mongo: web::Data<Arc<mongodb::Client>>,
) -> impl Responder {
    let email = match session_email(&req, mongo.get_ref()).await {
        Ok(email) => email,
        Err(resp) => return resp,
    };
    let client_id = match env::var("GITHUB_CLIENT_ID").ok().filter(|v| !v.is_empty()) {
        Some(id) => id,
        None => {
            return HttpResponse::ServiceUnavailable()
                .json(serde_json::json!({ "code": "OAUTH_NOT_CONFIGURED", "message": "GitHub is not configured." }))
        }
    };
    let state = Uuid::new_v4().to_string();
    if let Err(e) = link_states(mongo.get_ref()).insert_one(new_link_state(&state, &email, Utc::now())).await {
        eprintln!("github link: state not stored: {}", e);
        return HttpResponse::ServiceUnavailable()
            .json(serde_json::json!({ "code": "STORAGE_UNAVAILABLE", "message": "Try again later." }));
    }
    HttpResponse::Ok()
        .cookie(state_cookie(&state))
        .json(serde_json::json!({ "url": github_authorize_url(&client_id, &callback_base(), &state) }))
}

/// GET /api/auth/oauth/github/link : la boîte de la session est-elle liée ?
pub(crate) async fn api_github_link_status(
    req: HttpRequest,
    mongo: web::Data<Arc<mongodb::Client>>,
) -> impl Responder {
    let email = match session_email(&req, mongo.get_ref()).await {
        Ok(email) => email,
        Err(resp) => return resp,
    };
    match links(mongo.get_ref()).find_one(doc! { "email": &email }).await {
        Ok(found) => HttpResponse::Ok().json(serde_json::json!({ "linked": found.is_some() })),
        Err(e) => {
            eprintln!("github link: status lookup failed: {}", e);
            HttpResponse::ServiceUnavailable()
                .json(serde_json::json!({ "code": "STORAGE_UNAVAILABLE", "message": "Try again later." }))
        }
    }
}

/// DELETE /api/auth/oauth/github/link : retire la liaison de la boîte de la
/// session.
pub(crate) async fn api_github_link_delete(
    req: HttpRequest,
    mongo: web::Data<Arc<mongodb::Client>>,
) -> impl Responder {
    let email = match session_email(&req, mongo.get_ref()).await {
        Ok(email) => email,
        Err(resp) => return resp,
    };
    match links(mongo.get_ref()).delete_many(doc! { "email": &email }).await {
        Ok(_) => HttpResponse::Ok().json(serde_json::json!({ "linked": false })),
        Err(e) => {
            eprintln!("github link: delete failed: {}", e);
            HttpResponse::ServiceUnavailable()
                .json(serde_json::json!({ "code": "STORAGE_UNAVAILABLE", "message": "Try again later." }))
        }
    }
}
