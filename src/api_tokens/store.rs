//! MongoDB storage of API tokens and of their daily usage.

use super::{ApiToken, DailyUsage, TOKENS_COLL, USAGE_COLL};
use bson::{doc, Document};
use futures_util::TryStreamExt;
use mongodb::options::{IndexOptions, ReturnDocument};
use mongodb::{Client, Collection, IndexModel};
use std::time::Duration;

/// Usage counters are kept this long, then MongoDB deletes them.
const USAGE_RETENTION: Duration = Duration::from_secs(180 * 24 * 3600);

fn tokens(client: &Client, db: &str) -> Collection<ApiToken> {
    client.database(db).collection(TOKENS_COLL)
}

fn usage(client: &Client, db: &str) -> Collection<DailyUsage> {
    client.database(db).collection(USAGE_COLL)
}

pub async fn ensure_indexes(client: &Client, db: &str) -> mongodb::error::Result<()> {
    let unique = IndexOptions::builder().unique(true).build();
    tokens(client, db)
        .create_index(IndexModel::builder().keys(doc! { "token_id": 1 }).options(unique.clone()).build())
        .await?;
    let usage_docs = client.database(db).collection::<Document>(USAGE_COLL);
    usage_docs
        .create_index(IndexModel::builder().keys(doc! { "token_id": 1, "day": 1 }).options(unique).build())
        .await?;
    let ttl = IndexOptions::builder().expire_after(USAGE_RETENTION).build();
    usage_docs
        .create_index(IndexModel::builder().keys(doc! { "first_use": 1 }).options(ttl).build())
        .await?;
    Ok(())
}

pub async fn insert(client: &Client, db: &str, token: &ApiToken) -> mongodb::error::Result<()> {
    tokens(client, db).insert_one(token).await.map(|_| ())
}

pub async fn find(client: &Client, db: &str, token_id: &str) -> mongodb::error::Result<Option<ApiToken>> {
    tokens(client, db).find_one(doc! { "token_id": token_id }).await
}

pub async fn list(client: &Client, db: &str, user_id: Option<&str>) -> mongodb::error::Result<Vec<ApiToken>> {
    let filter = match user_id {
        Some(u) => doc! { "user_id": u },
        None => doc! {},
    };
    tokens(client, db)
        .find(filter)
        .sort(doc! { "created_at": -1 })
        .await?
        .try_collect()
        .await
}

/// Returns false when no token has this id.
pub async fn revoke(client: &Client, db: &str, token_id: &str) -> mongodb::error::Result<bool> {
    let r = tokens(client, db)
        .update_one(doc! { "token_id": token_id }, doc! { "$set": { "revoked": true } })
        .await?;
    Ok(r.matched_count > 0)
}

/// Count one request (and one send if `is_send`) for today, atomically, and
/// return the counters including this one.
pub async fn record_use(
    client: &Client,
    db: &str,
    token_id: &str,
    day: &str,
    is_send: bool,
) -> mongodb::error::Result<DailyUsage> {
    let now = bson::DateTime::now();
    let update = doc! {
        "$inc": { "requests": 1, "sends": if is_send { 1 } else { 0 } },
        "$set": { "last_use": now },
        "$setOnInsert": { "first_use": now },
    };
    let counters = usage(client, db)
        .find_one_and_update(doc! { "token_id": token_id, "day": day }, update)
        .upsert(true)
        .return_document(ReturnDocument::After)
        .await?;
    Ok(counters.unwrap_or_else(|| DailyUsage {
        token_id: token_id.to_string(),
        day: day.to_string(),
        requests: 1,
        sends: u32::from(is_send),
    }))
}

/// The last `days` days of use of a token, newest first.
pub async fn usage_history(
    client: &Client,
    db: &str,
    token_id: &str,
    days: i64,
) -> mongodb::error::Result<Vec<DailyUsage>> {
    usage(client, db)
        .find(doc! { "token_id": token_id })
        .sort(doc! { "day": -1 })
        .limit(days)
        .await?
        .try_collect()
        .await
}

/// Tokens of `user_id` that are neither revoked nor expired at `now`.
pub async fn count_active(
    client: &Client,
    db: &str,
    user_id: &str,
    now: chrono::DateTime<chrono::Utc>,
) -> mongodb::error::Result<u64> {
    tokens(client, db)
        .count_documents(doc! {
            "user_id": user_id,
            "revoked": { "$ne": true },
            "expires_at": { "$gt": bson::DateTime::from_chrono(now) },
        })
        .await
}

/// Revoke a token only if it belongs to `user_id`. Returns false otherwise.
pub async fn revoke_owned(client: &Client, db: &str, token_id: &str, user_id: &str) -> mongodb::error::Result<bool> {
    let r = tokens(client, db)
        .update_one(
            doc! { "token_id": token_id, "user_id": user_id },
            doc! { "$set": { "revoked": true } },
        )
        .await?;
    Ok(r.matched_count > 0)
}

/// Counters of these tokens for one day (tokens unused that day are absent).
pub async fn usage_on(
    client: &Client,
    db: &str,
    token_ids: &[String],
    day: &str,
) -> mongodb::error::Result<Vec<DailyUsage>> {
    usage(client, db)
        .find(doc! { "token_id": { "$in": token_ids }, "day": day })
        .await?
        .try_collect()
        .await
}
