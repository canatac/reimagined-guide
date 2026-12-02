//! The messages of the IMAP server in MongoDB (#932): the mailboxes of a
//! user, stable UIDs per mailbox (`imap_uid` on the messages, the counter and
//! UIDVALIDITY in `imap_state`), the RFC 822 bytes rendered from the stored
//! headers and body (the body moved to GridFS read back, #930).
use super::MongoDatabaseAdapter;
use crate::entities::Email;
use crate::imap_server::proto::mime::{render, Fallback};
use crate::imap_server::proto::names;
use crate::imap_server::{ImapStore, MailboxView, MessageMeta, StoreResult};
use chrono::{DateTime, Utc};
use futures_util::TryStreamExt;
use mongodb::bson::{doc, oid::ObjectId, Bson, Document};
use mongodb::options::ReturnDocument;

#[path = "emails_deser.rs"]
mod emails_deser;
use emails_deser::deserialize_email_document;

const STATE: &str = "imap_state";

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

fn object_ids(keys: &[String]) -> Vec<ObjectId> {
    keys.iter().filter_map(|k| ObjectId::parse_str(k).ok()).collect()
}

fn date_of(document: &Document) -> DateTime<Utc> {
    match document.get("internal_date") {
        Some(Bson::DateTime(d)) => DateTime::<Utc>::from_timestamp_millis(d.timestamp_millis()).unwrap_or_else(Utc::now),
        Some(Bson::String(s)) => DateTime::parse_from_rfc3339(s).map(|d| d.with_timezone(&Utc)).unwrap_or_else(|_| Utc::now()),
        _ => Utc::now(),
    }
}

fn number(document: &Document, key: &str) -> Option<i64> {
    match document.get(key) {
        Some(Bson::Int32(n)) => Some(*n as i64),
        Some(Bson::Int64(n)) => Some(*n),
        Some(Bson::Double(n)) => Some(*n as i64),
        _ => None,
    }
}

fn rendered(email: &Email) -> Vec<u8> {
    let fallback = Fallback {
        id: email.id.clone(),
        from: email.from.clone(),
        to: email.to.clone(),
        subject: email.subject.clone(),
        date: email.internal_date,
    };
    render(&email.headers, &email.body, &fallback)
}

impl MongoDatabaseAdapter {
    fn emails(&self) -> mongodb::Collection<Document> {
        self.client.database(&Self::database_name()).collection::<Document>("emails")
    }

    fn imap_state(&self) -> mongodb::Collection<Document> {
        self.client.database(&Self::database_name()).collection::<Document>(STATE)
    }

    async fn render_document(&self, document: Document) -> StoreResult<Vec<u8>> {
        let document = self.load_body(document).await.map_err(err)?;
        let email = deserialize_email_document(document).ok_or("unreadable message")?;
        Ok(rendered(&email))
    }

    async fn known(&self, user: &str, mailbox: &str) -> StoreResult<bool> {
        Ok(names::standard().iter().any(|n| n == mailbox) || self.mailboxes(user).await?.iter().any(|n| n == mailbox))
    }
}

#[async_trait::async_trait]
impl ImapStore for MongoDatabaseAdapter {
    async fn authenticate(&self, username: &str, password: &str) -> StoreResult<Option<String>> {
        Ok(self.authenticate_user_impl(username, password).await.map_err(err)?.map(|u| u.username))
    }

    async fn mailboxes(&self, user: &str) -> StoreResult<Vec<String>> {
        let mut found: Vec<String> = self
            .emails()
            .distinct("mailbox", doc! { "user_id": user })
            .await
            .map_err(err)?
            .into_iter()
            .filter_map(|b| b.as_str().map(str::to_string))
            .collect();
        let created = self.client.database(&Self::database_name()).collection::<Document>("mailboxes");
        let mut cursor = created.find(doc! { "user_id": user }).await.map_err(err)?;
        while let Some(document) = cursor.try_next().await.map_err(err)? {
            if let Ok(name) = document.get_str("name") {
                if !found.iter().any(|n| n == name) {
                    found.push(name.to_string());
                }
            }
        }
        Ok(found)
    }

    async fn open(&self, user: &str, mailbox: &str) -> StoreResult<Option<MailboxView>> {
        if !self.known(user, mailbox).await? {
            return Ok(None);
        }
        let validity = (Utc::now().timestamp() as u32).max(1) as i64;
        let state = self
            .imap_state()
            .find_one_and_update(
                doc! { "user_id": user, "mailbox": mailbox },
                doc! { "$setOnInsert": { "uid_validity": validity, "uid_next": 1i64 } },
            )
            .upsert(true)
            .return_document(ReturnDocument::After)
            .await
            .map_err(err)?
            .ok_or("no IMAP state")?;
        let state_id = state.get_object_id("_id").map_err(err)?;
        // The messages without a UID get the next ones, in their order.
        let unassigned: Vec<ObjectId> = self
            .emails()
            .find(doc! { "user_id": user, "mailbox": mailbox, "imap_uid": { "$exists": false } })
            .sort(doc! { "internal_date": 1, "_id": 1 })
            .projection(doc! { "_id": 1 })
            .await
            .map_err(err)?
            .try_collect::<Vec<Document>>()
            .await
            .map_err(err)?
            .iter()
            .filter_map(|d| d.get_object_id("_id").ok())
            .collect();
        let mut uid_next = number(&state, "uid_next").unwrap_or(1);
        if !unassigned.is_empty() {
            let before = self
                .imap_state()
                .find_one_and_update(doc! { "_id": state_id }, doc! { "$inc": { "uid_next": unassigned.len() as i64 } })
                .return_document(ReturnDocument::Before)
                .await
                .map_err(err)?
                .ok_or("no IMAP state")?;
            let first = number(&before, "uid_next").unwrap_or(1);
            for (i, id) in unassigned.iter().enumerate() {
                self.emails()
                    .update_one(doc! { "_id": id, "imap_uid": { "$exists": false } }, doc! { "$set": { "imap_uid": first + i as i64 } })
                    .await
                    .map_err(err)?;
            }
            uid_next = first + unassigned.len() as i64;
        }
        let documents: Vec<Document> = self
            .emails()
            .find(doc! { "user_id": user, "mailbox": mailbox, "imap_uid": { "$exists": true } })
            .sort(doc! { "imap_uid": 1 })
            .projection(doc! { "_id": 1, "imap_uid": 1, "flags": 1, "internal_date": 1, "imap_size": 1 })
            .await
            .map_err(err)?
            .try_collect()
            .await
            .map_err(err)?;
        let mut messages = Vec::with_capacity(documents.len());
        for document in documents {
            let id = document.get_object_id("_id").map_err(err)?;
            let size = match number(&document, "imap_size") {
                Some(size) => size as u64,
                None => {
                    // Measured once, from the bytes the client will receive.
                    let full = self.emails().find_one(doc! { "_id": id }).await.map_err(err)?.ok_or("message gone")?;
                    let size = self.render_document(full).await?.len() as u64;
                    self.emails().update_one(doc! { "_id": id }, doc! { "$set": { "imap_size": size as i64 } }).await.map_err(err)?;
                    size
                }
            };
            let flags = match document.get("flags") {
                Some(Bson::Array(items)) => items.iter().filter_map(|f| f.as_str().map(str::to_string)).collect(),
                _ => Vec::new(),
            };
            messages.push(MessageMeta {
                key: id.to_hex(),
                uid: number(&document, "imap_uid").unwrap_or(0) as u32,
                flags,
                size,
                internal_date: date_of(&document),
            });
        }
        Ok(Some(MailboxView {
            uid_validity: number(&state, "uid_validity").unwrap_or(1) as u32,
            uid_next: uid_next as u32,
            messages,
        }))
    }

    async fn message(&self, user: &str, key: &str) -> StoreResult<Option<Vec<u8>>> {
        let Ok(id) = ObjectId::parse_str(key) else { return Ok(None) };
        match self.emails().find_one(doc! { "_id": id, "user_id": user }).await.map_err(err)? {
            Some(document) => Ok(Some(self.render_document(document).await?)),
            None => Ok(None),
        }
    }

    async fn set_flags(&self, user: &str, key: &str, flags: &[String]) -> StoreResult<()> {
        let id = ObjectId::parse_str(key).map_err(err)?;
        self.emails().update_one(doc! { "_id": id, "user_id": user }, doc! { "$set": { "flags": flags } }).await.map_err(err)?;
        Ok(())
    }

    async fn delete(&self, user: &str, keys: &[String]) -> StoreResult<()> {
        let filter = doc! { "_id": { "$in": object_ids(keys) }, "user_id": user };
        let refs = self.body_refs(filter.clone()).await.map_err(err)?;
        self.emails().delete_many(filter).await.map_err(err)?;
        self.delete_unreferenced_bodies(refs).await.map_err(err)
    }

    async fn copy(&self, user: &str, keys: &[String], target: &str) -> StoreResult<()> {
        let mut cursor = self.emails().find(doc! { "_id": { "$in": object_ids(keys) }, "user_id": user }).await.map_err(err)?;
        let mut copies = Vec::new();
        while let Some(mut document) = cursor.try_next().await.map_err(err)? {
            document.remove("_id");
            document.remove("imap_uid");
            document.insert("mailbox", target);
            copies.push(document);
        }
        if !copies.is_empty() {
            self.emails().insert_many(copies).await.map_err(err)?;
        }
        Ok(())
    }

    async fn append(&self, user: &str, mailbox: &str, raw: &[u8], flags: &[String], date: Option<DateTime<Utc>>) -> StoreResult<()> {
        let parsed = mailparse::parse_mail(raw).map_err(err)?;
        let header = |name: &str| parsed.headers.iter().find(|h| h.get_key().eq_ignore_ascii_case(name)).map(|h| h.get_value());
        let message_id = header("Message-ID").map(|v| v.trim().trim_matches(['<', '>']).to_string());
        let mut email = Email::new(
            &message_id.unwrap_or_else(|| uuid::Uuid::new_v4().to_string()),
            &header("From").unwrap_or_default(),
            &header("To").unwrap_or_default(),
            &header("Subject").unwrap_or_default(),
            &String::from_utf8_lossy(crate::imap_server::proto::mime::split(raw).1),
        );
        email.headers = parsed
            .headers
            .iter()
            .map(|h| (h.get_key(), String::from_utf8_lossy(h.get_value_raw()).replace(['\r', '\n'], "")))
            .collect();
        email.flags = flags.to_vec();
        if let Some(date) = date {
            email.internal_date = date;
        }
        self.store_email_impl(user, mailbox, &email).await.map_err(err)
    }

    async fn create(&self, user: &str, mailbox: &str) -> StoreResult<()> {
        self.create_mailbox_for_user_impl(user, mailbox).await.map_err(err)
    }

    async fn remove(&self, user: &str, mailbox: &str) -> StoreResult<()> {
        let filter = doc! { "user_id": user, "mailbox": mailbox };
        let refs = self.body_refs(filter.clone()).await.map_err(err)?;
        self.emails().delete_many(filter.clone()).await.map_err(err)?;
        self.delete_unreferenced_bodies(refs).await.map_err(err)?;
        self.imap_state().delete_many(filter).await.map_err(err)?;
        self.delete_mailbox_for_user_impl(user, mailbox).await.map_err(err)
    }

    async fn rename(&self, user: &str, from: &str, to: &str) -> StoreResult<()> {
        self.emails()
            .update_many(doc! { "user_id": user, "mailbox": from }, doc! { "$set": { "mailbox": to }, "$unset": { "imap_uid": "" } })
            .await
            .map_err(err)?;
        self.imap_state().delete_many(doc! { "user_id": user, "mailbox": from }).await.map_err(err)?;
        self.rename_mailbox_for_user_impl(user, from, to).await.map_err(err)
    }
}
