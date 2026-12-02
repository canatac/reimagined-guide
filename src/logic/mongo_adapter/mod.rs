// mongo_adapter/mod.rs — Adaptateur MongoDB pour DatabaseInterface.
//
// Refactor : le fichier monolithique original (896 LOC) est découpé par domaine
// en sous-modules (users, emails, mailboxes, mailboxes_user, calendar). Chaque
// sous-module fournit des méthodes inhérentes `*_impl` sur MongoDatabaseAdapter ;
// le trait `DatabaseInterface` est implémenté dans `trait_impl.rs` et délègue
// à ces méthodes. Comportement inchangé — pur re-arrangement du code.

use mongodb::bson::{self, doc};
use mongodb::Client;
use std::sync::Arc;

mod calendar;
mod email_bodies;
mod emails;
mod imap_store;
mod mailboxes;
mod mailboxes_user;
mod trait_impl;
mod users;

/// Adaptateur MongoDB qui implémente le port `DatabaseInterface`.
pub struct MongoDatabaseAdapter {
    pub client: Arc<Client>,
}

impl MongoDatabaseAdapter {
    pub fn new(client: Arc<Client>) -> Self {
        Self { client }
    }

    pub fn database_name() -> String {
        std::env::var("MONGODB_DATABASE").unwrap_or_else(|_| "mailserver".to_string())
    }

    pub fn users_collection_name() -> String {
        std::env::var("MONGODB_USERS_COLLECTION").unwrap_or_else(|_| "users".to_string())
    }
}

#[allow(dead_code)]
fn _bson_use() -> bson::Document {
    doc! {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn database_name_default() {
        std::env::remove_var("MONGODB_DATABASE");
        assert_eq!(database_name(), "mailserver");
    }

    #[test]
    fn database_name_from_env() {
        std::env::set_var("MONGODB_DATABASE", "custom-db");
        assert_eq!(database_name(), "custom-db");
        std::env::remove_var("MONGODB_DATABASE");
    }

    #[test]
    fn users_collection_name_default() {
        std::env::remove_var("MONGODB_USERS_COLLECTION");
        assert_eq!(users_collection_name(), "users");
    }

    #[test]
    fn users_collection_name_from_env() {
        std::env::set_var("MONGODB_USERS_COLLECTION", "custom_users");
        assert_eq!(users_collection_name(), "custom_users");
        std::env::remove_var("MONGODB_USERS_COLLECTION");
    }
}
