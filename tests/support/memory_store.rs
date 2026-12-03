//! A store of messages in memory for the tests of the IMAP server (#932):
//! the same contract as MongoDatabaseAdapter, without a database.
#![allow(dead_code)]
use std::collections::BTreeMap;
use std::sync::Mutex;

use chrono::{DateTime, TimeZone, Utc};
use simple_smtp_server::imap_server::{ImapStore, MailboxView, MessageMeta, StoreResult};

/// The password of the tests, drawn once per run: never written in the code
/// (the CodeQL rule on hard-coded credentials).
pub fn test_password() -> String {
    static PASSWORD: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    PASSWORD.get_or_init(|| uuid::Uuid::new_v4().to_string()).clone()
}

#[derive(Clone)]
pub struct Stored {
    pub key: String,
    pub uid: u32,
    pub flags: Vec<String>,
    pub raw: Vec<u8>,
    pub date: DateTime<Utc>,
}

#[derive(Default)]
struct Mailbox {
    validity: u32,
    next: u32,
    messages: Vec<Stored>,
}

#[derive(Default)]
pub struct MemoryStore {
    users: Vec<(String, String)>,
    boxes: Mutex<BTreeMap<String, Mailbox>>,
    keys: Mutex<u64>,
    asked: Mutex<Vec<String>>,
}

impl MemoryStore {
    pub fn with_user(username: &str, password: &str) -> Self {
        MemoryStore { users: vec![(username.to_string(), password.to_string())], ..Default::default() }
    }

    fn key(&self) -> String {
        let mut keys = self.keys.lock().unwrap();
        *keys += 1;
        format!("k{}", keys)
    }

    /// A message delivered to MAILBOX (as the SMTP server would).
    pub fn deliver(&self, mailbox: &str, raw: &[u8], flags: &[&str]) {
        let key = self.key();
        let mut boxes = self.boxes.lock().unwrap();
        let entry = boxes.entry(mailbox.to_string()).or_insert_with(|| Mailbox { validity: 1_700_000_000, next: 1, ..Default::default() });
        let uid = entry.next;
        entry.next += 1;
        entry.messages.push(Stored {
            key,
            uid,
            flags: flags.iter().map(|f| f.to_string()).collect(),
            raw: raw.to_vec(),
            date: Utc.with_ymd_and_hms(2026, 12, 2, 10, uid, 0).unwrap(),
        });
    }

    pub fn messages(&self, mailbox: &str) -> Vec<Stored> {
        self.boxes.lock().unwrap().get(mailbox).map(|m| m.messages.clone()).unwrap_or_default()
    }

    /// The users whose folders the server asked for, in order (#934).
    pub fn users_asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }

    pub fn mailbox_names(&self) -> Vec<String> {
        self.boxes.lock().unwrap().keys().cloned().collect()
    }
}

#[async_trait::async_trait]
impl ImapStore for MemoryStore {
    async fn authenticate(&self, username: &str, password: &str) -> StoreResult<Option<String>> {
        Ok(self.users.iter().find(|(u, p)| u == username && p == password).map(|(u, _)| u.clone()))
    }

    async fn mailboxes(&self, user: &str) -> StoreResult<Vec<String>> {
        self.asked.lock().unwrap().push(user.to_string());
        Ok(self.mailbox_names())
    }

    async fn open(&self, user: &str, mailbox: &str) -> StoreResult<Option<MailboxView>> {
        self.asked.lock().unwrap().push(user.to_string());
        let boxes = self.boxes.lock().unwrap();
        Ok(boxes.get(mailbox).map(|m| MailboxView {
            uid_validity: m.validity,
            uid_next: m.next,
            messages: m
                .messages
                .iter()
                .map(|s| MessageMeta { key: s.key.clone(), uid: s.uid, flags: s.flags.clone(), size: s.raw.len() as u64, internal_date: s.date })
                .collect(),
        }))
    }

    async fn message(&self, _user: &str, key: &str) -> StoreResult<Option<Vec<u8>>> {
        let boxes = self.boxes.lock().unwrap();
        Ok(boxes.values().flat_map(|m| m.messages.iter()).find(|s| s.key == key).map(|s| s.raw.clone()))
    }

    async fn set_flags(&self, _user: &str, key: &str, flags: &[String]) -> StoreResult<()> {
        let mut boxes = self.boxes.lock().unwrap();
        for m in boxes.values_mut() {
            for s in m.messages.iter_mut().filter(|s| s.key == key) {
                s.flags = flags.to_vec();
            }
        }
        Ok(())
    }

    async fn delete(&self, _user: &str, keys: &[String]) -> StoreResult<()> {
        let mut boxes = self.boxes.lock().unwrap();
        for m in boxes.values_mut() {
            m.messages.retain(|s| !keys.contains(&s.key));
        }
        Ok(())
    }

    async fn copy(&self, _user: &str, keys: &[String], target: &str) -> StoreResult<()> {
        let copies: Vec<Stored> = {
            let boxes = self.boxes.lock().unwrap();
            boxes.values().flat_map(|m| m.messages.iter()).filter(|s| keys.contains(&s.key)).cloned().collect()
        };
        for copy in copies {
            let flags: Vec<&str> = copy.flags.iter().map(String::as_str).collect();
            self.deliver(target, &copy.raw, &flags);
        }
        Ok(())
    }

    async fn append(&self, _user: &str, mailbox: &str, raw: &[u8], flags: &[String], _date: Option<DateTime<Utc>>) -> StoreResult<()> {
        let flags: Vec<&str> = flags.iter().map(String::as_str).collect();
        self.deliver(mailbox, raw, &flags);
        Ok(())
    }

    async fn create(&self, _user: &str, mailbox: &str) -> StoreResult<()> {
        self.boxes.lock().unwrap().entry(mailbox.to_string()).or_insert_with(|| Mailbox { validity: 1_700_000_001, next: 1, ..Default::default() });
        Ok(())
    }

    async fn remove(&self, _user: &str, mailbox: &str) -> StoreResult<()> {
        self.boxes.lock().unwrap().remove(mailbox);
        Ok(())
    }

    async fn rename(&self, _user: &str, from: &str, to: &str) -> StoreResult<()> {
        let mut boxes = self.boxes.lock().unwrap();
        if let Some(m) = boxes.remove(from) {
            boxes.insert(to.to_string(), m);
        }
        Ok(())
    }
}
