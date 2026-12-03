//! The state of one IMAP connection and its commands (#932): not
//! authenticated, authenticated, a mailbox selected (RFC 3501 3). The
//! connection reads the commands and their literals; STARTTLS, AUTHENTICATE
//! and IDLE, which read the connection themselves, stay with it.
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};

use super::fetch::{self, Item};
use super::names;
use super::parse::{flag_list, in_set, parse_set, string, Token};
use super::search;
use super::store::{ImapStore, MailboxView, MessageMeta};
use crate::imap_server::conn::TlsSettings;

pub const SYSTEM_FLAGS: &str = "\\Answered \\Flagged \\Deleted \\Seen \\Draft";

pub struct Selected {
    pub name: String,
    pub read_only: bool,
    pub view: MailboxView,
}

pub struct Session {
    pub store: Arc<dyn ImapStore>,
    pub tls: TlsSettings,
    pub tls_active: bool,
    pub user: Option<String>,
    pub selected: Option<Selected>,
}

/// What a command answers, and whether the connection ends.
pub struct Outcome {
    pub response: Vec<u8>,
    pub logout: bool,
}

impl Outcome {
    fn text(response: String) -> Self {
        Outcome { response: response.into_bytes(), logout: false }
    }
}

fn internal_error(tag: &str, error: String) -> String {
    eprintln!("IMAP store error: {}", error);
    format!("{} NO [SERVERBUG] Internal error\r\n", tag)
}

impl Session {
    pub fn new(store: Arc<dyn ImapStore>, tls: TlsSettings, tls_active: bool) -> Self {
        Session { store, tls, tls_active, user: None, selected: None }
    }

    /// LOGIN and AUTHENTICATE in clear while TLS is required (#927).
    pub fn login_disabled(&self) -> bool {
        self.tls.require && !self.tls_active
    }

    pub fn capabilities(&self) -> String {
        let mut caps = vec!["IMAP4rev1"];
        if self.user.is_none() {
            if !self.tls_active && self.tls.acceptor.is_some() {
                caps.push("STARTTLS");
            }
            if self.login_disabled() {
                caps.push("LOGINDISABLED");
            } else {
                caps.push("AUTH=PLAIN");
            }
        }
        caps.extend(["IDLE", "NAMESPACE", "UNSELECT", "MOVE", "SPECIAL-USE", "ID"]);
        caps.join(" ")
    }

    pub fn privacy_required(tag: &str) -> String {
        format!("{} NO [PRIVACYREQUIRED] Use STARTTLS or the IMAPS port before logging in\r\n", tag)
    }

    /// Credentials checked by the store; a wrong password waits one second.
    pub async fn login(&mut self, tag: &str, username: &str, password: &str, command: &str) -> String {
        if self.login_disabled() {
            return Self::privacy_required(tag);
        }
        match self.store.authenticate(username, password).await {
            Ok(Some(user)) => {
                // The messages are kept under the local part (#934).
                self.user = Some(crate::mailbox_owner::mailbox_owner(&user));
                format!("{} OK [CAPABILITY {}] {} completed\r\n", tag, self.capabilities(), command)
            }
            Ok(None) => {
                tokio::time::sleep(Duration::from_secs(1)).await;
                format!("{} NO [AUTHENTICATIONFAILED] Invalid credentials\r\n", tag)
            }
            Err(e) => internal_error(tag, e),
        }
    }

    pub async fn execute(&mut self, tag: &str, command: &str, args: &[Token]) -> Outcome {
        let response = match command {
            "CAPABILITY" => format!("* CAPABILITY {}\r\n{} OK CAPABILITY completed\r\n", self.capabilities(), tag),
            "NOOP" | "CHECK" => {
                if command == "CHECK" && self.selected.is_none() {
                    format!("{} BAD No mailbox selected\r\n", tag)
                } else {
                    match self.refresh().await {
                        Ok(updates) => format!("{}{} OK {} completed\r\n", updates, tag, command),
                        Err(e) => internal_error(tag, e),
                    }
                }
            }
            "LOGOUT" => {
                return Outcome { response: format!("* BYE Logging out\r\n{} OK LOGOUT completed\r\n", tag).into_bytes(), logout: true };
            }
            "ID" => format!("* ID (\"name\" \"misfits.ai\")\r\n{} OK ID completed\r\n", tag),
            "ENABLE" => format!("{} OK ENABLE completed\r\n", tag),
            "LOGIN" => {
                let username = args.first().and_then(Token::text);
                let password = args.get(1).and_then(Token::text);
                match (username, password) {
                    (Some(u), Some(p)) => self.login(tag, &u, &p, "LOGIN").await,
                    _ => format!("{} BAD LOGIN requires a username and a password\r\n", tag),
                }
            }
            _ if self.user.is_none() => format!("{} NO Not authenticated\r\n", tag),
            "NAMESPACE" => format!("* NAMESPACE ((\"\" \"/\")) NIL NIL\r\n{} OK NAMESPACE completed\r\n", tag),
            "LIST" | "LSUB" => self.list(tag, command, args).await,
            "SELECT" | "EXAMINE" => self.select(tag, command, args).await,
            "STATUS" => self.status(tag, args).await,
            "CREATE" | "DELETE" | "RENAME" => self.manage(tag, command, args).await,
            "SUBSCRIBE" | "UNSUBSCRIBE" => format!("{} OK {} completed\r\n", tag, command),
            "APPEND" => self.append(tag, args).await,
            "UNSELECT" | "CLOSE" | "EXPUNGE" | "FETCH" | "UID FETCH" | "STORE" | "UID STORE" | "SEARCH" | "UID SEARCH"
            | "COPY" | "UID COPY" | "MOVE" | "UID MOVE"
                if self.selected.is_none() =>
            {
                format!("{} BAD No mailbox selected\r\n", tag)
            }
            "UNSELECT" => {
                self.selected = None;
                format!("{} OK UNSELECT completed\r\n", tag)
            }
            "CLOSE" => {
                if !self.selected.as_ref().is_some_and(|s| s.read_only) {
                    if let Err(e) = self.expunge(true).await {
                        return Outcome::text(internal_error(tag, e));
                    }
                }
                self.selected = None;
                format!("{} OK CLOSE completed\r\n", tag)
            }
            "EXPUNGE" => match self.expunge(false).await {
                Ok(updates) => format!("{}{} OK EXPUNGE completed\r\n", updates, tag),
                Err(e) => internal_error(tag, e),
            },
            "FETCH" | "UID FETCH" => return self.fetch(tag, command.starts_with("UID"), args).await,
            "STORE" | "UID STORE" => self.store_flags(tag, command.starts_with("UID"), args).await,
            "SEARCH" | "UID SEARCH" => self.search(tag, command.starts_with("UID"), args).await,
            "COPY" | "UID COPY" | "MOVE" | "UID MOVE" => self.copy(tag, command, args).await,
            _ => format!("{} BAD Command not recognized\r\n", tag),
        };
        Outcome::text(response)
    }

    async fn known_mailboxes(&self, user: &str) -> Result<Vec<String>, String> {
        let mut all = names::standard();
        for name in self.store.mailboxes(user).await? {
            if !all.iter().any(|n| n.eq_ignore_ascii_case(&name)) {
                all.push(name);
            }
        }
        Ok(all)
    }

    async fn list(&mut self, tag: &str, command: &str, args: &[Token]) -> String {
        let reference = args.first().and_then(Token::text).unwrap_or_default();
        let Some(pattern) = args.get(1).and_then(Token::text) else {
            return format!("{} BAD {} requires a reference and a pattern\r\n", tag, command);
        };
        if pattern.is_empty() {
            return format!("* {} (\\Noselect) \"/\" \"\"\r\n{} OK {} completed\r\n", command, tag, command);
        }
        let user = self.user.clone().unwrap_or_default();
        let mailboxes = match self.known_mailboxes(&user).await {
            Ok(m) => m,
            Err(e) => return internal_error(tag, e),
        };
        let full = format!("{}{}", reference, pattern);
        let mut out = String::new();
        for internal in mailboxes {
            let imap = names::to_imap(&internal);
            if names::matches(&full, &imap) {
                let special = names::special_use(&internal);
                let attrs = if special.is_empty() { "\\HasNoChildren".to_string() } else { format!("\\HasNoChildren {}", special) };
                out.push_str(&format!("* {} ({}) \"/\" {}\r\n", command, attrs, string(&imap)));
            }
        }
        format!("{}{} OK {} completed\r\n", out, tag, command)
    }

    async fn open(&self, imap_name: &str) -> Result<Option<(String, MailboxView)>, String> {
        let user = self.user.clone().unwrap_or_default();
        let internal = names::to_internal(imap_name);
        let known = self.known_mailboxes(&user).await?.iter().any(|n| n.eq_ignore_ascii_case(&internal));
        match self.store.open(&user, &internal).await? {
            Some(view) => Ok(Some((internal, view))),
            None if known => Ok(Some((internal, MailboxView { uid_validity: 1, uid_next: 1, messages: Vec::new() }))),
            None => Ok(None),
        }
    }

    async fn select(&mut self, tag: &str, command: &str, args: &[Token]) -> String {
        self.selected = None;
        let Some(name) = args.first().and_then(Token::text) else {
            return format!("{} BAD {} requires a mailbox name\r\n", tag, command);
        };
        let (internal, view) = match self.open(&name).await {
            Ok(Some(found)) => found,
            Ok(None) => return format!("{} NO [NONEXISTENT] Mailbox does not exist\r\n", tag),
            Err(e) => return internal_error(tag, e),
        };
        let read_only = command == "EXAMINE";
        let mut out = format!(
            "* FLAGS ({})\r\n* OK [PERMANENTFLAGS ({} \\*)] Flags permitted\r\n* {} EXISTS\r\n* 0 RECENT\r\n",
            SYSTEM_FLAGS,
            SYSTEM_FLAGS,
            view.messages.len()
        );
        if let Some(first) = view.messages.iter().position(|m| !has(&m.flags, "\\Seen")) {
            out.push_str(&format!("* OK [UNSEEN {}] First unseen\r\n", first + 1));
        }
        out.push_str(&format!(
            "* OK [UIDVALIDITY {}] UIDs valid\r\n* OK [UIDNEXT {}] Predicted next UID\r\n{} OK [{}] {} completed\r\n",
            view.uid_validity,
            view.uid_next,
            tag,
            if read_only { "READ-ONLY" } else { "READ-WRITE" },
            command
        ));
        self.selected = Some(Selected { name: internal, read_only, view });
        out
    }

    async fn status(&mut self, tag: &str, args: &[Token]) -> String {
        let Some(name) = args.first().and_then(Token::text) else {
            return format!("{} BAD STATUS requires a mailbox name\r\n", tag);
        };
        let view = match self.open(&name).await {
            Ok(Some((_, view))) => view,
            Ok(None) => return format!("{} NO [NONEXISTENT] Mailbox does not exist\r\n", tag),
            Err(e) => return internal_error(tag, e),
        };
        let mut items = Vec::new();
        for token in &args[1..] {
            let Some(item) = token.text() else { continue };
            let value = match item.to_ascii_uppercase().as_str() {
                "MESSAGES" => view.messages.len() as u32,
                "RECENT" => 0,
                "UIDNEXT" => view.uid_next,
                "UIDVALIDITY" => view.uid_validity,
                "UNSEEN" => view.messages.iter().filter(|m| !has(&m.flags, "\\Seen")).count() as u32,
                _ => continue,
            };
            items.push(format!("{} {}", item.to_ascii_uppercase(), value));
        }
        format!("* STATUS {} ({})\r\n{} OK STATUS completed\r\n", string(&name), items.join(" "), tag)
    }

    async fn manage(&mut self, tag: &str, command: &str, args: &[Token]) -> String {
        let user = self.user.clone().unwrap_or_default();
        let Some(name) = args.first().and_then(Token::text) else {
            return format!("{} BAD {} requires a mailbox name\r\n", tag, command);
        };
        let internal = names::to_internal(&name);
        let standard = names::standard().iter().any(|n| n.eq_ignore_ascii_case(&internal));
        let result = match command {
            "CREATE" => {
                match self.known_mailboxes(&user).await {
                    Ok(list) if list.iter().any(|n| n.eq_ignore_ascii_case(&internal)) => {
                        return format!("{} NO [ALREADYEXISTS] Mailbox already exists\r\n", tag)
                    }
                    Err(e) => return internal_error(tag, e),
                    _ => {}
                }
                self.store.create(&user, &internal).await
            }
            "DELETE" if standard => return format!("{} NO [CANNOT] A standard mailbox cannot be deleted\r\n", tag),
            "DELETE" => self.store.remove(&user, &internal).await,
            _ => {
                let Some(target) = args.get(1).and_then(Token::text) else {
                    return format!("{} BAD RENAME requires two mailbox names\r\n", tag);
                };
                if standard {
                    return format!("{} NO [CANNOT] A standard mailbox cannot be renamed\r\n", tag);
                }
                self.store.rename(&user, &internal, &names::to_internal(&target)).await
            }
        };
        match result {
            Ok(()) => format!("{} OK {} completed\r\n", tag, command),
            Err(e) => internal_error(tag, e),
        }
    }

    async fn append(&mut self, tag: &str, args: &[Token]) -> String {
        let user = self.user.clone().unwrap_or_default();
        let Some(name) = args.first().and_then(Token::text) else {
            return format!("{} BAD APPEND requires a mailbox name\r\n", tag);
        };
        let rest = &args[1..];
        let (flags, used) = match rest.first() {
            Some(Token::Open) => flag_list(rest),
            _ => (Vec::new(), 0),
        };
        let mut rest = &rest[used..];
        let mut date = None;
        if let Some(Token::Quoted(text)) = rest.first() {
            date = DateTime::parse_from_str(text.trim(), "%d-%b-%Y %H:%M:%S %z").ok().map(|d| d.with_timezone(&Utc));
            rest = &rest[1..];
        }
        let Some(Token::Literal(raw)) = rest.first() else {
            return format!("{} BAD APPEND requires the message as a literal\r\n", tag);
        };
        let internal = names::to_internal(&name);
        match self.known_mailboxes(&user).await {
            Ok(list) if !list.iter().any(|n| n.eq_ignore_ascii_case(&internal)) => {
                return format!("{} NO [TRYCREATE] Mailbox does not exist\r\n", tag)
            }
            Err(e) => return internal_error(tag, e),
            _ => {}
        }
        let flags: Vec<String> = flags.into_iter().filter(|f| !f.eq_ignore_ascii_case("\\Recent")).collect();
        match self.store.append(&user, &internal, raw, &flags, date).await {
            Ok(()) => format!("{} OK APPEND completed\r\n", tag),
            Err(e) => internal_error(tag, e),
        }
    }

    /// The messages of the selected mailbox a set designates: (index, meta).
    fn designated(&self, set: &str, by_uid: bool) -> Option<Vec<(usize, MessageMeta)>> {
        let view = &self.selected.as_ref()?.view;
        let max = if by_uid { view.messages.last().map(|m| m.uid).unwrap_or(0) } else { view.messages.len() as u32 };
        let ranges = parse_set(set, max)?;
        Some(
            view.messages
                .iter()
                .enumerate()
                .filter(|(i, m)| in_set(&ranges, if by_uid { m.uid } else { *i as u32 + 1 }))
                .map(|(i, m)| (i, m.clone()))
                .collect(),
        )
    }

    async fn fetch(&mut self, tag: &str, by_uid: bool, args: &[Token]) -> Outcome {
        let command = if by_uid { "UID FETCH" } else { "FETCH" };
        let Some(set) = args.first().and_then(Token::text) else {
            return Outcome::text(format!("{} BAD {} requires a set\r\n", tag, command));
        };
        let Some(mut items) = fetch::parse_items(&args[1..]) else {
            return Outcome::text(format!("{} BAD Invalid fetch items\r\n", tag));
        };
        let Some(messages) = self.designated(&set, by_uid) else {
            return Outcome::text(format!("{} BAD Invalid set\r\n", tag));
        };
        if by_uid && !items.contains(&Item::Uid) {
            items.insert(0, Item::Uid);
        }
        let needs_content = items.iter().any(Item::needs_content);
        let marks_seen = items.iter().any(Item::sets_seen) && !self.selected.as_ref().is_some_and(|s| s.read_only);
        let user = self.user.clone().unwrap_or_default();
        let mut out = Vec::new();
        for (index, mut meta) in messages {
            let raw = if needs_content {
                match self.store.message(&user, &meta.key).await {
                    Ok(raw) => raw,
                    Err(e) => return Outcome::text(internal_error(tag, e)),
                }
            } else {
                None
            };
            let mut items = items.clone();
            if marks_seen && !has(&meta.flags, "\\Seen") {
                meta.flags.push("\\Seen".to_string());
                if let Err(e) = self.store.set_flags(&user, &meta.key, &meta.flags).await {
                    return Outcome::text(internal_error(tag, e));
                }
                if let Some(selected) = self.selected.as_mut() {
                    selected.view.messages[index].flags = meta.flags.clone();
                }
                if !items.contains(&Item::Flags) {
                    items.push(Item::Flags);
                }
            }
            out.extend_from_slice(format!("* {} FETCH (", index + 1).as_bytes());
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(b' ');
                }
                fetch::render(&mut out, item, &meta, raw.as_deref());
            }
            out.extend_from_slice(b")\r\n");
        }
        out.extend_from_slice(format!("{} OK {} completed\r\n", tag, command).as_bytes());
        Outcome { response: out, logout: false }
    }

    async fn store_flags(&mut self, tag: &str, by_uid: bool, args: &[Token]) -> String {
        if self.selected.as_ref().is_some_and(|s| s.read_only) {
            return format!("{} NO [READ-ONLY] Mailbox is read-only\r\n", tag);
        }
        let (Some(set), Some(item)) = (args.first().and_then(Token::text), args.get(1).and_then(Token::text)) else {
            return format!("{} BAD STORE requires a set, an item and flags\r\n", tag);
        };
        let item = item.to_ascii_uppercase();
        let silent = item.ends_with(".SILENT");
        let mode = item.trim_end_matches(".SILENT");
        if !matches!(mode, "FLAGS" | "+FLAGS" | "-FLAGS") {
            return format!("{} BAD Invalid STORE item\r\n", tag);
        }
        let (flags, _) = flag_list(&args[2..]);
        let flags: Vec<String> = flags.into_iter().filter(|f| !f.eq_ignore_ascii_case("\\Recent")).collect();
        let Some(messages) = self.designated(&set, by_uid) else {
            return format!("{} BAD Invalid set\r\n", tag);
        };
        let user = self.user.clone().unwrap_or_default();
        let mut out = String::new();
        for (index, meta) in messages {
            let mut next: Vec<String> = match mode {
                "FLAGS" => Vec::new(),
                _ => meta.flags.clone(),
            };
            match mode {
                "-FLAGS" => next.retain(|f| !flags.iter().any(|g| g.eq_ignore_ascii_case(f))),
                _ => {
                    for flag in &flags {
                        if !has(&next, flag) {
                            next.push(flag.clone());
                        }
                    }
                }
            }
            if next != meta.flags {
                if let Err(e) = self.store.set_flags(&user, &meta.key, &next).await {
                    return internal_error(tag, e);
                }
                if let Some(selected) = self.selected.as_mut() {
                    selected.view.messages[index].flags = next.clone();
                }
            }
            if !silent {
                let uid = if by_uid { format!(" UID {}", meta.uid) } else { String::new() };
                out.push_str(&format!("* {} FETCH (FLAGS {}{})\r\n", index + 1, fetch::flags(&next), uid));
            }
        }
        format!("{}{} OK STORE completed\r\n", out, tag)
    }

    async fn search(&mut self, tag: &str, by_uid: bool, args: &[Token]) -> String {
        let Some(view) = self.selected.as_ref().map(|s| s.view.clone()) else {
            return format!("{} BAD No mailbox selected\r\n", tag);
        };
        let max_uid = view.messages.last().map(|m| m.uid).unwrap_or(0);
        let Some(criterion) = search::parse(args, view.messages.len() as u32, max_uid) else {
            return format!("{} BAD Invalid search criteria\r\n", tag);
        };
        let user = self.user.clone().unwrap_or_default();
        let mut found = Vec::new();
        for (index, meta) in view.messages.iter().enumerate() {
            let raw = if criterion.needs_content() {
                match self.store.message(&user, &meta.key).await {
                    Ok(raw) => raw,
                    Err(e) => return internal_error(tag, e),
                }
            } else {
                None
            };
            if search::matches(&criterion, meta, index as u32 + 1, raw.as_deref()) {
                found.push(if by_uid { meta.uid } else { index as u32 + 1 }.to_string());
            }
        }
        let list = if found.is_empty() { String::new() } else { format!(" {}", found.join(" ")) };
        format!("* SEARCH{}\r\n{} OK SEARCH completed\r\n", list, tag)
    }

    async fn copy(&mut self, tag: &str, command: &str, args: &[Token]) -> String {
        let by_uid = command.starts_with("UID");
        let moving = command.ends_with("MOVE");
        let (Some(set), Some(target)) = (args.first().and_then(Token::text), args.get(1).and_then(Token::text)) else {
            return format!("{} BAD {} requires a set and a mailbox\r\n", tag, command);
        };
        let user = self.user.clone().unwrap_or_default();
        let target = names::to_internal(&target);
        match self.known_mailboxes(&user).await {
            Ok(list) if !list.iter().any(|n| n.eq_ignore_ascii_case(&target)) => {
                return format!("{} NO [TRYCREATE] Mailbox does not exist\r\n", tag)
            }
            Err(e) => return internal_error(tag, e),
            _ => {}
        }
        if moving && self.selected.as_ref().is_some_and(|s| s.read_only) {
            return format!("{} NO [READ-ONLY] Mailbox is read-only\r\n", tag);
        }
        let Some(messages) = self.designated(&set, by_uid) else {
            return format!("{} BAD Invalid set\r\n", tag);
        };
        let keys: Vec<String> = messages.iter().map(|(_, m)| m.key.clone()).collect();
        if keys.is_empty() {
            return format!("{} OK {} completed\r\n", tag, command);
        }
        if let Err(e) = self.store.copy(&user, &keys, &target).await {
            return internal_error(tag, e);
        }
        if !moving {
            return format!("{} OK {} completed\r\n", tag, command);
        }
        if let Err(e) = self.store.delete(&user, &keys).await {
            return internal_error(tag, e);
        }
        let indexes: Vec<usize> = messages.iter().map(|(i, _)| *i).collect();
        format!("{}{} OK {} completed\r\n", self.forget(&indexes), tag, command)
    }

    /// Removes messages from the view; their EXPUNGE responses, last first.
    fn forget(&mut self, indexes: &[usize]) -> String {
        let mut sorted = indexes.to_vec();
        sorted.sort_unstable_by(|a, b| b.cmp(a));
        let mut out = String::new();
        if let Some(selected) = self.selected.as_mut() {
            for index in sorted {
                if index < selected.view.messages.len() {
                    selected.view.messages.remove(index);
                    out.push_str(&format!("* {} EXPUNGE\r\n", index + 1));
                }
            }
        }
        out
    }

    async fn expunge(&mut self, silent: bool) -> Result<String, String> {
        let user = self.user.clone().unwrap_or_default();
        let Some(selected) = self.selected.as_ref() else { return Ok(String::new()) };
        let doomed: Vec<(usize, String)> = selected
            .view
            .messages
            .iter()
            .enumerate()
            .filter(|(_, m)| has(&m.flags, "\\Deleted"))
            .map(|(i, m)| (i, m.key.clone()))
            .collect();
        if doomed.is_empty() {
            return Ok(String::new());
        }
        let keys: Vec<String> = doomed.iter().map(|(_, k)| k.clone()).collect();
        self.store.delete(&user, &keys).await?;
        let updates = self.forget(&doomed.iter().map(|(i, _)| *i).collect::<Vec<_>>());
        Ok(if silent { String::new() } else { updates })
    }

    /// The changes of the selected mailbox since it was read: EXPUNGE of the
    /// messages gone, EXISTS for the new ones, FETCH for changed flags.
    pub async fn refresh(&mut self) -> Result<String, String> {
        let user = self.user.clone().unwrap_or_default();
        let Some(name) = self.selected.as_ref().map(|s| s.name.clone()) else { return Ok(String::new()) };
        let Some(fresh) = self.store.open(&user, &name).await? else { return Ok(String::new()) };
        let old = self.selected.as_ref().map(|s| s.view.messages.clone()).unwrap_or_default();
        let gone: Vec<usize> = old
            .iter()
            .enumerate()
            .filter(|(_, m)| !fresh.messages.iter().any(|n| n.uid == m.uid))
            .map(|(i, _)| i)
            .collect();
        let mut out = self.forget(&gone);
        let kept = self.selected.as_ref().map(|s| s.view.messages.clone()).unwrap_or_default();
        for (index, meta) in kept.iter().enumerate() {
            if let Some(now) = fresh.messages.iter().find(|n| n.uid == meta.uid) {
                if now.flags != meta.flags {
                    out.push_str(&format!("* {} FETCH (FLAGS {} UID {})\r\n", index + 1, fetch::flags(&now.flags), now.uid));
                }
            }
        }
        if fresh.messages.len() != kept.len() {
            out.push_str(&format!("* {} EXISTS\r\n", fresh.messages.len()));
        }
        if let Some(selected) = self.selected.as_mut() {
            selected.view = fresh;
        }
        Ok(out)
    }
}

pub fn has(flags: &[String], flag: &str) -> bool {
    flags.iter().any(|f| f.eq_ignore_ascii_case(flag))
}
