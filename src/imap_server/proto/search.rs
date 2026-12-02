//! SEARCH (#932, RFC 3501 6.4.4): the criteria Thunderbird and the usual
//! clients send, evaluated on the flags, the dates, the sizes and, when asked,
//! the content of the messages.
use chrono::NaiveDate;

use super::mime;
use super::parse::{in_set, parse_set, Token};
use super::store::MessageMeta;

#[derive(Debug, Clone, PartialEq)]
pub enum Criterion {
    All,
    Flag(String, bool),
    Never,
    Uid(Vec<(u32, u32)>),
    Seq(Vec<(u32, u32)>),
    Not(Box<Criterion>),
    Or(Box<Criterion>, Box<Criterion>),
    And(Vec<Criterion>),
    Before(NaiveDate),
    On(NaiveDate),
    Since(NaiveDate),
    Larger(u64),
    Smaller(u64),
    Header(String, String),
    Body(String),
    Text(String),
}

impl Criterion {
    pub fn needs_content(&self) -> bool {
        match self {
            Criterion::Header(..) | Criterion::Body(_) | Criterion::Text(_) => true,
            Criterion::Not(c) => c.needs_content(),
            Criterion::Or(a, b) => a.needs_content() || b.needs_content(),
            Criterion::And(list) => list.iter().any(Criterion::needs_content),
            _ => false,
        }
    }
}

struct Parser<'a> {
    tokens: &'a [Token],
    at: usize,
    max_seq: u32,
    max_uid: u32,
}

fn date(s: &str) -> Option<NaiveDate> {
    NaiveDate::parse_from_str(s.trim(), "%d-%b-%Y").ok()
}

impl Parser<'_> {
    fn next_text(&mut self) -> Option<String> {
        let token = self.tokens.get(self.at)?;
        self.at += 1;
        token.text()
    }

    fn one(&mut self) -> Option<Criterion> {
        let token = self.tokens.get(self.at)?.clone();
        self.at += 1;
        if token == Token::Open {
            let mut list = Vec::new();
            while self.tokens.get(self.at)? != &Token::Close {
                list.push(self.one()?);
            }
            self.at += 1;
            return Some(Criterion::And(list));
        }
        let word = token.text()?;
        let flag = |name: &str, set: bool| Some(Criterion::Flag(name.to_string(), set));
        match word.to_ascii_uppercase().as_str() {
            "ALL" | "OLD" => Some(Criterion::All),
            "NEW" | "RECENT" => Some(Criterion::Never),
            "ANSWERED" => flag("\\Answered", true),
            "UNANSWERED" => flag("\\Answered", false),
            "DELETED" => flag("\\Deleted", true),
            "UNDELETED" => flag("\\Deleted", false),
            "DRAFT" => flag("\\Draft", true),
            "UNDRAFT" => flag("\\Draft", false),
            "FLAGGED" => flag("\\Flagged", true),
            "UNFLAGGED" => flag("\\Flagged", false),
            "SEEN" => flag("\\Seen", true),
            "UNSEEN" => flag("\\Seen", false),
            "KEYWORD" => Some(Criterion::Flag(self.next_text()?, true)),
            "UNKEYWORD" => Some(Criterion::Flag(self.next_text()?, false)),
            "UID" => Some(Criterion::Uid(parse_set(&self.next_text()?, self.max_uid)?)),
            "NOT" => Some(Criterion::Not(Box::new(self.one()?))),
            "OR" => {
                let a = self.one()?;
                let b = self.one()?;
                Some(Criterion::Or(Box::new(a), Box::new(b)))
            }
            "BEFORE" | "SENTBEFORE" => Some(Criterion::Before(date(&self.next_text()?)?)),
            "ON" | "SENTON" => Some(Criterion::On(date(&self.next_text()?)?)),
            "SINCE" | "SENTSINCE" => Some(Criterion::Since(date(&self.next_text()?)?)),
            "LARGER" => Some(Criterion::Larger(self.next_text()?.parse().ok()?)),
            "SMALLER" => Some(Criterion::Smaller(self.next_text()?.parse().ok()?)),
            "FROM" | "TO" | "CC" | "BCC" | "SUBJECT" => Some(Criterion::Header(word, self.next_text()?)),
            "HEADER" => {
                let name = self.next_text()?;
                Some(Criterion::Header(name, self.next_text()?))
            }
            "BODY" => Some(Criterion::Body(self.next_text()?)),
            "TEXT" => Some(Criterion::Text(self.next_text()?)),
            _ => Some(Criterion::Seq(parse_set(&word, self.max_seq)?)),
        }
    }
}

/// The criteria of a SEARCH, CHARSET skipped; None when they cannot be read.
pub fn parse(tokens: &[Token], max_seq: u32, max_uid: u32) -> Option<Criterion> {
    let mut parser = Parser { tokens, at: 0, max_seq, max_uid };
    if tokens.first().and_then(Token::text).is_some_and(|w| w.eq_ignore_ascii_case("CHARSET")) {
        parser.at = 2;
    }
    let mut list = Vec::new();
    while parser.at < tokens.len() {
        list.push(parser.one()?);
    }
    Some(Criterion::And(list))
}

fn contains(haystack: &[u8], needle: &str) -> bool {
    let haystack = String::from_utf8_lossy(haystack).to_lowercase();
    haystack.contains(&needle.to_lowercase())
}

pub fn matches(c: &Criterion, meta: &MessageMeta, seq: u32, raw: Option<&[u8]>) -> bool {
    let day = meta.internal_date.date_naive();
    match c {
        Criterion::All => true,
        Criterion::Never => false,
        Criterion::Flag(name, set) => meta.flags.iter().any(|f| f.eq_ignore_ascii_case(name)) == *set,
        Criterion::Uid(set) => in_set(set, meta.uid),
        Criterion::Seq(set) => in_set(set, seq),
        Criterion::Not(inner) => !matches(inner, meta, seq, raw),
        Criterion::Or(a, b) => matches(a, meta, seq, raw) || matches(b, meta, seq, raw),
        Criterion::And(list) => list.iter().all(|c| matches(c, meta, seq, raw)),
        Criterion::Before(d) => day < *d,
        Criterion::On(d) => day == *d,
        Criterion::Since(d) => day >= *d,
        Criterion::Larger(n) => meta.size > *n,
        Criterion::Smaller(n) => meta.size < *n,
        Criterion::Header(name, value) => {
            let header = mime::split(raw.unwrap_or(&[])).0;
            let fields = mime::header_fields(header, &[name.clone()], false);
            let values: String = String::from_utf8_lossy(&fields)
                .lines()
                .filter_map(|line| line.split_once(':').map(|(_, v)| v.to_string()).or_else(|| Some(line.to_string())))
                .collect::<Vec<_>>()
                .join(" ");
            contains(values.as_bytes(), value)
        }
        Criterion::Body(value) => contains(mime::split(raw.unwrap_or(&[])).1, value),
        Criterion::Text(value) => contains(raw.unwrap_or(&[]), value),
    }
}
