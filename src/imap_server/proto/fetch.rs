//! FETCH (#932, RFC 3501 6.4.5 and 7.4.2): the items asked for and their
//! response, in bytes (a body may hold any byte).
use super::mime;
use super::parse::Token;
use super::store::MessageMeta;

#[derive(Debug, Clone, PartialEq)]
pub enum Item {
    Uid,
    Flags,
    Size,
    InternalDate,
    Envelope,
    BodyStructure,
    Body,
    Rfc822,
    Rfc822Header,
    Rfc822Text,
    Section { peek: bool, spec: String, partial: Option<(usize, usize)> },
}

impl Item {
    pub fn needs_content(&self) -> bool {
        !matches!(self, Item::Uid | Item::Flags | Item::Size | Item::InternalDate)
    }

    /// A body read that is not a PEEK marks the message \Seen.
    pub fn sets_seen(&self) -> bool {
        matches!(self, Item::Rfc822 | Item::Rfc822Text | Item::Section { peek: false, .. })
    }
}

fn parse_item(atom: &str) -> Option<Vec<Item>> {
    let upper = atom.to_ascii_uppercase();
    let simple = match upper.as_str() {
        "UID" => Some(Item::Uid),
        "FLAGS" => Some(Item::Flags),
        "RFC822.SIZE" => Some(Item::Size),
        "INTERNALDATE" => Some(Item::InternalDate),
        "ENVELOPE" => Some(Item::Envelope),
        "BODYSTRUCTURE" => Some(Item::BodyStructure),
        "BODY" => Some(Item::Body),
        "RFC822" => Some(Item::Rfc822),
        "RFC822.HEADER" => Some(Item::Rfc822Header),
        "RFC822.TEXT" => Some(Item::Rfc822Text),
        "FAST" => return Some(vec![Item::Flags, Item::InternalDate, Item::Size]),
        "ALL" => return Some(vec![Item::Flags, Item::InternalDate, Item::Size, Item::Envelope]),
        "FULL" => return Some(vec![Item::Flags, Item::InternalDate, Item::Size, Item::Envelope, Item::Body]),
        _ => None,
    };
    if let Some(item) = simple {
        return Some(vec![item]);
    }
    let peek = upper.starts_with("BODY.PEEK[");
    if !peek && !upper.starts_with("BODY[") {
        return None;
    }
    let open = atom.find('[')?;
    let close = atom.rfind(']')?;
    let spec = atom[open + 1..close].to_string();
    let rest = &atom[close + 1..];
    let partial = if rest.is_empty() {
        None
    } else {
        let inner = rest.strip_prefix('<')?.strip_suffix('>')?;
        let (start, length) = inner.split_once('.')?;
        Some((start.parse().ok()?, length.parse().ok()?))
    };
    Some(vec![Item::Section { peek, spec, partial }])
}

/// The items of a FETCH: one item or macro, or a parenthesized list.
pub fn parse_items(tokens: &[Token]) -> Option<Vec<Item>> {
    let mut items = Vec::new();
    let atoms: Vec<&Token> = match tokens.first()? {
        Token::Open => tokens[1..].iter().take_while(|t| **t != Token::Close).collect(),
        _ => tokens.iter().take(1).collect(),
    };
    for token in atoms {
        match token {
            Token::Atom(atom) => items.extend(parse_item(atom)?),
            _ => return None,
        }
    }
    if items.is_empty() {
        None
    } else {
        Some(items)
    }
}

pub fn flags(flags: &[String]) -> String {
    format!("({})", flags.join(" "))
}

pub fn internal_date(meta: &MessageMeta) -> String {
    format!("\"{}\"", meta.internal_date.format("%d-%b-%Y %H:%M:%S +0000"))
}

fn literal(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(format!("{{{}}}\r\n", bytes.len()).as_bytes());
    out.extend_from_slice(bytes);
}

/// One item of the response, appended to OUT; RAW is the message when an
/// item needs it.
pub fn render(out: &mut Vec<u8>, item: &Item, meta: &MessageMeta, raw: Option<&[u8]>) {
    let raw = raw.unwrap_or(&[]);
    match item {
        Item::Uid => out.extend_from_slice(format!("UID {}", meta.uid).as_bytes()),
        Item::Flags => out.extend_from_slice(format!("FLAGS {}", flags(&meta.flags)).as_bytes()),
        Item::Size => out.extend_from_slice(format!("RFC822.SIZE {}", meta.size).as_bytes()),
        Item::InternalDate => out.extend_from_slice(format!("INTERNALDATE {}", internal_date(meta)).as_bytes()),
        Item::Envelope => out.extend_from_slice(format!("ENVELOPE {}", mime::envelope(raw)).as_bytes()),
        Item::BodyStructure => out.extend_from_slice(format!("BODYSTRUCTURE {}", mime::bodystructure(raw, true)).as_bytes()),
        Item::Body => out.extend_from_slice(format!("BODY {}", mime::bodystructure(raw, false)).as_bytes()),
        Item::Rfc822 => {
            out.extend_from_slice(b"RFC822 ");
            literal(out, raw);
        }
        Item::Rfc822Header => {
            out.extend_from_slice(b"RFC822.HEADER ");
            literal(out, mime::split(raw).0);
        }
        Item::Rfc822Text => {
            out.extend_from_slice(b"RFC822.TEXT ");
            literal(out, mime::split(raw).1);
        }
        Item::Section { spec, partial, .. } => {
            let content = mime::section(raw, spec);
            match partial {
                Some((start, length)) => {
                    out.extend_from_slice(format!("BODY[{}]<{}> ", spec, start).as_bytes());
                    match content {
                        Some(bytes) => {
                            let from = (*start).min(bytes.len());
                            let to = from.saturating_add(*length).min(bytes.len());
                            literal(out, &bytes[from..to]);
                        }
                        None => out.extend_from_slice(b"NIL"),
                    }
                }
                None => {
                    out.extend_from_slice(format!("BODY[{}] ", spec).as_bytes());
                    match content {
                        Some(bytes) => literal(out, &bytes),
                        None => out.extend_from_slice(b"NIL"),
                    }
                }
            }
        }
    }
}
