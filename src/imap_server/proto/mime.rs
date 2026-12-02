//! The content of a message for FETCH (#932): its header and body, the
//! header fields asked for, the parts by number, BODYSTRUCTURE and ENVELOPE,
//! from the RFC 822 bytes.
use mailparse::{parse_mail, ParsedMail};

use super::parse::{nstring, string};

/// The header with its blank line, and the body.
pub fn split(raw: &[u8]) -> (&[u8], &[u8]) {
    if let Some(i) = find(raw, b"\r\n\r\n") {
        (&raw[..i + 4], &raw[i + 4..])
    } else if let Some(i) = find(raw, b"\n\n") {
        (&raw[..i + 2], &raw[i + 2..])
    } else {
        (raw, &[])
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// The fields of a header whose name is (or, NOT, is not) in NAMES, folded
/// lines kept, then the blank line.
pub fn header_fields(header: &[u8], names: &[String], not: bool) -> Vec<u8> {
    let text = String::from_utf8_lossy(header);
    let mut out = String::new();
    let mut keep = false;
    for line in text.split_inclusive('\n') {
        let bare = line.trim_end_matches(['\r', '\n']);
        if bare.is_empty() {
            break;
        }
        if !line.starts_with([' ', '\t']) {
            let name = bare.split(':').next().unwrap_or("").trim();
            keep = names.iter().any(|n| n.eq_ignore_ascii_case(name)) != not;
        }
        if keep {
            out.push_str(bare);
            out.push_str("\r\n");
        }
    }
    out.push_str("\r\n");
    out.into_bytes()
}

/// A section of BODY[] (RFC 3501 6.4.5): "", HEADER, HEADER.FIELDS (...),
/// HEADER.FIELDS.NOT (...), TEXT, or part numbers with MIME, HEADER, TEXT.
/// Part 1 of a message that is not multipart is its body.
pub fn section(raw: &[u8], spec: &str) -> Option<Vec<u8>> {
    let spec = spec.trim();
    let upper = spec.to_ascii_uppercase();
    let (path, rest) = split_path(&upper);
    if path.is_empty() {
        return message_section(raw, &rest, spec);
    }
    let mut container = raw.to_vec();
    for (depth, number) in path.iter().enumerate() {
        let parsed = parse_mail(&container).ok()?;
        let part = if parsed.subparts.is_empty() {
            if *number != 1 {
                return None;
            }
            container.clone()
        } else {
            parsed.subparts.get(number - 1)?.raw_bytes.to_vec()
        };
        let embedded = parse_mail(&part).ok()?.ctype.mimetype.eq_ignore_ascii_case("message/rfc822");
        if depth + 1 == path.len() {
            return match rest.as_str() {
                "" => Some(split(&part).1.to_vec()),
                "MIME" => Some(split(&part).0.to_vec()),
                _ if embedded => message_section(split(&part).1, &rest, spec),
                _ => None,
            };
        }
        container = if embedded { split(&part).1.to_vec() } else { part };
    }
    None
}

fn split_path(spec: &str) -> (Vec<usize>, String) {
    let mut path = Vec::new();
    let mut rest = spec;
    while let Some(first) = rest.split('.').next() {
        match first.parse::<usize>() {
            Ok(n) if n > 0 => {
                path.push(n);
                rest = rest[first.len()..].trim_start_matches('.');
            }
            _ => break,
        }
        if rest.is_empty() {
            break;
        }
    }
    (path, rest.to_string())
}

fn message_section(message: &[u8], rest: &str, original: &str) -> Option<Vec<u8>> {
    let (header, body) = split(message);
    match rest {
        "" => Some(message.to_vec()),
        "HEADER" => Some(header.to_vec()),
        "TEXT" => Some(body.to_vec()),
        _ if rest.starts_with("HEADER.FIELDS") => {
            let not = rest.starts_with("HEADER.FIELDS.NOT");
            let open = original.find('(')?;
            let close = original.rfind(')')?;
            let names: Vec<String> = original[open + 1..close].split_whitespace().map(|n| n.trim_matches('"').to_string()).collect();
            Some(header_fields(header, &names, not))
        }
        _ => None,
    }
}

fn params(part: &ParsedMail) -> String {
    let mut items: Vec<String> = Vec::new();
    if part.ctype.mimetype.starts_with("text/") || part.ctype.params.contains_key("charset") {
        items.push(format!("\"CHARSET\" {}", string(&part.ctype.charset)));
    }
    for (key, value) in &part.ctype.params {
        if key.eq_ignore_ascii_case("charset") {
            continue;
        }
        items.push(format!("{} {}", string(&key.to_ascii_uppercase()), string(value)));
    }
    if items.is_empty() {
        "NIL".to_string()
    } else {
        format!("({})", items.join(" "))
    }
}

fn header(part: &ParsedMail, name: &str) -> Option<String> {
    part.headers.iter().find(|h| h.get_key().eq_ignore_ascii_case(name)).map(|h| h.get_value())
}

fn disposition(part: &ParsedMail) -> String {
    let Some(value) = header(part, "Content-Disposition") else {
        return "NIL".to_string();
    };
    let parsed = mailparse::parse_content_disposition(&value);
    let kind = match parsed.disposition {
        mailparse::DispositionType::Inline => "INLINE".to_string(),
        mailparse::DispositionType::Attachment => "ATTACHMENT".to_string(),
        mailparse::DispositionType::FormData => "FORM-DATA".to_string(),
        mailparse::DispositionType::Extension(other) => other.to_ascii_uppercase(),
    };
    let list: Vec<String> = parsed.params.iter().map(|(k, v)| format!("{} {}", string(&k.to_ascii_uppercase()), string(v))).collect();
    let list = if list.is_empty() { "NIL".to_string() } else { format!("({})", list.join(" ")) };
    format!("({} {})", string(&kind), list)
}

fn structure(part: &ParsedMail, extensible: bool) -> String {
    let (kind, subtype) = part.ctype.mimetype.split_once('/').unwrap_or(("text", "plain"));
    if !part.subparts.is_empty() {
        let children: String = part.subparts.iter().map(|p| structure(p, extensible)).collect();
        let mut out = format!("({} {}", children, string(&subtype.to_ascii_uppercase()));
        if extensible {
            out.push_str(&format!(" {} NIL NIL NIL", params(part)));
        }
        out.push(')');
        return out;
    }
    let (_, body) = split(part.raw_bytes);
    let encoding = header(part, "Content-Transfer-Encoding").unwrap_or_else(|| "7BIT".to_string());
    let mut out = format!(
        "({} {} {} {} {} {} {}",
        string(&kind.to_ascii_uppercase()),
        string(&subtype.to_ascii_uppercase()),
        params(part),
        nstring(header(part, "Content-ID").as_deref()),
        nstring(header(part, "Content-Description").as_deref()),
        string(&encoding.trim().to_ascii_uppercase()),
        body.len()
    );
    if kind.eq_ignore_ascii_case("message") && subtype.eq_ignore_ascii_case("rfc822") {
        if let Ok(inner) = parse_mail(body) {
            out.push_str(&format!(" {} {}", envelope_of(&inner), structure(&inner, extensible)));
        }
        out.push_str(&format!(" {}", lines(body)));
    } else if kind.eq_ignore_ascii_case("text") {
        out.push_str(&format!(" {}", lines(body)));
    }
    if extensible {
        out.push_str(&format!(" NIL {} NIL NIL", disposition(part)));
    }
    out.push(')');
    out
}

fn lines(body: &[u8]) -> usize {
    body.iter().filter(|b| **b == b'\n').count()
}

/// BODYSTRUCTURE (extensible) or BODY (not), RFC 3501 7.4.2.
pub fn bodystructure(raw: &[u8], extensible: bool) -> String {
    match parse_mail(raw) {
        Ok(parsed) => structure(&parsed, extensible),
        Err(_) => format!("(\"TEXT\" \"PLAIN\" (\"CHARSET\" \"us-ascii\") NIL NIL \"7BIT\" {} {})", split(raw).1.len(), lines(split(raw).1)),
    }
}

fn addresses(part: &ParsedMail, name: &str) -> String {
    let Some(h) = part.headers.iter().find(|h| h.get_key().eq_ignore_ascii_case(name)) else {
        return "NIL".to_string();
    };
    let Ok(list) = mailparse::addrparse_header(h) else {
        return "NIL".to_string();
    };
    let mut out = Vec::new();
    for addr in list.iter() {
        let singles: Vec<&mailparse::SingleInfo> = match addr {
            mailparse::MailAddr::Single(s) => vec![s],
            mailparse::MailAddr::Group(g) => g.addrs.iter().collect(),
        };
        for single in singles {
            let (mailbox, host) = single.addr.split_once('@').unwrap_or((single.addr.as_str(), ""));
            out.push(format!("({} NIL {} {})", nstring(single.display_name.as_deref()), string(mailbox), string(host)));
        }
    }
    if out.is_empty() {
        "NIL".to_string()
    } else {
        format!("({})", out.join(""))
    }
}

fn envelope_of(part: &ParsedMail) -> String {
    let from = addresses(part, "From");
    let sender = match addresses(part, "Sender") {
        nil if nil == "NIL" => from.clone(),
        other => other,
    };
    let reply_to = match addresses(part, "Reply-To") {
        nil if nil == "NIL" => from.clone(),
        other => other,
    };
    format!(
        "({} {} {} {} {} {} {} {} {} {})",
        nstring(header(part, "Date").as_deref()),
        nstring(header(part, "Subject").as_deref()),
        from,
        sender,
        reply_to,
        addresses(part, "To"),
        addresses(part, "Cc"),
        addresses(part, "Bcc"),
        nstring(header(part, "In-Reply-To").as_deref()),
        nstring(header(part, "Message-ID").as_deref())
    )
}

pub fn envelope(raw: &[u8]) -> String {
    match parse_mail(raw) {
        Ok(parsed) => envelope_of(&parsed),
        Err(_) => "(NIL NIL NIL NIL NIL NIL NIL NIL NIL NIL)".to_string(),
    }
}

/// The RFC 822 bytes of a stored message: its headers and its body, lines
/// in CRLF. A message stored without headers gets From, To, Subject, Date,
/// Message-ID and a Content-Type guessed from its body.
pub fn render(headers: &[(String, String)], body: &str, fallback: &Fallback) -> Vec<u8> {
    let mut out = String::new();
    if headers.is_empty() {
        out.push_str(&format!("From: {}\r\nTo: {}\r\nSubject: {}\r\nDate: {}\r\nMessage-ID: <{}>\r\nMIME-Version: 1.0\r\n",
            fallback.from, fallback.to, fallback.subject, fallback.date.to_rfc2822(), fallback.id.trim_matches(['<', '>'])));
        let first = body.lines().next().unwrap_or("").trim();
        if let Some(boundary) = first.strip_prefix("--").filter(|b| !b.is_empty()) {
            out.push_str(&format!("Content-Type: multipart/mixed; boundary=\"{}\"\r\n", boundary));
        } else if body.contains("</") || body.to_ascii_lowercase().contains("<html") {
            out.push_str("Content-Type: text/html; charset=utf-8\r\n");
        } else {
            out.push_str("Content-Type: text/plain; charset=utf-8\r\n");
        }
    } else {
        for (name, value) in headers {
            out.push_str(&format!("{}: {}\r\n", name, value));
        }
    }
    out.push_str("\r\n");
    out.push_str(&crlf(body));
    out.into_bytes()
}

pub struct Fallback {
    pub id: String,
    pub from: String,
    pub to: String,
    pub subject: String,
    pub date: chrono::DateTime<chrono::Utc>,
}

fn crlf(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + text.len() / 32);
    let mut previous = '\0';
    for c in text.chars() {
        if c == '\n' && previous != '\r' {
            out.push('\r');
        }
        out.push(c);
        previous = c;
    }
    out
}
