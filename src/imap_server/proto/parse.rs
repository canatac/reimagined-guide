//! Commands of a client (#932): the line and its literals made into tokens,
//! sequence sets, and the strings of the responses.

/// What the connection read for one command: text, and the literals `{n}`
/// read in between.
#[derive(Debug, Clone, PartialEq)]
pub enum Part {
    Text(String),
    Literal(Vec<u8>),
}

#[derive(Debug, Clone, PartialEq)]
pub enum Token {
    /// An atom; a fetch item keeps its section with spaces, as
    /// `BODY.PEEK[HEADER.FIELDS (From To)]<0.100>`.
    Atom(String),
    Quoted(String),
    Literal(Vec<u8>),
    Open,
    Close,
}

impl Token {
    /// An astring (RFC 3501): atom, quoted string or literal.
    pub fn text(&self) -> Option<String> {
        match self {
            Token::Atom(s) | Token::Quoted(s) => Some(s.clone()),
            Token::Literal(bytes) => Some(String::from_utf8_lossy(bytes).into_owned()),
            _ => None,
        }
    }
}

fn tokenize_text(text: &str, out: &mut Vec<Token>) -> Result<(), String> {
    let chars: Vec<char> = text.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() {
            i += 1;
        } else if c == '(' {
            out.push(Token::Open);
            i += 1;
        } else if c == ')' {
            out.push(Token::Close);
            i += 1;
        } else if c == '"' {
            let mut s = String::new();
            i += 1;
            loop {
                match chars.get(i) {
                    None => return Err("unterminated quoted string".into()),
                    Some('"') => {
                        i += 1;
                        break;
                    }
                    Some('\\') => {
                        if let Some(next) = chars.get(i + 1) {
                            s.push(*next);
                        }
                        i += 2;
                    }
                    Some(other) => {
                        s.push(*other);
                        i += 1;
                    }
                }
            }
            out.push(Token::Quoted(s));
        } else {
            let mut s = String::new();
            let mut depth = 0usize;
            while i < chars.len() {
                let c = chars[i];
                if depth == 0 && (c.is_whitespace() || c == '(' || c == ')') {
                    break;
                }
                match c {
                    '[' => depth += 1,
                    ']' => depth = depth.saturating_sub(1),
                    _ => {}
                }
                s.push(c);
                i += 1;
            }
            out.push(Token::Atom(s));
        }
    }
    Ok(())
}

pub fn tokenize(parts: &[Part]) -> Result<Vec<Token>, String> {
    let mut out = Vec::new();
    for part in parts {
        match part {
            Part::Text(text) => tokenize_text(text, &mut out)?,
            Part::Literal(bytes) => out.push(Token::Literal(bytes.clone())),
        }
    }
    Ok(out)
}

/// The literal a line announces at its end: `{n}` (or `{n+}`), its size.
pub fn literal_size(line: &str) -> Option<usize> {
    let line = line.trim_end_matches(['\r', '\n']);
    let open = line.rfind('{')?;
    let inner = line[open + 1..].strip_suffix('}')?;
    inner.trim_end_matches('+').parse().ok()
}

/// A sequence set (RFC 3501 9) as inclusive ranges, `*` being MAX; None if
/// it is not one.
pub fn parse_set(set: &str, max: u32) -> Option<Vec<(u32, u32)>> {
    let number = |s: &str| -> Option<u32> {
        if s == "*" {
            Some(max)
        } else {
            s.parse::<u32>().ok().filter(|n| *n > 0)
        }
    };
    let mut ranges = Vec::new();
    for item in set.split(',') {
        let (a, b) = match item.split_once(':') {
            Some((a, b)) => (number(a)?, number(b)?),
            None => {
                let n = number(item)?;
                (n, n)
            }
        };
        ranges.push((a.min(b), a.max(b)));
    }
    if ranges.is_empty() {
        None
    } else {
        Some(ranges)
    }
}

pub fn in_set(ranges: &[(u32, u32)], n: u32) -> bool {
    ranges.iter().any(|(lo, hi)| *lo <= n && n <= *hi)
}

/// A string of a response: quoted when it can be, a literal otherwise.
pub fn string(s: &str) -> String {
    if s.bytes().all(|b| (0x20..0x7f).contains(&b)) {
        format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
    } else {
        format!("{{{}}}\r\n{}", s.len(), s)
    }
}

pub fn nstring(s: Option<&str>) -> String {
    match s {
        Some(s) => string(s),
        None => "NIL".to_string(),
    }
}

/// The flags of a parenthesized list or of a single atom.
pub fn flag_list(tokens: &[Token]) -> (Vec<String>, usize) {
    match tokens.first() {
        Some(Token::Open) => {
            let mut flags = Vec::new();
            let mut used = 1;
            for token in &tokens[1..] {
                used += 1;
                match token {
                    Token::Close => break,
                    other => flags.extend(other.text()),
                }
            }
            (flags, used)
        }
        Some(other) => (other.text().into_iter().collect(), 1),
        None => (Vec::new(), 0),
    }
}
