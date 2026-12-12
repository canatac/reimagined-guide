//! Links and one-time codes found in an email body (plain text or HTML).

/// The `http(s)://` links, in order, without duplicates.
pub fn links(body: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut rest = body;
    while let Some(start) = rest.find("http") {
        let tail = &rest[start..];
        let is_link = tail.starts_with("https://") || tail.starts_with("http://");
        let end = tail
            .find(|c: char| c.is_whitespace() || "\"'<>()[]".contains(c))
            .unwrap_or(tail.len());
        let link = tail[..end].trim_end_matches(['.', ',', ';', ':']).replace("&amp;", "&");
        if is_link && !out.contains(&link) {
            out.push(link);
        }
        rest = &tail[end.max(4)..];
    }
    out
}

/// Text without HTML tags, links or `&...;` entities, so that colors, sizes and
/// URLs do not look like codes.
fn visible_text(body: &str) -> String {
    let mut text = String::with_capacity(body.len());
    let mut in_tag = false;
    for c in body.chars() {
        match c {
            '<' => in_tag = true,
            '>' if in_tag => {
                in_tag = false;
                text.push(' ');
            }
            _ if !in_tag => text.push(c),
            _ => {}
        }
    }
    text.split_whitespace()
        .filter(|w| !w.starts_with("http") && !(w.starts_with('&') && w.ends_with(';')))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Runs of 4 to 8 digits standing alone: the usual shape of one-time codes.
pub fn codes(body: &str) -> Vec<String> {
    let text = visible_text(body);
    let mut out: Vec<String> = Vec::new();
    for word in text.split(|c: char| !c.is_ascii_alphanumeric()) {
        let is_code = (4..=8).contains(&word.len()) && word.chars().all(|c| c.is_ascii_digit());
        if is_code && !out.iter().any(|c| c == word) {
            out.push(word.to_string());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn links_in_text_and_html() {
        let body = "Open https://app.test/verify?t=abc&amp;u=1. Or <a href=\"http://x.test/a\">here</a> \
                    or https://app.test/verify?t=abc&amp;u=1 again; httpx is not one.";
        assert_eq!(links(body), vec!["https://app.test/verify?t=abc&u=1", "http://x.test/a"]);
        assert!(links("no link here").is_empty());
    }

    #[test]
    fn codes_ignore_html_attributes_and_urls() {
        let body = "<td style=\"color:#123456;width:6000px\">Your code: <b>482913</b></td> \
                    https://app.test/r/99887766 Order 12, ref 2026-01-15, PIN 0042.";
        assert_eq!(codes(body), vec!["482913", "2026", "0042"]);
    }

    #[test]
    fn long_numbers_are_not_codes() {
        assert!(codes("Call +33123456789 or 123").is_empty());
    }
}
