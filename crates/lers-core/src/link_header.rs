//! Minimal `Link` header parsing (RFC 8288), enough to find alternate certificate chains
//! (RFC 8555 §7.4.2) and optional alternate chains (draft-ietf-plants-merkle-tree-certs-09 §9.1).

use http::HeaderMap;
use http::header::LINK;
use url::Url;

/// Returns the targets of every `Link` value whose relation types include `relation`.
///
/// Relation types compare case-insensitively (RFC 8288 §2.1.1), and relative targets are resolved
/// against `base`, the URL of the response (RFC 8288 §3.1). Malformed values are skipped.
pub(crate) fn targets(headers: &HeaderMap, relation: &str, base: &Url) -> Vec<Url> {
    headers
        .get_all(LINK)
        .iter()
        .filter_map(|field| field.to_str().ok())
        .flat_map(parse_field)
        .filter(|link| link.has_relation(relation))
        .filter_map(|link| base.join(link.target).ok())
        .collect()
}

/// One `link-value`: a target and the value of its first `rel` parameter.
#[derive(Debug, PartialEq, Eq)]
struct LinkValue<'field> {
    target: &'field str,
    rel: Option<String>,
}

impl LinkValue<'_> {
    fn has_relation(&self, relation: &str) -> bool {
        self.rel.as_deref().is_some_and(|rel| {
            rel.split_ascii_whitespace()
                .any(|kind| kind.eq_ignore_ascii_case(relation))
        })
    }
}

/// Parses one header field: `#link-value`, where `link-value = "<" URI-Reference ">" *( OWS ";"
/// OWS link-param )`.
fn parse_field(field: &str) -> Vec<LinkValue<'_>> {
    let mut links = Vec::new();
    let mut rest = field;
    loop {
        rest = rest.trim_start_matches(|c: char| c == ',' || is_whitespace(c));
        if rest.is_empty() {
            return links;
        }
        let Some(after_open) = rest.strip_prefix('<') else {
            rest = skip_past_comma(rest);
            continue;
        };
        let Some((target, after_target)) = after_open.split_once('>') else {
            return links;
        };
        let (rel, after_params) = parse_params(after_target);
        links.push(LinkValue {
            target: target.trim(),
            rel,
        });
        rest = after_params;
    }
}

/// Parses `*( OWS ";" OWS link-param )`, returning the first `rel` value and the input after the
/// comma that ends this `link-value`.
fn parse_params(mut input: &str) -> (Option<String>, &str) {
    let mut rel = None;
    loop {
        input = input.trim_start_matches(is_whitespace);
        let Some(after_semicolon) = input.strip_prefix(';') else {
            return (rel, skip_past_comma(input));
        };
        let param = after_semicolon.trim_start_matches(is_whitespace);
        let name_end = param
            .find(|c: char| matches!(c, '=' | ';' | ',') || is_whitespace(c))
            .unwrap_or(param.len());
        let (name, after_name) = param.split_at(name_end);
        let after_name = after_name.trim_start_matches(is_whitespace);
        let (value, after_value) = match after_name.strip_prefix('=') {
            Some(after_equals) => parse_value(after_equals.trim_start_matches(is_whitespace)),
            None => (String::new(), after_name),
        };
        // RFC 8288 §3.3: occurrences of `rel` after the first are ignored.
        if rel.is_none() && name.eq_ignore_ascii_case("rel") {
            rel = Some(value);
        }
        input = after_value;
    }
}

/// Parses a parameter value: a `quoted-string` (with `quoted-pair` escapes) or a `token`.
fn parse_value(input: &str) -> (String, &str) {
    let Some(quoted) = input.strip_prefix('"') else {
        let end = input
            .find(|c: char| matches!(c, ';' | ',') || is_whitespace(c))
            .unwrap_or(input.len());
        let (token, rest) = input.split_at(end);
        return (token.to_owned(), rest);
    };
    let mut value = String::new();
    let mut chars = quoted.char_indices();
    while let Some((index, c)) = chars.next() {
        match c {
            '"' => return (value, &quoted[index + c.len_utf8()..]),
            '\\' => value.extend(chars.next().map(|(_, escaped)| escaped)),
            _ => value.push(c),
        }
    }
    // An unterminated quoted string runs to the end of the field.
    (value, "")
}

/// Returns the input after the next comma that is not inside a quoted string.
fn skip_past_comma(input: &str) -> &str {
    let mut quoted = false;
    let mut escaped = false;
    for (index, c) in input.char_indices() {
        match c {
            _ if escaped => escaped = false,
            '\\' if quoted => escaped = true,
            '"' => quoted = !quoted,
            ',' if !quoted => return &input[index + c.len_utf8()..],
            _ => {}
        }
    }
    ""
}

/// Optional whitespace (`OWS`, RFC 9110 §5.6.3).
fn is_whitespace(c: char) -> bool {
    c == ' ' || c == '\t'
}

#[cfg(test)]
mod tests {
    use http::HeaderValue;

    use super::*;

    fn headers(fields: &[&'static str]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for field in fields {
            headers.append(LINK, HeaderValue::from_static(field));
        }
        headers
    }

    fn alternates(fields: &[&'static str]) -> Vec<String> {
        let base = Url::parse("https://ca.test/acme/cert/1").unwrap();
        targets(&headers(fields), "alternate", &base)
            .into_iter()
            .map(String::from)
            .collect()
    }

    #[test]
    fn finds_alternates_across_and_within_fields() {
        assert_eq!(
            alternates(&[
                r#"<https://ca.test/directory>;rel="index""#,
                r#"<https://ca.test/acme/cert/1/1>;rel="alternate", <https://ca.test/acme/cert/1/2>; rel=alternate"#,
            ]),
            [
                "https://ca.test/acme/cert/1/1",
                "https://ca.test/acme/cert/1/2"
            ]
        );
    }

    #[test]
    fn resolves_relative_targets_against_the_response_url() {
        assert_eq!(
            alternates(&[r#"</acme/cert/1/1>;rel="alternate", <2>;rel="alternate""#]),
            [
                "https://ca.test/acme/cert/1/1",
                "https://ca.test/acme/cert/2"
            ]
        );
    }

    #[test]
    fn matches_any_relation_type_case_insensitively() {
        assert_eq!(
            alternates(&[r#"<https://ca.test/a,b>; rel="up ALTERNATE""#]),
            ["https://ca.test/a,b"]
        );
    }

    #[test]
    fn skips_quoted_commas_and_malformed_values() {
        assert_eq!(
            alternates(&[
                r#"junk, <https://ca.test/x>; title="a, \"b\""; rel=alternate, <https://ca.test/y>"#,
            ]),
            ["https://ca.test/x"]
        );
    }

    #[test]
    fn only_the_first_rel_parameter_counts() {
        assert_eq!(
            parse_field(r#"<https://ca.test/z>; rel="index"; rel="alternate""#),
            [LinkValue {
                target: "https://ca.test/z",
                rel: Some("index".to_owned()),
            }]
        );
    }
}
