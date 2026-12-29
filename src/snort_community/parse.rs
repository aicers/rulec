//! Snort 3 syntax reader, based on the public rule language documentation.
//!
//! Public manuals: <https://github.com/snort3/snort3/blob/master/doc/user/snort_user.text>
//! and <https://github.com/snort3/snort3/blob/master/doc/user/http_inspect.txt>.
//! No Snort implementation source is used here.
use crate::et_open::{
    conditions,
    data::{self, Direction},
    parse::{Header, Pattern, Problems, Value, content, pcre, unescape},
};
use crate::{Blocklist, Rule, Source, reason};

// Recognized request headers at the start of a content fragment. Unknown names
// require a preceding CRLF so value fragments such as URI schemes stay values.
const REQUEST_HEADERS: &[&[u8]] = &[
    b"accept",
    b"accept-charset",
    b"accept-encoding",
    b"accept-language",
    b"access-control-request-headers",
    b"access-control-request-method",
    b"authorization",
    b"cache-control",
    b"connection",
    b"content-encoding",
    b"content-language",
    b"content-length",
    b"content-location",
    b"content-type",
    b"cookie",
    b"dnt",
    b"expect",
    b"forwarded",
    b"from",
    b"host",
    b"if-match",
    b"if-modified-since",
    b"if-none-match",
    b"if-range",
    b"if-unmodified-since",
    b"max-forwards",
    b"origin",
    b"pragma",
    b"proxy-authorization",
    b"range",
    b"referer",
    b"sec-fetch-dest",
    b"sec-fetch-mode",
    b"sec-fetch-site",
    b"sec-fetch-user",
    b"sec-websocket-extensions",
    b"sec-websocket-key",
    b"sec-websocket-protocol",
    b"sec-websocket-version",
    b"te",
    b"trailer",
    b"transfer-encoding",
    b"upgrade",
    b"upgrade-insecure-requests",
    b"user-agent",
    b"via",
    b"x-forwarded-for",
    b"x-forwarded-host",
    b"x-forwarded-proto",
    b"x-requested-with",
];

fn header(text: &str) -> Option<Header<'_>> {
    let head = text.split_once('(')?.0;
    let short: Vec<_> = head.split_whitespace().collect();
    if let [
        "alert" | "block" | "drop" | "log" | "pass" | "reject" | "react" | "rewrite",
        protocol,
    ] = short.as_slice()
    {
        return Some(Header {
            protocol,
            src_addr: "any",
            src_port: "any",
            dst_addr: "any",
            dst_port: "any",
            bidirectional: false,
        });
    }
    let text = text.split_once('(')?.0;
    let mut words = Vec::new();
    let mut depth = 0_u32;
    let mut start = None;
    for (index, ch) in text.char_indices() {
        if !ch.is_whitespace() && start.is_none() {
            start = Some(index);
        }
        match ch {
            '[' => depth += 1,
            ']' => depth = depth.checked_sub(1)?,
            _ => {}
        }
        if ch.is_whitespace()
            && depth == 0
            && let Some(begin) = start.take()
        {
            words.push(text.get(begin..index)?);
        }
    }
    if let Some(begin) = start {
        words.push(text.get(begin..)?);
    }
    let [
        action,
        protocol,
        src_addr,
        src_port,
        arrow,
        dst_addr,
        dst_port,
    ] = words.as_slice()
    else {
        return None;
    };
    if depth != 0
        || !matches!(
            *action,
            "alert" | "block" | "drop" | "log" | "pass" | "reject" | "react" | "rewrite"
        )
        || !matches!(*arrow, "->" | "<>")
    {
        return None;
    }
    Some(Header {
        protocol,
        src_addr,
        src_port,
        bidirectional: *arrow == "<>",
        dst_addr,
        dst_port,
    })
}

/// Splits delimiters outside quoted strings, preserving escaped quotes.
fn split(text: &str, delimiter: char) -> Option<Vec<&str>> {
    let (mut quoted, mut escaped, mut start) = (false, false, 0);
    let mut parts = Vec::new();
    for (i, c) in text.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match c {
            '\\' => escaped = true,
            '"' => quoted = !quoted,
            c if c == delimiter && !quoted => {
                parts.push(text.get(start..i)?.trim());
                start = i + 1;
            }
            _ => {}
        }
    }
    if quoted || escaped {
        return None;
    }
    parts.push(text.get(start..)?.trim());
    Some(parts)
}

pub(super) fn convert(bytes: &[u8], blocklist: &Blocklist) -> Result<(Rule, bool), String> {
    let text = std::str::from_utf8(bytes).map_err(|_| reason::FORMAT_ERROR.to_string())?;
    let mut header = header(text).ok_or_else(|| reason::FORMAT_ERROR.to_string())?;
    let body = text
        .split_once('(')
        .and_then(|(_, s)| s.trim_end().strip_suffix(')'))
        .ok_or_else(|| reason::FORMAT_ERROR.to_string())?;
    let parts = split(body, ';').ok_or_else(|| reason::FORMAT_ERROR.to_string())?;
    if parts.last() != Some(&"") {
        return Err(reason::FORMAT_ERROR.to_string());
    }
    let options: Vec<_> = parts
        .iter()
        .filter(|s| !s.is_empty())
        .map(|s| {
            s.split_once(':')
                .map_or((*s, ""), |(k, v)| (k.trim(), v.trim()))
        })
        .collect();
    if let Some(id) = options
        .iter()
        .find(|(k, _)| *k == "sid")
        .and_then(|(_, v)| v.parse::<u64>().ok())
        && blocklist.contains(Source::SnortCommunity, &id.to_string())
    {
        return Err(reason::BLOCKLIST.to_string());
    }
    if !options
        .iter()
        .filter(|(k, _)| *k == "metadata")
        .flat_map(|(_, v)| v.split(','))
        .any(|v| {
            let mut words = v.split_whitespace();
            words.next() == Some("policy")
                && matches!(words.next(), Some("connectivity-ips" | "balanced-ips"))
        })
    {
        return Err(reason::NOT_SELECTED.to_string());
    }
    if header.protocol != "http"
        && !options
            .iter()
            .filter(|(k, _)| *k == "service")
            .flat_map(|(_, v)| v.split(','))
            .any(|s| s.trim() == "http")
    {
        return Err(reason::OTHER_SERVICE.to_string());
    }
    // HTTP identification supersedes the transport and port header tests.
    header.protocol = "http";
    header.src_port = "any";
    header.dst_port = "any";
    let src = address(header.src_addr);
    let dst = address(header.dst_addr);
    header.src_addr = &src;
    header.dst_addr = &dst;
    let mut problems = Problems::default();
    if options.iter().any(|(key, _)| {
        !key.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
            || !key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    }) {
        problems.add(reason::FORMAT_ERROR);
    }
    let get = |key: &str| options.iter().find(|(k, _)| *k == key).map(|(_, v)| *v);
    for key in ["sid", "msg", "rev"] {
        if options.iter().filter(|(k, _)| *k == key).count() > 1 {
            problems.add(reason::FORMAT_ERROR);
        }
    }
    let title = get("msg").and_then(unescape);
    if get("msg").is_some() && title.is_none() {
        problems.add(reason::FORMAT_ERROR);
    }
    let sid = get("sid").and_then(|v| v.parse::<u64>().ok());
    if get("sid").is_some() && sid.is_none() {
        problems.add(reason::FORMAT_ERROR);
    }
    if get("rev").is_some_and(|v| v.parse::<u64>().is_err()) {
        problems.add(reason::FORMAT_ERROR);
    }
    if title.is_none() || sid.is_none() {
        problems.add(reason::MISSING_ATTRIBUTE);
    }

    let mut patterns: Vec<Pattern> = Vec::new();
    let mut buffers = Vec::new();
    let mut sizes = Vec::new();
    let mut sticky: Option<String> = None;
    let (mut request, mut response, mut first) = (false, false, true);
    let mut exceeds = false;
    for &(key, value) in &options {
        if let Some(buffer) = buffer(key, value) {
            match buffer {
                Ok(name) => {
                    sticky = Some(name.to_string());
                    buffers.push(name.to_string());
                }
                Err(()) => {
                    problems.named(reason::UNSUPPORTED_BUFFER, key);
                    sticky = None;
                }
            }
            first = true;
            continue;
        }
        match key {
            "pkt_data" => {
                sticky = None;
                first = true;
            }
            "content" | "pcre" => {
                let Some(args) = split(value, ',') else {
                    problems.add(reason::FORMAT_ERROR);
                    continue;
                };
                if key == "pcre" && args.len() != 1 {
                    problems.add(reason::FORMAT_ERROR);
                    continue;
                }
                let Some(value) = args.first() else {
                    problems.add(reason::FORMAT_ERROR);
                    continue;
                };
                let parsed = if key == "content" {
                    content(value).map(|(b, n)| (Value::Content(b), n))
                } else {
                    pcre(value)
                };
                let Some((mut value, negated)) = parsed else {
                    problems.add(reason::FORMAT_ERROR);
                    continue;
                };
                if let Value::Pcre { expression, flags } = &mut value {
                    if !flags
                        .chars()
                        .all(|c| matches!(c, 'i' | 'm' | 's' | 'R' | 'O'))
                    {
                        problems.add(reason::UNSUPPORTED_REGEX);
                    }
                    if first {
                        flags.retain(|c| c != 'R');
                    }
                    match repetition_exceeded(expression) {
                        Ok(over_limit) => exceeds |= over_limit,
                        Err(()) => problems.add(reason::UNSUPPORTED_REGEX),
                    }
                }
                let mut pattern = Pattern::new(sticky.clone(), value, negated);
                let mut positions = Vec::new();
                for arg in args.iter().skip(1) {
                    let (key, value) = arg
                        .split_once(char::is_whitespace)
                        .map_or((*arg, ""), |(k, v)| (k, v.trim()));
                    match key {
                        "nocase" if value.is_empty() => pattern.nocase = true,
                        "fast_pattern" => pattern.fast = true,
                        "fast_pattern_offset" | "fast_pattern_length" => {}
                        "offset" | "depth" | "distance" | "within" => {
                            if positions.contains(&key)
                                || positions.iter().any(|previous| {
                                    matches!(*previous, "offset" | "depth")
                                        != matches!(key, "offset" | "depth")
                                })
                            {
                                problems.add(reason::FORMAT_ERROR);
                            }
                            positions.push(key);
                            if let Ok(n) = value.parse::<i64>() {
                                exceeds |= n.unsigned_abs() > super::MAX_POSITION;
                                let key = if first {
                                    match key {
                                        "distance" => "offset",
                                        "within" => "depth",
                                        k => k,
                                    }
                                } else {
                                    key
                                };
                                if key == "distance" {
                                    pattern.distance = Some(n);
                                } else if let Ok(n) = u64::try_from(n) {
                                    match key {
                                        "offset" => pattern.offset = Some(n),
                                        "depth" => pattern.depth = Some(n),
                                        _ => pattern.within = Some(n),
                                    }
                                } else {
                                    problems.add(reason::UNSUPPORTED_REGEX);
                                }
                            } else {
                                problems.add(crate::et_open::parse::position_error(value));
                            }
                        }
                        _ => problems.named(reason::UNSUPPORTED_KEYWORD, key),
                    }
                }
                if pattern.relative() && (pattern.offset.is_some() || pattern.depth.is_some()) {
                    problems.add(reason::FORMAT_ERROR);
                }
                patterns.push(pattern);
                first = false;
            }
            "bufferlen" => {
                for modifier in value.split(',').skip(1) {
                    if modifier.trim() == "relative" {
                        problems.add(reason::PAYLOAD_OR_PACKET_CONDITION);
                    } else {
                        problems.add(reason::FORMAT_ERROR);
                    }
                }
                match length(value.split(',').next().unwrap_or_default()) {
                    Some(parts) => {
                        if let Some(name) = &sticky {
                            for part in parts {
                                sizes.push((name.clone(), part));
                            }
                        } else {
                            problems.add(reason::RAW_PAYLOAD);
                        }
                    }
                    None => problems.add(reason::FORMAT_ERROR),
                }
            }
            "flow" => {
                for word in value.split(',').map(str::trim) {
                    match word {
                        "to_server" | "from_client" => request = true,
                        "to_client" | "from_server" => response = true,
                        "established" | "not_established" | "stateless" | "only_stream"
                        | "no_stream" | "only_frag" | "no_frag" => {}
                        _ => problems.add(reason::FORMAT_ERROR),
                    }
                }
            }
            "flowbits" => problems.add(reason::NEEDS_STATE),
            k if k.starts_with("byte_") => problems.add(reason::PAYLOAD_OR_PACKET_CONDITION),
            k if k == "isdataat" || crate::et_open::parse::payload_or_packet_keyword(k) => {
                problems.add(reason::PAYLOAD_OR_PACKET_CONDITION)
            }
            "msg" | "sid" | "rev" | "metadata" | "service" | "classtype" | "priority"
            | "reference" | "detection_filter" | "gid" | "rem" => {}
            _ => problems.named(reason::UNSUPPORTED_KEYWORD, key),
        }
    }
    if !options
        .iter()
        .any(|(key, _)| matches!(*key, "content" | "pcre" | "bufferlen"))
    {
        problems.add(reason::PAYLOAD_OR_PACKET_CONDITION);
    }
    exceeds |= patterns.len() > super::MAX_PATTERNS;
    let mut kind = None;
    let mut buffer_request = false;
    let mut buffer_response = false;
    for name in &buffers {
        if let Some(buffer) = data::lookup(name, false) {
            if kind.is_some_and(|kind| kind != buffer.kind) {
                problems.add(reason::MIXED_KINDS);
            }
            kind = Some(buffer.kind);
            buffer_request |= buffer.direction == Direction::Request;
            buffer_response |= buffer.direction == Direction::Response;
        } else {
            problems.named(reason::UNSUPPORTED_BUFFER, name);
        }
    }
    if patterns.iter().any(|p| p.buffer.is_none()) {
        problems.add(reason::RAW_PAYLOAD);
    }
    let kind = "http";
    let direction = if request && response {
        problems.add(reason::MIXED_DIRECTIONS);
        Direction::Request
    } else if request {
        Direction::Request
    } else if response {
        Direction::Response
    } else if buffer_request && buffer_response {
        problems.add(reason::MIXED_DIRECTIONS);
        Direction::Request
    } else if buffer_request {
        Direction::Request
    } else if buffer_response {
        Direction::Response
    } else if buffers.is_empty() {
        Direction::None
    } else {
        Direction::Both
    };
    for name in &buffers {
        if let Some(buffer) = data::lookup(name, false) {
            if direction == Direction::Response && buffer.request_value_only {
                problems.add(reason::NO_RESPONSE_VALUE);
            } else if matches!(
                (direction, buffer.direction),
                (Direction::Request, Direction::Response)
                    | (Direction::Response, Direction::Request)
            ) {
                problems.add(reason::DIRECTION_MISMATCH);
            }
        }
    }
    // Header syntax and missing placeholders are checked even when an earlier
    // buffer problem exists, so a malformed address still wins by precedence.
    let mut detection = conditions::Detection::default();
    let condition = conditions::build(&mut detection, &header, &patterns, &sizes, direction, kind);
    if let Err(error) = &condition {
        problems.add(error);
    }
    if let Some(problem) = problems.first() {
        return Err(problem.to_string());
    }
    if exceeds {
        return Err(reason::LIMIT_EXCEEDED.to_string());
    }
    let condition = condition?;
    let sid = sid.ok_or_else(|| reason::MISSING_ATTRIBUTE.to_string())?;
    let title = title.ok_or_else(|| reason::MISSING_ATTRIBUTE.to_string())?;
    let mut yaml = format!(
        "title: {}\nsource: snort_community\nsource_rule_id: '{sid}'\nmodel: SnortSignature\nlicense: GPL-2.0\n",
        conditions::quote(&title)
    );
    if let Some(rev) = get("rev") {
        yaml.push_str(&format!("source_rule_rev: {rev}\n"));
    }
    if let Some(class) = get("classtype") {
        yaml.push_str(&format!("classification: {}\n", conditions::quote(class)));
    }
    yaml.push_str(&format!(
        "severity: {}\n",
        severity(get("priority"), get("classtype"))
    ));
    let references: Vec<_> = options
        .iter()
        .filter(|(k, _)| *k == "reference")
        .map(|(_, value)| {
            if let Some((kind, suffix)) = value.split_once(',')
                && let Some(prefix) = data::reference(kind.trim())
            {
                format!("{prefix}{}", suffix.trim())
            } else {
                value.to_string()
            }
        })
        .collect();
    let techniques: Vec<_> = options
        .iter()
        .filter(|(kind, _)| *kind == "reference")
        .filter_map(|(_, value)| technique(value))
        .collect();
    if !techniques.is_empty() {
        yaml.push_str(&format!(
            "techniques: [{}]\n",
            techniques
                .iter()
                .map(|s| conditions::quote(s))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if !references.is_empty() {
        yaml.push_str(&format!(
            "references: [{}]\n",
            references
                .iter()
                .map(|s| conditions::quote(s))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if let Some(bytes) = conditions::prefilter(&patterns) {
        yaml.push_str(&format!("prefilter: {}\n", conditions::byte_value(&bytes)));
    }
    yaml.push_str(&format!(
        "logsource:\n  category: {kind}\ndetection:\n{}  condition: {condition}\n",
        detection.yaml
    ));
    let rule = detection
        .read_rule(&yaml)
        .map_err(|error| error.reason().to_string())?;
    if patterns.iter().any(|p| {
        p.buffer.as_deref() == Some("http.header")
            && matches!(&p.value, Value::Content(bytes) if needs_header_as_sent(bytes))
    }) {
        // Compilation normally follows conversion. Check these rules before
        // dropping them so an existing regex rejection keeps its precedence.
        crate::compile::check_alone(&rule).map_err(|_| reason::UNSUPPORTED_REGEX.to_string())?;
        return Err(reason::NEEDS_HEADER_AS_SENT.to_string());
    }
    let partial_header = patterns.iter().any(|p| {
        p.buffer.as_deref() == Some("http.header")
            && matches!(&p.value, Value::Content(bytes) if conditions::partial_header(bytes))
    });
    Ok((rule, partial_header))
}

fn needs_header_as_sent(bytes: &[u8]) -> bool {
    let mut starts = std::iter::once(0).chain(
        bytes
            .windows(2)
            .enumerate()
            .filter(|(_, pair)| *pair == b"\r\n")
            .map(|(index, _)| index + 2),
    );
    starts.any(|start| {
        let Some(line) = bytes.get(start..) else {
            return false;
        };
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            return false;
        };
        let (name, rest) = line.split_at(colon);
        if name.is_empty()
            || !name.iter().all(|b| {
                b.is_ascii_alphanumeric()
                    || matches!(
                        b,
                        b'!' | b'#'
                            | b'$'
                            | b'%'
                            | b'&'
                            | b'\''
                            | b'*'
                            | b'+'
                            | b'-'
                            | b'.'
                            | b'^'
                            | b'_'
                            | b'`'
                            | b'|'
                            | b'~'
                    )
            })
            || (start == 0
                && !REQUEST_HEADERS
                    .iter()
                    .any(|known| name.eq_ignore_ascii_case(known)))
        {
            return false;
        }
        // `rest` starts with the colon found above. A colon alone or followed
        // by one trailing space does not constrain the value's first byte.
        match rest {
            b":" | b": " => false,
            [b':', b' ', first, ..] if !first.is_ascii_whitespace() => false,
            _ => true,
        }
    })
}

fn buffer(key: &str, value: &str) -> Option<Result<&'static str, ()>> {
    let name = match key {
        "http_method" => "http.method",
        "http_uri" => "http.uri",
        "http_raw_uri" => "http.uri.raw",
        "http_cookie" | "http_raw_cookie" => "http.cookie",
        "http_client_body" => "http.request_body",
        "http_stat_code" => "http.stat_code",
        "http_stat_msg" => "http.stat_msg",
        "file_data" => "file.data",
        "http_header" if value.is_empty() => "http.header",
        "http_header" => {
            let mut words = value.split_whitespace();
            if words.next() != Some("field") {
                return Some(Err(()));
            }
            let Some(field) = words.next() else {
                return Some(Err(()));
            };
            if words.next().is_some() {
                return Some(Err(()));
            }
            return Some(match field.to_ascii_lowercase().as_str() {
                "host" => Ok("http.host.raw"),
                "user-agent" => Ok("http.user_agent"),
                "content-type" => Ok("http.content_type"),
                "referer" => Ok("http.referer"),
                "accept" => Ok("http.accept"),
                "accept-encoding" => Ok("http.accept_enc"),
                "accept-language" => Ok("http.accept_lang"),
                "connection" => Ok("http.connection"),
                _ => Err(()),
            });
        }
        k if k.starts_with("http_") || matches!(k, "raw_data" | "js_data" | "vba_data") => {
            return Some(Err(()));
        }
        _ => return None,
    };
    Some(if value.is_empty() { Ok(name) } else { Err(()) })
}

fn address(value: &str) -> String {
    let mut out = String::new();
    let mut chars = value.chars().peekable();
    while let Some(c) = chars.next() {
        out.push(c);
        if c == '$' {
            let mut name = String::new();
            while chars
                .peek()
                .is_some_and(|c| c.is_ascii_alphanumeric() || *c == '_')
            {
                if let Some(c) = chars.next() {
                    name.push(c);
                }
            }
            out.push_str(match name.as_str() {
                "HTTP_SERVERS" | "SMTP_SERVERS" | "SQL_SERVERS" | "DNS_SERVERS"
                | "TELNET_SERVERS" | "FTP_SERVERS" | "SIP_SERVERS" | "SSH_SERVERS" => "HOME_NET",
                "HOME_NET" | "EXTERNAL_NET" => &name,
                _ => "SNORT_UNRESOLVED_ADDRESS",
            });
        }
    }
    out
}

fn length(value: &str) -> Option<Vec<String>> {
    for (separator, low_op, high_op) in [("<=>", ">=", "<="), ("<>", ">", "<")] {
        if let Some((a, b)) = value.split_once(separator) {
            let a = a.trim().parse::<u64>().ok()?;
            let b = b.trim().parse::<u64>().ok()?;
            return (a <= b).then(|| vec![format!("{low_op}{a}"), format!("{high_op}{b}")]);
        }
    }
    let value = value.trim();
    let (operator, number) = [">=", "<=", "!=", ">", "<", "!", "="]
        .into_iter()
        .find_map(|operator| value.strip_prefix(operator).map(|n| (operator, n.trim())))
        .unwrap_or(("", value));
    let number = number.parse::<u64>().ok()?;
    Some(vec![format!("{operator}{number}")])
}

/// Extract only URL references whose authority is the MITRE host itself.
fn technique(reference: &str) -> Option<String> {
    let (kind, value) = reference.split_once(',')?;
    if kind.trim() != "url" {
        return None;
    }
    let value = value.trim();
    let path = value
        .strip_prefix("https://")
        .or_else(|| value.strip_prefix("http://"))
        .unwrap_or(value)
        .strip_prefix("attack.mitre.org/techniques/")?;
    let technique = path.trim_end_matches('/').replace('/', ".");
    let rest = technique.strip_prefix('T')?;
    let (main, sub) = rest
        .split_once('.')
        .map_or((rest, None), |(a, b)| (a, Some(b)));
    (main.len() == 4
        && main.bytes().all(|b| b.is_ascii_digit())
        && sub.is_none_or(|s| s.len() == 3 && s.bytes().all(|b| b.is_ascii_digit())))
    .then_some(technique)
}

/// Lex the PCRE constructs that can hide braces, rather than interpreting
/// every numeric brace as a repeat. Uncertain syntax is rejected, leaving
/// full regex validation to vectorscan after the limits have been checked.
fn repetition_exceeded(expression: &str) -> Result<bool, ()> {
    let (mut quoted, mut class, mut class_start) = (false, false, false);
    let mut extended = false;
    let mut groups = Vec::new();
    let mut exceeds = false;
    let mut chars = expression.chars().peekable();
    while let Some(c) = chars.next() {
        if quoted {
            if c == '\\' && chars.next_if_eq(&'E').is_some() {
                quoted = false;
            }
            continue;
        }
        if c == '\\' {
            match chars.next() {
                Some('Q') => quoted = true,
                Some('c') => {
                    // A control escape includes the following character, even syntax.
                    chars.next().ok_or(())?;
                }
                Some('x' | 'o' | 'g' | 'k' | 'p' | 'P' | 'N') => {
                    if chars.next_if_eq(&'{').is_some() {
                        // Character codes, properties and references are not repeats.
                        if !chars.by_ref().any(|c| c == '}') {
                            return Err(());
                        }
                    }
                }
                Some(_) => {}
                None => return Err(()),
            }
            class_start = false;
            continue;
        }
        if class {
            if c == '[' && chars.peek() == Some(&':') {
                let mut posix = chars.clone();
                posix.next();
                while let Some(c) = posix.next() {
                    if c == ':' && posix.next_if_eq(&']').is_some() {
                        chars = posix;
                        break;
                    }
                    if c == ']' {
                        // Without a matching :], [: is ordinary class text.
                        break;
                    }
                }
            }
            if c == ']' && !class_start {
                class = false;
            }
            class_start = false;
            continue;
        }
        match c {
            '#' if extended => {
                // vectorscan does not support extended-mode line comments.
                // Reject before a comment's text can influence limit checks.
                return Err(());
            }
            '(' => {
                if chars.next_if_eq(&'?').is_some() {
                    if chars.next_if_eq(&'#').is_some() {
                        if !chars.by_ref().any(|c| c == ')') {
                            return Err(());
                        }
                        continue;
                    }
                    if chars.next_if_eq(&'P').is_some() {
                        if chars.next_if_eq(&'<').is_none() {
                            return Err(());
                        }
                        groups.push(extended);
                        continue;
                    }
                    if chars
                        .peek()
                        .is_some_and(|c| c.is_ascii_alphabetic() || *c == '-')
                    {
                        let mut mode = extended;
                        let mut enable = true;
                        while let Some(c) = chars.peek().copied() {
                            match c {
                                '-' => enable = false,
                                'x' => mode = enable,
                                'i' | 'm' | 's' | 'U' | 'J' => {}
                                ':' | ')' => break,
                                _ => return Err(()),
                            }
                            chars.next();
                        }
                        match chars.next() {
                            Some(':') => groups.push(extended),
                            Some(')') => {
                                extended = mode;
                                continue;
                            }
                            _ => return Err(()),
                        }
                        extended = mode;
                        continue;
                    }
                    // Conditional/branch-reset/recursive syntax is outside this lexer.
                    if !matches!(chars.peek(), Some(':' | '=' | '!' | '<' | '>' | '\'')) {
                        return Err(());
                    }
                }
                groups.push(extended);
            }
            ')' => extended = groups.pop().ok_or(())?,
            '[' => {
                class = true;
                class_start = true;
                let _ = chars.next_if_eq(&'^');
            }
            '{' => {
                let mut bounds = chars.clone();
                let mut count = String::new();
                let mut closed = false;
                for c in bounds.by_ref() {
                    if c == '}' {
                        closed = true;
                        break;
                    }
                    if !c.is_ascii_digit() && c != ',' && !c.is_ascii_whitespace() {
                        break;
                    }
                    count.push(c);
                }
                let numeric = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
                let valid = count.split_once(',').map_or_else(
                    || numeric(&count),
                    |(low, high)| numeric(low) && (high.is_empty() || numeric(high)),
                );
                if closed && !valid && count.bytes().any(|b| b.is_ascii_digit()) {
                    // PCRE versions disagree on omitted lower bounds and spaces.
                    return Err(());
                }
                if closed && valid {
                    chars = bounds;
                    exceeds |= count
                        .split(',')
                        .filter(|s| !s.is_empty())
                        .any(|s| s.parse::<u64>().map_or(true, |n| n > super::MAX_REPETITION));
                }
            }
            _ => {}
        }
    }
    if class || !groups.is_empty() {
        return Err(());
    }
    Ok(exceeds)
}

fn severity(priority: Option<&str>, class: Option<&str>) -> &'static str {
    if let Some(n) = priority.and_then(|p| p.parse::<u64>().ok()) {
        return match n {
            1 => "Major",
            2 => "Minor",
            _ => "Informational",
        };
    }
    match class.unwrap_or_default() {
        "attempted-user"
        | "unsuccessful-user"
        | "successful-user"
        | "attempted-admin"
        | "successful-admin"
        | "shellcode-detect"
        | "trojan-activity"
        | "web-application-attack"
        | "inappropriate-content"
        | "file-format"
        | "malware-cnc"
        | "client-side-exploit" => "Major",
        "not-suspicious"
        | "unknown"
        | "string-detect"
        | "network-scan"
        | "protocol-command-decode"
        | "misc-activity"
        | "icmp-event"
        | "tcp-connection" => "Informational",
        _ => "Minor",
    }
}
