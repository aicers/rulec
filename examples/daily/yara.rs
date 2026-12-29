//! Private-source audit with an explicit public projection.
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{Cursor, Read},
    path::Path,
    time::{Duration, Instant},
};

use serde_json::{Value, json};
use yara_x_parser::{
    Parser,
    ast::{
        AST, Expr, MetaValue, WithSpan,
        dfs::{DFSContext, DFSEvent, DFSIter},
    },
    cst::{CSTStream, Event, SyntaxKind},
};

use super::{Result, digest, read, write};
include!("../../src/yara_limits.rs");
const PREFIX: u64 = 128 * 1024;

// Evaluate only closed numeric expressions. Invalid arithmetic is not a finding.
#[derive(Clone, Copy)]
enum Number {
    Integer(i64),
    Float(f64),
    // YARA stores literals above i64::MAX as unsigned. They exceed the cap,
    // but are not valid operands for the signed arithmetic evaluated here.
    Unsigned,
}

impl Number {
    fn float(self) -> Option<f64> {
        match self {
            // YARA promotes mixed arithmetic to f64, including its rounding.
            Self::Integer(n) => Some(n as f64),
            Self::Float(n) => Some(n),
            Self::Unsigned => None,
        }
    }
}

#[derive(Clone, Copy)]
enum Binding {
    Count,
    Number(Number),
    Other,
}

fn constant_value(expr: &Expr<'_>, bindings: &BTreeMap<&str, Binding>) -> Option<Number> {
    use Number::{Float, Integer};
    match expr {
        Expr::LiteralInteger(n) => Some(if n.is_unsigned {
            Number::Unsigned
        } else {
            Integer(n.value)
        }),
        Expr::Ident(id) => match bindings.get(id.name) {
            Some(Binding::Number(n)) => Some(*n),
            _ => None,
        },
        Expr::LiteralFloat(n) if n.value.is_finite() => Some(Float(n.value)),
        Expr::Minus(n) => match constant_value(&n.operand, bindings)? {
            Integer(n) => n.checked_neg().map(Integer),
            Float(n) => Some(Float(-n)),
            Number::Unsigned => None,
        },
        Expr::BitwiseNot(n) => match constant_value(&n.operand, bindings)? {
            Integer(n) => Some(Integer(!n)),
            Float(_) | Number::Unsigned => None,
        },
        Expr::Add(n) | Expr::Sub(n) | Expr::Mul(n) | Expr::Div(n) | Expr::Mod(n) => {
            let mut operands = n.operands.iter();
            let first = constant_value(operands.next()?, bindings)?;
            operands.try_fold(first, |lhs, rhs| {
                let rhs = constant_value(rhs, bindings)?;
                if let (Integer(a), Integer(b)) = (lhs, rhs) {
                    return match expr {
                        Expr::Add(_) => a.checked_add(b),
                        Expr::Sub(_) => a.checked_sub(b),
                        Expr::Mul(_) => a.checked_mul(b),
                        Expr::Div(_) => a.checked_div(b),
                        Expr::Mod(_) => a.checked_rem(b),
                        _ => None,
                    }
                    .map(Integer);
                }
                let (a, b) = (lhs.float()?, rhs.float()?);
                let result = match expr {
                    Expr::Add(_) => a + b,
                    Expr::Sub(_) => a - b,
                    Expr::Mul(_) => a * b,
                    Expr::Div(_) if b != 0.0 => a / b,
                    _ => return None,
                };
                result.is_finite().then_some(Float(result))
            })
        }
        Expr::Shl(n)
        | Expr::Shr(n)
        | Expr::BitwiseAnd(n)
        | Expr::BitwiseOr(n)
        | Expr::BitwiseXor(n) => {
            let (Integer(a), Integer(b)) = (
                constant_value(&n.lhs, bindings)?,
                constant_value(&n.rhs, bindings)?,
            ) else {
                return None;
            };
            match expr {
                // Match YARA-X: discard high bits and yield zero for shifts >= 64.
                Expr::Shl(_) | Expr::Shr(_) => {
                    if b < 0 {
                        return None;
                    }
                    Some(Integer(if b >= i64::from(i64::BITS) {
                        0
                    } else if matches!(expr, Expr::Shl(_)) {
                        a.wrapping_shl(u32::try_from(b).ok()?)
                    } else {
                        a >> u32::try_from(b).ok()?
                    }))
                }
                Expr::BitwiseAnd(_) => Some(Integer(a & b)),
                Expr::BitwiseOr(_) => Some(Integer(a | b)),
                Expr::BitwiseXor(_) => Some(Integer(a ^ b)),
                _ => None,
            }
        }
        _ => None,
    }
}

fn is_count(expr: &Expr<'_>, bindings: &BTreeMap<&str, Binding>) -> bool {
    match expr {
        Expr::PatternCount(_) => true,
        Expr::Ident(id) => matches!(bindings.get(id.name), Some(Binding::Count)),
        _ => false,
    }
}

// Resolve declarations in lexical order, storing their meaning before a later
// declaration can shadow a name. Unknown values must shadow known ones too.
fn lexical_bindings<'a>(walk: &DFSIter<'a>, expr: &Expr<'_>) -> BTreeMap<&'a str, Binding> {
    let mut bindings = BTreeMap::new();
    for context in walk.contexts().rev() {
        match context {
            DFSContext::Body(Expr::With(with)) | DFSContext::WithDeclaration(Expr::With(with)) => {
                for declaration in &with.declarations {
                    if declaration.expression.span().end() <= expr.span().start() {
                        let value = if is_count(&declaration.expression, &bindings) {
                            Binding::Count
                        } else {
                            constant_value(&declaration.expression, &bindings)
                                .map(Binding::Number)
                                .unwrap_or(Binding::Other)
                        };
                        bindings.insert(declaration.identifier.name, value);
                    }
                }
            }
            DFSContext::Body(Expr::ForIn(loop_expr)) => {
                for variable in &loop_expr.variables {
                    bindings.insert(variable.name, Binding::Other);
                }
            }
            _ => {}
        }
    }
    bindings
}

fn cap(text: &str) -> bool {
    let ast = AST::from(text);
    ast.rules().any(|rule| {
        let mut walk = DFSIter::new(&rule.condition);
        while let Some(event) = walk.next() {
            let DFSEvent::Enter(expr) = event else {
                continue;
            };
            let comparison = match expr {
                Expr::Gt(b)
                | Expr::Ge(b)
                | Expr::Lt(b)
                | Expr::Le(b)
                | Expr::Eq(b)
                | Expr::Ne(b) => b,
                _ => continue,
            };
            let bindings = lexical_bindings(&walk, expr);
            let pair = |count: &Expr<'_>, constant: &Expr<'_>| {
                if !is_count(count, &bindings) {
                    return false;
                }
                constant_value(constant, &bindings).is_some_and(|n| match n {
                    Number::Unsigned => true,
                    Number::Integer(n) => {
                        n >= i64::try_from(MAX_MATCHES).expect("match limit fits i64")
                    }
                    Number::Float(n) => {
                        n >= f64::from(u32::try_from(MAX_MATCHES).expect("match limit fits u32"))
                    }
                })
            };
            if pair(&comparison.lhs, &comparison.rhs) || pair(&comparison.rhs, &comparison.lhs) {
                return true;
            }
        }
        false
    })
}

fn identity(rule: &rulec::YaraRule) -> Value {
    let ast = AST::from(rule.text.as_str());
    let logic = ast
        .rules()
        .next()
        .and_then(|r| r.meta.as_ref())
        .into_iter()
        .flatten()
        .find_map(|m| match &m.value {
            MetaValue::String((s, _)) if m.identifier.name == "logic_hash" && !s.is_empty() => {
                Some(s.to_string())
            }
            _ => None,
        });
    json!({"id": rule.id, "author": rule.author, "logic_hash": logic.unwrap_or_else(|| digest(rule.text.as_bytes()))})
}

// Decoration may surround a header field, as in a boxed comment.
fn header_field(line: &str) -> &str {
    line.trim_matches(|c: char| c == '*' || c.is_whitespace())
}

fn license(comment: &str) -> Value {
    let comment = comment.strip_prefix("/*").unwrap_or(comment);
    let comment = comment.strip_suffix("*/").unwrap_or(comment);
    let lines: Vec<_> = comment
        .lines()
        .map(|l| l.trim().trim_start_matches('*').trim())
        .collect();
    let marker = lines.iter().position(|l| header_field(l) == "LICENSE");
    // License text may itself mention a repository; only package fields count.
    let repository = lines
        .iter()
        .take(marker.unwrap_or(lines.len()))
        .find_map(|l| header_field(l).strip_prefix("Repository:"))
        .map(str::trim)
        .filter(|repository| !repository.is_empty())
        .unwrap_or("unknown");
    let text = marker
        .map(|n| lines[n + 1..].join("\n").trim().to_owned())
        .unwrap_or_default();
    // Only the primary heading/grant identifies the license. Later third-party
    // notices must not override it or turn an unknown license into a known one.
    let lower = text
        .lines()
        .map(|line| line.trim_start_matches('#').trim())
        .filter(|line| line.is_empty() || line.chars().any(char::is_alphanumeric))
        .collect::<Vec<_>>()
        .join("\n")
        .trim()
        .to_lowercase();
    let lower = lower
        .split("\n\n")
        .map(|p| p.split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|p| !p.is_empty())
        .collect::<Vec<_>>()
        .join("\n\n");
    let heading = lower.split("\n\n").next().unwrap_or("");
    // Copyright notices may precede a short license label and the opening grant.
    let opening_grant = |prefix: &str| lower.split("\n\n").take(3).any(|p| p.starts_with(prefix));
    let kind = if matches!(heading, "drl 1.1" | "drl-1.1")
        || (heading.starts_with("detection rule license") && heading.contains("1.1"))
    {
        "DRL 1.1"
    } else if matches!(
        heading,
        "bsd"
            | "3-clause bsd license"
            | "new bsd license"
            | "simplified bsd license"
            | "the bsd license"
    ) || heading.starts_with("bsd license")
        || heading.starts_with("bsd 2-clause")
        || heading.starts_with("bsd 3-clause")
        || heading.starts_with("bsd-2-clause")
        || heading.starts_with("bsd-3-clause")
        || heading.starts_with("redistribution and use in source and binary forms")
        || (heading.starts_with("copyright")
            && opening_grant("redistribution and use in source and binary forms"))
    {
        "BSD"
    } else if matches!(heading, "apache 2.0" | "apache-2.0")
        || (heading.starts_with("apache license")
            && (heading.contains("2.0") || heading.contains("version 2")))
    {
        "Apache 2.0"
    } else if matches!(
        heading,
        "gpl-3.0"
            | "gpl-3.0-only"
            | "gpl-3.0-or-later"
            | "gpl-3.0+"
            | "gplv3"
            | "gpl v3"
            | "gpl 3.0"
            | "gnu gplv3"
            | "gnu gpl v3"
            | "gnu general public license v3.0"
    ) || (heading.contains("gnu general public license")
        && lower.split("\n\n").take(2).any(|p| p.contains("version 3")))
    {
        "GPL-3.0"
    } else if heading == "mit"
        || heading.starts_with("mit license")
        || heading.starts_with("the mit license")
        || heading.starts_with("permission is hereby granted, free of charge")
        || (heading.starts_with("copyright")
            && opening_grant("permission is hereby granted, free of charge"))
    {
        "MIT"
    } else {
        "unknown"
    };
    json!({"repository":repository,"license_kind":kind,"license_hash":digest(text.as_bytes())})
}

fn repository_header(comment: &str) -> bool {
    let Some(block) = comment
        .strip_prefix("/*")
        .and_then(|block| block.strip_suffix("*/"))
    else {
        return false;
    };
    let fields: Vec<_> = block.lines().map(header_field).collect();
    let marker = fields.iter().position(|line| *line == "LICENSE");
    let before_license = &fields[..marker.unwrap_or(fields.len())];
    // A complete pair of package fields can follow decoration or description.
    // Keep the title and short Repository form for headers with missing fields.
    // Repository mentions in prose or in the license itself are not fields.
    before_license
        .iter()
        .find(|line| !line.is_empty())
        .is_some_and(|line| *line == "YARA Rule Set" || line.starts_with("Repository:"))
        || (marker.is_some()
            && before_license
                .iter()
                .any(|line| line.starts_with("Repository:")))
}

fn validate_count(input: usize, accepted: usize, private: usize, dropped: usize) -> Result<()> {
    if input != accepted + private + dropped {
        return Err("accounting mismatch".into());
    }
    Ok(())
}

fn inspect(text: &str) -> (usize, BTreeMap<String, Value>, BTreeSet<String>) {
    let mut includes = BTreeSet::new();
    let mut count = 0;
    let mut next = false;
    let mut context = license("");
    let mut rules = BTreeMap::new();
    let mut in_rule = false;
    for e in CSTStream::from(Parser::new(text.as_bytes())) {
        let (kind, span) = match e {
            Event::Begin {
                kind: SyntaxKind::RULE_DECL,
                ..
            } => {
                in_rule = true;
                continue;
            }
            Event::End {
                kind: SyntaxKind::RULE_DECL,
                ..
            } => {
                in_rule = false;
                continue;
            }
            Event::Token { kind, span } => (kind, span),
            _ => continue,
        };
        if kind == SyntaxKind::INCLUDE_KW {
            let line = text[..span.start()].bytes().filter(|b| *b == b'\n').count() + 1;
            includes.insert(format!("yara-rules-core.yar:{line}"));
        }
        let token = &text[span.range()];
        if kind == SyntaxKind::COMMENT && !in_rule && repository_header(token) {
            context = license(token);
        }
        if kind == SyntaxKind::RULE_KW {
            count += 1;
            next = true;
        } else if next && kind == SyntaxKind::IDENT {
            rules
                .entry(token.to_owned())
                .or_insert_with(|| context.clone());
            next = false;
        }
    }
    (count, rules, includes)
}

pub(super) fn convert(
    input: &Path,
    path: Option<&str>,
    now: Option<jiff::Timestamp>,
    download_failure: Option<&str>,
) -> Value {
    let mut report = json!({"source":"yara_forge", "error":null, "input_count":0,"summary":null,"accepted_ids":[],"licenses":{},"unknown_licenses":[],"match_cap":[],"conversion_time":null,"compile_time":null});
    let mut stage = "download";
    let result = (|| -> Result<()> {
        if let Some(reason) = download_failure {
            report["error"] = json!(reason);
            return Err("download failed".into());
        }
        let bytes = fs::read(input.join(path.ok_or("missing archive")?))?;
        stage = "version inspection";
        let version = rulec::read_yara_forge_version(&bytes, now.ok_or("missing clock")?)?;
        stage = "archive audit";
        let mut zip = zip::ZipArchive::new(Cursor::new(&bytes))?;
        let mut text = String::new();
        for i in 0..zip.len() {
            let mut f = zip.by_index(i)?;
            if f.name()?.ends_with(".yar") {
                f.read_to_string(&mut text)?;
            }
        }
        let (count, contexts, includes) = inspect(&text);
        report["input_count"] = json!(count);
        stage = "conversion";
        let start = Instant::now();
        let converted = rulec::convert_yara_forge(&bytes, &rulec::Blocklist::builtin()?);
        report["conversion_time"] = json!(start.elapsed().as_secs_f64());
        let converted = converted?;
        let summary = &converted.summary;
        if summary.source_version != version {
            return Err("version mismatch".into());
        }
        let dropped: BTreeMap<_, Vec<_>> = summary
            .dropped
            .iter()
            .map(|(reason, ids)| {
                (
                    reason,
                    ids.iter()
                        .filter(|id| !includes.contains(*id))
                        .cloned()
                        .collect(),
                )
            })
            .collect();
        let private = converted
            .bundle
            .rules()
            .iter()
            .filter(|r| r.private)
            .count();
        stage = "accounting";
        validate_count(
            count,
            summary.accepted.values().sum(),
            private,
            dropped.values().map(Vec::len).sum(),
        )?;
        let public_dropped: BTreeMap<_, Vec<_>> = dropped
            .iter()
            .map(|(reason, ids)| {
                (
                    reason,
                    ids.iter()
                        .map(|id| (!id.starts_with("yara-rules-core.yar:")).then_some(id))
                        .collect(),
                )
            })
            .collect();
        report["summary"] = json!({"source_version":{"version":version.version}, "rulec_version":summary.rulec_version, "accepted":summary.accepted,"dropped":public_dropped});
        report["private_count"] = json!(private);
        let mut counts: BTreeMap<String, usize> =
            ["DRL 1.1", "BSD", "Apache 2.0", "GPL-3.0", "MIT", "unknown"]
                .into_iter()
                .map(|kind| (kind.to_owned(), 0))
                .collect();
        let mut unknown = BTreeMap::new();
        let mut unknown_rules = Vec::new();
        let mut caps = Vec::new();
        let mut ids = Vec::new();
        for r in converted.bundle.rules() {
            if !r.private {
                ids.push(r.id.clone());
            }
            let context = contexts.get(&r.id).cloned().unwrap_or_else(|| license(""));
            let kind = context["license_kind"]
                .as_str()
                .ok_or("missing license kind")?;
            *counts.entry(kind.to_owned()).or_default() += 1;
            if kind == "unknown" {
                let mut c = context.clone();
                c["license_url"] = json!(r.license_url);
                let mut rule = identity(r);
                rule["repository"] = c["repository"].clone();
                rule["license_kind"] = c["license_kind"].clone();
                rule["license_hash"] = c["license_hash"].clone();
                rule["license_url"] = c["license_url"].clone();
                unknown_rules.push(rule);
                unknown.insert(format!("{}:{}", c["repository"], c["license_hash"]), c);
            }
            if cap(&r.text) {
                caps.push(identity(r));
            }
        }
        report["licenses"] = json!(counts);
        report["unknown_licenses"] = json!(unknown.into_values().collect::<Vec<_>>());
        report["unknown_license_rules"] = json!(unknown_rules);
        report["match_cap"] = json!(caps);
        report["accepted_ids"] = json!(ids);
        stage = "whole-bundle compilation";
        let start = Instant::now();
        let compiled = converted.bundle.compile();
        report["compile_time"] = json!(start.elapsed().as_secs_f64());
        let _compiled = compiled?;
        stage = "temporary bundle storage";
        let path = input.join("yara.bundle");
        let temporary = input.join("yara.bundle.tmp");
        fs::write(&temporary, converted.bundle.to_bytes()?)?;
        fs::rename(temporary, path)?;
        Ok(())
    })();
    if result.is_err() && report["error"].is_null() {
        report["error"] = json!(format!("YARA-Forge {stage} failed"));
    }
    report
}

// Read enough source bytes for a full UTF-8 prefix even for UTF-32 ASCII.
// Decode strictly and stop at the last complete character within the budget.
fn powershell_prefix(bytes: &[u8]) -> Result<Vec<u8>> {
    let limit = usize::try_from(PREFIX)?;
    let mut output = String::new();
    let mut append = |c: char| {
        if output.len() + c.len_utf8() > limit {
            return false;
        }
        output.push(c);
        output.len() < limit
    };
    if bytes.starts_with(&[0xff, 0xfe, 0, 0]) || bytes.starts_with(&[0, 0, 0xfe, 0xff]) {
        let little = bytes.starts_with(&[0xff, 0xfe, 0, 0]);
        let (chunks, remainder) = bytes.get(4..).ok_or("missing BOM")?.as_chunks::<4>();
        for word in chunks {
            let n = if little {
                u32::from_le_bytes(*word)
            } else {
                u32::from_be_bytes(*word)
            };
            if !append(char::from_u32(n).ok_or("invalid UTF-32")?) {
                return Ok(output.into_bytes());
            }
        }
        if !remainder.is_empty() {
            return Err("truncated UTF-32".into());
        }
    } else if bytes.starts_with(&[0xff, 0xfe]) || bytes.starts_with(&[0xfe, 0xff]) {
        let little = bytes.starts_with(&[0xff, 0xfe]);
        let (chunks, remainder) = bytes.get(2..).ok_or("missing BOM")?.as_chunks::<2>();
        let words = chunks.iter().map(|b| {
            if little {
                u16::from_le_bytes(*b)
            } else {
                u16::from_be_bytes(*b)
            }
        });
        for c in char::decode_utf16(words) {
            if !append(c?) {
                return Ok(output.into_bytes());
            }
        }
        if !remainder.is_empty() {
            return Err("truncated UTF-16".into());
        }
    } else {
        let raw = bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(bytes);
        let text = match std::str::from_utf8(raw) {
            Ok(s) => s,
            Err(e) if e.valid_up_to() >= limit => std::str::from_utf8(&raw[..e.valid_up_to()])?,
            Err(e) => return Err(e.into()),
        };
        for c in text.chars() {
            if !append(c) {
                break;
            }
        }
    }
    Ok(output.into_bytes())
}

pub(super) fn scan(input: &Path, output: &Path) -> Result<()> {
    let mut result =
        json!({"error":null,"counts":{"dll":0,"powershell":0},"matches":[],"failed_paths":[]});
    let mut matches: BTreeMap<String, Value> = BTreeMap::new();
    let scanned = (|| -> Result<()> {
        let bundle = rulec::YaraBundle::from_bytes(&fs::read(input.join("yara.bundle"))?)?;
        let compiled = bundle.compile()?;
        let mut scanner = compiled.scanner()?;
        let files: Vec<Value> = read(&input.join("corpus.json"))?;
        for file in files {
            let file_result = (|| -> Result<()> {
                let kind = file["kind"].as_str().ok_or("missing kind")?;
                let mut bytes = Vec::new();
                fs::File::open(input.join(file["local"].as_str().ok_or("missing path")?))?
                    .take(if kind == "powershell" {
                        PREFIX * 4 + 8
                    } else {
                        PREFIX
                    })
                    .read_to_end(&mut bytes)?;
                if kind == "powershell" {
                    bytes = powershell_prefix(&bytes)?;
                }
                for found in scanner.scan(&bytes, Duration::from_secs(5))? {
                    let entry = matches.entry(found.rule.id.clone()).or_insert_with(|| {
                        let mut v = identity(found.rule);
                        v["paths"] = json!([]);
                        v
                    });
                    entry["paths"]
                        .as_array_mut()
                        .ok_or("invalid paths")?
                        .push(file["path"].clone());
                }
                let n = result["counts"][kind].as_u64().ok_or("invalid file kind")?;
                result["counts"][kind] = json!(n + 1);
                Ok(())
            })();
            if file_result.is_err() {
                result["failed_paths"]
                    .as_array_mut()
                    .ok_or("invalid failed paths")?
                    .push(file["path"].clone());
            }
        }
        if result["counts"]["dll"] == 0
            || result["counts"]["powershell"] == 0
            || result["failed_paths"]
                .as_array()
                .is_some_and(|paths| !paths.is_empty())
        {
            return Err("empty corpus kind".into());
        }
        Ok(())
    })();
    for entry in matches.values_mut() {
        entry["count"] = json!(entry["paths"].as_array().map_or(0, Vec::len));
    }
    result["matches"] = json!(matches.into_values().collect::<Vec<_>>());
    if scanned.is_err() {
        result["error"] =
            json!("benign file read/decode/scan failed or timed out, or corpus kind empty");
    }
    write(&output.join("yara-scan.json"), &result)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn count_and_cap_are_independent_of_conversion() {
        assert_eq!(
            inspect("include \"x\"\nprivate rule a {condition:false}\nrule b {condition:false}").0,
            2
        );
        for (condition, expected) in [
            ("#a > 999", false),
            ("#a > 0xffffffffffffffff", true),
            ("#a > 500+500", true),
            ("#a > 2*600", true),
            ("2*600 < #a", true),
            ("#a > 0x200*2", true),
            ("#a > 1KB+1", true),
            ("#a > 1<<10", true),
            ("#a > 1000|1", true),
            ("#a > -(-1000)", true),
            ("#a > 3000\\3", true),
            ("#a > 1000.5*2.0", true),
            ("#a > (2001 & 2047)", true),
            ("#a > (3000 >> 1)", true),
            ("#a > (1001 ^ 1)", true),
            ("#a > ~(-1001)", true),
            ("#a > (3000 % 2000)", true),
            ("#a > 1100-200", false),
            ("#a > filesize+1000", false),
            ("#a > external+1000", false),
            ("for any i in (1..10): (#a > i+1000)", false),
            ("#a > 9223372036854775807+1", false),
            ("#a > 1<<64", false),
            ("#a > (0 << 63) + 1000", true),
            ("#a > (0 << 62) + 1000", true),
            ("#a > (1 << 64) + 1000", true),
            ("#a > (1 >> 64) + 1000", true),
            ("#a > (1 << 4294967296) + 1000", true),
            ("#a > (-1 >> 63) + 1001", true),
            ("#a > (1 << -1) + 1000", false),
            ("#a > (0x4000000000000001 << 10)", true),
            ("#a > 1000\\0", false),
            ("#a > 1000.0\\0.0", false),
            ("#a > 999.9", false),
            ("#a > 1000.0", true),
            ("1000.5 <= #a", true),
            ("#a > 1000", true),
            ("1001 <= #a", true),
            ("#a == 1KB", true),
            ("0x400 < #a", true),
            ("filesize > 1000", false),
            ("for any of ($a*): (# > 1000)", true),
        ] {
            assert_eq!(
                cap(&format!(
                    "rule a {{ strings: $a=\"x\" condition: {condition} }}"
                )),
                expected,
                "{condition}"
            );
        }
    }

    #[test]
    fn with_count_aliases_respect_scope_and_boundaries() {
        for op in [">", ">=", "<", "<=", "==", "!="] {
            for limit in [999, 1000, 1001] {
                for (lhs, rhs) in [
                    ("n".to_owned(), limit.to_string()),
                    (limit.to_string(), "n".to_owned()),
                ] {
                    let condition = format!("with n = #a : ({lhs} {op} {rhs})");
                    let source = format!(
                        "rule synthetic {{ strings: $a=\"synthetic\" condition: {condition} }}"
                    );
                    let ast = AST::from(source.as_str());
                    assert_eq!(ast.errors().len(), 0, "{condition}");
                    assert_eq!(cap(&source), limit >= 1000, "{condition}");
                    let direct = format!(
                        "rule synthetic {{ strings: $a=\"synthetic\" condition: {} {op} {} }}",
                        lhs.replace('n', "#a"),
                        rhs.replace('n', "#a")
                    );
                    assert_eq!(cap(&source), cap(&direct), "{condition}");
                }
            }
        }
        for (condition, expected) in [
            ("with n = #a, m = n : (m > 1000)", true),
            ("with n = #a : (with m = n : (m > 1000))", true),
            (
                "with n = #a : ((with n = 1 : (n > 1000)) or n > 1001)",
                true,
            ),
            ("with n = #a : (with n = 1 : (n > 1000))", false),
            ("with n = #a, m = n : (with n = 1 : (m > 1000))", true),
            ("with n = #a : (n > 999) or n > 1001", false),
            ("with n = 1001 : (n > 1000)", false),
            ("with n = external : (n > 1000)", false),
            ("with n = filesize : (n > 1000)", false),
            ("with n = uint8(0) : (n > 1000)", false),
            ("with n = #a + #b : (n > 1000)", false),
            ("with n = #a : (for any n in (1..2): (n > 1000))", false),
            ("with n = #a : (n > (1 << 64) + 1000)", true),
            ("with n = 1 : (with n = #a : (n > 1000))", true),
            ("with n = #a : (with n = n : (n > 1000))", true),
            (
                "with n = #a : ((for any n in (1..2): (n > 1000)) or n > 1000)",
                true,
            ),
            (
                "with n = #a : (for any n in (1..2): (with m = n : (m > 1000)))",
                false,
            ),
            (
                "with n = #a : (for any i in (1..2): (with m = n : (m > 1000)))",
                true,
            ),
        ] {
            let source = format!(
                "rule synthetic {{ strings: $a=\"synthetic\" $b=\"other\" condition: {condition} }}"
            );
            assert_eq!(AST::from(source.as_str()).errors().len(), 0, "{condition}");
            assert_eq!(cap(&source), expected, "{condition}");
        }
    }

    #[test]
    fn numeric_with_bindings_match_direct_thresholds() {
        let source = |condition: &str| {
            format!("rule synthetic {{ strings: $a=\"synthetic\" condition: {condition} }}")
        };
        for (expression, expected) in [
            ("999", false),
            ("1000", true),
            ("1001", true),
            ("999.9", false),
            ("1000.0", true),
            ("0x400", true),
            ("1KB", true),
            ("500 + 500", true),
            ("1200 - 200", true),
            ("2 * 500", true),
            ("3000\\3", true),
            ("3000 % 2000", true),
            ("500.25 * 2.0", true),
            ("-(-1000)", true),
            ("~(-1001)", true),
            ("1 << 10", true),
            ("3000 >> 1", true),
            ("2001 & 2047", true),
            ("1000 | 1", true),
            ("1001 ^ 1", true),
            ("(1 << 64) + 1000", true),
            ("0xffffffffffffffff", true),
            ("9223372036854775807 + 1", false),
            ("1000\\0", false),
            ("1000.0\\0.0", false),
            ("1 << -1", false),
            ("0xffffffffffffffff + 1", false),
            ("filesize + 1000", false),
            ("uint8(0) + 1000", false),
            ("external + 1000", false),
        ] {
            for op in [">", ">=", "<", "<=", "==", "!="] {
                for reverse in [false, true] {
                    let comparison = |count: &str, limit: &str| {
                        if reverse {
                            format!("({limit}) {op} {count}")
                        } else {
                            format!("{count} {op} ({limit})")
                        }
                    };
                    let direct = source(&comparison("#a", expression));
                    let bound = source(&format!(
                        "with limit = {expression}, alias = limit, n = #a, m = n : ({})",
                        comparison("m", "alias")
                    ));
                    assert_eq!(AST::from(bound.as_str()).errors().len(), 0);
                    assert_eq!(
                        cap(&bound),
                        expected,
                        "{expression} {op}, reversed={reverse}"
                    );
                    assert_eq!(cap(&bound), cap(&direct));
                }
            }
        }
    }

    #[test]
    fn numeric_with_bindings_follow_lexical_declarations() {
        for (condition, expected) in [
            ("with base = 500, limit = base * 2 : (#a > limit)", true),
            (
                "with base = 1001 : (with limit = base - 1 : (#a > limit))",
                true,
            ),
            (
                "with limit = 1000 : (with limit = limit + 1 : (#a > limit))",
                true,
            ),
            (
                "with limit = 1000, saved = limit : (with limit = 1 : (#a > saved))",
                true,
            ),
            (
                "with limit = 1000 : (with limit = 999 : (#a > limit))",
                false,
            ),
            (
                "with limit = 999 : (with limit = 1000 : (#a > limit))",
                true,
            ),
            (
                "with limit = 1000 : ((with limit = 999 : (#a > limit)) or #a > limit)",
                true,
            ),
            ("with limit = 1000 : (#a > limit) or #a > limit", true),
            ("with limit = 999 : (#a > limit) or #a > limit", false),
            ("with alias = limit, limit = 1000 : (#a > alias)", false),
            (
                "with limit = 1000, seen = math.to_number(#a > limit) : (seen == 1)",
                true,
            ),
            (
                "with seen = math.to_number(#a > limit), limit = 1000 : (seen == 1)",
                false,
            ),
            (
                "with limit = 1000 : (with seen = math.to_number(#a > limit), limit = 999 : (seen == 1))",
                true,
            ),
            (
                "with limit = 999 : (with seen = math.to_number(#a > limit), limit = 1000 : (seen == 1))",
                false,
            ),
            (
                "with limit = 1000, seen = math.to_number(with limit = 999 : (#a > limit)) : (seen == 1)",
                false,
            ),
            ("(with limit = 1000 : (#a > 999)) or #a > limit", false),
            ("with base = 500, limit = base + base : (#a > limit)", true),
            (
                "with base = 500, limit = base * 2 : (with base = 1 : (#a > limit))",
                true,
            ),
            (
                "with shift = 64, limit = (1 << shift) + 1000 : (#a > limit)",
                true,
            ),
            (
                "with divisor = 0, limit = 1000\\divisor : (#a > limit)",
                false,
            ),
            (
                "with value = 9223372036854775807, limit = value + 1 : (#a > limit)",
                false,
            ),
            (
                "with value = 1000, limit = value * filesize : (#a > limit)",
                false,
            ),
            (
                "with limit = 1000 : (with alias = limit, limit = 999 : (#a > alias))",
                true,
            ),
            (
                "with limit = 1000 : (for any limit in (1..2): (#a > limit))",
                false,
            ),
            (
                "with limit = 1000 : (for any limit in (1..2): (with alias = limit + 1000 : (#a > alias)))",
                false,
            ),
            (
                "with limit = 1000 : (for any i in (1..2): (#a > limit))",
                true,
            ),
            (
                "for any i in (1..2): (with limit = i + 1000 : (#a > limit))",
                false,
            ),
            ("for any of ($a*): (with limit = 1000 : (# > limit))", true),
            (
                "with limit = 1000 : (with limit = external : (#a > limit))",
                false,
            ),
            (
                "with limit = 1000 : (with limit = filesize : (#a > limit))",
                false,
            ),
            (
                "with limit = 1000 : (with limit = uint8(0) : (#a > limit))",
                false,
            ),
            (
                "with limit = 1000 : (with limit = 1000\\0 : (#a > limit))",
                false,
            ),
            ("with limit = 1000 : (filesize > limit)", false),
            ("with limit = 1000, value = 1001 : (value > limit)", false),
            ("with n = #a, limit = 1000 : (n + #b > limit)", false),
            (
                "with n = #a, limit = 1000 : (with n = limit : (n > limit))",
                false,
            ),
            (
                "with limit = 1000 : (with n = #a, limit = n : (n > limit))",
                false,
            ),
            (
                "with n = #a, limit = 1000 : (with n = limit : (#a > n))",
                true,
            ),
        ] {
            let source = format!(
                "rule synthetic {{ strings: $a=\"synthetic\" $b=\"other\" condition: {condition} }}"
            );
            assert_eq!(AST::from(source.as_str()).errors().len(), 0, "{condition}");
            assert_eq!(cap(&source), expected, "{condition}");
        }
    }

    #[test]
    fn only_top_level_repository_headers_change_context() {
        let text = r#"/* Repository: synthetic/first
LICENSE
MIT
*/
private rule first { condition: false }
// Repository: synthetic/line
/* This sentence mentions Repository: synthetic/prose.
LICENSE
custom
*/
/* An ordinary note.
Repository: synthetic/note
*/
/* An ordinary note mentioning a title:
YARA Rule Set
*/
/* An ordinary license note.
LICENSE
Repository: synthetic/license-note
*/
rule inside {
    strings: $a = "Repository: synthetic/string"
    /* Repository: synthetic/body
    LICENSE
    custom
    */
    condition: $a
}
rule later { condition: false }
rule last { condition: false }
/*
 * Repository: synthetic/second
 * LICENSE
 * BSD License
 */
rule second { condition: false }
/* Repository:
LICENSE
unreadable permission
*/
rule unreadable { condition: false }
/* Repository: synthetic/missing */
rule missing { condition: false }"#;
        let (count, contexts, _) = inspect(text);
        assert_eq!(count, 7);
        for id in ["first", "inside", "later", "last"] {
            assert_eq!(
                contexts.get(id).unwrap()["repository"],
                "synthetic/first",
                "{id}"
            );
            assert_eq!(contexts.get(id).unwrap()["license_kind"], "MIT", "{id}");
        }
        assert_eq!(
            contexts.get("second").unwrap()["repository"],
            "synthetic/second"
        );
        assert_eq!(contexts.get("second").unwrap()["license_kind"], "BSD");
        assert_eq!(contexts.get("unreadable").unwrap()["repository"], "unknown");
        for id in ["unreadable", "missing"] {
            assert_eq!(contexts.get(id).unwrap()["license_kind"], "unknown");
        }
        assert_eq!(
            contexts.get("missing").unwrap()["repository"],
            "synthetic/missing"
        );
    }

    fn bundle(input: &Path, condition: &str) {
        use std::io::Write;
        let text = format!(
            "rule synthetic {{ meta: logic_hash=\"stable\" strings: $a=\"SYNTHETIC_ONLY_104\" condition: {condition} }}"
        );
        let json = json!({"imports":[],"rules":[{"id":"synthetic","title":"synthetic","author":format!("@fixture {}", "a".repeat(500)),"score":null,"severity":"Informational","reference":null,"license_url":"L","private":false,"text":text}]});
        let mut bytes = b"YARACBDL".to_vec();
        bytes.extend_from_slice(&u16::try_from(rulec::VERSION.len()).unwrap().to_le_bytes());
        bytes.extend_from_slice(rulec::VERSION.as_bytes());
        let mut encoder = flate2::write::GzEncoder::new(bytes, flate2::Compression::default());
        encoder
            .write_all(&serde_json::to_vec(&json).unwrap())
            .unwrap();
        fs::write(input.join("yara.bundle"), encoder.finish().unwrap()).unwrap();
    }

    #[test]
    fn benign_prefix_bom_empty_kind_and_sanitized_errors() {
        let root = tempfile::tempdir().unwrap();
        bundle(root.path(), "$a");
        let mut tail = vec![b'x'; usize::try_from(PREFIX).unwrap()];
        tail.extend_from_slice(b"SYNTHETIC_ONLY_104");
        fs::write(root.path().join("tail"), tail).unwrap();
        fs::write(root.path().join("hit"), b"SYNTHETIC_ONLY_104").unwrap();
        fs::write(root.path().join("bom"), b"\xef\xbb\xbfSYNTHETIC_ONLY_104").unwrap();
        let mut utf32 = vec![0xff, 0xfe, 0, 0];
        for character in "SYNTHETIC_ONLY_104".chars() {
            utf32.extend_from_slice(&u32::from(character).to_le_bytes());
        }
        fs::write(root.path().join("utf32"), utf32).unwrap();
        let files = json!([{"local":"tail","path":"tail.dll","kind":"dll"},{"local":"hit","path":"hit.dll","kind":"dll"},{"local":"bom","path":"bom.ps1","kind":"powershell"},{"local":"utf32","path":"utf32.ps1","kind":"powershell"}]);
        write(&root.path().join("corpus.json"), &files).unwrap();
        scan(root.path(), root.path()).unwrap();
        let result: Value = read(&root.path().join("yara-scan.json")).unwrap();
        assert!(result["error"].is_null());
        assert_eq!(result["counts"], json!({"dll":2,"powershell":2}));
        assert_eq!(
            result["matches"][0]["paths"],
            json!(["hit.dll", "bom.ps1", "utf32.ps1"])
        );
        assert_eq!(result["matches"][0]["author"].as_str().unwrap().len(), 509);
        assert_eq!(result["matches"][0]["logic_hash"], "stable");
        let public = fs::read_to_string(root.path().join("yara-scan.json")).unwrap();
        assert!(!public.contains("SYNTHETIC_ONLY_104"));
        for files in [
            json!([{"local":"tail","path":"tail.dll","kind":"dll"}]),
            json!([{"local":"missing","path":"error.ps1","kind":"powershell"}]),
        ] {
            write(&root.path().join("corpus.json"), &files).unwrap();
            scan(root.path(), root.path()).unwrap();
            let result: Value = read(&root.path().join("yara-scan.json")).unwrap();
            assert!(result["error"].is_string());
        }
    }

    #[test]
    fn powershell_decodes_before_limiting_at_character_boundary() {
        let limit = usize::try_from(PREFIX).unwrap();
        for character in ['é', '한', '😀'] {
            for padding in 0..4 {
                let text = format!(
                    "{}{}",
                    "a".repeat(padding),
                    character.to_string().repeat(limit)
                );
                let expected: String = text
                    .chars()
                    .scan(0, |n, c| {
                        *n += c.len_utf8();
                        (*n <= limit).then_some(c)
                    })
                    .collect();
                let mut variants = vec![text.as_bytes().to_vec()];
                for little in [true, false] {
                    let mut encoded = if little {
                        vec![0xff, 0xfe]
                    } else {
                        vec![0xfe, 0xff]
                    };
                    for word in text.encode_utf16() {
                        encoded.extend_from_slice(&if little {
                            word.to_le_bytes()
                        } else {
                            word.to_be_bytes()
                        });
                    }
                    variants.push(encoded);
                }
                for bytes in variants {
                    let prefix = powershell_prefix(&bytes).unwrap();
                    assert_eq!(std::str::from_utf8(&prefix).unwrap(), expected);
                }
            }
        }
        for little in [true, false] {
            let text = format!("{}SYNTHETIC_ONLY_104", "a".repeat(limit / 2 + 10));
            let mut bytes = if little {
                vec![0xff, 0xfe]
            } else {
                vec![0xfe, 0xff]
            };
            for word in text.encode_utf16() {
                bytes.extend_from_slice(&if little {
                    word.to_le_bytes()
                } else {
                    word.to_be_bytes()
                });
            }
            assert!(
                String::from_utf8(powershell_prefix(&bytes).unwrap())
                    .unwrap()
                    .contains("SYNTHETIC_ONLY_104")
            );
        }
        for bytes in [
            vec![0xff],
            vec![0xff, 0xfe, 0x00],
            vec![0xfe, 0xff, 0xd8, 0x00],
        ] {
            assert!(powershell_prefix(&bytes).is_err());
        }
    }

    fn convert_core(input: &Path, text: &str) -> Value {
        use std::io::Write;
        let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
        zip.start_file(
            "packages/core/yara-rules-core.yar",
            zip::write::SimpleFileOptions::default(),
        )
        .unwrap();
        zip.write_all(text.as_bytes()).unwrap();
        fs::write(input.join("rules.zip"), zip.finish().unwrap().into_inner()).unwrap();
        convert(
            input,
            Some("rules.zip"),
            Some("2026-12-28T00:00:00Z".parse().unwrap()),
            None,
        )
    }

    #[test]
    fn package_headers_attribute_every_retained_rule() {
        let rule = |id: &str| {
            format!(
                "rule {id} {{ meta: author=\"Synthetic\" license_url=\"L\" logic_hash=\"{id}\" strings: $a=\"synthetic {id} fixture\" condition: $a }}\n"
            )
        };
        let starred = |repo: &str, license: &str| {
            format!(
                "/**********************\n * Synthetic package description\n * Repository Name: Synthetic\n * Repository: {repo}\n * Retrieval Date: 2026-12-27\n * Number of Rules: 2\n *\n * \n * LICENSE\n * \n * {license}\n */\n"
            )
        };
        let known = [
            "/*\n * YARA-Forge YARA Rule Package\n * Name: core\n * Creation Date: 2026-12-27\n */\n",
            &starred("synthetic/first", "MIT License"),
            "private ",
            &rule("helper"),
            &rule("duplicate"),
            // The second supported decoration has no stars.
            "/*\nSynthetic package description\nRepository Name: Synthetic\nRepository: synthetic/second\n\nLICENSE\n\nBSD License\n*/\n",
            &rule("second"),
            &rule("duplicate"),
            "/* An ordinary note about YARA Rule Set.\n * This mentions Repository: synthetic/note\n * LICENSE\n * custom\n */\n",
            "/* YARA Rule Set notes\nRepository: synthetic/prose */\n// YARA Rule Set\n// Repository: synthetic/line\n",
            "rule inside { meta: author=\"Synthetic\" license_url=\"L\" strings: $a=\"/* YARA Rule Set */\"\n/* YARA Rule Set\nRepository: synthetic/body */\ncondition: $a }\n",
            &rule("later"),
            &rule("last"),
            "/* Repository: synthetic/opening\nLICENSE\nApache 2.0\n*/\n",
            &rule("opening"),
        ]
        .concat();
        let root = tempfile::tempdir().unwrap();
        let report = convert_core(root.path(), &known);
        assert!(report["error"].is_null(), "{report}");
        assert_eq!(
            report["licenses"],
            json!({"MIT":2,"BSD":4,"Apache 2.0":1,"DRL 1.1":0,"GPL-3.0":0,"unknown":0})
        );
        assert_eq!(report["private_count"], 1);
        assert_eq!(report["unknown_licenses"], json!([]));
        assert_eq!(report["unknown_license_rules"], json!([]));

        let text = [
            known.as_str(),
            &starred("synthetic/custom", "synthetic custom permission"),
            &rule("custom_one"),
            &rule("custom_two"),
            &starred("synthetic/restored", "GPL-3.0"),
            &rule("restored"),
            // A Repository field inside the license text is not the package's.
            "/*\n * YARA Rule Set\n * Repository Name: Synthetic\n * LICENSE\n * DRL 1.1\n *\n * Repository: synthetic/license-text\n */\n",
            &rule("no_repository"),
            "/*\n * YARA Rule Set\n */\n",
            &rule("bare"),
            "/***********************\n * YARA Rule Set       *\n * Repository: synthetic/boxed *\n ***********************/\n",
            &rule("boxed"),
        ]
        .concat();
        let (count, contexts, _) = inspect(&text);
        assert_eq!(count, 14);
        for (id, repository, kind) in [
            ("helper", "synthetic/first", "MIT"),
            ("duplicate", "synthetic/first", "MIT"),
            ("second", "synthetic/second", "BSD"),
            ("inside", "synthetic/second", "BSD"),
            ("later", "synthetic/second", "BSD"),
            ("last", "synthetic/second", "BSD"),
            ("opening", "synthetic/opening", "Apache 2.0"),
            ("custom_one", "synthetic/custom", "unknown"),
            ("custom_two", "synthetic/custom", "unknown"),
            ("restored", "synthetic/restored", "GPL-3.0"),
            ("no_repository", "unknown", "DRL 1.1"),
            ("bare", "unknown", "unknown"),
            ("boxed", "synthetic/boxed", "unknown"),
        ] {
            let context = contexts.get(id).unwrap();
            assert_eq!(context["repository"], repository, "{id}");
            assert_eq!(context["license_kind"], kind, "{id}");
        }
        let report = convert_core(root.path(), &text);
        assert!(report["error"].is_null(), "{report}");
        assert_eq!(
            report["licenses"],
            json!({"MIT":2,"BSD":4,"Apache 2.0":1,"DRL 1.1":1,"GPL-3.0":1,"unknown":4})
        );
        let groups: Vec<_> = report["unknown_licenses"]
            .as_array()
            .unwrap()
            .iter()
            .map(|group| (&group["repository"], &group["license_hash"]))
            .collect();
        let empty = json!(digest(b""));
        assert_eq!(
            groups,
            [
                (&json!("synthetic/boxed"), &empty),
                (
                    &json!("synthetic/custom"),
                    &json!(digest(b"synthetic custom permission"))
                ),
                (&json!("unknown"), &empty),
            ]
        );
    }

    #[test]
    fn descriptive_headers_preserve_license_groups_and_private_rules() {
        let root = tempfile::tempdir().unwrap();
        let mut text = String::from("/* Name: core\nCreation Date: 2026-12-27 */\n");
        let cases = [
            ("drl", "DRL 1.1", "DRL 1.1"),
            ("bsd", "BSD-3-Clause", "BSD"),
            ("apache", "Apache 2.0", "Apache 2.0"),
            (
                "gpl",
                "GPL-3.0\n\nThird party Apache License Version 2.0",
                "GPL-3.0",
            ),
            ("mit", "MIT", "MIT"),
            ("custom_one", "synthetic private permission", "unknown"),
            ("custom_two", "synthetic private permission", "unknown"),
            (
                "custom_three",
                "different synthetic private permission",
                "unknown",
            ),
            ("empty", "", "unknown"),
        ];
        for (id, license, _) in cases {
            let visibility = if id == "mit" { "" } else { "private " };
            let body = if id == "custom_two" {
                "strings: $a=\"synthetic cap marker\" condition: with limit = 1000 : (#a >= limit)"
            } else {
                "condition: false"
            };
            text.push_str(&format!(
                "/***********************\n * Synthetic rules from a repository\n * Repository: synthetic/{id} *\n * LICENSE\n * {license}\n */\n{visibility}rule {id} {{ meta: author=\"Synthetic\" license_url=\"L\" {body} }}\n"
            ));
        }
        // A later declaration must not move the first rule to another group.
        text.push_str(
            "/* Synthetic duplicate package\nRepository: synthetic/duplicate\nLICENSE\nMIT\n*/\nrule custom_one { meta: author=\"Synthetic\" license_url=\"L\" condition: false }\n",
        );
        let (_, contexts, _) = inspect(&text);
        for (id, license, kind) in cases {
            let context = contexts.get(id).unwrap();
            assert_eq!(context["repository"], format!("synthetic/{id}"));
            assert_eq!(context["license_kind"], kind);
            assert_eq!(context["license_hash"], digest(license.as_bytes()));
        }
        let report = convert_core(root.path(), &text);
        assert!(report["error"].is_null());
        assert_eq!(report["input_count"], 10);
        assert_eq!(report["private_count"], 8);
        assert_eq!(
            report["licenses"],
            json!({
                "DRL 1.1":1,"BSD":1,"Apache 2.0":1,"GPL-3.0":1,"MIT":1,"unknown":4
            })
        );
        assert_eq!(report["unknown_licenses"].as_array().unwrap().len(), 4);
        assert_eq!(report["unknown_license_rules"].as_array().unwrap().len(), 4);
        for group in report["unknown_licenses"].as_array().unwrap() {
            let id = group["repository"]
                .as_str()
                .unwrap()
                .strip_prefix("synthetic/")
                .unwrap();
            assert_eq!(
                group["license_hash"],
                contexts.get(id).unwrap()["license_hash"]
            );
        }
        let retained =
            rulec::YaraBundle::from_bytes(&fs::read(root.path().join("yara.bundle")).unwrap())
                .unwrap();
        assert_eq!(retained.rules().len(), 9);
        let counted = retained
            .rules()
            .iter()
            .find(|rule| rule.id == "custom_two")
            .unwrap();
        assert_eq!(
            report["match_cap"],
            json!([{
                "id":"custom_two", "author":"Synthetic",
                "logic_hash":digest(counted.text.as_bytes())
            }])
        );
        assert_eq!(
            report["licenses"]
                .as_object()
                .unwrap()
                .values()
                .map(|count| count.as_u64().unwrap())
                .sum::<u64>(),
            9
        );
        let public = report.to_string();
        assert!(!public.contains("synthetic private permission"));
        assert!(!public.contains("Third party Apache"));
        assert!(!public.contains("condition:"));
    }

    #[test]
    fn duplicate_ids_keep_first_license_and_candidates() {
        for first_unknown in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let declaration = |repo: &str, license: &str| {
                format!(
                    "/* Repository: {repo}\nLICENSE\n{license}\n*/\nrule duplicate {{ meta: author=\"Synthetic\" license_url=\"L\" logic_hash=\"stable\" strings: $a=\"synthetic duplicate test\" condition: $a }}\n"
                )
            };
            let known = declaration("synthetic/known", "MIT");
            let unknown = declaration("synthetic/unknown", "synthetic custom permission");
            let text = format!(
                "/* Name: core\nCreation Date: 2026-12-27 */\n{}{}",
                if first_unknown { &unknown } else { &known },
                if first_unknown { &known } else { &unknown }
            );
            let report = convert_core(root.path(), &text);
            assert!(report["error"].is_null(), "{report}");
            assert_eq!(report["licenses"]["unknown"], usize::from(first_unknown));
            assert_eq!(report["licenses"]["MIT"], usize::from(!first_unknown));
            assert_eq!(
                report["unknown_licenses"].as_array().unwrap().len(),
                usize::from(first_unknown)
            );
            if first_unknown {
                assert_eq!(
                    report["unknown_licenses"][0]["repository"],
                    "synthetic/unknown"
                );
                assert_eq!(report["unknown_license_rules"][0]["id"], "duplicate");
            }
        }
    }

    #[test]
    fn license_classes_and_missing_text() {
        for (text, kind) in [
            ("DRL 1.1", "DRL 1.1"),
            ("# Detection Rule License (DRL) 1.1", "DRL 1.1"),
            ("# BSD 3-Clause License", "BSD"),
            (
                "GNU GENERAL PUBLIC LICENSE\n\nVersion 3, 29 June 2007\n\nThird party Apache License Version 2.0",
                "GPL-3.0",
            ),
            ("GPL-3.0", "GPL-3.0"),
            ("MIT", "MIT"),
            ("Detection Rule License 1.1", "DRL 1.1"),
            ("BSD License", "BSD"),
            ("Apache License Version 2.0", "Apache 2.0"),
            ("GNU General Public License version 3", "GPL-3.0"),
            ("MIT License", "MIT"),
            ("The MIT License (MIT)\n\nCopyright (c) Synthetic", "MIT"),
            ("custom permission mentioning BSD", "unknown"),
            ("BSD-3-Clause", "BSD"),
            (
                "Copyright (c) Synthetic\n\nLicense: BSD three-clause terms\n\nRedistribution and use in source and\nbinary forms, with or without modification",
                "BSD",
            ),
            (
                "Synthetic is licensed under GNU General Public License version 3.\n\nGNU General Public License\nVersion 3\n\nThird party Apache License Version 2.0",
                "GPL-3.0",
            ),
            (
                "GNU GENERAL PUBLIC LICENSE\nVersion 3, 29 June 2007\n\nThird party: Apache License Version 2.0",
                "GPL-3.0",
            ),
            ("", "unknown"),
        ] {
            let comment = format!(
                "/*\n * Repository: https://github.com/synthetic/rules\n * LICENSE\n * {text}\n */"
            );
            let value = license(&comment);
            assert_eq!(value["license_kind"], kind);
            assert_eq!(value["repository"], "https://github.com/synthetic/rules");
            assert_eq!(value["license_hash"].as_str().unwrap().len(), 64);
        }
        assert_eq!(license("")["license_kind"], "unknown");
    }

    #[test]
    fn short_license_names_are_case_insensitive() {
        for (names, kind) in [
            (
                vec![
                    "Apache 2.0",
                    "Apache-2.0",
                    "Apache License 2.0",
                    "Apache License, Version 2.0",
                ],
                "Apache 2.0",
            ),
            (
                vec![
                    "GPLv3",
                    "GPL v3",
                    "GPL 3.0",
                    "GPL-3.0+",
                    "GNU GPLv3",
                    "GNU GPL v3",
                    "GNU General Public License v3.0",
                ],
                "GPL-3.0",
            ),
            (
                vec![
                    "3-Clause BSD License",
                    "New BSD License",
                    "Simplified BSD License",
                    "The BSD License",
                ],
                "BSD",
            ),
            (
                vec![
                    "Apache",
                    "GPL",
                    "LGPL-3.0",
                    "AGPL-3.0",
                    "Apache License 1.1",
                ],
                "unknown",
            ),
        ] {
            for name in names {
                for text in [name.to_owned(), name.to_lowercase(), name.to_uppercase()] {
                    assert_eq!(
                        license(&format!("/* LICENSE\n{text}\n*/"))["license_kind"],
                        kind,
                        "{text}"
                    );
                }
            }
        }
    }

    #[test]
    fn file_failures_preserve_prior_and_later_matches() {
        let root = tempfile::tempdir().unwrap();
        bundle(root.path(), "$a");
        fs::write(root.path().join("hit"), b"SYNTHETIC_ONLY_104").unwrap();
        write(
            &root.path().join("corpus.json"),
            &json!([
                {"local":"missing","path":"first.dll","kind":"dll"},
                {"local":"hit","path":"hit.dll","kind":"dll"},
                {"local":"missing","path":"missing.ps1","kind":"powershell"}
            ]),
        )
        .unwrap();
        scan(root.path(), root.path()).unwrap();
        let result: Value = read(&root.path().join("yara-scan.json")).unwrap();
        assert!(result["error"].is_string());
        assert_eq!(result["counts"]["dll"], 1);
        assert_eq!(result["failed_paths"], json!(["first.dll", "missing.ps1"]));
        assert_eq!(result["matches"][0]["paths"], json!(["hit.dll"]));
        assert_eq!(result["matches"][0]["count"], 1);
        assert_eq!(result["matches"][0]["author"].as_str().unwrap().len(), 509);
    }

    #[test]
    fn repository_context_does_not_leak_across_missing_license_headers() {
        let (_, contexts, _) = inspect(
            r#"/* Repository: synthetic/known
 * LICENSE
 * MIT License
 */
private rule helper {condition:false}
/* Repository: synthetic/missing */
rule missing {condition:false}
/* Repository: synthetic/custom
 * LICENSE
 * synthetic custom permission
 */
rule custom {condition:false}"#,
        );
        assert_eq!(contexts.get("helper").unwrap()["license_kind"], "MIT");
        for id in ["missing", "custom"] {
            assert_eq!(contexts.get(id).unwrap()["license_kind"], "unknown");
            assert_eq!(
                contexts.get(id).unwrap()["repository"],
                format!("synthetic/{id}")
            );
        }
        assert_ne!(
            contexts.get("missing").unwrap()["license_hash"],
            contexts.get("custom").unwrap()["license_hash"]
        );
    }

    #[test]
    fn compiler_diagnostics_are_not_public() {
        let root = tempfile::tempdir().unwrap();
        bundle(root.path(), "PRIVATE_INVALID_CONDITION");
        write(&root.path().join("corpus.json"), &json!([])).unwrap();
        scan(root.path(), root.path()).unwrap();
        let public = fs::read_to_string(root.path().join("yara-scan.json")).unwrap();
        assert!(!public.contains("PRIVATE_INVALID_CONDITION"));
        assert!(!public.contains("SYNTHETIC_ONLY_104"));
    }

    #[test]
    fn archive_accounting_private_drop_include_and_privacy() {
        let root = tempfile::tempdir().unwrap();
        let text = r#"/* Name: core
Creation Date: 2026-12-27 */
/* Repository: https://github.com/synthetic/rules
 * LICENSE
 * MIT License
 */
include "never-read.yar"
private rule dependency { meta:author="Synthetic" license_url="L" strings: $a="unique_fixture_104" condition:$a }
rule public_rule { meta:author="Synthetic" license_url="L" logic_hash="stable" condition: dependency }
rule rejected { condition: missing_fixture_identifier }
/* Repository: synthetic/custom
 * LICENSE
 * synthetic custom permission
 */
rule counted { meta:author="@Synthetic" license_url="L" logic_hash="counted-logic" strings: $a="unique_cap_fixture_104" condition:$a and #a < 1001 }
"#;
        let report = convert_core(root.path(), text);
        assert!(report["error"].is_null(), "{report}");
        assert_eq!(report["input_count"], 4);
        assert_eq!(report["private_count"], 1);
        assert_eq!(report["licenses"]["MIT"], 2);
        assert_eq!(report["licenses"]["unknown"], 1);
        assert_eq!(report["match_cap"][0]["id"], "counted");
        assert_eq!(report["unknown_license_rules"][0]["id"], "counted");
        let retained =
            rulec::YaraBundle::from_bytes(&fs::read(root.path().join("yara.bundle")).unwrap())
                .unwrap();
        assert_eq!(retained.rules().len(), 3);
        assert_eq!(
            report["licenses"]
                .as_object()
                .unwrap()
                .values()
                .map(|count| count.as_u64().unwrap())
                .sum::<u64>(),
            3
        );
        let public = report.to_string();
        assert!(!public.contains("unique_fixture_104"));
        assert!(!public.contains("never-read.yar"));
        assert!(!public.contains("missing_fixture_identifier"));
        assert!(report["conversion_time"].is_number());
        assert!(report["compile_time"].is_number());
        assert!(
            convert(
                root.path(),
                Some("rules.zip"),
                Some("2020-01-01T00:00:00Z".parse().unwrap()),
                None
            )["error"]
                .is_string()
        );
    }

    #[test]
    fn header_and_alias_findings_keep_public_identity_and_accounting() {
        use std::io::Write;
        let root = tempfile::tempdir().unwrap();
        let text = r#"/* Name: core
Creation Date: 2026-12-27 */
/* Synthetic package description
Repository: synthetic/known
LICENSE
MIT
*/
private rule helper { meta: author="Synthetic" license_url="L" condition: false }
// Repository: synthetic/line
/* Prose mentions Repository: synthetic/prose. */
rule first { meta: author="Synthetic" license_url="L" condition: helper }
rule second {
    meta: author="Synthetic" license_url="L"
    strings: $a="Repository: synthetic/string"
    /* Repository: synthetic/body */
    condition: $a
}
/* Repository:
LICENSE
synthetic custom permission
*/
rule counted {
    meta: author="@Synthetic" license_url="L" logic_hash="synthetic-count-logic"
    strings: $a="synthetic count marker"
    condition: $a and with n = #a, m = n, base = 500, limit = base * 2, alias = limit : (m < alias)
}
/* Repository: synthetic/missing */
rule missing { meta: author="Synthetic" license_url="L" condition: false }
"#;
        let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
        zip.start_file(
            "packages/core/yara-rules-core.yar",
            zip::write::SimpleFileOptions::default(),
        )
        .unwrap();
        zip.write_all(text.as_bytes()).unwrap();
        fs::write(
            root.path().join("rules.zip"),
            zip.finish().unwrap().into_inner(),
        )
        .unwrap();
        let report = convert(
            root.path(),
            Some("rules.zip"),
            Some("2026-12-28T00:00:00Z".parse().unwrap()),
            None,
        );
        assert!(report["error"].is_null(), "{report}");
        assert_eq!(report["input_count"], 5);
        assert_eq!(report["private_count"], 1);
        assert_eq!(report["licenses"]["MIT"], 3);
        assert_eq!(report["licenses"]["unknown"], 2, "{report}");
        assert_eq!(report["unknown_licenses"].as_array().unwrap().len(), 2);
        assert_eq!(report["unknown_license_rules"].as_array().unwrap().len(), 2);
        assert_eq!(
            report["match_cap"],
            json!([{
                "id": "counted", "author": "@Synthetic", "logic_hash": "synthetic-count-logic"
            }])
        );
        let retained =
            rulec::YaraBundle::from_bytes(&fs::read(root.path().join("yara.bundle")).unwrap())
                .unwrap();
        assert_eq!(retained.rules().len(), 5);
    }

    #[test]
    fn timeout_is_a_public_failure_without_diagnostics() {
        let root = tempfile::tempdir().unwrap();
        bundle(
            root.path(),
            "$a or for all i in (1..1000000000): (uint8(i % filesize) == 0)",
        );
        fs::write(root.path().join("slow"), [0; 100]).unwrap();
        fs::write(root.path().join("hit"), b"SYNTHETIC_ONLY_104").unwrap();
        write(
            &root.path().join("corpus.json"),
            &json!([{"local":"slow","path":"slow.dll","kind":"dll"},
                {"local":"hit","path":"later.dll","kind":"dll"},
                {"local":"hit","path":"later.ps1","kind":"powershell"}]),
        )
        .unwrap();
        scan(root.path(), root.path()).unwrap();
        let result: Value = read(&root.path().join("yara-scan.json")).unwrap();
        assert!(result["error"].is_string());
        assert_eq!(result["failed_paths"], json!(["slow.dll"]));
        assert_eq!(result["counts"]["dll"], 1);
        assert_eq!(result["counts"]["powershell"], 1);
        assert_eq!(result["matches"][0]["count"], 2);
    }

    #[test]
    fn mismatch_and_fallback_identity() {
        assert!(validate_count(3, 1, 1, 1).is_ok());
        assert!(validate_count(4, 1, 1, 1).is_err());
        let text = "rule synthetic {condition:true}";
        let rule:rulec::YaraRule=serde_json::from_value(json!({"id":"synthetic","title":"synthetic","author":"@fixture","score":null,"severity":"Informational","reference":null,"license_url":"L","private":false,"text":text})).unwrap();
        assert_eq!(identity(&rule)["logic_hash"], digest(text.as_bytes()));
        let mut changed = rule.clone();
        changed.text = "rule synthetic {condition:false}".into();
        assert_ne!(
            identity(&rule)["logic_hash"],
            identity(&changed)["logic_hash"]
        );
        let mut original = rule;
        original.text = r#"rule synthetic {meta: logic_hash="stable" repository_commit="aaa" date="2026-01-01" condition:true}"#.into();
        changed.text = original
            .text
            .replace("aaa", "bbb")
            .replace("2026-01-01", "2026-02-02");
        assert_ne!(
            digest(original.text.as_bytes()),
            digest(changed.text.as_bytes())
        );
        assert_eq!(
            identity(&original)["logic_hash"],
            identity(&changed)["logic_hash"]
        );
        changed.text = changed.text.replace("stable", "new_logic");
        assert_ne!(
            identity(&original)["logic_hash"],
            identity(&changed)["logic_hash"]
        );
    }
}
