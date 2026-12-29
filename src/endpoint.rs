//! Endpoint rules translated from the same resolved detections used by Hog.
//!
//! See the crate's endpoint target documentation for the supported semantics.
use std::collections::BTreeMap;

use giganto_client::RawEventKind;
use senta_protocol::{
    auth::documents::RULE_PACK_FORMAT,
    rule_pack::{
        Case, Detection, EndpointRule, Expression, MAX_CONDITIONS, MAX_EXPRESSION_DEPTH,
        MAX_REGEX_BYTES, MAX_VALUE_BYTES, Op, Predicate, RuleOs, Selection, Value,
    },
    telemetry::verdict::{RuleHeader, Severity},
};
use serde::{Deserialize, Serialize};

use crate::{
    Os, Rule, Source, SourceVersion, VERSION,
    expr::{Cmp, Expr, Piece, RegexPattern, StrPattern, Test},
};

/// A rejection reason, ordered by the endpoint rejection priority.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, thiserror::Error,
)]
pub enum Reason {
    /// No supported endpoint kind or only excluded Windows event IDs.
    #[serde(rename = "endpoint_no_kind")]
    #[error("endpoint_no_kind")]
    NoKind,
    /// Missing or unsupported OS.
    #[serde(rename = "endpoint_os")]
    #[error("endpoint_os")]
    Os,
    /// A home network placeholder.
    #[serde(rename = "endpoint_placeholder")]
    #[error("endpoint_placeholder")]
    Placeholder,
    /// A construct without an equivalent endpoint representation.
    #[serde(rename = "endpoint_construct")]
    #[error("endpoint_construct")]
    Construct,
    /// A pattern without a supported equivalent.
    #[serde(rename = "endpoint_regex")]
    #[error("endpoint_regex")]
    Regex,
    /// A per-rule format limit exceeded.
    #[serde(rename = "endpoint_too_large")]
    #[error("endpoint_too_large")]
    TooLarge,
}

/// An input that cannot be converted as one SigmaHQ source.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The source does not have an endpoint target.
    #[error("unsupported endpoint source {0}")]
    Source(Source),
    /// A rule belongs to a different source.
    #[error("rule {0} belongs to a different source")]
    MixedSource(String),
}

/// One rejected input rule, including its Giganto kind name.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct DroppedRule {
    /// Identifier in the upstream source.
    pub source_rule_id: String,
    /// Giganto kind name.
    pub kind: String,
}

/// Deterministic accounting for every input rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Summary {
    /// Input source.
    pub source: Source,
    /// Display version of the input source.
    pub source_version: String,
    /// Converter release.
    pub converter_version: String,
    /// Retained counts by Giganto kind name.
    pub retained: BTreeMap<String, usize>,
    /// Rejections by reason, sorted by identifier and kind.
    pub dropped: BTreeMap<Reason, Vec<DroppedRule>>,
}

/// Translates already converted SigmaHQ rules into endpoint rules and accounting.
///
/// Output is strictly ordered by source, source rule ID and endpoint kind.
/// Duplicate identities are all rejected. Pack-wide limits belong to the caller.
///
/// # Errors
/// Returns an error for an unsupported source or any rule from another source.
pub fn convert(
    source: Source,
    version: &SourceVersion,
    rules: &[Rule],
) -> Result<(Vec<EndpointRule>, Summary), Error> {
    if !matches!(source, Source::SigmaHq | Source::SigmaHqEmerging) {
        return Err(Error::Source(source));
    }
    if let Some(rule) = rules.iter().find(|r| r.source() != source) {
        return Err(Error::MixedSource(rule.source_rule_id().into()));
    }
    let mut counts = BTreeMap::new();
    for rule in rules {
        *counts
            .entry((rule.source_rule_id(), kind(rule.kind())))
            .or_insert(0usize) += 1;
    }
    let mut summary = Summary {
        source,
        source_version: version.version.clone(),
        converter_version: VERSION.into(),
        retained: BTreeMap::new(),
        dropped: BTreeMap::new(),
    };
    let mut output = Vec::new();
    for rule in rules {
        let duplicate = counts
            .get(&(rule.source_rule_id(), kind(rule.kind())))
            .copied()
            .unwrap_or_default()
            > 1;
        match translate(rule, version, duplicate) {
            Ok(endpoint) => {
                let pack = senta_protocol::rule_pack::EndpointRulePack {
                    format: RULE_PACK_FORMAT,
                    sources: vec![],
                    rules: vec![endpoint.clone()],
                };
                // Individual regex validation cannot detect the combined RegexSet
                // resource limit. Fail closed if this one-rule pack exceeds it.
                if senta_protocol::rules::Engine::compile(pack).is_err() {
                    summary
                        .dropped
                        .entry(Reason::Regex)
                        .or_default()
                        .push(DroppedRule {
                            source_rule_id: rule.source_rule_id().into(),
                            kind: crate::attrs::kind_name(rule.kind()),
                        });
                    continue;
                }
                *summary
                    .retained
                    .entry(crate::attrs::kind_name(rule.kind()))
                    .or_default() += 1;
                output.push(endpoint);
            }
            Err(reason) => summary
                .dropped
                .entry(reason)
                .or_default()
                .push(DroppedRule {
                    source_rule_id: rule.source_rule_id().into(),
                    kind: crate::attrs::kind_name(rule.kind()),
                }),
        }
    }
    output.sort_unstable_by(|a, b| {
        (&a.header.source, &a.header.source_rule_id, a.kind).cmp(&(
            &b.header.source,
            &b.header.source_rule_id,
            b.kind,
        ))
    });
    for rejected in summary.dropped.values_mut() {
        rejected.sort_unstable();
    }
    Ok((output, summary))
}

fn kind(raw: RawEventKind) -> Option<u16> {
    crate::catalog::sysmon_event_id(raw)
        .map(u16::from)
        .or(match raw {
            RawEventKind::WindowsEventLog => Some(1000),
            RawEventKind::Amsi => Some(1001),
            RawEventKind::Journald => Some(1100),
            RawEventKind::Auditd => Some(1101),
            _ => None,
        })
}

// Conservative abstract interpretation: whether the expression can be true/false
// on an event ID other than 4688/4689. Unknown fields admit either truth value.
fn outside_ids(expr: &Expr) -> (bool, bool) {
    match expr {
        Expr::Never => (false, true),
        Expr::Leaf(leaf) => match &leaf.test {
            Test::Num(Cmp::Eq, n) if leaf.field == "event_id" && matches!(n, 4688 | 4689) => {
                (false, true)
            }
            Test::Str(s)
                if leaf.field == "event_id"
                    && matches!(s.pieces.as_slice(),[Piece::Lit(b)] if b==b"4688" || b==b"4689") =>
            {
                (false, true)
            }
            _ => (true, true),
        },
        Expr::Not(e) => {
            let (t, f) = outside_ids(e);
            (f, t)
        }
        Expr::And(es) => (
            es.iter().all(|e| outside_ids(e).0),
            es.iter().any(|e| outside_ids(e).1),
        ),
        Expr::Or(es) => (
            es.iter().any(|e| outside_ids(e).0),
            es.iter().all(|e| outside_ids(e).1),
        ),
    }
}

fn translate(
    rule: &Rule,
    version: &SourceVersion,
    duplicate: bool,
) -> Result<EndpointRule, Reason> {
    let kind = kind(rule.kind()).ok_or(Reason::NoKind)?;
    if kind == 1000 && !outside_ids(&rule.detection).0 {
        return Err(Reason::NoKind);
    }
    let os = match rule.os() {
        Some(Os::Windows) => RuleOs::Windows,
        Some(Os::Linux) => RuleOs::Linux,
        _ => return Err(Reason::Os),
    };
    let mut placeholder = false;
    rule.detection.for_each_leaf(&mut |leaf| {
        fn has(t: &Test) -> bool {
            matches!(t, Test::HomeNet) || matches!(t,Test::Neq(ts) if ts.iter().any(has))
        }
        placeholder |= has(&leaf.test);
    });
    if placeholder {
        return Err(Reason::Placeholder);
    }
    let severity = match rule.severity() {
        Some("informational") => Severity::Informational,
        Some("low") => Severity::Low,
        Some("medium") => Severity::Medium,
        Some("high") => Severity::High,
        Some("critical") => Severity::Critical,
        _ => return Err(Reason::Construct),
    };
    if duplicate {
        return Err(Reason::Construct);
    }
    let mut selections = BTreeMap::new();
    let mut errors = Vec::new();
    let condition = expression(&rule.detection, &mut selections, &mut errors);
    let error = errors.into_iter().min();
    if let Some(error) = error {
        return Err(error);
    }
    let mut condition_count = 0;
    let mut oversized_value = false;
    let mut oversized_regex = false;
    for predicate in selections.values().flatten().flatten() {
        condition_count += 1;
        for value in &predicate.values {
            if let Value::Text(text) = value {
                oversized_value |= text.len() > MAX_VALUE_BYTES;
                oversized_regex |= predicate.op == Op::Regex && text.len() > MAX_REGEX_BYTES;
            }
        }
    }
    // Explicit construct and regex errors retain priority over size limits, but
    // oversized translated values are rejected before Hog's database check.
    if oversized_value {
        return Err(Reason::TooLarge);
    }
    // Compiled by itself, the rule must not be left out: Hog's database of each
    // of its fields must build, including wildcard patterns.
    if crate::compile([rule.clone()])
        .map_or(true, |compiled| !compiled.stats().excluded().is_empty())
    {
        return Err(Reason::Regex);
    }
    if oversized_regex
        || condition_count > MAX_CONDITIONS
        || expression_depth(&condition) > MAX_EXPRESSION_DEPTH
    {
        return Err(Reason::TooLarge);
    }
    Ok(EndpointRule {
        header: RuleHeader {
            source: rule.source().as_str().into(),
            source_rule_id: rule.source_rule_id().into(),
            source_version: version.version.clone(),
            title: rule.title().into(),
            severity,
            author: rule.author().map(str::to_owned),
            license: rule.license().map(str::to_owned),
            techniques: rule.techniques().to_vec(),
            tactics: rule.tactics().to_vec(),
        },
        os,
        kind,
        detection: Detection {
            selections,
            condition,
        },
    })
}

fn expression_depth(expr: &Expression) -> usize {
    match expr {
        Expression::And(es) | Expression::Or(es) => {
            1 + es.iter().map(expression_depth).max().unwrap_or_default()
        }
        Expression::Not(e) => 1 + expression_depth(e),
        _ => 0,
    }
}

fn expression(
    expr: &Expr,
    selections: &mut BTreeMap<String, Selection>,
    errors: &mut Vec<Reason>,
) -> Expression {
    if let Expr::And(es) = expr
        && !es.is_empty()
        && es.iter().all(|e| matches!(e, Expr::Leaf(_)))
    {
        let name = format!("s{}", selections.len());
        let group = es
            .iter()
            .filter_map(|e| {
                let Expr::Leaf(l) = e else {
                    return None;
                };
                match predicate(&l.field, &l.test) {
                    Ok(p) => Some(p),
                    Err(e) => {
                        errors.push(e);
                        None
                    }
                }
            })
            .collect();
        selections.insert(name.clone(), vec![group]);
        return Expression::Selection(name);
    }
    match expr {
        Expr::And(es) | Expr::Or(es) => {
            if es.is_empty() {
                errors.push(Reason::Construct);
            }
            let items = es
                .iter()
                .map(|e| expression(e, selections, errors))
                .collect();
            if matches!(expr, Expr::And(_)) {
                Expression::And(items)
            } else {
                Expression::Or(items)
            }
        }
        Expr::Not(e) => Expression::Not(Box::new(expression(e, selections, errors))),
        Expr::Leaf(_) | Expr::Never => {
            let name = format!("s{}", selections.len());
            let result = match expr {
                Expr::Leaf(l) => predicate(&l.field, &l.test),
                _ => Ok(Predicate {
                    field: "_never".into(),
                    op: Op::Never,
                    values: vec![],
                    case: Case::Sensitive,
                    right_context: None,
                }),
            };
            match result {
                Ok(p) => {
                    selections.insert(name.clone(), vec![vec![p]]);
                }
                Err(e) => {
                    errors.push(e);
                    selections.insert(name.clone(), vec![]);
                }
            }
            Expression::Selection(name)
        }
    }
}

fn text(bytes: &[u8]) -> Result<String, Reason> {
    String::from_utf8(bytes.to_vec()).map_err(|_| Reason::Construct)
}

fn pattern(p: &StrPattern) -> Result<(String, bool), Reason> {
    for piece in &p.pieces {
        match piece {
            Piece::Lit(b) => {
                text(b)?;
            }
            Piece::Alt(bs) => {
                for b in bs {
                    text(b)?;
                }
            }
            _ => {}
        }
    }
    let start = usize::from(p.pieces.first() == Some(&Piece::AnyStr));
    let end = p.pieces.len() - usize::from(p.pieces.last() == Some(&Piece::AnyStr));
    let right_context = end == p.pieces.len();
    let mut out = if start == 0 {
        String::from(r"\A")
    } else {
        String::new()
    };
    for piece in p.pieces.get(start..end).unwrap_or_default() {
        match piece {
            Piece::Lit(b) => out.push_str(&regex::escape(&text(b)?)),
            Piece::AnyStr => out.push_str("(?s:.*)"),
            Piece::Alt(choices) => {
                out.push_str("(?:");
                let choices = choices
                    .iter()
                    .map(|b| text(b).map(|s| regex::escape(&s)))
                    .collect::<Result<Vec<_>, _>>()?;
                out.push_str(&choices.join("|"));
                out.push(')');
            }
            // Deterministic UTF-8 fallback needs unavailable lookahead.
            Piece::AnyChar => return Err(Reason::Regex),
        }
    }
    if right_context {
        out.push_str(r"\z");
    }
    Ok((out, right_context))
}

fn predicate(field: &str, test: &Test) -> Result<Predicate, Reason> {
    if field.is_empty() {
        return Err(Reason::Construct);
    }
    let mut p = Predicate {
        field: field.into(),
        op: Op::Never,
        values: vec![],
        case: Case::Sensitive,
        right_context: None,
    };
    match test {
        Test::Str(s) => {
            let literal = match s.pieces.as_slice() {
                [Piece::Lit(bytes)] => Some((Op::Equals, bytes)),
                [Piece::AnyStr, Piece::Lit(bytes), Piece::AnyStr] => Some((Op::Contains, bytes)),
                [Piece::Lit(bytes), Piece::AnyStr] => Some((Op::Startswith, bytes)),
                [Piece::AnyStr, Piece::Lit(bytes)] => Some((Op::Endswith, bytes)),
                _ => None,
            };
            if let Some((op, bytes)) = literal {
                p.op = op;
                p.values.push(Value::Text(text(bytes)?));
            } else {
                let (re, rc) = pattern(s)?;
                p.op = Op::Regex;
                p.values.push(Value::Text(re));
                p.right_context = Some(rc);
            }
            p.case = if s.cased {
                Case::Sensitive
            } else {
                Case::Insensitive
            };
        }
        Test::Regex(r) => {
            let (re, rc) = pcre(r)?;
            p.op = Op::Regex;
            p.values.push(Value::Text(re));
            p.right_context = Some(rc);
            p.case = if r.caseless {
                Case::Insensitive
            } else {
                Case::Sensitive
            };
        }
        Test::Empty => {
            p.op = Op::Equals;
            p.values.push(Value::Text(String::new()));
        }
        Test::Any | Test::Exists(true) => {
            p.op = Op::Exists;
            p.values.push(Value::Bool(true));
        }
        Test::Null | Test::Exists(false) => {
            p.op = Op::Exists;
            p.values.push(Value::Bool(false));
        }
        Test::Num(Cmp::Eq, n) => {
            // Decimal parsing allows a sign and leading zeroes, including -0.
            let decimal = if *n == 0 {
                "[+-]?0+".into()
            } else if *n > 0 {
                format!(r"\+?0*{n}")
            } else {
                format!("-0*{}", n.to_string().trim_start_matches('-'))
            };
            p.op = Op::Regex;
            p.values.push(Value::Text(format!(r"\A{decimal}\z")));
            p.right_context = Some(true);
        }
        Test::Num(c, n) => {
            p.op = match c {
                Cmp::Lt => Op::Lt,
                Cmp::Lte => Op::Le,
                Cmp::Gt => Op::Gt,
                Cmp::Gte => Op::Ge,
                Cmp::Eq => return Err(Reason::Construct),
            };
            p.values.push(Value::Integer(*n));
        }
        Test::Len(c, n) => {
            p.op = match c {
                Cmp::Eq => Op::LenEq,
                Cmp::Lt => Op::LenLt,
                Cmp::Lte => Op::LenLe,
                Cmp::Gt => Op::LenGt,
                Cmp::Gte => Op::LenGe,
            };
            p.values.push(Value::Integer(
                i64::try_from(*n).map_err(|_| Reason::Construct)?,
            ));
        }
        Test::FieldRef { other, cased } => {
            p.op = Op::Fieldref;
            if other.is_empty() {
                return Err(Reason::Construct);
            }
            p.values.push(Value::Text(other.clone()));
            p.case = if *cased {
                Case::Sensitive
            } else {
                Case::Insensitive
            };
        }
        Test::Neq(ts) => {
            p.op = Op::Neq;
            let mut case = None;
            for t in ts {
                // Defer size checks until every operand's construct is known,
                // so rejection priority does not depend on operand order.
                let (value, operand_case) = match t {
                    Test::Empty => (String::new(), Case::Sensitive),
                    Test::Str(s) => {
                        let [Piece::Lit(bytes)] = s.pieces.as_slice() else {
                            return Err(Reason::Construct);
                        };
                        (
                            text(bytes)?,
                            if s.cased {
                                Case::Sensitive
                            } else {
                                Case::Insensitive
                            },
                        )
                    }
                    _ => return Err(Reason::Construct),
                };
                if case.is_some_and(|c| c != operand_case) {
                    return Err(Reason::Construct);
                }
                case = Some(operand_case);
                p.case = operand_case;
                p.values.push(Value::Text(value));
            }
            if p.values.is_empty() {
                return Err(Reason::Construct);
            }
        }
        Test::Cidr(net) => {
            p.op = Op::Cidr;
            p.values.push(Value::Text(net.to_string()));
            if let std::net::IpAddr::V4(ip) = net.network() {
                p.values.push(Value::Text(format!(
                    "{}/{}",
                    ip.to_ipv6_mapped(),
                    u16::from(net.prefix()) + 96
                )));
            }
        }
        Test::HomeNet => return Err(Reason::Construct),
    }
    if p.op == Op::Regex {
        for v in &p.values {
            if let Value::Text(re) = v {
                regex::bytes::RegexBuilder::new(re)
                    .unicode(false)
                    .case_insensitive(p.case == Case::Insensitive)
                    .size_limit(senta_protocol::rules::REGEX_SIZE_LIMIT)
                    .dfa_size_limit(senta_protocol::rules::REGEX_DFA_SIZE_LIMIT)
                    .build()
                    .map_err(|_| Reason::Regex)?;
            }
        }
    }
    Ok(p)
}

// Spell every byte separately so quantifiers bind to the final byte, as in Hog.
fn literal_bytes(literal: &str) -> String {
    literal.bytes().map(|b| format!(r"\x{b:02x}")).collect()
}

fn pcre(r: &RegexPattern) -> Result<(String, bool), Reason> {
    // Check individual patterns before size errors to preserve reason priority.
    // translate also checks that Hog's field databases build for the rule by
    // itself before retention.
    let (original, flags) = crate::compile::regex_expression(r);
    vectorscan_rs::BlockDatabase::new(vec![vectorscan_rs::Pattern::new(original, flags, None)])
        .map_err(|_| Reason::Regex)?;
    let mut out = format!(
        "(?{}{}{}:",
        if r.caseless { "i" } else { "" },
        if r.multiline { "m" } else { "" },
        if r.dotall { "s" } else { "" }
    );
    let chars: Vec<char> = r.expr.chars().collect();
    let mut i = 0;
    let mut class = false;
    let mut multiline = r.multiline;
    let mut modes = Vec::new();
    let mut rc = false;
    while let Some(&c) = chars.get(i) {
        i += 1;
        match c {
            '[' if class => return Err(Reason::Regex),
            '[' if !class => {
                class = true;
                out.push(c);
                // PCRE treats an initial ']' (also after '^') as a literal.
                if chars.get(i) == Some(&'^') {
                    out.push('^');
                    i += 1;
                }
                if chars.get(i) == Some(&']') {
                    out.push_str(r"\x5d");
                    i += 1;
                }
            }
            '&' | '~' | '-' if class && chars.get(i) == Some(&c) => return Err(Reason::Regex),
            ']' if class => {
                class = false;
                out.push(c);
            }
            '$' if !class => {
                // The optional final newline is consumed by the replacement.
                // A following token could observe that consumption, so retain
                // this translation only at the end of the whole expression.
                if !multiline
                    && !chars
                        .get(i..)
                        .is_some_and(|tail| tail.iter().all(|c| *c == ')'))
                {
                    return Err(Reason::Regex);
                }
                rc = true;
                out.push_str(if multiline { "$" } else { r"(?:\n?\z)" });
            }
            '(' if !class => {
                let previous = multiline;
                if chars.get(i) == Some(&'?') && chars.get(i + 1) != Some(&':') {
                    let mut j = i + 1;
                    let mut enabled = true;
                    let mut saw_flag = false;
                    while let Some(&flag) = chars.get(j) {
                        match flag {
                            '-' => enabled = false,
                            'i' | 'm' | 's' => {
                                saw_flag = true;
                                if flag == 'm' {
                                    multiline = enabled;
                                }
                            }
                            _ => break,
                        }
                        j += 1;
                    }
                    if !saw_flag || !matches!(chars.get(j), Some(':' | ')')) {
                        return Err(Reason::Regex);
                    }
                    out.push('(');
                    for flag in chars.get(i..=j).ok_or(Reason::Regex)? {
                        out.push(*flag);
                    }
                    if chars.get(j) == Some(&':') {
                        modes.push(previous);
                    }
                    i = j + 1;
                } else {
                    modes.push(previous);
                    out.push(c);
                }
            }
            ')' if !class => {
                multiline = modes.pop().ok_or(Reason::Regex)?;
                out.push(c);
            }
            '{' if !class => {
                // regex accepts whitespace in counts that PCRE reads literally.
                let start = i;
                while chars.get(i).is_some_and(char::is_ascii_digit) {
                    i += 1;
                }
                if i == start {
                    return Err(Reason::Regex);
                }
                if chars.get(i) == Some(&',') {
                    i += 1;
                    while chars.get(i).is_some_and(char::is_ascii_digit) {
                        i += 1;
                    }
                }
                if chars.get(i) != Some(&'}') {
                    return Err(Reason::Regex);
                }
                out.push('{');
                out.extend(chars.get(start..=i).ok_or(Reason::Regex)?);
                i += 1;
            }
            '}' if !class => out.push_str(r"\x7d"),
            '+' if !class && out.ends_with(['*', '+', '?', '}']) => return Err(Reason::Regex),
            '\\' => {
                let e = *chars.get(i).ok_or(Reason::Regex)?;
                i += 1;
                match e {
                    'Q' if !class => {
                        let mut lit = String::new();
                        while let Some(&q) = chars.get(i) {
                            if q == '\\' && chars.get(i + 1) == Some(&'E') {
                                i += 2;
                                break;
                            }
                            lit.push(q);
                            i += 1;
                        }
                        out.push_str(&literal_bytes(&lit));
                    }
                    'Z' if !class => {
                        if !chars
                            .get(i..)
                            .is_some_and(|tail| tail.iter().all(|c| *c == ')'))
                        {
                            return Err(Reason::Regex);
                        }
                        out.push_str(r"(?:\n?\z)");
                        rc = true;
                    }
                    'b' | 'B' if !class && chars.get(i) == Some(&'{') => {
                        return Err(Reason::Regex);
                    }
                    'z' | 'b' | 'B' if !class => {
                        out.push('\\');
                        out.push(e);
                        rc = true;
                    }
                    'b' if class => out.push_str(r"\x08"),
                    '0'..='7' => {
                        if e != '0' && r.expr.contains('(') {
                            return Err(Reason::Regex);
                        }
                        let mut oct = String::from(e);
                        while oct.len() < 3 && chars.get(i).is_some_and(|c| matches!(c, '0'..='7'))
                        {
                            if let Some(c) = chars.get(i) {
                                oct.push(*c);
                            }
                            i += 1;
                        }
                        if e != '0' && oct.len() != 3 {
                            return Err(Reason::Regex);
                        }
                        let n = u8::from_str_radix(&oct, 8).map_err(|_| Reason::Regex)?;
                        out.push_str(&format!(r"\x{n:02x}"));
                    }
                    'o' => {
                        if chars.get(i) != Some(&'{') {
                            return Err(Reason::Regex);
                        }
                        i += 1;
                        let mut oct = String::new();
                        while let Some(c) = chars.get(i).filter(|c| c.is_digit(8)) {
                            oct.push(*c);
                            i += 1;
                        }
                        if chars.get(i) != Some(&'}') {
                            return Err(Reason::Regex);
                        }
                        i += 1;
                        let n = u8::from_str_radix(&oct, 8).map_err(|_| Reason::Regex)?;
                        out.push_str(&format!(r"\x{n:02x}"));
                    }
                    'x' if chars.get(i) == Some(&'{') => {
                        i += 1;
                        let mut hex = String::new();
                        while let Some(c) = chars.get(i).filter(|c| c.is_ascii_hexdigit()) {
                            hex.push(*c);
                            i += 1;
                        }
                        if chars.get(i) != Some(&'}') {
                            return Err(Reason::Regex);
                        }
                        i += 1;
                        let n = u8::from_str_radix(&hex, 16).map_err(|_| Reason::Regex)?;
                        out.push_str(&format!(r"\x{n:02x}"));
                    }
                    'A' | 'd' | 'D' | 'w' | 'W' | 's' | 'S' | 'n' | 'r' | 't' | 'f' | 'a' | 'x' => {
                        out.push('\\');
                        out.push(e);
                    }
                    e if !e.is_alphanumeric() => {
                        out.push_str(&literal_bytes(&e.to_string()));
                    }
                    _ => return Err(Reason::Regex),
                }
            }
            c if !c.is_ascii() => out.push_str(&literal_bytes(&c.to_string())),
            _ => out.push(c),
        }
    }
    out.push(')');
    Ok((out, rc))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expression_depth_limit_and_rejection_priority() {
        let mut rule = Rule::from_yaml("source: sigma_hq\nsource_rule_id: test\nmodel: SigmaSignature\ntitle: test\nseverity: high\nos: windows\nlogsource: {category: process_create}\ndetection:\n  s: {image: evil}\n  condition: s\n").unwrap();
        let version = SourceVersion {
            version: "test".into(),
            release_name: None,
            order_key: crate::OrderKey {
                date: "2026-12-18".parse().unwrap(),
                number: None,
            },
            content_digest: "test".into(),
        };
        for _ in 0..MAX_EXPRESSION_DEPTH {
            rule.detection = Expr::Not(Box::new(rule.detection));
        }
        assert!(translate(&rule, &version, false).is_ok());
        rule.detection = Expr::Not(Box::new(rule.detection));
        assert_eq!(
            translate(&rule, &version, false).unwrap_err(),
            Reason::TooLarge
        );
        // Hog rejects this empty-matching wildcard database, even though the
        // endpoint regex itself compiles. Regex must outrank condition count
        // and expression depth limits.
        let wildcard = Expr::Leaf(crate::expr::Leaf {
            field: "image".into(),
            outline_selected: true,
            test: Test::Str(StrPattern {
                pieces: vec![Piece::AnyStr, Piece::AnyStr],
                cased: false,
            }),
        });
        assert_eq!(
            crate::compile([{
                let mut r = rule.clone();
                r.detection = wildcard.clone();
                r
            }])
            .unwrap()
            .stats()
            .excluded()
            .len(),
            1
        );
        let oversized_value = Expr::Leaf(crate::expr::Leaf {
            field: "image".into(),
            outline_selected: true,
            test: Test::Str(StrPattern {
                pieces: vec![Piece::Lit(vec![b'a'; MAX_VALUE_BYTES + 1])],
                cased: false,
            }),
        });
        for detection in [
            Expr::and(vec![wildcard.clone(); MAX_CONDITIONS + 1]),
            Expr::and(vec![wildcard.clone(), rule.detection.clone()]),
        ] {
            rule.detection = detection;
            assert_eq!(
                translate(&rule, &version, false).unwrap_err(),
                Reason::Regex
            );
        }
        rule.detection = Expr::and(vec![wildcard, oversized_value]);
        assert_eq!(
            translate(&rule, &version, false).unwrap_err(),
            Reason::TooLarge
        );
        rule.detection = Expr::and(vec![
            Expr::Leaf(crate::expr::Leaf {
                field: "image".into(),
                outline_selected: true,
                test: Test::Str(StrPattern {
                    pieces: vec![Piece::Lit(vec![b'a'; MAX_VALUE_BYTES + 1])],
                    cased: false,
                }),
            }),
            Expr::Leaf(crate::expr::Leaf {
                field: "image".into(),
                outline_selected: true,
                test: Test::Regex(RegexPattern {
                    expr: "(?=a)".into(),
                    content_chain: None,
                    caseless: false,
                    multiline: false,
                    dotall: false,
                }),
            }),
        ]);
        assert_eq!(
            translate(&rule, &version, false).unwrap_err(),
            Reason::Regex
        );
    }
}
