//! Offline YARA-Forge core conversion.
use std::{
    collections::{BTreeSet, HashMap, HashSet, VecDeque},
    fmt::Write as _,
    io::{Cursor, Read},
    time::{Duration, Instant},
};

use cpu_time::ThreadTime;
use sha2::{Digest, Sha256};
use yara_x_parser::{
    Parser,
    ast::{
        AST, Expr, HexToken, MetaValue, Pattern, RuleFlags, WithSpan,
        dfs::{DFSContext, DFSEvent, DFSIter},
    },
    cst::{CSTStream, Event, SyntaxKind},
};

use crate::{
    Blocklist, ConversionSummary, Model, OrderKey, Source, SourceVersion, YaraBundle,
    YaraCompileError, YaraRule, YaraSeverity, content_digest, reason,
    yara::{MAX_MATCHES, compile_sources},
};

// Starting limits and screening parameters, not production measurements.
const MAX_UNPACKED: u64 = 64 * 1024 * 1024;
const MAX_RULES: usize = 20_000;
const MAX_RULE_TEXT: usize = 64 * 1024;
const MAX_NAME: usize = 200;
const MAX_AUTHOR: usize = 1_024;
const STRESS_BYTES: usize = 128 * 1024;
const STRESS_PATTERNS: usize = 256;
const BASELINE_RUNS: usize = 5;
const SLOW_STRIKES: usize = 2;
const STRESS_TIMEOUT: Duration = Duration::from_secs(2);
// Recalibrated with a CPU-bound reference against the 2026-12-27 core.
// The budget remains about twice the slowest eligible public rule.
const CPU_MULTIPLIER: u32 = 15;
const MODULES: &[&str] = &[
    "pe", "dotnet", "elf", "macho", "lnk", "math", "hash", "string",
];
// Score policy, independent of the initial resource and screening limits.
const MAX_SCORE: u8 = 100;
const MAJOR_SCORE: u8 = 80;
const MINOR_SCORE: u8 = 65;
// A fixed CPU workload makes the reference scan long enough that scanner setup
// and timer granularity do not dominate the five calibration measurements.
const BASELINE: &str = r#"rule baseline {
    strings: $a = "calibration_marker_103"
    condition: $a and for all i in (1..1000000): (uint8(i % filesize) > 0)
}"#;
const BENIGN: &[&[u8]] = &[
    b"param([string]$Name = 'World')\n$items = 1..10\nforeach ($item in $items) { Write-Output \"Hello $Name $item\" }\n",
    b"Option Explicit\nDim name, i\nname = \"World\"\nFor i = 1 To 10\nWScript.Echo \"Hello \" & name & i\nNext\n",
    b"var name = 'World';\nfor (var i = 0; i < 10; i++) { WScript.Echo('Hello ' + name + i); }\n",
];

/// A failure reading, selecting, or compiling YARA-Forge rules.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum YaraForgeError {
    /// The zip could not be read.
    #[error("reading YARA-Forge zip failed")]
    InvalidZip,
    /// No .yar file exists.
    #[error("no YARA rule file")]
    NoRuleFile,
    /// Multiple .yar files exist.
    #[error("multiple YARA rule files")]
    MultipleRuleFiles,
    /// The package is not core.
    #[error("YARA-Forge package is not core")]
    NotCore,
    /// Unpacked bytes exceed the limit.
    #[error("YARA file exceeds unpacked limit")]
    TooLarge,
    /// Rule count exceeds the limit.
    #[error("YARA rule count exceeds limit")]
    TooManyRules,
    /// Rule text is not UTF-8.
    #[error("YARA file is not UTF-8")]
    InvalidUtf8,
    /// The parser stopped before consuming the complete file.
    #[error("YARA parser did not consume the complete file")]
    IncompleteParse,
    /// The first comment has no usable date.
    #[error("YARA-Forge version information is absent")]
    NoVersionInfo,
    /// The date is at least two UTC days in the future.
    #[error("YARA-Forge version is in the future")]
    FutureVersion,
    /// No public rules remain after selection.
    #[error("no accepted YARA rules")]
    NoAcceptedRules,
    /// A panic occurred during conversion, including executable runtime setup.
    /// This can also indicate an internal bug after runtime initialization;
    /// it does not prove that the host forbids executable memory.
    #[error("YARA executable runtime initialization failed")]
    RuntimeUnavailable,
    /// Unexpected failure during screening.
    #[error("YARA screening failed")]
    ScreeningFailed,
}

/// A converted source bundle and its accounting summary.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct YaraConversion {
    /// Selected rules, including private dependencies.
    pub bundle: YaraBundle,
    /// Source version, rejection reasons, and public rule counts.
    pub summary: ConversionSummary,
}
struct Entry<'a> {
    text: &'a str,
    line: usize,
    include: bool,
}
fn entries(text: &str) -> Result<(Vec<Entry<'_>>, HashSet<String>), YaraForgeError> {
    // Inspect lossless tokens, including tokens in parser error nodes. A malformed
    // declaration must not consume the next rule during parser recovery.
    let mut result = Vec::new();
    let mut imported = HashSet::new();
    let mut after_import = false;
    let mut consumed = 0;
    let mut current: Option<(usize, usize, bool)> = None;
    let mut modifiers = None;
    let mut line = 1;
    let mut previous = 0;
    for event in CSTStream::from(Parser::new(text.as_bytes())) {
        let Event::Token { kind, span } = event else {
            continue;
        };
        consumed = span.end();
        if matches!(
            kind,
            SyntaxKind::WHITESPACE | SyntaxKind::NEWLINE | SyntaxKind::COMMENT
        ) {
            continue;
        }
        if after_import {
            if let Some(module) = text
                .get(span.range())
                .and_then(|s| s.strip_prefix('"'))
                .and_then(|s| s.strip_suffix('"'))
            {
                imported.insert(module.to_string());
            }
            after_import = false;
        }
        if matches!(kind, SyntaxKind::GLOBAL_KW | SyntaxKind::PRIVATE_KW) {
            modifiers.get_or_insert(span.start());
            continue;
        }
        if matches!(
            kind,
            SyntaxKind::RULE_KW | SyntaxKind::INCLUDE_KW | SyntaxKind::IMPORT_KW
        ) {
            if let Some((begin, end, include)) = current.take() {
                line += text
                    .get(previous..begin)
                    .unwrap_or_default()
                    .bytes()
                    .filter(|b| *b == b'\n')
                    .count();
                previous = begin;
                if let Some(source) = text.get(begin..end) {
                    result.push(Entry {
                        text: source,
                        line,
                        include,
                    });
                }
            }
            after_import = kind == SyntaxKind::IMPORT_KW;
            if kind != SyntaxKind::IMPORT_KW {
                current = Some((
                    modifiers.take().unwrap_or(span.start()),
                    span.end(),
                    kind == SyntaxKind::INCLUDE_KW,
                ));
            }
        } else {
            modifiers = None;
            if let Some((_, end, _)) = &mut current {
                *end = span.end();
            }
        }
    }
    if consumed != text.len() {
        return Err(YaraForgeError::IncompleteParse);
    }
    if let Some((begin, end, include)) = current {
        line += text
            .get(previous..begin)
            .unwrap_or_default()
            .bytes()
            .filter(|b| *b == b'\n')
            .count();
        if let Some(source) = text.get(begin..end) {
            result.push(Entry {
                text: source,
                line,
                include,
            });
        }
    }
    Ok((result, imported))
}
fn rule_name(text: &str) -> Option<&str> {
    let mut after_rule = false;
    for event in CSTStream::from(Parser::new(text.as_bytes())) {
        if let Event::Token { kind, span } = event {
            if kind == SyntaxKind::RULE_KW {
                after_rule = true;
            } else if after_rule && kind == SyntaxKind::IDENT {
                return text.get(span.range());
            } else if after_rule
                && !matches!(
                    kind,
                    SyntaxKind::WHITESPACE | SyntaxKind::NEWLINE | SyntaxKind::COMMENT
                )
            {
                return None;
            }
        }
    }
    None
}
fn metadata_source(text: &str) -> String {
    // Recover metadata even when the name or condition is malformed, so the
    // earlier selection reasons retain their priority over compile_error.
    let mut meta_start = None;
    let mut meta_end = text.len();
    let mut flags = String::new();
    for event in CSTStream::from(Parser::new(text.as_bytes())) {
        let Event::Token { kind, span } = event else {
            continue;
        };
        match kind {
            SyntaxKind::GLOBAL_KW => flags.push_str("global "),
            SyntaxKind::PRIVATE_KW => flags.push_str("private "),
            SyntaxKind::META_KW => {
                meta_start = Some(span.start());
            }
            SyntaxKind::STRINGS_KW | SyntaxKind::CONDITION_KW | SyntaxKind::R_BRACE => {
                meta_end = span.start();
                break;
            }
            _ => {}
        }
    }
    let meta = meta_start
        .and_then(|start| text.get(start..meta_end))
        .unwrap_or_default();
    format!("{flags}rule recovered {{ {meta} condition: true }}")
}

fn read_archive(zip: &[u8], limit: u64) -> Result<String, YaraForgeError> {
    let mut archive =
        zip::ZipArchive::new(Cursor::new(zip)).map_err(|_| YaraForgeError::InvalidZip)?;
    let mut text = None;
    for i in 0..archive.len() {
        let file = archive
            .by_index(i)
            .map_err(|_| YaraForgeError::InvalidZip)?;
        if !file.is_file() || !file.name_raw().ends_with(b".yar") {
            continue;
        }
        if text.is_some() {
            return Err(YaraForgeError::MultipleRuleFiles);
        }
        let mut bytes = Vec::new();
        file.take(limit + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| YaraForgeError::InvalidZip)?;
        if u64::try_from(bytes.len()).map_err(|_| YaraForgeError::TooLarge)? > limit {
            return Err(YaraForgeError::TooLarge);
        }
        text = Some(String::from_utf8(bytes).map_err(|_| YaraForgeError::InvalidUtf8)?);
    }
    text.ok_or(YaraForgeError::NoRuleFile)
}
fn version(zip: &[u8], text: &str, entries: &[Entry<'_>]) -> Result<SourceVersion, YaraForgeError> {
    let first = CSTStream::from(Parser::new(text.as_bytes()))
        .find_map(|event| match event {
            Event::Token {
                kind: SyntaxKind::COMMENT,
                span,
            } => text.get(span.range()),
            _ => None,
        })
        .ok_or(YaraForgeError::NoVersionInfo)?;
    let comment = first
        .strip_prefix("/*")
        .and_then(|s| s.strip_suffix("*/"))
        .or_else(|| first.strip_prefix("//"))
        .ok_or(YaraForgeError::NoVersionInfo)?;
    let field = |key| {
        comment
            .lines()
            .filter_map(|line| line.trim().trim_start_matches('*').trim().split_once(':'))
            .find_map(|(k, v)| (k.trim() == key).then_some(v.trim()))
    };
    if field("Name") != Some("core") {
        return Err(YaraForgeError::NotCore);
    }
    let date: jiff::civil::Date = field("Creation Date")
        .and_then(|s| s.parse().ok())
        .ok_or(YaraForgeError::NoVersionInfo)?;
    let mut hash = String::new();
    for b in Sha256::digest(zip).iter().take(6) {
        let _ = write!(hash, "{b:02x}");
    }
    let digest = content_digest(entries.iter().filter(|e| !e.include).map(|e| {
        let name = rule_name(e.text).unwrap_or("");
        (name.to_string(), e.text)
    }));
    Ok(SourceVersion {
        version: format!("{date} {hash}"),
        release_name: None,
        order_key: OrderKey { date, number: None },
        content_digest: digest,
    })
}
fn read(zip: &[u8]) -> Result<(String, SourceVersion), YaraForgeError> {
    let text = read_archive(zip, MAX_UNPACKED)?;
    let (parsed, _) = entries(&text)?;
    if parsed.iter().filter(|e| !e.include).count() > MAX_RULES {
        return Err(YaraForgeError::TooManyRules);
    }
    let version = version(zip, &text, &parsed)?;
    Ok((text, version))
}
/// Reads the core package version without filesystem or network access.
///
/// # Errors
/// Rejects malformed archives, limits, encoding, package name, absent date,
/// incomplete parsing, and dates at least two UTC days beyond `now`.
pub fn read_yara_forge_version(
    zip: &[u8],
    now: jiff::Timestamp,
) -> Result<SourceVersion, YaraForgeError> {
    let (_, version) = read(zip)?;
    let today = now.to_zoned_datetime(jiff::tz::TimeZone::UTC).date();
    if version
        .order_key
        .date
        .since(today)
        .map_err(|_| YaraForgeError::NoVersionInfo)?
        .get_days()
        >= 2
    {
        return Err(YaraForgeError::FutureVersion);
    }
    Ok(version)
}
struct Candidate {
    rule: YaraRule,
    dependencies: BTreeSet<String>,
    stress: Vec<Vec<u8>>,
    why: Option<&'static str>,
}
fn identifiers(expr: &Expr<'_>, names: &mut BTreeSet<String>) {
    let mut walk = DFSIter::new(expr);
    while let Some(event) = walk.next() {
        let DFSEvent::Enter(node @ Expr::Ident(id)) = event else {
            continue;
        };
        let mut primary = node;
        let mut field = false;
        for context in walk.contexts() {
            match context {
                DFSContext::Operand(parent @ Expr::Lookup(lookup))
                    if std::ptr::eq(&lookup.primary, primary) =>
                {
                    primary = parent
                }
                DFSContext::Operand(parent @ Expr::FieldAccess(access)) => {
                    if !std::ptr::eq(access.first(), primary) {
                        field = true;
                        break;
                    }
                    primary = parent;
                }
                _ => break,
            }
        }
        let local = walk.contexts().any(|context| match context {
            DFSContext::Body(Expr::ForIn(loop_expr)) => {
                loop_expr.variables.iter().any(|v| v.name == id.name)
            }
            DFSContext::Body(Expr::With(with)) => with
                .declarations
                .iter()
                .any(|d| d.identifier.name == id.name),
            DFSContext::WithDeclaration(Expr::With(with)) => with.declarations.iter().any(|d| {
                d.identifier.name == id.name && d.expression.span().end() < id.span().start()
            }),
            _ => false,
        });
        if !field && !local {
            names.insert(id.name.into());
        }
    }
}

fn regex_prefix(source: &str) -> Vec<u8> {
    let mut prefix = Vec::new();
    let mut bytes = source.strip_prefix('^').unwrap_or(source).bytes();
    while let Some(b) = bytes.next() {
        match b {
            b'\\' => match bytes.next() {
                Some(b'x') => {
                    let digits: Vec<_> = bytes.by_ref().take(2).collect();
                    let value = std::str::from_utf8(&digits)
                        .ok()
                        .and_then(|s| u8::from_str_radix(s, 16).ok());
                    if let Some(value) = value {
                        prefix.push(value);
                    } else {
                        break;
                    }
                }
                Some(b'n') => prefix.push(b'\n'),
                Some(b'r') => prefix.push(b'\r'),
                Some(b't') => prefix.push(b'\t'),
                Some(b'f') => prefix.push(b'\x0c'),
                Some(b'v') => prefix.push(b'\x0b'),
                Some(b'a') => prefix.push(b'\x07'),
                Some(c) if c.is_ascii_punctuation() => prefix.push(c),
                _ => break,
            },
            b'{' => {
                prefix.pop();
                break;
            }
            b'*' | b'?' => {
                prefix.pop();
                break;
            }
            b'.' | b'$' | b'|' | b'+' | b'(' | b')' | b'[' | b']' | b'}' => break,
            _ => prefix.push(b),
        }
    }
    prefix
}

fn stress(pattern: &Pattern<'_>) -> Vec<u8> {
    let mut prefix = match pattern {
        Pattern::Text(p) => p.text.value.as_ref().to_vec(),
        Pattern::Regexp(p) => regex_prefix(p.regexp.src),
        Pattern::Hex(p) => p
            .sub_patterns
            .iter()
            .map_while(|t| match t {
                HexToken::Byte(b) if b.mask == 0xff => Some(b.value),
                _ => None,
            })
            .collect(),
    };
    if prefix.is_empty() {
        prefix.push(b'a');
    }
    let mods = pattern.modifiers();
    if mods.fullword().is_some() {
        prefix.push(b' ');
    }
    if mods.wide().is_some() && mods.ascii().is_none() {
        prefix = prefix.into_iter().flat_map(|b| [b, 0]).collect();
    }
    prefix
}
fn candidates(
    text: &str,
    blocklist: &Blocklist,
    summary: &mut ConversionSummary,
) -> Result<(Vec<Candidate>, Vec<String>), YaraForgeError> {
    let (entries, imported) = entries(text)?;
    let imports = MODULES
        .iter()
        .filter(|m| imported.contains(**m))
        .map(|s| (*s).to_string())
        .collect();
    let mut seen = HashSet::new();
    let mut result = Vec::new();
    for entry in entries {
        let fallback = format!("yara-rules-core.yar:{}", entry.line);
        if entry.include {
            summary.record_dropped(reason::UNSUPPORTED_RULE, &fallback);
            continue;
        }
        let id = rule_name(entry.text).unwrap_or("");
        let duplicate = !seen.insert(if id.is_empty() {
            fallback.clone()
        } else {
            id.to_string()
        });
        let ast = AST::from(entry.text);
        let malformed = !ast.errors().is_empty() || ast.rules().next().is_none();
        let recovered_source = metadata_source(entry.text);
        let recovered = AST::from(recovered_source.as_str());
        let Some(r) = ast.rules().next().or_else(|| recovered.rules().next()) else {
            let key = if id.is_empty() || id.len() > MAX_NAME {
                &fallback
            } else {
                id
            };
            let why = if entry.text.len() > MAX_RULE_TEXT || id.len() > MAX_NAME {
                reason::LIMIT_EXCEEDED
            } else if blocklist.contains(Source::YaraForge, id) {
                reason::BLOCKLIST
            } else {
                reason::COMPILE_ERROR
            };
            summary.record_dropped(why, key);
            continue;
        };
        let meta = |key| {
            r.meta
                .iter()
                .flatten()
                .filter(|m| m.identifier.name == key)
                .filter_map(|m| match &m.value {
                    MetaValue::String((s, _)) => Some((*s).to_string()),
                    MetaValue::Bytes((s, _)) => Some(String::from_utf8_lossy(s).into_owned()),
                    _ => None,
                })
                .collect::<Vec<_>>()
        };
        let authors = meta("author");
        let missing = |s: &str| s.trim().is_empty() || s.trim() == "N/A";
        let has_author = authors.iter().any(|author| !missing(author));
        let author = authors.join(",");
        let license = meta("license_url").into_iter().next().unwrap_or_default();
        let mut dependencies = BTreeSet::new();
        identifiers(&r.condition, &mut dependencies);
        let why =
            if entry.text.len() > MAX_RULE_TEXT || id.len() > MAX_NAME || author.len() > MAX_AUTHOR
            {
                Some(reason::LIMIT_EXCEEDED)
            } else if blocklist.contains(Source::YaraForge, id) {
                Some(reason::BLOCKLIST)
            } else if !has_author || missing(&license) {
                Some(reason::NO_LICENSE)
            } else if duplicate || r.flags.contains(RuleFlags::Global) {
                Some(reason::UNSUPPORTED_RULE)
            } else if dependencies
                .iter()
                .any(|d| imported.contains(d) && !MODULES.contains(&d.as_str()))
            {
                Some(reason::UNSUPPORTED_MODULE)
            } else if malformed {
                Some(reason::COMPILE_ERROR)
            } else {
                None
            };
        let score = r.meta.iter().flatten().find_map(|m| {
            if m.identifier.name == "score" {
                match m.value {
                    MetaValue::Integer((n, _)) => {
                        u8::try_from(n).ok().filter(|score| *score <= MAX_SCORE)
                    }
                    _ => None,
                }
            } else {
                None
            }
        });
        let mut bodies: Vec<_> = r
            .patterns
            .iter()
            .flatten()
            .take(STRESS_PATTERNS)
            .map(stress)
            .collect();
        if bodies.is_empty() {
            bodies.push(vec![b'a']);
        }
        result.push(Candidate {
            rule: YaraRule {
                id: if id.is_empty() || id.len() > MAX_NAME {
                    fallback
                } else {
                    id.into()
                },
                title: meta("description")
                    .into_iter()
                    .next()
                    .unwrap_or_else(|| id.into()),
                author,
                score,
                severity: match score {
                    Some(score) if score >= MAJOR_SCORE => YaraSeverity::Major,
                    Some(score) if score >= MINOR_SCORE => YaraSeverity::Minor,
                    _ => YaraSeverity::Informational,
                },
                reference: meta("reference").into_iter().next(),
                license_url: license,
                private: r.flags.contains(RuleFlags::Private),
                text: entry.text.into(),
            },
            dependencies,
            stress: bodies,
            why,
        });
    }
    Ok((result, imports))
}
fn closure(index: usize, candidates: &[Candidate], set: &mut BTreeSet<usize>) {
    let mut pending = vec![index];
    while let Some(index) = pending.pop() {
        if !set.insert(index) {
            continue;
        }
        if let Some(c) = candidates.get(index) {
            for dep in &c.dependencies {
                if let Some(i) = candidates.iter().position(|r| r.rule.id == *dep) {
                    pending.push(i);
                }
            }
        }
    }
}

fn compile_one(
    index: usize,
    candidates: &[Candidate],
    imports: &[String],
) -> Result<yara_x::Rules, YaraCompileError> {
    let mut set = BTreeSet::new();
    closure(index, candidates, &mut set);
    compile_sources(
        imports,
        set.into_iter()
            .filter_map(|i| candidates.get(i))
            .map(|c| (c.rule.id.as_str(), c.rule.text.as_str())),
    )
}
fn propagate(candidates: &mut [Candidate]) {
    let mut bindings = HashMap::new();
    for (i, c) in candidates.iter().enumerate() {
        bindings.entry(c.rule.id.clone()).or_insert(i);
    }
    let mut dependents = vec![Vec::new(); candidates.len()];
    for (i, c) in candidates.iter().enumerate() {
        for dep in &c.dependencies {
            if let Some(edges) = bindings
                .get(dep)
                .and_then(|index| dependents.get_mut(*index))
            {
                edges.push(i);
            }
        }
    }
    let mut pending: VecDeque<_> = bindings
        .values()
        .copied()
        .filter(|i| candidates.get(*i).is_some_and(|c| c.why.is_some()))
        .collect();
    while let Some(index) = pending.pop_front() {
        for dependent in dependents.get(index).into_iter().flatten() {
            if let Some(c) = candidates.get_mut(*dependent)
                && matches!(c.why, None | Some(reason::TOO_SLOW | reason::TOO_BROAD))
            {
                // A rejected dependency takes precedence over either screening result.
                c.why = Some(reason::COMPILE_ERROR);
                if bindings.get(&c.rule.id) == Some(dependent) {
                    pending.push_back(*dependent);
                }
            }
        }
    }
}

fn baseline() -> Result<Duration, YaraForgeError> {
    let rules = compile_sources(&[], [("baseline", BASELINE)]).map_err(map_compile)?;
    let mut scanner = yara_x::Scanner::new(&rules);
    scanner
        .max_matches_per_pattern(MAX_MATCHES)
        .console_log(|_| {});
    // The reference has a fixed loop bound, unlike caller-supplied rules.
    // A wall deadline would let scheduling delays invalidate CPU calibration.
    let body: Vec<_> = b"calibration_marker_103 "
        .iter()
        .copied()
        .cycle()
        .take(STRESS_BYTES)
        .collect();
    let mut times = Vec::new();
    for _ in 0..BASELINE_RUNS {
        let start = ThreadTime::now();
        scanner
            .scan(&body)
            .map_err(|_| YaraForgeError::ScreeningFailed)?;
        times.push(start.elapsed());
    }
    times.sort_unstable();
    times
        .get(BASELINE_RUNS / 2)
        .copied()
        .ok_or(YaraForgeError::ScreeningFailed)
}
fn map_compile(error: YaraCompileError) -> YaraForgeError {
    match error {
        YaraCompileError::RuntimeUnavailable => YaraForgeError::RuntimeUnavailable,
        _ => YaraForgeError::ScreeningFailed,
    }
}
/// Converts a core zip into selected source rules without I/O.
///
/// # Errors
/// Rejects invalid archives, limits, incomplete parsing, absent metadata, runtime initialization
/// failures, and packages retaining no public detection rules. Future dates
/// are allowed when reconverting a stored package.
pub fn convert_yara_forge(
    zip: &[u8],
    blocklist: &Blocklist,
) -> Result<YaraConversion, YaraForgeError> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        convert_inner(zip, blocklist)
    }))
    .map_err(|_| YaraForgeError::RuntimeUnavailable)?
}
fn convert_inner(zip: &[u8], blocklist: &Blocklist) -> Result<YaraConversion, YaraForgeError> {
    let (text, version) = read(zip)?;
    let budget = baseline()?.saturating_mul(CPU_MULTIPLIER);
    let mut summary = ConversionSummary::new(Source::YaraForge, version);
    let (mut candidates, imports) = candidates(&text, blocklist, &mut summary)?;
    propagate(&mut candidates);
    // Validate source in package order without repeatedly generating machine code.
    // YARA-X retains only successfully added rules after a source error.
    let mut compiler = yara_x::Compiler::new();
    compiler.enable_includes(false);
    for module in &imports {
        compiler
            .add_source(format!("import \"{module}\"").as_str())
            .map_err(|_| YaraForgeError::ScreeningFailed)?;
    }
    for c in candidates.iter_mut().filter(|c| c.why.is_none()) {
        if compiler.add_source(c.rule.text.as_str()).is_err() {
            c.why = Some(reason::COMPILE_ERROR);
        }
    }
    drop(compiler);
    propagate(&mut candidates);
    for i in 0..candidates.len() {
        if !candidates.get(i).is_some_and(|c| c.why.is_none()) {
            continue;
        }
        let rules = compile_one(i, &candidates, &imports).map_err(map_compile)?;
        let mut scanner = yara_x::Scanner::new(&rules);
        scanner
            .max_matches_per_pattern(MAX_MATCHES)
            .set_timeout(STRESS_TIMEOUT)
            .console_log(|_| {});
        let Some(c) = candidates.get_mut(i) else {
            continue;
        };
        for seed in &c.stress {
            let body: Vec<_> = seed.iter().copied().cycle().take(STRESS_BYTES).collect();
            let mut consecutive = 0;
            for _ in 0..SLOW_STRIKES {
                let start = ThreadTime::now();
                let timed_out = match scanner.scan(&body) {
                    Ok(_) => false,
                    Err(yara_x::ScanError::Timeout) => true,
                    Err(_) => return Err(YaraForgeError::ScreeningFailed),
                };
                if timed_out || start.elapsed() > budget {
                    consecutive += 1;
                } else {
                    break;
                }
            }
            if consecutive == SLOW_STRIKES {
                c.why = Some(reason::TOO_SLOW);
                break;
            }
        }
        if c.why.is_none() && !c.rule.private {
            for body in BENIGN {
                let mut consecutive = 0;
                for _ in 0..SLOW_STRIKES {
                    let (timed_out, matched) = match scanner.scan(body) {
                        Ok(results) => (
                            false,
                            results
                                .matching_rules()
                                .any(|r| r.identifier() == c.rule.id),
                        ),
                        Err(yara_x::ScanError::Timeout) => (true, false),
                        Err(_) => return Err(YaraForgeError::ScreeningFailed),
                    };
                    if timed_out {
                        consecutive += 1;
                    } else {
                        if matched {
                            c.why = Some(reason::TOO_BROAD);
                        }
                        break;
                    }
                }
                if consecutive == SLOW_STRIKES {
                    c.why = Some(reason::TOO_SLOW);
                }
                if c.why.is_some() {
                    break;
                }
            }
        }
    }
    propagate(&mut candidates);
    let mut rules = Vec::new();
    for c in candidates {
        if let Some(why) = c.why {
            summary.record_dropped(why, &c.rule.id);
        } else {
            rules.push(c.rule);
        }
    }
    let public = rules.iter().filter(|r| !r.private).count();
    if public == 0 {
        return Err(YaraForgeError::NoAcceptedRules);
    }
    let bundle = YaraBundle {
        imports,
        rules: rules.into(),
    };
    let start = Instant::now();
    bundle.compile().map_err(map_compile)?;
    summary.compile_time = start.elapsed();
    summary.accepted.insert(Model::YaraSignature, public);
    summary.rules_by_kind.insert(
        crate::attrs::kind_name(giganto_client::RawEventKind::Amsi),
        public,
    );
    Ok(YaraConversion { bundle, summary })
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use zip::write::SimpleFileOptions;

    use super::*;
    fn zip(text: &str) -> Vec<u8> {
        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        writer
            .start_file(
                "packages/core/yara-rules-core.yar",
                SimpleFileOptions::default(),
            )
            .unwrap();
        writer.write_all(text.as_bytes()).unwrap();
        writer.finish().unwrap().into_inner()
    }
    fn package(rules: &str) -> Vec<u8> {
        zip(&format!(
            "/* Name: core\nCreation Date: 2026-12-27 */\n{rules}"
        ))
    }
    fn rule(name: &str, condition: &str) -> String {
        format!(
            r#"rule {name} {{ meta: author = "Example" license_url = "https://example.invalid/license" strings: $a = "unique_synthetic_marker_103" condition: {condition} }}"#
        )
    }
    #[test]
    fn version_digest_and_future() {
        let r = rule("example", "$a");
        let a = package(&r);
        let b = zip(&format!(
            "/* Name: core\nCreation Date: 2026-12-29 */\n// outside\n{r}"
        ));
        let now = "2026-12-27T00:00:00Z".parse().unwrap();
        let v = read_yara_forge_version(&a, now).unwrap();
        assert!(v.version.starts_with("2026-12-27 "));
        assert_eq!(v.version.len(), 23);
        assert_eq!(v.order_key.number, None);
        assert!(matches!(
            read_yara_forge_version(&b, now),
            Err(YaraForgeError::FutureVersion)
        ));
        let converted = convert_yara_forge(&b, &Blocklist::default()).unwrap();
        assert_eq!(
            v.content_digest,
            converted.summary.source_version.content_digest
        );
        assert_ne!(
            v.content_digest,
            read_yara_forge_version(&package(&rule("other", "$a")), now)
                .unwrap()
                .content_digest
        );
    }
    #[test]
    fn digest_tracks_rejected_rule_text_but_not_external_comments() {
        let now = "2026-12-27T00:00:00Z".parse().unwrap();
        let text = "rule rejected { condition: false }";
        let original = read_yara_forge_version(&package(text), now).unwrap();
        let repackaged =
            read_yara_forge_version(&package(&format!("// outside\n{text}\n/* outside */")), now)
                .unwrap();
        let changed =
            read_yara_forge_version(&package("rule rejected { condition: true }"), now).unwrap();
        assert_eq!(original.content_digest, repackaged.content_digest);
        assert_ne!(original.version, repackaged.version);
        assert_ne!(original.content_digest, changed.content_digest);
    }
    #[test]
    fn selection_dependencies_private_and_scanning() {
        let text = format!(
            r#"import "console"
include "never_read.yar"
private rule helper {{ meta: author = "A" license_url = "L" condition: true }}
{}
{}
rule rejected {{ condition: true }}
rule indirect {{ meta: author = "A" license_url = "L" condition: rejected }}
rule transitive {{ meta: author = "A" license_url = "L" condition: indirect }}
rule broad {{ meta: author = "A" license_url = "L" condition: true }}
rule unsupported {{ meta: author = "A" license_url = "L" condition: console.log("hidden") }}
"#,
            rule("one", "$a and helper"),
            rule("two", "$a")
        );
        let conversion = convert_yara_forge(&package(&text), &Blocklist::default()).unwrap();
        assert_eq!(
            conversion.summary.accepted.get(&Model::YaraSignature),
            Some(&2)
        );
        assert_eq!(conversion.bundle.rules.len(), 3);
        assert_eq!(conversion.summary.dropped_count(reason::COMPILE_ERROR), 2);
        assert_eq!(conversion.summary.dropped_count(reason::NO_LICENSE), 1);
        assert_eq!(conversion.summary.dropped_count(reason::TOO_BROAD), 1);
        assert_eq!(
            conversion.summary.dropped_count(reason::UNSUPPORTED_MODULE),
            1
        );
        assert_eq!(
            conversion.summary.dropped_count(reason::UNSUPPORTED_RULE),
            1
        );
        let compiled = conversion.bundle.compile().unwrap();
        std::thread::scope(|scope| {
            for _ in 0..2 {
                let compiled = &compiled;
                scope.spawn(move || {
                    let mut scanner = compiled.scanner().unwrap();
                    let hits = scanner
                        .scan(b"x unique_synthetic_marker_103", Duration::from_secs(5))
                        .unwrap();
                    assert_eq!(hits.len(), 2);
                    assert_eq!(hits.first().unwrap().strings.first().unwrap().offset, 2);
                });
            }
        });
        let bytes = conversion.bundle.to_bytes().unwrap();
        assert_eq!(bytes, conversion.bundle.to_bytes().unwrap());
        assert_eq!(YaraBundle::from_bytes(&bytes).unwrap(), conversion.bundle);
        assert!(matches!(
            crate::RuleBundle::from_bytes(&bytes),
            Err(crate::BundleError::NotABundle)
        ));
        assert!(matches!(
            YaraBundle::from_bytes(b"RULECBDL"),
            Err(crate::BundleError::NotABundle)
        ));
        for len in [0, 7, 9, 12, bytes.len() - 1] {
            assert!(YaraBundle::from_bytes(&bytes[..len]).is_err());
        }
    }
    #[test]
    fn reason_priority_limits_and_duplicates() {
        let text = format!(
            "{}\n{}\n{}\n{}\n{}",
            rule("ok", "$a"),
            rule("blocked", "$a"),
            rule("blocked", "$a"),
            rule("duplicate", "$a"),
            rule("duplicate", "$a")
        );
        let c = convert_yara_forge(
            &package(&text),
            &Blocklist::parse("yara_forge blocked").unwrap(),
        )
        .unwrap();
        assert_eq!(c.summary.dropped_count(reason::BLOCKLIST), 2);
        assert_eq!(c.summary.dropped_count(reason::UNSUPPORTED_RULE), 1);
        assert!(matches!(
            read_archive(&package(&text), 1),
            Err(YaraForgeError::TooLarge)
        ));
        let author = "a".repeat(MAX_AUTHOR);
        let text = rule("ok", "$a").replace("Example", &author);
        assert_eq!(
            convert_yara_forge(&package(&text), &Blocklist::default())
                .unwrap()
                .bundle
                .rules
                .first()
                .unwrap()
                .author
                .len(),
            MAX_AUTHOR
        );
        let text = format!(
            "{}\n{}",
            text.replace(&author, &format!("{author}a")),
            rule("survivor", "$a")
        );
        assert_eq!(
            convert_yara_forge(&package(&text), &Blocklist::default())
                .unwrap()
                .summary
                .dropped_count(reason::LIMIT_EXCEEDED),
            1
        );
    }
    #[test]
    fn stress_modifiers_and_match_cap() {
        let text = r#"rule sample { strings: $a = "cat" wide fullword condition: $a }"#;
        let ast = AST::from(text);
        assert_eq!(
            stress(
                ast.rules()
                    .next()
                    .unwrap()
                    .patterns
                    .as_ref()
                    .unwrap()
                    .first()
                    .unwrap()
            ),
            b"c\0a\0t\0 \0"
        );
        let rules = compile_sources(
            &[],
            [(
                "cap",
                r#"rule cap { strings: $a = "a" condition: #a > 1000 }"#,
            )],
        )
        .unwrap();
        let mut scanner = yara_x::Scanner::new(&rules);
        scanner.max_matches_per_pattern(MAX_MATCHES);
        assert_eq!(
            scanner
                .scan(&vec![b'a'; 1001])
                .unwrap()
                .matching_rules()
                .count(),
            0
        );
    }
}

#[cfg(test)]
mod manual {
    use super::*;
    /// Explicitly invoked with a caller-supplied archive outside the repository.
    #[test]
    #[ignore = "requires the 2026-12-27 core archive and --release"]
    fn core_measurement() {
        let path = std::env::var("RULEC_YARA_CORE_ZIP").unwrap();
        let zip = std::fs::read(path).unwrap();
        for blocklist in [Blocklist::builtin().unwrap(), Blocklist::default()] {
            let start = Instant::now();
            let converted = convert_yara_forge(&zip, &blocklist).unwrap();
            eprintln!(
                "blocklist={} accepted={:?} private={} elapsed={:?}",
                blocklist.len(),
                converted.summary.accepted,
                converted.bundle.rules.iter().filter(|r| r.private).count(),
                start.elapsed()
            );
            for (why, ids) in &converted.summary.dropped {
                eprintln!("{why}: {}", ids.len());
            }
            for id in [
                "SIGNATURE_BASE_EXPL_CVE_2024_21413_Microsoft_Outlook_RCE_Feb24",
                "SIGNATURE_BASE_EXPL_LOG_Cacti_Commandinjection_CVE_2022_46169_Dec22_1",
            ] {
                eprintln!(
                    "{id}: {:?}",
                    converted
                        .summary
                        .dropped
                        .iter()
                        .find_map(|(why, ids)| ids.iter().any(|s| s == id).then_some(why))
                );
            }
            assert_eq!(
                converted.summary.source_version.version,
                "2026-12-27 9c94e3ef2c83"
            );
            assert_eq!(
                converted.summary.accepted.get(&Model::YaraSignature),
                Some(&3021)
            );
            assert_eq!(
                converted
                    .bundle
                    .rules()
                    .iter()
                    .filter(|r| r.private)
                    .count(),
                3
            );
            assert_eq!(converted.summary.dropped_count(reason::NO_LICENSE), 2065);
            if blocklist.is_empty() {
                for id in [
                    "SIGNATURE_BASE_EXPL_CVE_2024_21413_Microsoft_Outlook_RCE_Feb24",
                    "SIGNATURE_BASE_EXPL_LOG_Cacti_Commandinjection_CVE_2022_46169_Dec22_1",
                ] {
                    assert!(
                        converted
                            .summary
                            .dropped
                            .get(reason::TOO_SLOW)
                            .is_some_and(|ids| ids.iter().any(|s| s == id)),
                        "{id} must be too_slow"
                    );
                }
            } else {
                let mut summary = converted.summary.clone();
                let text = read_archive(&zip, MAX_UNPACKED).unwrap();
                let (candidates, imports) = candidates(&text, &blocklist, &mut summary).unwrap();
                let base = baseline().unwrap();
                let mut peak = Duration::ZERO;
                let mut name = String::new();
                for (i, c) in candidates
                    .iter()
                    .enumerate()
                    .filter(|(_, c)| converted.bundle.rules.iter().any(|r| r.id == c.rule.id))
                {
                    let rules = compile_one(i, &candidates, &imports).unwrap();
                    let mut scanner = yara_x::Scanner::new(&rules);
                    scanner
                        .max_matches_per_pattern(MAX_MATCHES)
                        .set_timeout(STRESS_TIMEOUT)
                        .console_log(|_| {});
                    for seed in &c.stress {
                        let body: Vec<_> =
                            seed.iter().copied().cycle().take(STRESS_BYTES).collect();
                        let start = ThreadTime::now();
                        scanner.scan(&body).unwrap();
                        let elapsed = start.elapsed();
                        if elapsed > peak {
                            peak = elapsed;
                            name = c.rule.id.clone();
                        }
                    }
                }
                eprintln!(
                    "baseline={base:?} multiplier={CPU_MULTIPLIER} accepted_peak={peak:?} id={name}"
                );
            }
        }
    }
}

#[cfg(test)]
mod boundaries {
    use std::io::Write;

    use super::*;
    fn archive(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for (name, bytes) in files {
            writer
                .start_file(*name, zip::write::SimpleFileOptions::default())
                .unwrap();
            writer.write_all(bytes).unwrap();
        }
        writer.finish().unwrap().into_inner()
    }
    fn source(rules: &str) -> String {
        format!("/* Name: core\nCreation Date: 2026-12-27 */\n{rules}")
    }
    fn analyze(rules: &str) -> Vec<Candidate> {
        let version = SourceVersion {
            version: String::new(),
            release_name: None,
            order_key: OrderKey {
                date: "2026-12-27".parse().unwrap(),
                number: None,
            },
            content_digest: String::new(),
        };
        candidates(
            rules,
            &Blocklist::default(),
            &mut ConversionSummary::new(Source::YaraForge, version),
        )
        .unwrap()
        .0
    }
    #[test]
    fn calibration_exercises_bytes_beyond_pattern_match_cap() {
        let rules = compile_sources(&[], [("baseline", BASELINE)]).unwrap();
        let mut scanner = yara_x::Scanner::new(&rules);
        scanner.max_matches_per_pattern(MAX_MATCHES);
        let mut body: Vec<_> = b"calibration_marker_103 "
            .iter()
            .copied()
            .cycle()
            .take(STRESS_BYTES)
            .collect();
        assert_eq!(scanner.scan(&body).unwrap().matching_rules().count(), 1);
        // The reference must perform work beyond the first 1,000 matches,
        // rather than measuring only the short capped pattern search.
        *body.last_mut().unwrap() = 0;
        assert_eq!(scanner.scan(&body).unwrap().matching_rules().count(), 0);
    }

    #[test]
    fn archive_failures_and_boundaries() {
        let now = "2026-12-27T00:00:00Z".parse().unwrap();
        assert!(matches!(
            read_yara_forge_version(b"broken", now),
            Err(YaraForgeError::InvalidZip)
        ));
        assert!(matches!(
            read_yara_forge_version(&archive(&[("other", b"x")]), now),
            Err(YaraForgeError::NoRuleFile)
        ));
        assert!(matches!(
            read_yara_forge_version(&archive(&[("a.yar", b"x"), ("b.yar", b"x")]), now),
            Err(YaraForgeError::MultipleRuleFiles)
        ));
        assert!(matches!(
            read_yara_forge_version(&archive(&[("a.yar", &[255])]), now),
            Err(YaraForgeError::InvalidUtf8)
        ));
        for (header, expected) in [
            ("/* Name: extended\nCreation Date: 2026-12-27 */", "core"),
            ("/* Name: core */", "date"),
            ("/* Name: core\nCreation Date: nonsense */", "date"),
        ] {
            let error = read_yara_forge_version(&archive(&[("a.yar", header.as_bytes())]), now)
                .unwrap_err();
            assert!(matches!(
                (expected, error),
                ("core", YaraForgeError::NotCore) | ("date", YaraForgeError::NoVersionInfo)
            ));
        }
        let text = source("rule sample { condition: true }");
        let zip = archive(&[("a.yar", text.as_bytes())]);
        assert_eq!(
            read_archive(&zip, u64::try_from(text.len()).unwrap()).unwrap(),
            text
        );
        assert!(matches!(
            read_archive(&zip, u64::try_from(text.len() - 1).unwrap()),
            Err(YaraForgeError::TooLarge)
        ));
        assert!(matches!(
            convert_yara_forge(&zip, &Blocklist::default()),
            Err(YaraForgeError::NoAcceptedRules)
        ));
        let tomorrow = text.replace("2026-12-27", "2026-12-28");
        assert!(read_yara_forge_version(&archive(&[("a.yar", tomorrow.as_bytes())]), now).is_ok());
        let rules = "rule a { condition: true }\n".repeat(MAX_RULES);
        assert!(
            read_yara_forge_version(&archive(&[("a.yar", source(&rules).as_bytes())]), now).is_ok()
        );
        assert!(matches!(
            read_yara_forge_version(
                &archive(&[(
                    "a.yar",
                    source(&(rules + "rule b { condition: true }")).as_bytes()
                )]),
                now
            ),
            Err(YaraForgeError::TooManyRules)
        ));
    }
    #[test]
    fn rule_limits_scores_and_missing_metadata() {
        let base = r#"rule NAME { meta: author="A" license_url="L" score=80 condition: true }"#;
        for (len, expected) in [
            (MAX_NAME, None),
            (MAX_NAME + 1, Some(reason::LIMIT_EXCEEDED)),
        ] {
            let cs = analyze(&base.replace("NAME", &"a".repeat(len)));
            let c = cs.first().unwrap();
            assert_eq!(c.why, expected);
            if expected.is_some() {
                assert_eq!(c.rule.id, "yara-rules-core.yar:1");
            }
        }
        for len in [MAX_RULE_TEXT, MAX_RULE_TEXT + 1] {
            let text = base.replace("NAME", "a").replace(
                "condition:",
                &format!("/*{}*/condition:", "x".repeat(len - base.len() + 3 - 4)),
            );
            assert_eq!(text.len(), len);
            assert_eq!(
                analyze(&text).first().unwrap().why,
                if len > MAX_RULE_TEXT {
                    Some(reason::LIMIT_EXCEEDED)
                } else {
                    None
                }
            );
        }
        for (score, severity) in [
            ("80", YaraSeverity::Major),
            ("79", YaraSeverity::Minor),
            ("65", YaraSeverity::Minor),
            ("64", YaraSeverity::Informational),
            ("101", YaraSeverity::Informational),
            ("-1", YaraSeverity::Informational),
            ("1.2", YaraSeverity::Informational),
        ] {
            assert_eq!(
                analyze(
                    &base
                        .replace("NAME", "a")
                        .replace("score=80", &format!("score={score}"))
                )
                .first()
                .unwrap()
                .rule
                .severity,
                severity
            );
        }
        let text = source(
            r#"rule without_score { meta: author="A" license_url="L"
                strings: $a="marker_112" condition: $a }"#,
        );
        let converted = convert_yara_forge(
            &archive(&[("a.yar", text.as_bytes())]),
            &Blocklist::default(),
        )
        .unwrap();
        let without_score = converted.bundle.rules.first().unwrap();
        assert_eq!(without_score.score, None);
        assert_eq!(without_score.severity, YaraSeverity::Informational);
        for bad in ["", "N/A", "  "] {
            assert_eq!(
                analyze(
                    &base
                        .replace("NAME", "a")
                        .replace("author=\"A\"", &format!("author=\"{bad}\""))
                )
                .first()
                .unwrap()
                .why,
                Some(reason::NO_LICENSE)
            );
        }
        assert_eq!(regex_prefix(r"^abc\.def[0-9]"), b"abc.def");
        assert_eq!(regex_prefix("abc*"), b"ab");
        assert_eq!(regex_prefix(r"\x61\tb."), b"a\tb");
        let text = r#"rule hex_seed { strings: $a={41 42 ?? 43} condition: $a }"#;
        let ast = AST::from(text);
        assert_eq!(
            stress(
                ast.rules()
                    .next()
                    .unwrap()
                    .patterns
                    .as_ref()
                    .unwrap()
                    .first()
                    .unwrap()
            ),
            b"AB"
        );
        let patterns = (0..=STRESS_PATTERNS)
            .map(|i| format!("$a{i}=\"marker{i}\" "))
            .collect::<String>();
        let text = format!(
            r#"rule many {{ meta: author="A" license_url="L" strings: {patterns} condition: any of them }}"#
        );
        assert_eq!(
            analyze(&text).first().unwrap().stress.len(),
            STRESS_PATTERNS
        );
    }
    #[test]
    fn escaped_punctuation_prefixes() {
        for punctuation in (0..=127_u8).filter(u8::is_ascii_punctuation) {
            let literal = char::from(punctuation);
            for leading in ["", "abc"] {
                let regex = format!(r"{leading}\{literal}token[a-z]+");
                let expected = format!("{leading}{literal}token");
                assert_eq!(regex_prefix(&regex), expected.as_bytes(), "{regex}");
                let text = format!("rule seed {{ strings: $a=/{regex}/ condition: $a }}");
                let ast = AST::from(text.as_str());
                assert!(ast.errors().is_empty(), "{regex}");
                let rule = ast.rules().next().unwrap();
                let pattern = rule.patterns.as_ref().unwrap().first().unwrap();
                assert_eq!(stress(pattern), expected.as_bytes(), "{regex}");
                // Check the pinned engine agrees that this escape is literal.
                let rules = compile_sources(&[], [("seed", text.as_str())]).unwrap();
                let mut scanner = yara_x::Scanner::new(&rules);
                assert_eq!(
                    scanner
                        .scan(format!("{expected}z").as_bytes())
                        .unwrap()
                        .matching_rules()
                        .count(),
                    1,
                    "{regex}"
                );
            }
            for quantifier in ["*", "?", "{0,2}"] {
                let regex = format!(r"abc\{literal}{quantifier}");
                assert_eq!(regex_prefix(&regex), b"abc", "{regex}");
            }
        }
        assert_eq!(regex_prefix(r#"abc\"def"#), b"abc\"def");
        for escape in [r"\d", r"\w", r"\s", r"\b", r"\B"] {
            assert!(regex_prefix(escape).is_empty());
            assert_eq!(regex_prefix(&format!("abc{escape}def")), b"abc");
            let text = format!("rule seed {{ strings: $a=/{escape}token/ condition: $a }}");
            let ast = AST::from(text.as_str());
            let rule = ast.rules().next().unwrap();
            assert_eq!(
                stress(rule.patterns.as_ref().unwrap().first().unwrap()),
                b"a"
            );
        }
    }

    #[test]
    fn escaped_punctuation_activates_slow_condition() {
        let slow = r#"rule slow { meta: author="A" license_url="L"
            strings: $a=/\"token/
            condition: $a and for all i in (1..1000000000): (uint8(i % filesize) >= 0) }"#;
        let candidates = analyze(slow);
        let rules = compile_one(0, &candidates, &[]).unwrap();
        let mut scanner = yara_x::Scanner::new(&rules);
        scanner
            .max_matches_per_pattern(MAX_MATCHES)
            .set_timeout(STRESS_TIMEOUT);
        let budget = baseline().unwrap() * CPU_MULTIPLIER;
        let start = ThreadTime::now();
        assert_eq!(
            scanner
                .scan(&vec![b'a'; STRESS_BYTES])
                .unwrap()
                .matching_rules()
                .count(),
            0
        );
        assert!(start.elapsed() < budget, "fallback body must be fast");
        let zip = archive(&[("a.yar", source(&format!(
            "{slow} rule ok {{ meta: author=\"A\" license_url=\"L\" strings: $a=\"marker_112\" condition: $a }}"
        )).as_bytes())]);
        let converted = convert_yara_forge(&zip, &Blocklist::default()).unwrap();
        assert_eq!(
            converted.summary.dropped.get(reason::TOO_SLOW).unwrap(),
            &["slow"]
        );
    }

    #[test]
    fn parser_fuel_boundary_rejects_the_entire_archive() {
        // Dense but small rules exhaust the pinned parser's global fuel before
        // either public input limit. Locate the last complete rule in one pass.
        let rule = format!(
            "rule dense {{ condition: {} }}\n",
            vec!["a"; 690].join(" or ")
        );
        let text = source(&rule.repeat(19_000));
        assert!(u64::try_from(text.len()).unwrap() < MAX_UNPACKED);
        let complete = CSTStream::from(Parser::new(text.as_bytes()))
            .filter(|event| {
                matches!(
                    event,
                    Event::Token {
                        kind: SyntaxKind::R_BRACE,
                        ..
                    }
                )
            })
            .count();
        assert!(complete > 0 && complete < 19_000);
        let last = source(&rule.repeat(complete));
        assert_eq!(entries(&last).unwrap().0.len(), complete);
        let zip = archive(&[("a.yar", last.as_bytes())]);
        read_yara_forge_version(&zip, "2026-12-27T00:00:00Z".parse().unwrap()).unwrap();
        let next = source(&rule.repeat(complete + 1));
        assert!(u64::try_from(next.len()).unwrap() < MAX_UNPACKED);
        assert!(complete + 1 < MAX_RULES);
        let zip = archive(&[("a.yar", next.as_bytes())]);
        assert!(matches!(
            read_yara_forge_version(&zip, "2026-12-27T00:00:00Z".parse().unwrap()),
            Err(YaraForgeError::IncompleteParse)
        ));
        assert!(matches!(
            convert_yara_forge(&zip, &Blocklist::default()),
            Err(YaraForgeError::IncompleteParse)
        ));
    }

    #[test]
    fn wide_and_fullword_independently_activate_slow_conditions() {
        for modifier in ["wide", "fullword"] {
            let plain = b"word";
            let text = format!(
                r#"rule slow {{ meta: author="A" license_url="L"
                strings: $a="word" {modifier}
                condition: $a and for all i in (1..1000000000): (uint8(i % filesize) >= 0) }}"#
            );
            let candidates = analyze(&text);
            let candidate = candidates.first().unwrap();
            let rules = compile_one(0, &candidates, &[]).unwrap();
            let mut scanner = yara_x::Scanner::new(&rules);
            scanner
                .max_matches_per_pattern(MAX_MATCHES)
                .set_timeout(STRESS_TIMEOUT);
            let budget = baseline().unwrap() * CPU_MULTIPLIER;
            let body: Vec<_> = plain.iter().copied().cycle().take(STRESS_BYTES).collect();
            let start = ThreadTime::now();
            assert_eq!(scanner.scan(&body).unwrap().matching_rules().count(), 0);
            assert!(
                start.elapsed() < budget,
                "{modifier}: plain body must be fast"
            );
            let body: Vec<_> = candidate
                .stress
                .first()
                .unwrap()
                .iter()
                .copied()
                .cycle()
                .take(STRESS_BYTES)
                .collect();
            let start = ThreadTime::now();
            let result = scanner.scan(&body);
            assert!(
                matches!(result, Err(yara_x::ScanError::Timeout)) || start.elapsed() > budget,
                "{modifier}: correctly padded body must be slow"
            );
            let zip = archive(&[("a.yar", source(&format!("{text} rule ok {{ meta: author=\"A\" license_url=\"L\" strings: $a=\"marker_103\" condition: $a }}")).as_bytes())]);
            let converted = convert_yara_forge(&zip, &Blocklist::default()).unwrap();
            assert_eq!(
                converted.summary.dropped.get(reason::TOO_SLOW).unwrap(),
                &["slow"]
            );
        }
    }

    #[test]
    fn slow_rules_and_transitive_screening() {
        let slow = r#"rule slow { meta: author="A" license_url="L" strings: $a="word" wide fullword condition: $a and for all i in (1..1000000000): (uint8(i % filesize) >= 0) }"#;
        let deps = r#"rule dep { meta: author="A" license_url="L" condition: slow } rule dep2 { meta: author="A" license_url="L" condition: dep } rule ok { meta: author="A" license_url="L" strings: $a="synthetic_marker_103" condition: $a }"#;
        let zip = archive(&[("a.yar", source(&format!("{slow}\n{deps}")).as_bytes())]);
        let c = convert_yara_forge(&zip, &Blocklist::default()).unwrap();
        assert_eq!(c.summary.dropped_count(reason::TOO_SLOW), 1);
        assert_eq!(c.summary.dropped_count(reason::COMPILE_ERROR), 2);
    }
}

#[cfg(test)]
mod dependency_names {
    use super::*;
    #[test]
    fn scopes_fields_anchors_and_quantifiers() {
        let text = r#"rule example { strings: $a="marker" condition:
            for any item in (outer..10): (item > 0 and @a[index] > 0) and
            with local = target: (local and pe.is_dll()) and
            $a at anchor and threshold of ($a) and pe.sections[index].name == "x"
        }"#;
        let ast = AST::from(text);
        assert!(ast.errors().is_empty());
        let mut names = BTreeSet::new();
        identifiers(&ast.rules().next().unwrap().condition, &mut names);
        assert_eq!(
            names,
            ["anchor", "index", "outer", "pe", "target", "threshold"]
                .into_iter()
                .map(str::to_string)
                .collect()
        );
    }
}

#[cfg(test)]
mod final_selection_tests {
    use std::io::Write;

    use super::*;
    fn convert(text: &str) -> YaraConversion {
        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        writer
            .start_file("core.yar", zip::write::SimpleFileOptions::default())
            .unwrap();
        write!(
            writer,
            "/* Name: core\nCreation Date: 2026-12-27 */\n{text}"
        )
        .unwrap();
        convert_yara_forge(
            &writer.finish().unwrap().into_inner(),
            &Blocklist::default(),
        )
        .unwrap()
    }
    #[test]
    fn imports_after_malformed_rules_are_recovered() {
        for malformed in [
            r#"rule broken { meta: author="A" license_url="L" }"#,
            r#"rule broken { meta: author="A" license_url="L" condition: false"#,
        ] {
            let c = convert(&format!(
                r#"{malformed}
                import "pe"
                import "console"
                rule uses_pe {{ meta: author="A" license_url="L"
                    condition: pe.is_pe }}
                rule uses_console {{ meta: author="A" license_url="L"
                    condition: console.log("synthetic") }}
                "#
            ));
            assert_eq!(c.bundle.rules().len(), 1);
            assert_eq!(c.bundle.rules().first().unwrap().id, "uses_pe");
            assert_eq!(
                c.summary.dropped.get(reason::COMPILE_ERROR).unwrap(),
                &["broken"]
            );
            assert_eq!(
                c.summary.dropped.get(reason::UNSUPPORTED_MODULE).unwrap(),
                &["uses_console"]
            );
        }
    }

    #[test]
    fn broad_dependencies_and_malformed_duplicate_priority() {
        let c = convert(
            r#"
rule broad { meta: author="A" license_url="L" condition: true }
rule dep { meta: author="A" license_url="L" condition: broad }
rule dep2 { meta: author="A" license_url="L" condition: dep }
rule duplicate { meta: author="A" license_url="L" condition: true + }
rule duplicate { meta: author="A" license_url="L" condition: false }
global rule missing { condition: false }
rule keep { meta: author="A" license_url="L" strings: $a="marker_103_synthetic" condition: $a }
"#,
        );
        assert_eq!(c.summary.dropped_count(reason::TOO_BROAD), 1);
        assert_eq!(c.summary.dropped_count(reason::COMPILE_ERROR), 3);
        assert_eq!(c.summary.dropped_count(reason::UNSUPPORTED_RULE), 1);
        assert_eq!(c.summary.dropped_count(reason::NO_LICENSE), 1);
    }
    #[test]
    fn malformed_declarations_are_counted_and_do_not_hide_following_rules() {
        let valid = |name: &str| {
            format!(
                r#"rule {name} {{ meta: author="A" license_url="L" strings: $a="marker_103_synthetic" condition: $a }}"#
            )
        };
        for malformed in [
            r#"rule { meta: author="A" license_url="L" condition: false }"#,
            r#"rule 12bad { meta: author="A" license_url="L" condition: false }"#,
            r#"rule nc { meta: author="A" license_url="L" }"#,
            r#"rule mb { meta: author="A" license_url="L" condition: false"#,
        ] {
            let text = format!(
                "{}\n{malformed}\n{}\n{}\n{}",
                valid("g1"),
                valid("g2"),
                valid("g3"),
                valid("g4")
            );
            assert_eq!(entries(&text).unwrap().0.len(), 5, "{malformed}");
            let c = convert(&text);
            assert_eq!(c.bundle.rules().len(), 4, "{malformed}");
            let dropped: Vec<_> = c.summary.dropped.values().flatten().collect();
            assert_eq!(dropped.len(), 1, "{malformed}");
            let expected = if malformed.starts_with("rule nc") {
                "nc"
            } else if malformed.starts_with("rule mb") {
                "mb"
            } else {
                "yara-rules-core.yar:4"
            };
            assert_eq!(dropped.first().unwrap().as_str(), expected);
            assert_eq!(
                c.summary.dropped.get(reason::COMPILE_ERROR).map(Vec::len),
                Some(1),
                "{malformed}"
            );
            assert_eq!(
                c.summary.accepted.values().sum::<usize>() + dropped.len(),
                5
            );
            let changed = text.replace(
                malformed,
                &format!("{malformed} /* changed */ condition: false"),
            );
            // Hashing malformed text must be independent of parser recovery.
            let header = "/* Name: core\nCreation Date: 2026-12-27 */\n";
            let original = format!("{header}{text}");
            let changed = format!("{header}{changed}");
            assert_ne!(
                version(b"zip", &original, &entries(&original).unwrap().0)
                    .unwrap()
                    .content_digest,
                version(b"zip", &changed, &entries(&changed).unwrap().0)
                    .unwrap()
                    .content_digest
            );
        }
        let malformed = "rule { condition: false }\n".repeat(MAX_RULES + 1);
        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        writer
            .start_file("core.yar", zip::write::SimpleFileOptions::default())
            .unwrap();
        writer.write_all(malformed.as_bytes()).unwrap();
        let zip = writer.finish().unwrap().into_inner();
        assert!(matches!(read(&zip), Err(YaraForgeError::TooManyRules)));
    }

    #[test]
    fn repeated_unusable_authors_are_rejected() {
        for authors in [
            r#"author="" author="""#,
            r#"author="N/A" author="N/A""#,
            r#"author="  " author="N/A""#,
        ] {
            let c = convert(&format!(
                r#"
rule bad {{ meta: {authors} license_url="L" condition: false }}
rule keep {{ meta: author="A" license_url="L" strings: $a="marker_103_synthetic" condition: $a }}
"#
            ));
            assert_eq!(c.summary.dropped.get(reason::NO_LICENSE).unwrap(), &["bad"]);
            assert_eq!(c.bundle.rules().len(), 1);
        }
        let c = convert(
            r#"rule keep { meta: author="" author="A" license_url="L" strings: $a="marker_103_synthetic" condition: $a }"#,
        );
        assert_eq!(c.bundle.rules().first().unwrap().author, ",A");
    }

    #[test]
    fn small_body_timeout_drops_only_slow_rule_and_dependents() {
        let c = convert(
            r#"
rule slow { meta: author="A" license_url="L"
    condition: filesize < 1000 and for all i in (1..1000000000): (uint8(i % filesize) >= 0) }
rule dependent { meta: author="A" license_url="L" condition: slow }
rule keep { meta: author="A" license_url="L" strings: $a="marker_103_synthetic" condition: $a }
"#,
        );
        assert_eq!(c.summary.dropped.get(reason::TOO_SLOW).unwrap(), &["slow"]);
        assert_eq!(
            c.summary.dropped.get(reason::COMPILE_ERROR).unwrap(),
            &["dependent"]
        );
        assert_eq!(c.bundle.rules().len(), 1);
        c.bundle.compile().unwrap();
    }

    #[test]
    fn local_bindings_do_not_hide_real_dependencies() {
        let c = convert(
            r#"
import "console"
rule rejected { condition: false }
rule scoped { meta: author="A" license_url="L" strings: $a="marker_103_synthetic"
    condition: $a and with rejected = 1: (rejected == 1) }
rule looped { meta: author="A" license_url="L" strings: $a="marker_103_synthetic"
    condition: $a and for any rejected in (1..2): (rejected == 1) }
rule dependent { meta: author="A" license_url="L"
    condition: with local = rejected: (local) }
rule indexed { meta: author="A" license_url="L" strings: $a="marker_103_synthetic"
    condition: @a[rejected] > 0 }
"#,
        );
        assert_eq!(c.summary.dropped_count(reason::NO_LICENSE), 1);
        assert_eq!(c.summary.dropped_count(reason::COMPILE_ERROR), 2);
        assert_eq!(c.summary.accepted.get(&Model::YaraSignature), Some(&2));
        let compiled = c.bundle.compile().unwrap();
        let mut scanner = compiled.scanner().unwrap();
        let hits = scanner
            .scan(b"marker_103_synthetic", Duration::from_secs(5))
            .unwrap();
        assert_eq!(hits.len(), 2);
        assert!(hits.iter().any(|hit| hit.rule.id == "scoped"));
        assert!(hits.iter().any(|hit| hit.rule.id == "looped"));
    }
    #[test]
    fn joined_authors_and_metadata_are_untruncated() {
        let a = "a".repeat(512);
        let b = "b".repeat(511);
        let c = convert(&format!(
            r#"rule metadata {{ meta: author="{a}" author="{b}" license_url="L" description="Complete title" reference="R" score=65 strings: $a="marker_103_synthetic" condition: $a }}"#
        ));
        let rule = c.bundle.rules().first().unwrap();
        assert_eq!(rule.author, format!("{a},{b}"));
        assert_eq!(rule.author.len(), MAX_AUTHOR);
        assert_eq!(rule.title, "Complete title");
        assert_eq!(rule.reference.as_deref(), Some("R"));
        assert_eq!(rule.severity, YaraSeverity::Minor);
    }
}

#[cfg(test)]
mod header_tests {
    use super::*;
    #[test]
    fn only_first_comment_supplies_metadata() {
        let text = "import \"pe\"\n/* Name: core \nCreation Date: 2026-12-27 */\n/* Name: other\nCreation Date: 2099-01-01 */\nrule a { condition: true }";
        let v = version(b"zip", text, &entries(text).unwrap().0).unwrap();
        assert_eq!(
            v.order_key.date,
            "2026-12-27".parse::<jiff::civil::Date>().unwrap()
        );
        let missing = text.replace("Creation Date: 2026-12-27", "Other: ignored");
        assert!(matches!(
            version(b"zip", &missing, &entries(&missing).unwrap().0),
            Err(YaraForgeError::NoVersionInfo)
        ));
    }
}

#[cfg(test)]
mod calibration {
    use super::*;
    #[test]
    #[ignore = "requires manually downloaded, uncommitted YARA-Forge archive"]
    fn core_cpu_calibration() {
        let zip = std::fs::read(std::env::var("RULEC_YARA_CORE_ZIP").unwrap()).unwrap();
        let (text, version) = read(&zip).unwrap();
        let mut summary = ConversionSummary::new(Source::YaraForge, version);
        let (mut candidates, imports) =
            candidates(&text, &Blocklist::default(), &mut summary).unwrap();
        propagate(&mut candidates);
        let builtin = Blocklist::builtin().unwrap();
        let base = baseline().unwrap();
        let mut peak = Duration::ZERO;
        let mut name = String::new();
        let mut measured = 0_usize;
        eprintln!("baseline={base:?}");
        for (i, c) in candidates
            .iter()
            .enumerate()
            .filter(|(_, c)| c.why.is_none() && !c.rule.private)
        {
            let rules = match compile_one(i, &candidates, &imports) {
                Ok(rules) => rules,
                Err(YaraCompileError::Rule { .. }) => continue,
                Err(e) => panic!("{e}"),
            };
            let mut scanner = yara_x::Scanner::new(&rules);
            scanner
                .max_matches_per_pattern(MAX_MATCHES)
                .set_timeout(STRESS_TIMEOUT)
                .console_log(|_| {});
            let mut rule_peak = Duration::ZERO;
            for seed in &c.stress {
                let body: Vec<_> = seed.iter().copied().cycle().take(STRESS_BYTES).collect();
                let start = ThreadTime::now();
                let result = scanner.scan(&body);
                rule_peak = rule_peak.max(start.elapsed());
                assert!(result.is_ok() || matches!(result, Err(yara_x::ScanError::Timeout)));
            }
            if builtin.contains(Source::YaraForge, &c.rule.id) {
                eprintln!("blocked_id={} cpu_peak={rule_peak:?}", c.rule.id);
            } else if rule_peak > peak {
                peak = rule_peak;
                name = c.rule.id.clone();
            }
            measured += 1;
            if measured.is_multiple_of(500) {
                eprintln!("measured={measured}");
            }
        }
        eprintln!("measured={measured} baseline={base:?} eligible_peak={peak:?} id={name}");
    }
}
