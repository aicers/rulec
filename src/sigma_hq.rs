//! Converts the two SigmaHQ archive sources without accessing the network.

use std::{
    collections::{BTreeMap, BTreeSet},
    io::{Cursor, Read},
};

use giganto_client::RawEventKind;
use jiff::civil::Date;
use zip::ZipArchive;

use crate::{
    Blocklist, CompileError, Conversion, ConversionSummary, OrderKey, ReadError, Rule, Source,
    SourceVersion, compile, content_digest, detection,
    expr::{Expr, Leaf, Piece, StrPattern, Test},
    reason,
    sigma_hq_mapping::{MAPPINGS, Mapping, get, text},
    yaml::{self, Node},
};

// Well above observed upstream sizes, while bounding caller-supplied expansion.
const MAX_MEMBER_BYTES: u64 = 8 * 1024 * 1024;
const MAX_ARCHIVE_BYTES: u64 = 256 * 1024 * 1024;
const REQUEST_HEADER_NAMES: &str = "request_header_names";

/// The `os` of the macOS mapping entries and the `product` of macOS rules.
const MACOS: &str = "macos";
/// The macOS directories that are links to the same name under
/// [`PRIVATE_DIR`]. Records hold the path the link leads to.
const PRIVATE_LINKS: [&str; 3] = ["/tmp", "/var", "/etc"];
/// Where the [`PRIVATE_LINKS`] lead.
const PRIVATE_DIR: &str = "/private";
/// The mapped fields holding such a path as a whole.
const PRIVATE_PATH_FIELDS: [&str; 3] = ["image", "parent_image", "target_filename"];
/// The modifiers under which a condition still compares the start of the
/// path, by equality or `startswith`.
const PRIVATE_PATH_MODIFIERS: [&str; 5] = ["startswith", "all", "neq", "cased", "expand"];

const LINUX: &str = "linux";
const LINUX_IMAGE_FIELDS: [(&str, &str); 2] = [
    ("image", "command_line"),
    ("parent_image", "parent_command_line"),
];
const LINUX_PATH_MODIFIERS: [&str; 5] = ["endswith", "all", "neq", "cased", "expand"];
const GNU_COMMANDS: [&str; 5] = ["rm", "cp", "mv", "df", "true"];
const USR_BIN_DIR: &str = "/usr/bin/";
// The first two directories also identify coreutils paths.
const LINUX_COMMAND_DIRS: [&str; 4] = ["/bin/", USR_BIN_DIR, "/sbin/", "/usr/sbin/"];
const UUTILS_DIR: &str = "/usr/lib/cargo/bin/coreutils/";
const BUSYBOX_PATHS: [&str; 2] = ["/bin/busybox", "/usr/bin/busybox"];
const INVOCATION_EXCEPTIONS: [(&str, &str); 1] = [(
    "3be619f4-d9ec-4ea8-a173-18fdd01996ab",
    "ufw invokes iptables to change its own logging chains during routine configuration",
)];
// Repeated image conditions with distinct modifiers otherwise multiply maps
// exponentially. Count across all selections before allocating alternatives;
// above this limit retain file forms but skip invocations for the whole rule.
const MAX_LINUX_IMAGE_MAPS: usize = 1024;

/// An archive-level error converting or inspecting a SigmaHQ source.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SigmaHqError {
    /// The zip cannot be read or exceeds the documented expansion limits.
    #[error("cannot read the zip: {0}")]
    NotAZip(String),
    /// The selected source directory contains no rule files.
    #[error("the zip contains no rule files")]
    NoRuleFiles,
    /// The release has no complete, valid `version.txt`.
    #[error("the zip carries no version information")]
    NoVersionInfo,
    /// The GitHub archive does not identify one commit and timestamp.
    #[error(
        "the zip carries no commit information; upload the zip exactly as downloaded from GitHub, unmodified"
    )]
    NoCommitInfo,
    /// A whole vectorscan field database failed to compile.
    #[error(transparent)]
    Compile(#[from] CompileError),
}

/// Converts the `rules/` files in a SigmaHQ release zip.
///
/// `release_name` is the caller's GitHub `tag_name`, if known.
///
/// # Errors
///
/// Returns an archive/version error or a whole-database compilation error.
/// Individual rule failures are recorded in the returned summary.
pub fn convert_sigma_hq(
    zip: &[u8],
    release_name: Option<&str>,
    blocklist: &Blocklist,
) -> Result<Conversion, SigmaHqError> {
    let archive = unpack(zip, Source::SigmaHq, release_name)?;
    convert(archive, Source::SigmaHq, blocklist, &MAPPINGS)
}

/// Reads a SigmaHQ release's version and content digest without converting rules.
///
/// # Errors
///
/// Returns the same archive/version errors as [`convert_sigma_hq`].
pub fn read_sigma_hq_version(
    zip: &[u8],
    release_name: Option<&str>,
) -> Result<SourceVersion, SigmaHqError> {
    Ok(unpack(zip, Source::SigmaHq, release_name)?.version)
}

/// Converts `rules-emerging-threats/` in an unmodified GitHub source zip.
///
/// # Errors
///
/// Returns an archive/commit error or a whole-database compilation error.
/// Individual rule failures are recorded in the returned summary.
pub fn convert_sigma_hq_emerging(
    zip: &[u8],
    blocklist: &Blocklist,
) -> Result<Conversion, SigmaHqError> {
    let archive = unpack(zip, Source::SigmaHqEmerging, None)?;
    convert(archive, Source::SigmaHqEmerging, blocklist, &MAPPINGS)
}

/// Reads a GitHub source zip's commit version and digest without converting rules.
///
/// # Errors
///
/// Returns the same archive/commit errors as [`convert_sigma_hq_emerging`].
pub fn read_sigma_hq_emerging_version(zip: &[u8]) -> Result<SourceVersion, SigmaHqError> {
    Ok(unpack(zip, Source::SigmaHqEmerging, None)?.version)
}

pub(crate) struct Archive {
    pub(crate) files: Vec<(String, Vec<u8>)>,
    pub(crate) version: SourceVersion,
}

fn bad_zip(error: impl std::fmt::Display) -> SigmaHqError {
    SigmaHqError::NotAZip(error.to_string())
}

fn unpack(
    bytes: &[u8],
    source: Source,
    release_name: Option<&str>,
) -> Result<Archive, SigmaHqError> {
    let mut zip = ZipArchive::new(Cursor::new(bytes)).map_err(bad_zip)?;
    let directory = if source == Source::SigmaHq {
        "rules/"
    } else {
        "rules-emerging-threats/"
    };
    let names = zip
        .file_names()
        .collect::<Result<Vec<_>, _>>()
        .map_err(bad_zip)?;
    let roots: BTreeSet<_> = names
        .iter()
        .filter_map(|name| name.split_once('/').map(|(root, _)| root))
        .collect();
    let prefix = if names.iter().any(|name| name.starts_with(directory)) {
        String::new()
    } else if roots.len() == 1 {
        format!("{}/", roots.first().copied().unwrap_or_default())
    } else {
        String::new()
    };
    let selected = format!("{prefix}{directory}");
    let version_path = format!("{prefix}version.txt");
    let comment = zip.comment().to_vec();
    let mut timestamps = BTreeSet::new();
    let mut missing_time = false;
    let mut files = Vec::new();
    let mut version_text = None;
    let mut remaining = MAX_ARCHIVE_BYTES;
    for index in 0..zip.len() {
        // Excluded members need no decoder, even if their codec is disabled.
        let file = zip.by_index_raw(index).map_err(bad_zip)?;
        if source == Source::SigmaHqEmerging {
            let mtime = central_extra_data(bytes, file.central_header_start()).and_then(utc_mtime);
            match mtime {
                Some(seconds) => {
                    timestamps.insert(seconds);
                }
                None => missing_time = true,
            }
        }
        if file.is_dir() {
            continue;
        }
        let name = file.name().map_err(bad_zip)?;
        let relative = name
            .strip_prefix(&selected)
            .filter(|path| {
                let mut parts = path.split('/').peekable();
                while let Some(part) = parts.next() {
                    if part.is_empty()
                        || part == "."
                        || part == ".."
                        || part.contains('\\')
                        || (source == Source::SigmaHq
                            && part == "deprecated"
                            && parts.peek().is_some())
                    {
                        return false;
                    }
                }
                path.ends_with(".yml") || path.ends_with(".yaml")
            })
            .map(str::to_string);
        let is_version = source == Source::SigmaHq && name == version_path;
        if relative.is_none() && !is_version {
            continue;
        }
        drop(file);
        let file = zip.by_index(index).map_err(bad_zip)?;
        let name = file.name().map_err(bad_zip)?.into_owned();
        let contents = read_member(file, &name, &mut remaining)?;
        if is_version {
            version_text = String::from_utf8(contents).ok()
        } else if let Some(path) = relative {
            files.push((path, contents))
        }
    }
    if files.is_empty() {
        return Err(SigmaHqError::NoRuleFiles);
    }
    files.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let (version, date) = if source == Source::SigmaHq {
        let contents = version_text.ok_or(SigmaHqError::NoVersionInfo)?;
        let line = |key: &str| {
            contents
                .lines()
                .find_map(|line| line.strip_prefix(key))
                .map(str::trim)
                .filter(|s| !s.is_empty())
        };
        let label = line("Label:").ok_or(SigmaHqError::NoVersionInfo)?;
        let date_text = line("Release Date:").ok_or(SigmaHqError::NoVersionInfo)?;
        let date = strict_date(date_text).ok_or(SigmaHqError::NoVersionInfo)?;
        (format!("{label} ({date})"), date)
    } else {
        let sha = std::str::from_utf8(&comment).map_err(|_| SigmaHqError::NoCommitInfo)?;
        if sha.len() != 40
            || !sha.bytes().all(|b| b.is_ascii_hexdigit())
            || missing_time
            || timestamps.len() != 1
        {
            return Err(SigmaHqError::NoCommitInfo);
        }
        let seconds = timestamps
            .first()
            .copied()
            .ok_or(SigmaHqError::NoCommitInfo)?;
        let date = jiff::Timestamp::from_second(i64::from(seconds))
            .map_err(|_| SigmaHqError::NoCommitInfo)?
            .to_zoned_datetime(jiff::tz::TimeZone::UTC)
            .date();
        (
            format!(
                "master@{} ({date})",
                sha.get(..7).ok_or(SigmaHqError::NoCommitInfo)?
            ),
            date,
        )
    };
    let version = SourceVersion {
        version,
        release_name: release_name.map(str::to_string),
        order_key: OrderKey { date, number: None },
        content_digest: content_digest(files.iter().map(|(p, b)| (p, b))),
    };
    Ok(Archive { files, version })
}

fn read_member(
    reader: impl Read,
    name: &str,
    remaining: &mut u64,
) -> Result<Vec<u8>, SigmaHqError> {
    let limit = MAX_MEMBER_BYTES.min(*remaining);
    let mut contents = Vec::new();
    // Read one extra byte to detect overflow without trusting zip size metadata.
    reader
        .take(limit + 1)
        .read_to_end(&mut contents)
        .map_err(|e| bad_zip(format!("reading {name}: {e}")))?;
    let size = u64::try_from(contents.len()).map_err(bad_zip)?;
    if size > limit {
        return Err(bad_zip(format!(
            "reading {name}: uncompressed data exceeds the {MAX_MEMBER_BYTES}-byte member or {MAX_ARCHIVE_BYTES}-byte archive limit"
        )));
    }
    *remaining -= size;
    Ok(contents)
}

fn strict_date(text: &str) -> Option<Date> {
    let date: Date = text.parse().ok()?;
    (date.to_string() == text && text.len() == 10).then_some(date)
}

/// Borrows the original central extra fields so timestamp flags stay intact.
/// zip 9's `extra_data()` serializes parsed fields and recomputes those flags.
pub(crate) fn central_extra_data(bytes: &[u8], header_start: u64) -> Option<&[u8]> {
    const HEADER_BYTES: usize = 46;
    let entry = bytes.get(usize::try_from(header_start).ok()?..)?;
    let header = entry.get(..HEADER_BYTES)?;
    if header.get(..4)? != b"PK\x01\x02" {
        return None;
    }
    let name_len = usize::from(u16::from_le_bytes(header.get(28..30)?.try_into().ok()?));
    let extra_len = usize::from(u16::from_le_bytes(header.get(30..32)?.try_into().ok()?));
    let extra_start = HEADER_BYTES + name_len;
    entry.get(extra_start..extra_start + extra_len)
}

/// Reads the extended timestamp's UTC mtime, never the timezone-less DOS time.
/// The actual r2026-07-01 release has no extras (it uses version.txt).
/// Both archive/876eb7b8cfbcce4d690dff8c3439ecdc7dc8175f.zip and the
/// master zip observed on 2026-11-27 carry 0x5455, flags=1, on every
/// entry, all with the same mtime. No DOS fallback is needed or guessed.
pub(crate) fn utc_mtime(mut extra: &[u8]) -> Option<u32> {
    let mut mtime = None;
    while !extra.is_empty() {
        let header = extra.get(..4)?;
        let tag = u16::from_le_bytes(header.get(..2)?.try_into().ok()?);
        let size = usize::from(u16::from_le_bytes(header.get(2..4)?.try_into().ok()?));
        let payload = extra.get(4..4 + size)?;
        extra = extra.get(4 + size..)?;
        if tag == 0x5455 {
            if mtime.is_some() || payload.first()? & 1 == 0 {
                return None;
            }
            mtime = Some(u32::from_le_bytes(payload.get(1..5)?.try_into().ok()?));
        }
    }
    mtime
}

pub(crate) fn convert(
    archive: Archive,
    source: Source,
    blocklist: &Blocklist,
    mappings: &[Mapping],
) -> Result<Conversion, SigmaHqError> {
    let mut summary = ConversionSummary::new(source, archive.version);
    let mut rules = Vec::new();
    let mut diagnostics = BTreeMap::new();
    let drops_never_matching = matches!(source, Source::SigmaHq | Source::SigmaHqEmerging);
    for (path, contents) in archive.files {
        let node = std::str::from_utf8(&contents)
            .map_err(|e| e.to_string())
            .and_then(yaml::load);
        let node = match node {
            Ok(node) => node,
            Err(_) => {
                summary.record_dropped(reason::FORMAT_ERROR, &path);
                continue;
            }
        };
        if matches!(
            get(&node, "status").and_then(text),
            Some("deprecated" | "unsupported")
        ) {
            continue;
        }
        let source_id = get(&node, "id").and_then(text).filter(|s| !s.is_empty());
        if source_id.is_some_and(|id| blocklist.contains(source, id)) {
            summary.record_dropped(reason::BLOCKLIST, &path);
            continue;
        }
        match convert_rule(&node, source, mappings) {
            Ok(entries) => {
                for (kind, result) in entries {
                    match result {
                        Ok((rule, _))
                            if drops_never_matching && constant(&rule.detection) == Some(false) =>
                        {
                            summary.record_kind_dropped(&path, &kind, reason::NEVER_MATCHES);
                        }
                        Ok((mut rule, fields)) => {
                            rule.source_rule_path = Some(path.clone());
                            diagnostics.insert(
                                (path.clone(), crate::attrs::kind_name(rule.kind())),
                                fields,
                            );
                            rules.push(rule);
                        }
                        Err(why) => summary.record_kind_dropped(&path, &kind, &why),
                    }
                }
            }
            Err(why) => summary.record_dropped(&why, &path),
        }
    }
    let compiled = compile(rules)?;
    summary.apply_compile_stats(compiled.stats());
    let rules: Vec<_> = compiled.rules().cloned().collect();
    for rule in &rules {
        summary.partly_never_true += usize::from(uses_never(&rule.detection));
        let key = (
            rule.source_rule_key().to_string(),
            crate::attrs::kind_name(rule.kind()),
        );
        if let Some(fields) = diagnostics.remove(&key) {
            for name in fields.unmapped {
                *summary.unmapped_fields.entry(name).or_default() += 1;
            }
            if !fields.never_under_not.is_empty() {
                summary.partly_never_true_under_not += 1;
                let (path, kind) = key;
                summary
                    .never_true_under_not
                    .entry(path)
                    .or_default()
                    .insert(kind, fields.never_under_not);
            }
        }
    }
    Ok(Conversion { rules, summary })
}

fn read_reason(error: ReadError) -> String {
    if let ReadError::UnsupportedModifier(name) = error {
        format!("{}:{name}", reason::UNSUPPORTED_MODIFIER)
    } else {
        error.reason().to_string()
    }
}

fn uses_never(expr: &Expr) -> bool {
    match expr {
        Expr::Never => true,
        Expr::Leaf(_) => false,
        Expr::Not(inner) => uses_never(inner),
        Expr::And(items) | Expr::Or(items) => items.iter().any(uses_never),
    }
}

/// Returns the value `expr` has for every event, taking each never condition
/// as false and any other condition as unknown, or `None` if that does not
/// decide it.
fn constant(expr: &Expr) -> Option<bool> {
    // `decisive` is the value of one item that decides the whole.
    let combine = |items: &[Expr], decisive: bool| {
        let mut all_known = true;
        for item in items {
            match constant(item) {
                Some(value) if value == decisive => return Some(decisive),
                Some(_) => {}
                None => all_known = false,
            }
        }
        all_known.then_some(!decisive)
    };
    match expr {
        Expr::Never => Some(false),
        Expr::Leaf(_) => None,
        Expr::Not(inner) => constant(inner).map(|value| !value),
        Expr::And(items) => combine(items, false),
        Expr::Or(items) => combine(items, true),
    }
}

/// Returns the original field names of the never conditions `detection`
/// uses under an odd number of `not`s. `never` holds the names each never
/// condition of `detection` uses, in document order.
fn never_fields_under_not(
    detection: &Node,
    never: &[BTreeSet<String>],
) -> Result<BTreeSet<String>, String> {
    /// The field standing for every condition that is not a never condition.
    const OTHER: &str = "other";

    fn visit(expr: &Expr, negated: bool, found: &mut impl FnMut(&str)) {
        match expr {
            Expr::Leaf(leaf) if negated => found(&leaf.field),
            Expr::Leaf(_) | Expr::Never => {}
            Expr::Not(inner) => visit(inner, !negated, found),
            Expr::And(items) | Expr::Or(items) => {
                for item in items {
                    visit(item, negated, found);
                }
            }
        }
    }

    let mut names = BTreeSet::new();
    if never.is_empty() {
        return Ok(names);
    }
    // A parsed never condition no longer names its field, so parse a copy in
    // which each one is an ordinary condition on its index in `never`.
    let mut indexed = detection.clone();
    let Node::Map(entries) = &mut indexed else {
        return Err(reason::FORMAT_ERROR.into());
    };
    let mut indices = 0..never.len();
    for (name, body) in entries {
        if name == "condition" {
            continue;
        }
        let maps = match body {
            Node::Seq(items) => items.as_mut_slice(),
            other => std::slice::from_mut(other),
        };
        for map in maps {
            let Node::Map(conditions) = map else {
                continue;
            };
            for (key, value) in conditions {
                *key = matches!(value, Node::Never)
                    .then(|| indices.next())
                    .flatten()
                    .map_or_else(|| OTHER.to_string(), |index| index.to_string());
                *value = Node::Null;
            }
        }
    }
    let (expr, _) = detection::parse(&indexed).map_err(read_reason)?;
    visit(&expr, false, &mut |field| {
        if let Some(fields) = field.parse::<usize>().ok().and_then(|i| never.get(i)) {
            names.extend(fields.iter().cloned());
        }
    });
    Ok(names)
}

/// The original field names a converted rule reports to the summary.
#[derive(Debug)]
struct SourceFields {
    /// The fields with no counterpart, in any search identifier.
    unmapped: BTreeSet<String>,
    /// The fields of the never conditions used under an odd number of `not`s.
    never_under_not: BTreeSet<String>,
}

type MappedRule = Result<(Rule, SourceFields), String>;

fn convert_rule(
    node: &Node,
    source: Source,
    mappings: &[Mapping],
) -> Result<Vec<(String, MappedRule)>, String> {
    let Node::Map(_) = node else {
        return Err(reason::FORMAT_ERROR.into());
    };
    for key in ["id", "title"] {
        if get(node, key).is_none_or(|n| matches!(n, Node::Null)) {
            return Err(reason::MISSING_ATTRIBUTE.into());
        }
        if get(node, key)
            .and_then(text)
            .is_none_or(|s| key == "id" && s.is_empty())
        {
            return Err(reason::FORMAT_ERROR.into());
        }
    }
    let attributes = attributes(node, source)?;
    if get(node, "correlation").is_some() {
        return Err(reason::CORRELATION_RULE.into());
    }
    let detection = get(node, "detection").ok_or(reason::FORMAT_ERROR)?;
    // Validate source grammar before selecting an input kind. Unsupported
    // modifiers and placeholders are deferred to their specified priority.
    let deferred = preflight(detection)?;
    let logsource = get(node, "logsource").ok_or(reason::FORMAT_ERROR)?;
    let Node::Map(keys) = logsource else {
        return Err(reason::FORMAT_ERROR.into());
    };
    if keys.iter().any(|(key, value)| {
        ["product", "category", "service"].contains(&key.as_str()) && text(value).is_none()
    }) {
        return Err(reason::FORMAT_ERROR.into());
    }
    let mut selected = Vec::new();
    for mapping in mappings.iter().filter(|mapping| mapping.matches(logsource)) {
        if mapping.selects(detection)? {
            selected.push(mapping);
        }
    }
    let mappings = selected;
    if mappings.is_empty() {
        let macos = get(logsource, "product").and_then(text) == Some(MACOS);
        return Err(if macos {
            reason::NO_INPUT_KIND_MACOS
        } else {
            reason::NO_INPUT_KIND
        }
        .into());
    }
    if let Some(why) = deferred {
        return Err(why);
    }
    Ok(mappings
        .into_iter()
        .map(|mapping| {
            (
                mapping.kind_name.clone(),
                convert_mapping(
                    detection,
                    attributes.clone(),
                    mapping,
                    !get(node, "id").and_then(text).is_some_and(|id| {
                        INVOCATION_EXCEPTIONS
                            .iter()
                            .any(|(except, _)| id == *except)
                    }),
                ),
            )
        })
        .collect())
}

fn convert_mapping(
    detection: &Node,
    mut attributes: Vec<(String, Node)>,
    mapping: &Mapping,
    accept_invocations: bool,
) -> MappedRule {
    let mapping = &*mapping.for_detection(detection);
    let mut converted = detection.clone();
    let mut unmapped = BTreeSet::new();
    let mut never = Vec::new();
    transform_detection(&mut converted, mapping, &mut unmapped, &mut never)?;
    // The steps below neither drop nor negate a condition of the source.
    let never_under_not = never_fields_under_not(&converted, &never)?;
    let prefilter = prefilter(&converted);
    if let Some(bytes) = prefilter {
        attributes.push(("prefilter".into(), Node::Bytes(bytes)))
    }
    if mapping.os.as_deref() == Some(MACOS) {
        // After the prefilter, so it stays a fragment of both forms.
        accept_private_paths(&mut converted);
    }
    let mut linux_expanded = if mapping.os.as_deref() == Some(LINUX) {
        let mut expanded = converted.clone();
        accept_linux_images(&mut expanded, mapping.kind, accept_invocations)?;
        Some(expanded)
    } else {
        None
    };
    if let Some(os) = &mapping.os {
        attributes.push(("os".into(), Node::Str(os.clone())))
    }
    if let Some(add) = &mapping.add {
        add_logsource(&mut converted, add)?;
        if let Some(expanded) = &mut linux_expanded {
            add_logsource(expanded, add)?;
        }
    }
    attributes.push((
        "logsource".into(),
        Node::Map(vec![(
            "category".into(),
            Node::Str(mapping.kind_name.clone()),
        )]),
    ));
    attributes.push(("detection".into(), converted));
    let mut rule = Rule::from_node(Node::Map(attributes)).map_err(read_reason)?;
    if let Some(expanded) = linux_expanded {
        // Validate the original rule at the normal depth limit first. Only
        // converter-generated expressions may use the path expansion reserve.
        (rule.detection, rule.fields) =
            detection::parse_path_expansion(&expanded).map_err(read_reason)?;
    }
    if rule.kind() == RawEventKind::Http && request_header_nulls(&mut rule.detection) {
        rule.fields.push(REQUEST_HEADER_NAMES.into());
        rule.fields.sort_unstable();
        rule.fields.dedup();
    }
    debug_assert!(crate::unknown_fields(&rule).is_ok_and(|fields| fields.is_empty()));
    Ok((
        rule,
        SourceFields {
            unmapped,
            never_under_not,
        },
    ))
}

/// Replaces header null tests with name-based absence checks, retaining the
/// original null test when the record has no header-name information.
/// Match witnesses report the fields of these converted conditions.
fn request_header_nulls(expr: &mut Expr) -> bool {
    match expr {
        Expr::And(items) | Expr::Or(items) => {
            let mut changed = false;
            for item in items {
                changed |= request_header_nulls(item);
            }
            changed
        }
        Expr::Not(item) => request_header_nulls(item),
        Expr::Leaf(Leaf {
            field,
            test: Test::Null,
            ..
        }) => {
            let header = match field.as_str() {
                "referer" => "Referer",
                "user_agent" => "User-Agent",
                "cookie" => "Cookie",
                _ => return false,
            };
            let names = |test| {
                Expr::Leaf(Leaf {
                    field: REQUEST_HEADER_NAMES.into(),
                    test,
                    outline_selected: true,
                })
            };
            let present = names(Test::Str(StrPattern {
                pieces: vec![Piece::Lit(header.as_bytes().to_vec())],
                cased: false,
            }));
            let original = std::mem::replace(expr, Expr::Never);
            *expr = Expr::or(vec![
                Expr::and(vec![
                    names(Test::Exists(true)),
                    Expr::Not(Box::new(present)),
                ]),
                Expr::and(vec![names(Test::Null), original]),
            ]);
            true
        }
        Expr::Leaf(_) | Expr::Never => false,
    }
}

/// Checks grammar with safe stand-ins for values, then checks each actual
/// field condition independently so a later format error beats an earlier
/// unsupported modifier. Keyword lists are valid Sigma source grammar.
fn preflight(node: &Node) -> Result<Option<String>, String> {
    let Node::Map(entries) = node else {
        return Err(reason::FORMAT_ERROR.into());
    };
    let mut safe = node.clone();
    let Node::Map(safe_entries) = &mut safe else {
        return Err(reason::FORMAT_ERROR.into());
    };
    let mut unsupported = None;
    let mut placeholder = None;
    for ((name, body), (_, safe_body)) in entries.iter().zip(safe_entries) {
        if name == "condition" {
            continue;
        }
        let maps = match body {
            Node::Seq(items) if !items.is_empty() => items.as_slice(),
            Node::Map(_) => std::slice::from_ref(body),
            _ => return Err(reason::FORMAT_ERROR.into()),
        };
        if maps.iter().all(|item| matches!(item, Node::Str(_))) {
            *safe_body = Node::Map(vec![("keyword".into(), Node::Str("x".into()))]);
            continue;
        }
        let mut safe_maps = Vec::new();
        for map in maps {
            let Node::Map(conditions) = map else {
                return Err(reason::FORMAT_ERROR.into());
            };
            if conditions.is_empty() {
                return Err(reason::FORMAT_ERROR.into());
            }
            for (key, value) in conditions {
                // Structural Sigma errors do not depend on knowing a
                // modifier's meaning, so they precede unsupported names.
                if !matches!(value, Node::Never) {
                    let mut parts = key.split('|');
                    if parts.next().is_none_or(str::is_empty) {
                        return Err(reason::FORMAT_ERROR.into());
                    }
                    let mut modifiers = BTreeSet::new();
                    if parts.any(|name| name.is_empty() || !modifiers.insert(name)) {
                        return Err(reason::FORMAT_ERROR.into());
                    }
                    match value {
                        Node::Map(_) => return Err(reason::FORMAT_ERROR.into()),
                        Node::Seq(values)
                            if values.is_empty()
                                || values.iter().any(|value| {
                                    matches!(
                                        value,
                                        Node::Null | Node::Never | Node::Map(_) | Node::Seq(_)
                                    )
                                }) =>
                        {
                            return Err(reason::FORMAT_ERROR.into());
                        }
                        _ => {}
                    }
                }
                match detection::field_condition(key, value) {
                    Ok(_) => {}
                    Err(ReadError::UnsupportedModifier(name)) => {
                        if unsupported.is_none() {
                            unsupported = Some(format!("{}:{name}", reason::UNSUPPORTED_MODIFIER));
                        }
                    }
                    Err(ReadError::PlaceholderValueMissing(_)) => {
                        if placeholder.is_none() {
                            placeholder = Some(reason::PLACEHOLDER_VALUE_MISSING.to_string());
                        }
                    }
                    Err(_) => return Err(reason::FORMAT_ERROR.into()),
                }
            }
            safe_maps.push(Node::Map(vec![("field".into(), Node::Str("x".into()))]));
        }
        *safe_body = if matches!(body, Node::Seq(_)) {
            Node::Seq(safe_maps)
        } else {
            safe_maps.pop().ok_or(reason::FORMAT_ERROR)?
        };
    }
    detection::parse(&safe).map_err(read_reason)?;
    Ok(unsupported.or(placeholder))
}

/// Maps the fields of `node`, adding the original names of those with no
/// counterpart to `unmapped`, and to `never`, for each never condition in
/// document order, the original names of the fields it uses.
fn transform_detection(
    node: &mut Node,
    mapping: &Mapping,
    unmapped: &mut BTreeSet<String>,
    never: &mut Vec<BTreeSet<String>>,
) -> Result<(), String> {
    let Node::Map(entries) = node else {
        return Err(reason::FORMAT_ERROR.into());
    };
    for (name, body) in entries {
        if name == "condition" {
            continue;
        }
        if let Node::Seq(items) = body
            && items.iter().all(|item| matches!(item, Node::Str(_)))
        {
            let field = mapping
                .keywords
                .as_ref()
                .ok_or(reason::KEYWORDS_WITHOUT_FIELD)?;
            *body = Node::Map(vec![(
                format!("{field}|contains"),
                Node::Seq(std::mem::take(items)),
            )]);
            continue;
        }
        match body {
            Node::Map(fields) => transform_fields(fields, mapping, unmapped, never),
            Node::Seq(maps) => {
                for map in maps {
                    if let Node::Map(fields) = map {
                        transform_fields(fields, mapping, unmapped, never);
                    }
                }
            }
            _ => return Err(reason::FORMAT_ERROR.into()),
        }
    }
    Ok(())
}

fn transform_fields(
    fields: &mut [(String, Node)],
    mapping: &Mapping,
    unmapped: &mut BTreeSet<String>,
    never: &mut Vec<BTreeSet<String>>,
) {
    for (key, value) in fields {
        let name = key.split('|').next().unwrap_or_default();
        let mapped = mapping.field(name);
        if mapped.is_none() {
            unmapped.insert(name.to_string());
        }
        let mut used = BTreeSet::from([name.to_string()]);
        let mut reference_missing = false;
        if key.split('|').skip(1).any(|m| m == "fieldref") {
            let values = match &mut *value {
                Node::Seq(items) => items.as_mut_slice(),
                other => std::slice::from_mut(other),
            };
            for value in values {
                if let Node::Str(other) = value {
                    used.insert(other.clone());
                    if let Some(target) = mapping.field(other) {
                        *other = target
                    } else {
                        unmapped.insert(other.clone());
                        reference_missing = true;
                    }
                }
            }
        }
        if reference_missing || mapped.is_none() {
            *value = Node::Never;
        } else if let Some(target) = mapped {
            let suffix = key.find('|').and_then(|i| key.get(i..)).unwrap_or_default();
            *key = format!("{target}{suffix}");
        }
        if matches!(value, Node::Never) {
            never.push(used);
        }
    }
}

/// Makes the conditions of a mapped macOS `detection` that compare the start
/// of a path accept a `/tmp`, `/var` or `/etc` value under `/private` too.
fn accept_private_paths(detection: &mut Node) {
    let Node::Map(entries) = detection else {
        return;
    };
    for (name, body) in entries {
        if name == "condition" {
            continue;
        }
        let maps = match body {
            Node::Seq(items) => items.as_mut_slice(),
            other => std::slice::from_mut(other),
        };
        for map in maps {
            if let Node::Map(conditions) = map {
                *conditions = std::mem::take(conditions)
                    .into_iter()
                    .flat_map(|(key, value)| with_private_forms(key, value))
                    .collect();
            }
        }
    }
}

/// Returns the conditions of one map that stand for `key: value`, with the
/// `/private` form of each value that has one listed beside it.
///
/// Listing both forms is right for a plain list, where either matches, and
/// for `neq`, where neither may. Under `all` each value needs one of its own
/// forms, so each becomes a condition of its own without `all`; the
/// conditions of a map are an AND.
fn with_private_forms(key: String, value: Node) -> Vec<(String, Node)> {
    let mut parts = key.split('|');
    let field = parts.next().unwrap_or_default();
    let modifiers: Vec<_> = parts.collect();
    if !PRIVATE_PATH_FIELDS.contains(&field)
        || modifiers
            .iter()
            .any(|name| !PRIVATE_PATH_MODIFIERS.contains(name))
    {
        return vec![(key, value)];
    }
    let cased = modifiers.contains(&"cased");
    let values = match &value {
        Node::Seq(items) => items.as_slice(),
        other => std::slice::from_ref(other),
    };
    let forms: Vec<Vec<Node>> = values
        .iter()
        .map(|value| {
            std::iter::once(value.clone())
                .chain(private_form(value, cased))
                .collect()
        })
        .collect();
    if forms.iter().all(|forms| forms.len() == 1) {
        return vec![(key, value)];
    }
    if modifiers.contains(&"all") {
        let key = std::iter::once(field)
            .chain(modifiers.into_iter().filter(|name| *name != "all"))
            .collect::<Vec<_>>()
            .join("|");
        return forms
            .into_iter()
            .map(|forms| (key.clone(), Node::Seq(forms)))
            .collect();
    }
    vec![(key, Node::Seq(forms.into_iter().flatten().collect()))]
}

/// Returns `value` under `/private`, if it starts with one of the
/// [`PRIVATE_LINKS`] followed by `/`, a wildcard or its end.
fn private_form(value: &Node, cased: bool) -> Option<Node> {
    // An escaped wildcard starts with its backslash, so it is no boundary.
    let (bytes, boundaries): (_, &[u8]) = match value {
        Node::Str(text) => (text.as_bytes(), b"/*?"),
        Node::Bytes(bytes) => (bytes.as_slice(), b"/"),
        _ => return None,
    };
    let linked = PRIVATE_LINKS.iter().any(|link| {
        bytes
            .split_at_checked(link.len())
            .is_some_and(|(start, rest)| {
                let same = if cased {
                    start == link.as_bytes()
                } else {
                    start.eq_ignore_ascii_case(link.as_bytes())
                };
                same && rest.first().is_none_or(|next| boundaries.contains(next))
            })
    });
    linked.then(|| match value {
        Node::Str(text) => Node::Str(format!("{PRIVATE_DIR}{text}")),
        _ => Node::Bytes([PRIVATE_DIR.as_bytes(), bytes].concat()),
    })
}

/// Finds identifiers used under an odd number of `not`s, including patterns
/// and condition lists. Stand-ins preserve identifier selection semantics.
fn negated_searches(detection: &Node) -> Result<BTreeSet<String>, String> {
    fn visit(expr: &Expr, negated: bool, found: &mut BTreeSet<String>) {
        match expr {
            Expr::Leaf(leaf) if negated => {
                found.insert(leaf.field.clone());
            }
            Expr::Not(inner) => visit(inner, !negated, found),
            Expr::And(items) | Expr::Or(items) => {
                for item in items {
                    visit(item, negated, found);
                }
            }
            Expr::Leaf(_) | Expr::Never => {}
        }
    }
    let Node::Map(entries) = detection else {
        return Err(reason::FORMAT_ERROR.into());
    };
    let indexed = Node::Map(
        entries
            .iter()
            .enumerate()
            .map(|(index, (name, body))| {
                let body = if name == "condition" {
                    body.clone()
                } else {
                    Node::Map(vec![(index.to_string(), Node::Null)])
                };
                (name.clone(), body)
            })
            .collect(),
    );
    let (expr, _) = detection::parse(&indexed).map_err(read_reason)?;
    let mut found = BTreeSet::new();
    visit(&expr, false, &mut found);
    Ok(found
        .into_iter()
        .filter_map(|index| {
            entries
                .get(index.parse::<usize>().ok()?)
                .map(|(name, _)| name.clone())
        })
        .collect())
}

/// Adds real-file alternatives everywhere and invocation alternatives only
/// in positive identifiers. Each field OR stays inside its original map.
fn accept_linux_images(
    detection: &mut Node,
    kind: RawEventKind,
    accept_invocations: bool,
) -> Result<(), String> {
    let negated = if accept_invocations {
        negated_searches(detection)?
    } else {
        BTreeSet::new()
    };
    let Node::Map(entries) = detection else {
        return Err(reason::FORMAT_ERROR.into());
    };
    let accept_invocations =
        accept_invocations && linux_invocation_maps_fit(entries, &negated, kind);
    for (name, body) in entries {
        if name == "condition" {
            continue;
        }
        let invoked = accept_invocations && !negated.contains(name);
        let was_list = matches!(body, Node::Seq(_));
        let maps = match std::mem::replace(body, Node::Null) {
            Node::Seq(items) => items,
            other => vec![other],
        };
        let mut expanded = Vec::new();
        for map in maps {
            let Node::Map(conditions) = map else {
                expanded.push(map);
                continue;
            };
            let mut variants = vec![Vec::new()];
            for (key, value) in conditions {
                let invocation = invoked
                    .then(|| invocation_condition(&key, &value, kind))
                    .flatten();
                let paths = with_linux_forms(key, value);
                if let Some(invocation) = invocation {
                    let mut invoked_variants = variants.clone();
                    append_conditions(&mut invoked_variants, invocation);
                    append_conditions(&mut variants, paths);
                    variants.extend(invoked_variants);
                } else {
                    append_conditions(&mut variants, paths);
                }
            }
            expanded.extend(variants.into_iter().map(Node::Map));
        }
        *body = if !was_list && expanded.len() == 1 {
            expanded.pop().expect("one expanded map remains")
        } else {
            Node::Seq(expanded)
        };
    }
    Ok(())
}

/// Checks the total projected map count before expanding any selection.
fn linux_invocation_maps_fit(
    entries: &[(String, Node)],
    negated: &BTreeSet<String>,
    kind: RawEventKind,
) -> bool {
    let mut total = 0;
    for (name, body) in entries {
        if name == "condition" {
            continue;
        }
        let maps = match body {
            Node::Seq(items) => items.as_slice(),
            other => std::slice::from_ref(other),
        };
        for map in maps {
            let mut variants = 1;
            if !negated.contains(name)
                && let Node::Map(conditions) = map
            {
                for (key, value) in conditions {
                    if invocation_condition(key, value, kind).is_some() {
                        variants *= 2;
                        if variants > MAX_LINUX_IMAGE_MAPS {
                            return false;
                        }
                    }
                }
            }
            total += variants;
            if total > MAX_LINUX_IMAGE_MAPS {
                return false;
            }
        }
    }
    true
}

/// Moves into the last map and copies only where multiple maps need the values.
fn append_conditions(maps: &mut [Vec<(String, Node)>], conditions: Vec<(String, Node)>) {
    if let Some((last, others)) = maps.split_last_mut() {
        for map in others {
            map.extend_from_slice(&conditions);
        }
        last.extend(conditions);
    }
}

fn linux_path_modifiers(key: &str) -> Option<(&str, Vec<&str>)> {
    let mut parts = key.split('|');
    let field = parts.next()?;
    let modifiers: Vec<_> = parts.collect();
    (LINUX_IMAGE_FIELDS.iter().any(|(image, _)| field == *image)
        && modifiers.iter().all(|m| LINUX_PATH_MODIFIERS.contains(m)))
    .then_some((field, modifiers))
}

fn same_path(left: &str, right: &str, cased: bool) -> bool {
    if cased {
        left == right
    } else {
        left.eq_ignore_ascii_case(right)
    }
}

/// Returns the name immediately below a standard executable directory.
fn standard_command<'a>(path: &'a str, cased: bool, dirs: &[&str]) -> Option<&'a str> {
    dirs.iter().find_map(|dir| {
        let (start, name) = path.split_at_checked(dir.len())?;
        (same_path(start, dir, cased) && valid_basename(name)).then_some(name)
    })
}

fn valid_basename(name: &str) -> bool {
    !name.is_empty() && !name.contains(['/', '*', '?'])
}

fn valid_command(name: &str) -> bool {
    valid_basename(name) && !name.chars().any(char::is_whitespace)
}

/// Lists each path's forms beside it; `all` needs an AND of such lists.
fn with_linux_forms(key: String, value: Node) -> Vec<(String, Node)> {
    let Some((field, modifiers)) = linux_path_modifiers(&key) else {
        return vec![(key, value)];
    };
    let cased = modifiers.contains(&"cased");
    let values = match &value {
        Node::Seq(items) => items.as_slice(),
        other => std::slice::from_ref(other),
    };
    let forms: Vec<_> = values
        .iter()
        .map(|value| {
            let mut forms = vec![value.clone()];
            if let Some(form) = linux_file_form(value, cased) {
                forms.push(form);
            }
            forms
        })
        .collect();
    if forms.iter().all(|forms| forms.len() == 1) {
        return vec![(key, value)];
    }
    if modifiers.contains(&"all") {
        let key = std::iter::once(field)
            .chain(modifiers.into_iter().filter(|m| *m != "all"))
            .collect::<Vec<_>>()
            .join("|");
        return forms
            .into_iter()
            .map(|forms| (key.clone(), Node::Seq(forms)))
            .collect();
    }
    let mut unique = Vec::new();
    for form in forms.into_iter().flatten() {
        if !unique.contains(&form) {
            unique.push(form);
        }
    }
    vec![(key, Node::Seq(unique))]
}

fn linux_file_form(value: &Node, cased: bool) -> Option<Node> {
    let path = match value {
        Node::Str(path) => path.as_str(),
        Node::Bytes(bytes) => std::str::from_utf8(bytes).ok()?,
        _ => return None,
    };
    let (prefix, name) = path.rsplit_once('/')?;
    let core_path = if matches!(value, Node::Str(_)) {
        path.trim_start_matches('*')
    } else {
        path
    };
    let form = if GNU_COMMANDS.iter().any(|gnu| same_path(name, gnu, cased)) {
        if standard_command(core_path, cased, &LINUX_COMMAND_DIRS[..2]).is_some() {
            format!("{USR_BIN_DIR}gnu{name}")
        } else {
            format!("{prefix}/gnu{name}")
        }
    } else {
        let name = standard_command(core_path, cased, &LINUX_COMMAND_DIRS[..2])?;
        format!("{UUTILS_DIR}{name}")
    };
    Some(match value {
        Node::Str(_) => Node::Str(form),
        _ => Node::Bytes(form.into_bytes()),
    })
}

fn escape_regex(text: &str) -> String {
    let mut escaped = String::new();
    for ch in text.chars() {
        if "\\.^$|?*+()[]{}".contains(ch) {
            escaped.push('\\');
        }
        escaped.push(ch);
    }
    escaped
}

/// Uses one regex per invoked name, with a whole-path busybox exclusion
/// that also requires the image field to exist (`neq` semantics).
fn invocation_condition(
    key: &str,
    value: &Node,
    kind: RawEventKind,
) -> Option<Vec<(String, Node)>> {
    let (field, modifiers) = linux_path_modifiers(key)?;
    if modifiers.contains(&"all") || modifiers.contains(&"neq") {
        return None;
    }
    let command_line = LINUX_IMAGE_FIELDS
        .iter()
        .find(|(image, _)| field == *image)?
        .1;
    if !crate::catalog_fields(kind)?.contains(&command_line) {
        return None;
    }
    let cased = modifiers.contains(&"cased");
    let values = match value {
        Node::Seq(items) => items.as_slice(),
        other => std::slice::from_ref(other),
    };
    let mut regexes = Vec::new();
    for value in values {
        let pieces = match value {
            Node::Str(text) => detection::sigma_string(text, modifiers.contains(&"expand")),
            Node::Bytes(bytes) => vec![Piece::Lit(bytes.clone())],
            _ => continue,
        };
        let (path, suffix) = match pieces.as_slice() {
            [Piece::Lit(bytes)] => (bytes, modifiers.contains(&"endswith")),
            [Piece::AnyStr, Piece::Lit(bytes)] => (bytes, true),
            _ => continue,
        };
        let Ok(path) = std::str::from_utf8(path) else {
            continue;
        };
        let name = standard_command(path, cased, &LINUX_COMMAND_DIRS)
            .or_else(|| suffix.then(|| path.strip_prefix('/')).flatten())
            .filter(|name| valid_command(name));
        let Some(name) = name else { continue };
        let dirs = LINUX_COMMAND_DIRS.map(escape_regex).join("|");
        let regex = Node::Str(format!("^(?:-|{dirs})?{}(?: |$)", escape_regex(name)));
        if !regexes.contains(&regex) {
            regexes.push(regex);
        }
    }
    if regexes.is_empty() {
        return None;
    }
    Some(vec![
        (
            format!("{command_line}|re{}", if cased { "" } else { "|i" }),
            Node::Seq(regexes),
        ),
        (
            format!("{field}|neq"),
            Node::Seq(BUSYBOX_PATHS.map(|path| Node::Str(path.into())).to_vec()),
        ),
    ])
}

fn add_logsource(detection: &mut Node, add: &Node) -> Result<(), String> {
    let Node::Map(entries) = detection else {
        return Err(reason::FORMAT_ERROR.into());
    };
    let searches: Vec<_> = entries
        .iter()
        .map(|(name, _)| name.as_str())
        .filter(|name| *name != "condition" && !name.starts_with('_'))
        .map(|name| format!("s_{name}"))
        .collect();
    for (name, body) in entries.iter_mut() {
        if name != "condition" {
            *name = format!("s_{name}");
            continue;
        }
        match body {
            Node::Str(condition) => *condition = guarded_condition(condition, &searches),
            Node::Seq(conditions) => {
                for condition in conditions {
                    if let Node::Str(text) = condition {
                        *text = guarded_condition(text, &searches);
                    } else {
                        return Err(reason::FORMAT_ERROR.into());
                    }
                }
            }
            _ => return Err(reason::FORMAT_ERROR.into()),
        }
    }
    entries.push(("rulec_logsource".into(), add.clone()));
    Ok(())
}

fn guarded_condition(original: &str, searches: &[String]) -> String {
    // Keep whitespace and parentheses as tokens too, so only identifier
    // words change. `all` and `1` may themselves be identifier names when
    // they are not followed by `of`.
    let mut tokens = Vec::new();
    let mut start = 0;
    for (index, c) in original.char_indices() {
        if c.is_whitespace() || c == '(' || c == ')' {
            if let Some(word) = original.get(start..index).filter(|word| !word.is_empty()) {
                tokens.push(word);
            }
            if let Some(separator) = original.get(index..index + c.len_utf8()) {
                tokens.push(separator);
            }
            start = index + c.len_utf8();
        }
    }
    if let Some(word) = original.get(start..).filter(|word| !word.is_empty()) {
        tokens.push(word);
    }
    let mut out = String::from("(");
    let mut tokens = tokens
        .into_iter()
        .filter(|token| !token.chars().all(char::is_whitespace))
        .peekable();
    while let Some(token) = tokens.next() {
        if out.len() > 1 {
            out.push(' ');
        }
        match token {
            "1" | "all" if tokens.peek() == Some(&"of") => {
                tokens.next();
                let target = tokens.next().unwrap_or_default();
                if target == "them" {
                    // `them` excludes underscore-prefixed identifiers before
                    // renaming; the renamed wildcard s_* would include them.
                    let operator = if token == "all" { " and " } else { " or " };
                    out.push('(');
                    out.push_str(&searches.join(operator));
                    out.push(')');
                } else {
                    out.push_str(token);
                    out.push_str(" of s_");
                    out.push_str(target);
                }
            }
            "and" | "or" | "not" | "(" | ")" => out.push_str(token),
            _ => {
                out.push_str("s_");
                out.push_str(token);
            }
        }
    }
    out.push_str(") and rulec_logsource");
    out
}

fn prefilter(detection: &Node) -> Option<Vec<u8>> {
    fn visit(node: &Node, longest: &mut Vec<u8>) {
        match node {
            Node::Map(fields) => {
                for (key, value) in fields {
                    if key == "condition"
                        || key.split('|').skip(1).any(|m| {
                            matches!(
                                m,
                                "re" | "cidr" | "fieldref" | "lt" | "lte" | "gt" | "gte" | "len"
                            )
                        })
                    {
                        continue;
                    }
                    let values = match value {
                        Node::Seq(items) => items.as_slice(),
                        other => std::slice::from_ref(other),
                    };
                    for value in values {
                        if let Node::Str(s) = value {
                            for piece in
                                detection::sigma_string(s, key.split('|').any(|m| m == "expand"))
                            {
                                if let Piece::Lit(bytes) = piece
                                    && bytes.len() > longest.len()
                                {
                                    *longest = bytes;
                                }
                            }
                        } else if matches!(value, Node::Map(_)) {
                            visit(value, longest)
                        }
                    }
                }
            }
            Node::Seq(items) => {
                for item in items {
                    visit(item, longest)
                }
            }
            _ => {}
        }
    }
    // The outer mapping holds identifiers, not field keys.
    let mut longest = Vec::new();
    if let Node::Map(entries) = detection {
        for (name, body) in entries {
            if name != "condition" {
                visit(body, &mut longest)
            }
        }
    }
    (!longest.is_empty()).then_some(longest)
}

const TACTICS: &[(&str, &str)] = &[
    ("reconnaissance", "TA0043"),
    ("resource-development", "TA0042"),
    ("initial-access", "TA0001"),
    ("execution", "TA0002"),
    ("persistence", "TA0003"),
    ("privilege-escalation", "TA0004"),
    ("defense-evasion", "TA0005"),
    ("credential-access", "TA0006"),
    ("discovery", "TA0007"),
    ("lateral-movement", "TA0008"),
    ("collection", "TA0009"),
    ("command-and-control", "TA0011"),
    ("exfiltration", "TA0010"),
    ("impact", "TA0040"),
];

fn attributes(node: &Node, source: Source) -> Result<Vec<(String, Node)>, String> {
    let mut entries = vec![
        ("source".into(), Node::Str(source.to_string())),
        (
            "source_rule_id".into(),
            get(node, "id").cloned().ok_or(reason::MISSING_ATTRIBUTE)?,
        ),
        (
            "model".into(),
            Node::Str(
                if source == Source::AgenticAttackDetections {
                    "AgenticAttackSignature"
                } else {
                    "SigmaSignature"
                }
                .into(),
            ),
        ),
        ("license".into(), Node::Str("DRL-1.1".into())),
    ];
    for key in ["title", "author", "references"] {
        if let Some(value) = get(node, key) {
            entries.push((key.into(), value.clone()));
        }
    }
    if let Some(level) = get(node, "level") {
        entries.push(("severity".into(), level.clone()));
    }
    let mut techniques = Vec::new();
    let mut tactics = Vec::new();
    if let Some(tags) = get(node, "tags") {
        let Node::Seq(tags) = tags else {
            return Err(reason::FORMAT_ERROR.into());
        };
        for tag in tags {
            let tag = text(tag).ok_or(reason::FORMAT_ERROR)?;
            if let Some(name) = tag.strip_prefix("attack.") {
                let normalized = name.replace('_', "-");
                if let Some((_, id)) = TACTICS.iter().find(|(tactic, _)| *tactic == normalized) {
                    let value = Node::Str((*id).into());
                    if !tactics.contains(&value) {
                        tactics.push(value);
                    }
                } else if let Some(technique) = name.strip_prefix('t') {
                    let valid = |s: &str, n| s.len() == n && s.bytes().all(|c| c.is_ascii_digit());
                    if technique
                        .split_once('.')
                        .map_or_else(|| valid(technique, 4), |(a, b)| valid(a, 4) && valid(b, 3))
                    {
                        let value = Node::Str(format!("T{technique}"));
                        if !techniques.contains(&value) {
                            techniques.push(value);
                        }
                    }
                }
            }
        }
    }
    entries.push(("techniques".into(), Node::Seq(techniques)));
    entries.push(("tactics".into(), Node::Seq(tactics)));
    // Reuse the format reader to check copied attributes before logsource
    // and modifier failures. This synthetic detection has no source values.
    let mut check = entries.clone();
    check.push((
        "logsource".into(),
        Node::Map(vec![("category".into(), Node::Str("http".into()))]),
    ));
    check.push((
        "detection".into(),
        Node::Map(vec![
            (
                "selection".into(),
                Node::Map(vec![("uri".into(), Node::Str("x".into()))]),
            ),
            ("condition".into(), Node::Str("selection".into())),
        ]),
    ));
    Rule::from_node(Node::Map(check)).map_err(read_reason)?;
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn member_reads_bound_actual_expansion_and_share_an_archive_budget() {
        let mut remaining = 6;
        assert_eq!(
            read_member(&b"abcd"[..], "first", &mut remaining).unwrap(),
            b"abcd"
        );
        assert_eq!(remaining, 2);
        let error = read_member(&b"abc"[..], "second", &mut remaining).unwrap_err();
        assert!(matches!(error, SigmaHqError::NotAZip(_)));
        assert!(error.to_string().contains("reading second"));
        assert_eq!(
            read_member(&b"ab"[..], "exact", &mut remaining).unwrap(),
            b"ab"
        );
        assert_eq!(remaining, 0);
        assert!(read_member(&b""[..], "empty", &mut remaining).is_ok());
        assert!(read_member(&b"x"[..], "overflow", &mut remaining).is_err());

        let bytes = vec![0; usize::try_from(MAX_MEMBER_BYTES).unwrap() + 1];
        let mut remaining = MAX_ARCHIVE_BYTES;
        assert!(read_member(bytes.as_slice(), "oversized", &mut remaining).is_err());
        assert!(
            read_member(
                bytes.get(..bytes.len() - 1).unwrap(),
                "exact member",
                &mut remaining
            )
            .is_ok()
        );
        assert_eq!(remaining, MAX_ARCHIVE_BYTES - MAX_MEMBER_BYTES);
    }

    #[test]
    fn entry_failures_combine_conversion_and_compilation_in_priority_order() {
        let mut mappings: Vec<_> = MAPPINGS
            .iter()
            .filter(|m| {
                m.kind_name == "endpoint_amsi"
                    || get(&m.logsource, "category").and_then(text) == Some("ps_script")
            })
            .cloned()
            .collect();
        // Only Windows event log gets a keyword field; AMSI rejects keywords.
        let windows = mappings.first_mut().unwrap();
        windows.keywords = Some("event_data.ScriptBlockText".into());
        for (pattern, retained, why) in [
            ("needle", 1, reason::KEYWORDS_WITHOUT_FIELD),
            ("(?<=a)b", 0, reason::KEYWORDS_WITHOUT_FIELD),
        ] {
            let node = format!(
                "id: synthetic\ntitle: synthetic\nlogsource: {{product: windows, category: ps_script}}\ndetection:\n  selection: [needle]\n  regex: {{ScriptBlockText|re: '{pattern}'}}\n  condition: selection and regex\n"
            );
            for entries in [
                &mappings,
                &mappings.iter().cloned().rev().collect::<Vec<_>>(),
            ] {
                let archive = Archive {
                    files: vec![("synthetic.yml".into(), node.as_bytes().to_vec())],
                    version: SourceVersion {
                        version: "synthetic".into(),
                        release_name: None,
                        order_key: OrderKey {
                            date: "2026-01-01".parse().unwrap(),
                            number: None,
                        },
                        content_digest: String::new(),
                    },
                };
                let converted =
                    convert(archive, Source::SigmaHq, &Blocklist::default(), entries).unwrap();
                assert_eq!(converted.rules.len(), retained);
                assert_eq!(
                    converted.summary.accepted.values().sum::<usize>()
                        + converted
                            .summary
                            .dropped
                            .values()
                            .map(Vec::len)
                            .sum::<usize>(),
                    1
                );
                if retained == 1 {
                    assert!(converted.summary.dropped.is_empty());
                    assert_eq!(
                        converted
                            .summary
                            .partially_dropped
                            .get("synthetic.yml")
                            .unwrap()
                            .get("endpoint_amsi")
                            .map(String::as_str),
                        Some(why)
                    );
                } else {
                    assert_eq!(
                        converted.summary.dropped.get(why).unwrap(),
                        &["synthetic.yml"]
                    );
                    assert!(converted.summary.partially_dropped.is_empty());
                }
            }
        }
    }

    #[test]
    fn every_mapping_converts_to_its_kind_os_and_added_expression() {
        for mapping in MAPPINGS.iter() {
            let mut searches = vec![(
                "selection".into(),
                Node::Map(vec![(
                    "RulecUnknownField|contains".into(),
                    Node::Str("value".into()),
                )]),
            )];
            // An entry selected by Sysmon event ID needs a condition on it;
            // the condition below does not use this search.
            if let Some(id) = crate::catalog::sysmon_event_id(mapping.kind)
                .filter(|_| get(&mapping.logsource, "service").and_then(text) == Some("sysmon"))
            {
                searches.push((
                    "_select".into(),
                    Node::Map(vec![("EventID".into(), Node::Int(i64::from(id)))]),
                ));
            }
            searches.push(("condition".into(), Node::Str("not selection".into())));
            let detection = Node::Map(searches);
            let node = Node::Map(vec![
                ("id".into(), Node::Str("synthetic".into())),
                ("title".into(), Node::Str("synthetic".into())),
                ("logsource".into(), mapping.logsource.clone()),
                ("detection".into(), detection),
            ]);
            let entries = convert_rule(&node, Source::SigmaHq, &MAPPINGS).unwrap();
            let (rule, fields) = entries
                .into_iter()
                .find(|(kind, _)| kind == &mapping.kind_name)
                .unwrap()
                .1
                .unwrap();
            assert_eq!(rule.kind(), mapping.kind);
            assert_eq!(rule.os().map(|os| os.to_string()), mapping.os);
            let expected = if let Some(add) = &mapping.add {
                let added = Node::Map(vec![
                    ("guard".into(), add.clone()),
                    ("condition".into(), Node::Str("guard".into())),
                ]);
                Expr::And(vec![
                    Expr::Not(Box::new(Expr::Never)),
                    detection::parse(&added).unwrap().0,
                ])
            } else {
                Expr::Not(Box::new(Expr::Never))
            };
            // Windows event log and auditd prefix rules map arbitrary names.
            if fields.unmapped.contains("RulecUnknownField") {
                assert_eq!(rule.detection, expected);
            }
            assert!(crate::unknown_fields(&rule).unwrap().is_empty());
            let compiled = compile(vec![rule]).unwrap();
            assert!(compiled.stats().excluded().is_empty());
        }
    }

    #[test]
    fn linux_file_forms_preserve_modifiers_and_list_semantics() {
        let expand = |condition: &str| {
            let Node::Map(conditions) = yaml::load(&format!("{{{condition}}}")).unwrap() else {
                panic!("test map");
            };
            Node::Map(
                conditions
                    .into_iter()
                    .flat_map(|(k, v)| with_linux_forms(k, v))
                    .collect(),
            )
        };
        for (input, expected) in [
            ("image: /bin/rm", "image: [/bin/rm, /usr/bin/gnurm]"),
            ("image|endswith: /rm", "image|endswith: [/rm, /gnurm]"),
            ("image: '*/rm'", "image: ['*/rm', '*/gnurm']"),
            (
                "image|endswith: /bin/cat",
                "image|endswith: [/bin/cat, /usr/lib/cargo/bin/coreutils/cat]",
            ),
            (
                "image: '*/usr/bin/id'",
                "image: ['*/usr/bin/id', /usr/lib/cargo/bin/coreutils/id]",
            ),
            (
                "parent_image|neq: [/bin/rm, /usr/bin/rm]",
                "parent_image|neq: [/bin/rm, /usr/bin/gnurm, /usr/bin/rm]",
            ),
            (
                "image|cased: /bin/RM",
                "image|cased: [/bin/RM, /usr/lib/cargo/bin/coreutils/RM]",
            ),
            ("image: /BIN/RM", "image: [/BIN/RM, /usr/bin/gnuRM]"),
            (
                "image|expand: '/usr/bin/100\\%'",
                "image|expand: ['/usr/bin/100\\%', '/usr/lib/cargo/bin/coreutils/100\\%']",
            ),
            (
                "image: '/bin/a b'",
                "image: ['/bin/a b', '/usr/lib/cargo/bin/coreutils/a b']",
            ),
            (
                "image|all|neq: [/bin/cp, /usr/bin/df]",
                "image|neq: [/bin/cp, /usr/bin/gnucp]; image|neq: [/usr/bin/df, /usr/bin/gnudf]",
            ),
            (
                "image|endswith|all: [/bin/cat, /opt/foo]",
                "image|endswith: [/bin/cat, /usr/lib/cargo/bin/coreutils/cat]; image|endswith: [/opt/foo]",
            ),
        ] {
            let expected = Node::Map(
                expected
                    .split(';')
                    .flat_map(|map| {
                        let Node::Map(entries) = yaml::load(&format!("{{{map}}}")).unwrap() else {
                            panic!("expected map");
                        };
                        entries
                    })
                    .collect(),
            );
            assert_eq!(expand(input), expected, "{input}");
        }
        for command in GNU_COMMANDS {
            let value = Node::Str(format!("/usr/bin/{command}"));
            assert_eq!(
                linux_file_form(&value, false),
                Some(Node::Str(format!("/usr/bin/gnu{command}")))
            );
        }
        for condition in [
            "image|contains: /bin/rm",
            "image|startswith: /bin/rm",
            "image|re: /bin/rm",
            "image|windash: /bin/rm",
            "image|base64: /bin/rm",
            "image|base64offset: /bin/rm",
            "image|utf16: /bin/rm",
            "image|utf16le: /bin/rm",
            "image|utf16be: /bin/rm",
            "image|wide: /bin/rm",
            "image: /bin/rm*",
            "image: /bin/r?",
            "image: /usr/bin/",
            "image: /bin/x/id",
            "image: /opt/id",
            "command_line: /bin/rm",
            "target_filename: /bin/rm",
            "fields.Image: /bin/rm",
            "image: null",
            "image: 1",
            "image: !never ''",
        ] {
            assert_eq!(
                expand(condition),
                yaml::load(&format!("{{{condition}}}")).unwrap(),
                "{condition}"
            );
        }
    }

    #[test]
    fn linux_invocations_split_maps_without_renaming_identifiers() {
        let mut node = yaml::load("selection_a: [{image|endswith: /nc, parent_image: /usr/bin/sh, user: root}, {image: /bin/cat, user: www}]\ncondition: 1 of selection*").unwrap();
        accept_linux_images(&mut node, RawEventKind::ProcessCreate, true).unwrap();
        let Node::Seq(maps) = get(&node, "selection_a").unwrap() else {
            panic!("expanded list")
        };
        assert_eq!(maps.len(), 6);
        for map in maps.iter().take(4) {
            assert_eq!(get(map, "user").and_then(text), Some("root"));
        }
        assert_eq!(
            get(&node, "condition").and_then(text),
            Some("1 of selection*")
        );
        assert!(detection::parse(&node).is_ok());
        let mut positive = yaml::load("selection: {image|endswith: /rm}\nfilter_a: {image|endswith: /rm}\ncondition: selection and not 1 of filter*").unwrap();
        accept_linux_images(&mut positive, RawEventKind::ProcessCreate, true).unwrap();
        assert!(matches!(get(&positive, "selection"), Some(Node::Seq(_))));
        assert!(matches!(get(&positive, "filter_a"), Some(Node::Map(_))));
        for condition in [
            "selection and not selection",
            "not 1 of selection*",
            "all of selection* and not selection",
            "not not not selection",
        ] {
            let mut node = yaml::load(&format!(
                "selection: {{image|endswith: /rm}}\ncondition: {condition}"
            ))
            .unwrap();
            accept_linux_images(&mut node, RawEventKind::ProcessCreate, true).unwrap();
            assert_eq!(
                get(&node, "selection"),
                Some(&yaml::load("{image|endswith: [/rm, /gnurm]}").unwrap())
            );
        }
        let node = yaml::load("selection: {image: /bin/rm}\ncondition: [selection, not selection]")
            .unwrap();
        assert!(negated_searches(&node).unwrap().contains("selection"));
        let node = yaml::load("selection: {image: /bin/rm}\ncondition: not not selection").unwrap();
        assert!(negated_searches(&node).unwrap().is_empty());
    }

    fn linux_image_map(count: usize) -> String {
        let keys = [
            "image",
            "image|endswith",
            "image|cased",
            "image|expand",
            "image|endswith|cased",
            "image|cased|endswith",
            "image|endswith|expand",
            "image|expand|endswith",
            "image|cased|expand",
            "image|expand|cased",
            "image|endswith|cased|expand",
        ];
        let fields = keys
            .iter()
            .take(count)
            .map(|key| format!("{key}: /bin/rm"))
            .chain(std::iter::once("parent_image|all: /bin/cat".into()))
            .collect::<Vec<_>>()
            .join(", ");
        format!("{{{fields}}}")
    }

    fn check_linux_map_limit(source: &str, expected_maps: Option<usize>) {
        let mut node = yaml::load(source).unwrap();
        let mut paths_only = node.clone();
        accept_linux_images(&mut paths_only, RawEventKind::ProcessCreate, false).unwrap();
        accept_linux_images(&mut node, RawEventKind::ProcessCreate, true).unwrap();
        if let Some(expected_maps) = expected_maps {
            let Node::Map(entries) = node else {
                panic!("detection map")
            };
            let actual: usize = entries
                .iter()
                .filter(|(name, _)| name != "condition")
                .map(|(_, body)| match body {
                    Node::Seq(maps) => maps.len(),
                    _ => 1,
                })
                .sum();
            assert_eq!(actual, expected_maps);
        } else {
            assert_eq!(node, paths_only, "skip invocations across the entire rule");
            let output = format!("{node:?}");
            assert!(output.contains("/usr/bin/gnurm"));
            assert!(output.contains("/usr/lib/cargo/bin/coreutils/cat"));
        }
    }

    #[test]
    fn linux_invocation_map_expansion_is_bounded() {
        for (count, expected) in [(10, Some(MAX_LINUX_IMAGE_MAPS)), (11, None)] {
            check_linux_map_limit(
                &format!(
                    "selection: {}\ncondition: selection",
                    linux_image_map(count)
                ),
                expected,
            );
        }
    }

    #[test]
    fn linux_invocation_map_limit_covers_all_maps_in_a_list() {
        for (count, repeats, expected) in [
            (9, 2, Some(MAX_LINUX_IMAGE_MAPS)),
            (9, 3, None),
            (10, 20, None),
            (10, 80, None),
        ] {
            let aliases = std::iter::repeat_n("*map", repeats - 1)
                .collect::<Vec<_>>()
                .join(", ");
            check_linux_map_limit(
                &format!(
                    "selection: [&map {}, {aliases}]\ncondition: selection",
                    linux_image_map(count)
                ),
                expected,
            );
        }
    }

    #[test]
    fn linux_invocation_map_limit_covers_all_selections() {
        for (count, expected) in [(9, Some(MAX_LINUX_IMAGE_MAPS)), (10, None)] {
            check_linux_map_limit(
                &format!(
                    "selection_a: &map {}\nselection_b: *map\ncondition: 1 of selection*",
                    linux_image_map(count)
                ),
                expected,
            );
        }
        // Crossing the budget in a later selection must also suppress the
        // earlier selection's invocation alternatives.
        check_linux_map_limit(
            &format!(
                "selection_a: {}\nselection_b: {{image: /bin/nc}}\ncondition: 1 of selection*",
                linux_image_map(10)
            ),
            None,
        );
    }

    #[test]
    fn linux_invocations_require_suitable_conditions_and_a_command_line_field() {
        for (key, path) in [
            ("image|endswith", "/nc"),
            ("parent_image", "/usr/sbin/nc"),
            ("image", "*/nc"),
            ("image|endswith", "/bin/nc"),
            ("image|expand", "/usr/bin/n\\%"),
        ] {
            assert!(
                invocation_condition(key, &Node::Str(path.into()), RawEventKind::ProcessCreate)
                    .is_some(),
                "{key} {path}"
            );
        }
        for (key, path) in [
            ("image", "/nc"),
            ("image|endswith", "iptables"),
            ("image|endswith", "whoami"),
            ("image|endswith", "crontab"),
            ("image|endswith", "/a b"),
            ("image|endswith", "/"),
            ("image|endswith", "/tmp/nc"),
            ("image", "/bin/n*"),
            ("image|endswith", "/bin/n?"),
            ("image|all", "/bin/nc"),
            ("image|neq", "/bin/nc"),
            ("image|contains", "/bin/nc"),
            ("image|startswith", "/bin/nc"),
            ("image|re", "/bin/nc"),
            ("image|windash", "/bin/nc"),
            ("target_filename", "/bin/nc"),
            ("command_line", "/bin/nc"),
        ] {
            assert!(
                invocation_condition(key, &Node::Str(path.into()), RawEventKind::ProcessCreate)
                    .is_none(),
                "{key} {path}"
            );
        }
        assert!(
            invocation_condition("image", &Node::Str("/bin/nc".into()), RawEventKind::Http)
                .is_none()
        );
        let conditions = invocation_condition(
            "image|cased",
            &Node::Str("/bin/a.b+[c]".into()),
            RawEventKind::ProcessCreate,
        )
        .unwrap();
        assert_eq!(conditions.first().unwrap().0, "command_line|re");
        assert_eq!(
            conditions.first().unwrap().1,
            Node::Seq(vec![Node::Str(
                "^(?:-|/bin/|/usr/bin/|/sbin/|/usr/sbin/)?a\\.b\\+\\[c\\](?: |$)".into()
            )])
        );
    }

    #[test]
    fn private_forms_are_listed_only_for_whole_path_conditions() {
        let expand = |condition: &str| {
            let mut node =
                yaml::load(&format!("selection: {{{condition}}}\ncondition: selection")).unwrap();
            accept_private_paths(&mut node);
            get(&node, "selection").cloned().unwrap()
        };
        let map = |entries: &[(&str, &[&str])]| {
            Node::Map(
                entries
                    .iter()
                    .map(|(key, values)| {
                        let values = values.iter().map(|v| Node::Str((*v).into())).collect();
                        ((*key).into(), Node::Seq(values))
                    })
                    .collect(),
            )
        };
        for (condition, expected) in [
            (
                "image: /tmp/a",
                map(&[("image", &["/tmp/a", "/private/tmp/a"])]),
            ),
            (
                "parent_image|startswith|neq: [/var/a, /opt]",
                map(&[(
                    "parent_image|startswith|neq",
                    &["/var/a", "/private/var/a", "/opt"],
                )]),
            ),
            (
                "target_filename|all|cased|startswith: [/etc, /opt]",
                map(&[
                    (
                        "target_filename|cased|startswith",
                        &["/etc", "/private/etc"],
                    ),
                    ("target_filename|cased|startswith", &["/opt"]),
                ]),
            ),
            (
                "image|expand: '/tmp/100\\%'",
                map(&[("image|expand", &["/tmp/100\\%", "/private/tmp/100\\%"])]),
            ),
        ] {
            assert_eq!(expand(condition), expected, "{condition}");
        }
        for condition in [
            "image|contains: /tmp/a",
            "image|endswith: /tmp/a",
            "image|re: /tmp/a",
            "image|windash: /tmp/a",
            "image|windash|startswith: /tmp/a",
            "image|base64: /tmp/a",
            "image|base64offset: /tmp/a",
            "image|utf16: /tmp/a",
            "image|utf16le: /tmp/a",
            "image|utf16be: /tmp/a",
            "image|wide|startswith: /tmp/a",
            "image|fieldref: /tmp/a",
            "image|exists: true",
            "image: null",
            "image: 5",
            "image: !never ''",
            "image: ''",
            "image: /tm",
            "image|cased: /Tmp/a",
            "image|startswith|all: [/variable, /opt]",
            "command_line: /tmp/a",
            "current_directory: /tmp/a",
            "previous_filename: /tmp/a",
            "user: /tmp/a",
        ] {
            let node = yaml::load(&format!("{{{condition}}}")).unwrap();
            assert_eq!(expand(condition), node, "{condition}");
        }
    }

    #[test]
    fn private_forms_are_for_macos_entries_alone() {
        for (product, expanded) in [("macos", true), ("linux", false), ("windows", false)] {
            for (category, field) in [
                ("process_creation", "Image|startswith"),
                ("process_creation", "ParentImage"),
                ("file_event", "TargetFilename"),
            ] {
                let rule = yaml::load(&format!("id: x\ntitle: x\nlogsource: {{product: {product}, category: {category}}}\ndetection:\n  selection: {{{field}: /tmp/a}}\n  condition: selection")).unwrap();
                let (rule, _) = convert_rule(&rule, Source::SigmaHq, &MAPPINGS)
                    .unwrap()
                    .pop()
                    .unwrap()
                    .1
                    .unwrap();
                let mut leaves = 0;
                rule.detection.for_each_leaf(&mut |leaf| {
                    leaves += usize::from(leaf.field != "action");
                });
                assert_eq!(leaves, if expanded { 2 } else { 1 }, "{product} {field}");
            }
        }
    }

    #[test]
    fn condition_renaming_is_token_based_and_keeps_no_guard_unchanged() {
        assert_eq!(
            guarded_condition("(selection and not filter) or 1 of sel*", &[]),
            "(( s_selection and not s_filter ) or 1 of s_sel*) and rulec_logsource"
        );
        assert_eq!(
            guarded_condition("all of them", &["s_a".into(), "s_b".into()]),
            "((s_a and s_b)) and rulec_logsource"
        );
        assert_eq!(
            guarded_condition("1 and all", &[]),
            "(s_1 and s_all) and rulec_logsource"
        );
        let original = "selection";
        let node = yaml::load("id: x\ntitle: x\nlogsource: {category: proxy}\ndetection:\n  selection: {c-uri: /x}\n  condition: selection").unwrap();
        let rule = convert_rule(&node, Source::SigmaHq, &MAPPINGS)
            .unwrap()
            .pop()
            .unwrap()
            .1
            .unwrap()
            .0;
        assert_eq!(
            rule.detection,
            detection::parse(
                &yaml::load(&format!("selection: {{uri: /x}}\ncondition: {original}")).unwrap()
            )
            .unwrap()
            .0
        );
    }

    #[test]
    fn central_extra_fields_reject_invalid_offsets_signatures_and_lengths() {
        let extra = [0x55, 0x54, 5, 0, 1, 0, 0, 0, 0];
        let mut bytes = vec![0; 46];
        bytes.get_mut(..4).unwrap().copy_from_slice(b"PK\x01\x02");
        bytes
            .get_mut(28..30)
            .unwrap()
            .copy_from_slice(&3_u16.to_le_bytes());
        bytes
            .get_mut(30..32)
            .unwrap()
            .copy_from_slice(&9_u16.to_le_bytes());
        bytes.extend_from_slice(b"abc");
        bytes.extend_from_slice(&extra);
        assert_eq!(central_extra_data(&bytes, 0), Some(extra.as_slice()));
        let mut prefixed = b"prefix".to_vec();
        prefixed.extend_from_slice(&bytes);
        assert_eq!(central_extra_data(&prefixed, 6), Some(extra.as_slice()));
        assert_eq!(central_extra_data(&bytes, u64::MAX), None);
        assert_eq!(central_extra_data(&bytes, 1), None);
        assert_eq!(central_extra_data(bytes.get(..45).unwrap(), 0), None);
        assert_eq!(
            central_extra_data(bytes.get(..bytes.len() - 1).unwrap(), 0),
            None
        );
        *bytes.first_mut().unwrap() = 0;
        assert_eq!(central_extra_data(&bytes, 0), None);
    }

    #[test]
    fn extended_timestamp_parser_rejects_missing_duplicate_and_truncated_fields() {
        assert_eq!(utc_mtime(&[0x55, 0x54, 5, 0, 1, 0, 0, 0, 0]), Some(0));
        for bad in [
            vec![],
            vec![0x55, 0x54, 5, 0, 0, 0, 0, 0, 0],
            vec![0x55, 0x54, 5, 0, 1, 0],
            vec![
                0x55, 0x54, 5, 0, 1, 0, 0, 0, 0, 0x55, 0x54, 5, 0, 1, 0, 0, 0, 0,
            ],
        ] {
            assert_eq!(utc_mtime(&bad), None);
        }
        let seconds = 1_783_641_599_u32; // 2026-07-09 23:59:59 UTC.
        let date = jiff::Timestamp::from_second(i64::from(seconds))
            .unwrap()
            .to_zoned_datetime(jiff::tz::TimeZone::UTC)
            .date();
        assert_eq!(date, jiff::civil::date(2026, 7, 9));
    }

    #[test]
    fn structural_errors_precede_unknown_modifiers() {
        for field in [
            "Unknown|minute: []",
            "Unknown|minute: [null]",
            "Unknown|minute: {nested: value}",
            "Unknown|minute|minute: x",
            "Unknown|minute|: x",
        ] {
            let node = yaml::load(&format!("id: x\ntitle: x\nlogsource: {{product: macos}}\ndetection:\n  selection: {{{field}}}\n  condition: selection")).unwrap();
            assert_eq!(
                convert_rule(&node, Source::SigmaHq, &MAPPINGS).unwrap_err(),
                reason::FORMAT_ERROR
            );
        }
    }

    #[test]
    fn all_enterprise_tactics_accept_hyphens_and_underscores_without_duplicates() {
        let mut tags = Vec::new();
        for (name, _) in TACTICS {
            tags.push(Node::Str(format!("attack.{name}")));
            tags.push(Node::Str(format!("attack.{}", name.replace('-', "_"))));
        }
        let node = Node::Map(vec![
            ("id".into(), Node::Str("x".into())),
            ("title".into(), Node::Str("x".into())),
            ("tags".into(), Node::Seq(tags)),
        ]);
        let attrs = Node::Map(attributes(&node, Source::SigmaHq).unwrap());
        assert_eq!(
            get(&attrs, "tactics"),
            Some(&Node::Seq(
                TACTICS
                    .iter()
                    .map(|(_, id)| Node::Str((*id).into()))
                    .collect()
            ))
        );
    }

    #[test]
    fn prefilter_excludes_special_tests_escapes_wildcards_and_keeps_first_tie() {
        let detection = yaml::load("selection:\n  f: ['first?second', 'third']\n  g|re: 'ignored_regex'\n  h|fieldref: ignored_reference\n  j|cidr: 192.0.2.0/24\n  k|gt: 123456789\n  m: !never ''\ncondition: selection").unwrap();
        assert_eq!(prefilter(&detection), Some(b"second".to_vec()));
        let detection =
            yaml::load("selection: {f: ['first*third', 'other']}\ncondition: selection").unwrap();
        assert_eq!(prefilter(&detection), Some(b"first".to_vec()));
    }
}
