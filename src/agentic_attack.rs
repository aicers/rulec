//! Offline rules and source-archive handling for agentic attack detections.

use std::{
    collections::BTreeSet,
    io::{Cursor, Read},
    sync::LazyLock,
};

use serde::Deserialize;
use zip::ZipArchive;

use crate::{
    Blocklist, Conversion, ConversionSummary, Model, OrderKey, SigmaHqError, Source, SourceVersion,
    compile, content_digest,
    et_open::parse,
    indicator::{MAX_UNPACKED_BYTES, agentic::read_csv},
    reason, sigma_hq,
};

const CSV_PATH: &str = "iocs/indicators.csv";
#[derive(Deserialize)]
struct Selection {
    sigma_directory: String,
    sigma_extensions: Vec<String>,
    suricata_directory: String,
    suricata_extension: String,
    excluded_directories: Vec<String>,
}
static SELECTION: LazyLock<Selection> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../data/agentic-attack-detections.json"))
        .expect("the embedded source selection is valid JSON")
});

fn selected(path: &str) -> bool {
    let parts: Vec<_> = path.split('/').collect();
    let Some((file, dirs)) = parts.split_last() else {
        return false;
    };
    if dirs.iter().any(|part| {
        SELECTION
            .excluded_directories
            .iter()
            .any(|excluded| excluded == part)
    }) {
        return false;
    }
    let extension = file.rsplit_once('.').map(|(_, ext)| ext);
    (dirs.contains(&SELECTION.sigma_directory.as_str())
        && extension.is_some_and(|ext| SELECTION.sigma_extensions.iter().any(|e| e == ext)))
        || (dirs.last() == Some(&SELECTION.suricata_directory.as_str())
            && extension == Some(SELECTION.suricata_extension.as_str()))
}

pub(crate) struct Archive {
    files: Vec<(String, Vec<u8>)>,
    pub(crate) csv: Option<Vec<u8>>,
    version: SourceVersion,
}

fn bad_zip(error: impl std::fmt::Display) -> SigmaHqError {
    SigmaHqError::NotAZip(format!("reading agentic source zip: {error}"))
}

pub(crate) fn unpack(bytes: &[u8], release_name: Option<&str>) -> Result<Archive, SigmaHqError> {
    let mut zip = ZipArchive::new(Cursor::new(bytes)).map_err(bad_zip)?;
    if zip.has_duplicate_names() {
        return Err(bad_zip("duplicate member paths"));
    }
    let sha = std::str::from_utf8(zip.comment())
        .map_err(|_| SigmaHqError::NoCommitInfo)?
        .to_owned();
    if sha.len() != 40 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(SigmaHqError::NoCommitInfo);
    }
    let names = zip
        .file_names()
        .collect::<Result<Vec<_>, _>>()
        .map_err(bad_zip)?;
    let roots: BTreeSet<_> = names
        .iter()
        .filter_map(|name| name.split_once('/').map(|(root, _)| root))
        .collect();
    if roots.len() != 1 || names.iter().any(|name| !name.contains('/')) {
        return Err(bad_zip("expected one GitHub wrapper directory"));
    }
    if roots
        .first()
        .is_none_or(|root| matches!(*root, "" | "." | "..") || root.contains('\\'))
    {
        return Err(bad_zip("invalid wrapper directory"));
    }
    let mut times = BTreeSet::new();
    let mut files = Vec::new();
    let mut csv = None;
    let mut remaining = u64::try_from(MAX_UNPACKED_BYTES).expect("the product byte limit fits u64");
    for index in 0..zip.len() {
        let file = zip.by_index_raw(index).map_err(bad_zip)?;
        times.insert(
            sigma_hq::central_extra_data(bytes, file.central_header_start())
                .and_then(sigma_hq::utc_mtime)
                .ok_or(SigmaHqError::NoCommitInfo)?,
        );
        if file.is_dir() {
            continue;
        }
        let name = file.name().map_err(bad_zip)?;
        let (_, path) = name
            .split_once('/')
            .ok_or_else(|| bad_zip("missing wrapper directory"))?;
        if path
            .split('/')
            .any(|p| matches!(p, "" | "." | "..") || p.contains('\\'))
        {
            return Err(bad_zip("invalid repository-relative path"));
        }
        if path != CSV_PATH && !selected(path) {
            continue;
        }
        let path = path.to_owned();
        if file
            .unix_mode()
            .is_some_and(|mode| mode & 0o170_000 != 0 && mode & 0o170_000 != 0o100_000)
        {
            return Err(bad_zip(format!("nonregular member {path}")));
        }
        drop(file);
        let mut contents = Vec::new();
        zip.by_index(index)
            .map_err(bad_zip)?
            .take(remaining + 1)
            .read_to_end(&mut contents)
            .map_err(|e| bad_zip(format!("decompressing {path}: {e}")))?;
        let size = u64::try_from(contents.len()).map_err(bad_zip)?;
        remaining = remaining
            .checked_sub(size)
            .ok_or_else(|| bad_zip("unpacked source exceeds 512 MiB"))?;
        if path == CSV_PATH {
            csv = Some(contents);
        } else {
            files.push((path, contents));
        }
    }
    if times.len() != 1 {
        return Err(SigmaHqError::NoCommitInfo);
    }
    let seconds = *times.first().ok_or(SigmaHqError::NoCommitInfo)?;
    let date = jiff::Timestamp::from_second(i64::from(seconds))
        .map_err(|_| SigmaHqError::NoCommitInfo)?
        .to_zoned_datetime(jiff::tz::TimeZone::UTC)
        .date();
    files.sort_unstable();
    let digest = content_digest(
        files
            .iter()
            .map(|(p, b)| (p.as_str(), b.as_slice()))
            .chain(csv.as_ref().map(|b| (CSV_PATH, b.as_slice()))),
    );
    let short_sha = sha.get(..7).ok_or(SigmaHqError::NoCommitInfo)?;
    let label = release_name.map_or_else(|| format!("main@{short_sha}"), str::to_owned);
    Ok(Archive {
        files,
        csv,
        version: SourceVersion {
            version: format!("{label} ({date})"),
            release_name: release_name.map(str::to_owned),
            order_key: OrderKey { date, number: None },
            content_digest: digest,
        },
    })
}

/// Reads an agentic attack source zip's commit date and repository-relative digest.
///
/// `release_name` retains a tag for display; ordering uses only the commit's UTC
/// timestamp, read from every zip entry, and never the tag or receipt time.
///
/// # Errors
///
/// Rejects invalid GitHub archives, missing/invalid commit information, missing
/// rule files and decompression/expansion failures. Missing/invalid CSV is allowed.
pub fn read_agentic_attack_version(
    zip: &[u8],
    release_name: Option<&str>,
) -> Result<SourceVersion, SigmaHqError> {
    let archive = unpack(zip, release_name)?;
    if archive.files.is_empty() {
        return Err(SigmaHqError::NoRuleFiles);
    }
    Ok(archive.version)
}

// Only this conservative shape can be replaced by indicators. Payload, state,
// packet or other semantic options keep a rule on the ordinary conversion path.
fn generated_addresses(line: &[u8]) -> Option<Vec<&str>> {
    let text = std::str::from_utf8(line).ok()?;
    let header = parse::header(text)?;
    if header.protocol != "ip" || header.src_port != "any" || header.dst_port != "any" {
        return None;
    }
    let (options, valid) = parse::rule_options(text);
    if !valid
        || options.iter().any(|(key, _)| {
            !matches!(
                *key,
                "msg"
                    | "sid"
                    | "rev"
                    | "metadata"
                    | "reference"
                    | "classtype"
                    | "priority"
                    | "threshold"
                    | "detection_filter"
            )
        })
    {
        return None;
    }
    let mut addresses = Vec::new();
    let mut has_list = false;
    for address in [header.src_addr, header.dst_addr] {
        let items = if let Some(list) = address.strip_prefix('[').and_then(|s| s.strip_suffix(']'))
        {
            has_list = true;
            list
        } else {
            address
        };
        for item in items.split(',').map(str::trim) {
            if item.contains('!') || item.contains('/') {
                return None;
            }
            if item == "any" || item.starts_with('$') {
                continue;
            }
            item.parse::<std::net::IpAddr>().ok()?;
            // Literal addresses outside a bracket list are manual rules.
            if items == address {
                return None;
            }
            addresses.push(item);
        }
    }
    (has_list && !addresses.is_empty()).then_some(addresses)
}

/// Converts selected Sigma and Suricata rules from an agentic attack source zip.
///
/// All accepted rules use `AgenticAttackSignature`. Generated address-only
/// rules are removed only after a complete CSV parse proves every literal IP
/// present, before confidence, expiry or indicator safety filtering.
///
/// # Errors
///
/// Rejects corrupt archives/commit metadata, empty rule selection and whole
/// database compilation failures. Individual rule failures are summarized.
pub fn convert_agentic_attack_detections(
    zip: &[u8],
    release_name: Option<&str>,
    blocklist: &Blocklist,
) -> Result<Conversion, SigmaHqError> {
    let archive = unpack(zip, release_name)?;
    if archive.files.is_empty() {
        return Err(SigmaHqError::NoRuleFiles);
    }
    // Do not expose a partial set when any later row has a structural error.
    let addresses: Option<BTreeSet<String>> = archive.csv.as_deref().and_then(|csv| {
        let mut addresses = BTreeSet::new();
        for row in read_csv(csv).ok()? {
            let row = row.ok()?;
            if matches!(row.kind.as_str(), "ipv4" | "ipv6") {
                addresses.insert(row.value.trim().to_owned());
            }
        }
        Some(addresses)
    });
    let (suricata, sigma): (Vec<_>, Vec<_>) = archive
        .files
        .into_iter()
        .partition(|(path, _)| path.ends_with(".rules"));
    let converted = sigma_hq::convert(
        sigma_hq::Archive {
            files: sigma,
            version: archive.version.clone(),
        },
        Source::AgenticAttackDetections,
        blocklist,
        &crate::sigma_hq_mapping::MAPPINGS,
    )?;
    let mut summary: ConversionSummary = converted.summary;
    let mut rules = converted.rules;
    let mut partial = BTreeSet::new();
    for (path, bytes) in suricata {
        for (number, line) in parse::lines(&bytes) {
            let sid = parse::sid(&line);
            let key = format!("{path}:{number}");
            if sid
                .as_deref()
                .is_some_and(|id| blocklist.contains(Source::AgenticAttackDetections, id))
            {
                summary.record_dropped(reason::BLOCKLIST, &key);
                continue;
            }
            if path.ends_with("-ip.rules")
                && let Some(ips) = generated_addresses(&line)
            {
                if addresses
                    .as_ref()
                    .is_some_and(|csv| ips.iter().all(|ip| csv.contains(*ip)))
                {
                    summary.record_dropped(reason::GENERATED_FROM_INDICATORS, &key);
                    continue;
                }
                summary.address_rules_not_in_indicators += 1;
            }
            match parse::convert(&line, Model::AgenticAttackSignature) {
                Ok((mut rule, missing)) => {
                    rule.source_rule_path = Some(key.clone());
                    if missing {
                        partial.insert(key);
                    }
                    rules.push(rule);
                }
                Err(why) => summary.record_dropped(&why, &key),
            }
        }
    }
    let compiled = compile(rules)?;
    summary.apply_compile_stats(compiled.stats());
    let rules: Vec<_> = compiled.rules().cloned().collect();
    summary.header_values_partly_missing = rules
        .iter()
        .filter(|rule| partial.contains(rule.source_rule_key()))
        .count();
    Ok(Conversion { rules, summary })
}
