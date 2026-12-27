//! Offline Snort 3 Community archive reading and conversion.
use std::{collections::HashMap, fmt::Write as _, io::Read};

use flate2::read::MultiGzDecoder;
use jiff::Timestamp;
use sha2::{Digest, Sha256};

use crate::{
    Blocklist, CompileError, Conversion, ConversionSummary, OrderKey, Source, SourceVersion,
    compile, content_digest,
};

mod parse;

const RULE_PATH: &str = "snort3-community-rules/snort3-community.rules";
// Conservative starting limits, not benchmark-derived resource guarantees.
const MAX_UNPACKED_BYTES: u64 = 32 * 1024 * 1024;
const MAX_RULES: usize = 50_000;
const MAX_LINE_BYTES: usize = 8 * 1024;
const MAX_PATTERNS: usize = 64;
const MAX_POSITION: u64 = 2_048;
const MAX_REPETITION: u64 = 2_048;

/// A failure reading or compiling a Snort Community bundle.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SnortCommunityError {
    /// The gzip or tar archive is damaged.
    #[error("reading Snort Community tar.gz: {0}")]
    NotATarGz(String),
    /// The decompressed tar exceeds the byte limit.
    #[error("the bundle unpacks to more than {limit} bytes")]
    TooLarge {
        /// Maximum decompressed bytes.
        limit: u64,
    },
    /// The exact regular rule file is absent.
    #[error("the bundle contains no Snort 3 rule file")]
    NoRuleFile,
    /// More than one exact regular rule file occurs.
    #[error("the bundle contains duplicate Snort 3 rule files")]
    DuplicateRuleFile,
    /// The rule file has no usable nonzero timestamp.
    #[error("the bundle has no version information")]
    NoVersionInfo,
    /// The timestamp is more than a day beyond the supplied clock.
    #[error("the bundle version is in the future")]
    FutureVersion,
    /// Too many active physical rule lines occur.
    #[error("the bundle contains more than {limit} rules")]
    TooManyRules {
        /// Maximum active rules.
        limit: usize,
    },
    /// Conversion and compilation retained no rules.
    #[error("the bundle has no accepted rules")]
    NoAcceptedRules,
    /// Building a field database failed.
    #[error("compiling Snort Community rules: {0}")]
    Compile(#[from] CompileError),
}

fn archive_error(error: impl std::fmt::Display) -> SnortCommunityError {
    SnortCommunityError::NotATarGz(error.to_string())
}

fn lines(bytes: &[u8]) -> impl Iterator<Item = (usize, &[u8])> {
    bytes
        .split(|b| *b == b'\n')
        .enumerate()
        .filter_map(|(i, line)| {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            let trimmed = line.trim_ascii();
            (!trimmed.is_empty() && !trimmed.starts_with(b"#")).then_some((i + 1, line))
        })
}

fn read_bundle(bytes: &[u8], limit: u64) -> Result<(Vec<u8>, SourceVersion), SnortCommunityError> {
    let mut decoded = Vec::new();
    MultiGzDecoder::new(bytes)
        .take(limit + 1)
        .read_to_end(&mut decoded)
        .map_err(archive_error)?;
    if u64::try_from(decoded.len()).map_err(archive_error)? > limit {
        return Err(SnortCommunityError::TooLarge { limit });
    }
    if decoded.len() < 512 {
        return Err(archive_error("missing tar header"));
    }
    let mut archive = tar::Archive::new(decoded.as_slice());
    let mut file = None;
    let mut timestamp = None;
    for entry in archive.entries().map_err(archive_error)? {
        let mut entry = entry.map_err(archive_error)?;
        if entry.path_bytes().as_ref() != RULE_PATH.as_bytes()
            || !entry.header().entry_type().is_file()
        {
            continue;
        }
        if file.is_some() {
            return Err(SnortCommunityError::DuplicateRuleFile);
        }
        timestamp = entry
            .header()
            .mtime()
            .ok()
            .filter(|n| *n != 0)
            .and_then(|n| i64::try_from(n).ok())
            .and_then(|n| Timestamp::from_second(n).ok());
        let mut contents = Vec::new();
        entry.read_to_end(&mut contents).map_err(archive_error)?;
        file = Some(contents);
    }
    let file = file.ok_or(SnortCommunityError::NoRuleFile)?;
    let timestamp = timestamp.ok_or(SnortCommunityError::NoVersionInfo)?;
    if lines(&file).count() > MAX_RULES {
        return Err(SnortCommunityError::TooManyRules { limit: MAX_RULES });
    }
    let mut hash = String::new();
    for b in Sha256::digest(bytes).iter().take(6) {
        let _ = write!(hash, "{b:02x}");
    }
    let version = SourceVersion {
        version: format!("{timestamp} {hash}"),
        release_name: None,
        order_key: OrderKey {
            date: timestamp.to_zoned_datetime(jiff::tz::TimeZone::UTC).date(),
            number: u64::try_from(timestamp.as_second()).ok(),
        },
        content_digest: content_digest([(RULE_PATH, file.as_slice())]),
    };
    Ok((file, version))
}

/// Reads the archive's version without converting rules or accessing I/O.
///
/// # Errors
/// Returns distinct errors for archive damage, limits, absent or duplicate rule
/// files, missing timestamps, and versions more than one day beyond `now`.
pub fn read_snort_community_version(
    bundle: &[u8],
    now: Timestamp,
) -> Result<SourceVersion, SnortCommunityError> {
    let (_, version) = read_bundle(bundle, MAX_UNPACKED_BYTES)?;
    if version
        .order_key
        .number
        .is_some_and(|n| i128::from(n) > i128::from(now.as_second()) + 86_400)
    {
        return Err(SnortCommunityError::FutureVersion);
    }
    Ok(version)
}

/// Converts selected HTTP signatures without network or disk access.
/// The archive timestamp is validated without consulting the current clock.
///
/// # Errors
/// Returns archive and limit errors as described by
/// [`read_snort_community_version`], except future versions are accepted.
/// Returns `NoAcceptedRules` if conversion and compilation retain nothing, or
/// `Compile` when building a field database fails.
pub fn convert_snort_community(
    bundle: &[u8],
    blocklist: &Blocklist,
) -> Result<Conversion, SnortCommunityError> {
    let (file, version) = read_bundle(bundle, MAX_UNPACKED_BYTES)?;
    let mut summary = ConversionSummary::new(Source::SnortCommunity, version);
    let mut rules = Vec::new();
    let mut partial: HashMap<String, Vec<crate::Rule>> = HashMap::new();
    for (number, line) in lines(&file) {
        let id = crate::et_open::parse::sid(line)
            .unwrap_or_else(|| format!("snort3-community.rules:{number}"));
        let result = if line.len() > MAX_LINE_BYTES {
            Err(crate::reason::LIMIT_EXCEEDED.to_string())
        } else {
            parse::convert(line, blocklist)
        };
        match result {
            Ok((rule, partly_missing)) => {
                if partly_missing {
                    partial
                        .entry(rule.source_rule_id().to_string())
                        .or_default()
                        .push(rule.clone());
                }
                rules.push(rule);
            }
            Err(reason) => summary.record_dropped(&reason, &id),
        }
    }
    let compiled = compile(rules)?;
    summary.apply_compile_stats(compiled.stats());
    let rules: Vec<_> = compiled.rules().cloned().collect();
    if rules.is_empty() {
        return Err(SnortCommunityError::NoAcceptedRules);
    }
    summary.header_values_partly_missing = rules
        .iter()
        .filter(|rule| {
            partial
                .get(rule.source_rule_id())
                .is_some_and(|candidates| candidates.contains(rule))
        })
        .count();
    Ok(Conversion { rules, summary })
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use flate2::{Compression, write::GzEncoder};

    use super::*;
    fn gzip(bytes: &[u8]) -> Vec<u8> {
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(bytes).unwrap();
        gz.finish().unwrap()
    }
    fn archive(bytes: &[u8]) -> Vec<u8> {
        let mut tar = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_size(u64::try_from(bytes.len()).unwrap());
        header.set_mtime(1);
        header.set_mode(0o644);
        tar.append_data(&mut header, RULE_PATH, bytes).unwrap();
        tar.into_inner().unwrap()
    }
    #[test]
    fn decompression_counts_all_members_and_stops_at_limit() {
        let tar = archive(b"# empty\n");
        let limit = u64::try_from(tar.len()).unwrap();
        assert!(read_bundle(&gzip(&tar), limit).is_ok());
        assert!(
            matches!(read_bundle(&gzip(&tar),limit-1),Err(SnortCommunityError::TooLarge { limit:l }) if l==limit-1)
        );
        let mut members = gzip(&tar);
        members.extend(gzip(b"x"));
        assert!(matches!(
            read_bundle(&members, limit),
            Err(SnortCommunityError::TooLarge { .. })
        ));
        let mut corrupt = gzip(&tar);
        corrupt.pop();
        assert!(matches!(
            read_bundle(&corrupt, limit),
            Err(SnortCommunityError::NotATarGz(_))
        ));
    }
    #[test]
    fn physical_rule_count_boundary() {
        let text = b"x\n".repeat(MAX_RULES);
        assert!(read_bundle(&gzip(&archive(&text)), MAX_UNPACKED_BYTES).is_ok());
        let mut text = text;
        text.extend_from_slice(b"x\n");
        assert!(matches!(
            read_bundle(&gzip(&archive(&text)), MAX_UNPACKED_BYTES),
            Err(SnortCommunityError::TooManyRules { limit: MAX_RULES })
        ));
    }

    #[test]
    fn unreadable_timestamp_and_nonregular_rule_file() {
        for regular in [true, false] {
            let mut tar = tar::Builder::new(Vec::new());
            let mut header = tar::Header::new_gnu();
            header.set_size(0);
            header.set_mode(0o644);
            header.set_mtime(1);
            if regular {
                // Keep a valid checksum so the timestamp, rather than archive
                // corruption, determines the error.
                header.as_mut_bytes().get_mut(136..148).unwrap().fill(b'x');
            } else {
                header.set_entry_type(tar::EntryType::Symlink);
                header.set_link_name("elsewhere.rules").unwrap();
            }
            tar.append_data(&mut header, RULE_PATH, std::io::empty())
                .unwrap();
            let bundle = gzip(&tar.into_inner().unwrap());
            for result in [
                read_snort_community_version(&bundle, Timestamp::UNIX_EPOCH).map(|_| ()),
                convert_snort_community(&bundle, &Blocklist::default()).map(|_| ()),
            ] {
                assert!(matches!(
                    (regular, result),
                    (true, Err(SnortCommunityError::NoVersionInfo))
                        | (false, Err(SnortCommunityError::NoRuleFile))
                ));
            }
        }
    }
}
