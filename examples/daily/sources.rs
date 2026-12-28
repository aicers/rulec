use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    fs,
    io::{Cursor, Read},
    path::Path,
};

use flate2::read::MultiGzDecoder;
use rulec::{Blocklist, Conversion, ConversionSummary, RuleBundle, compile};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use yaml_rust2::YamlLoader;

use super::{Result, read, write};

// Share the bounded grammar without exposing a library API for the audit tool.
// The standalone loader's type-diagnostic helper is unused in this example.
#[allow(dead_code)]
#[path = "../../src/yaml.rs"]
mod yaml;

#[derive(Deserialize)]
struct Input {
    source: String,
    path: Option<String>,
    version: Option<String>,
    error: Option<String>,
    utc_date: Option<jiff::civil::Date>,
    now: Option<jiff::Timestamp>,
    snort_download_failure: Option<SnortDownloadFailure>,
    #[cfg(feature = "yara")]
    yara_download_failure: Option<YaraDownloadFailure>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum SnortDownloadFailure {
    Tls,
    Certificate,
    Tcp,
}

impl SnortDownloadFailure {
    fn reason(&self) -> &'static str {
        match self {
            Self::Tls => {
                "TLS handshake failed: the peer may not accept TLS 1.3 and the post-quantum key exchange X25519MLKEM768"
            }
            Self::Certificate => "Snort Community certificate verification failed",
            Self::Tcp => "Snort Community TCP connection failed",
        }
    }
}

#[cfg(feature = "yara")]
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum YaraDownloadFailure {
    Tls,
    Certificate,
    Tcp,
    Digest,
    Asset,
    Http,
    Other,
}

#[cfg(feature = "yara")]
impl YaraDownloadFailure {
    fn reason(&self) -> &'static str {
        match self {
            Self::Tls => {
                "TLS handshake failed: the peer may not accept TLS 1.3 and the post-quantum key exchange X25519MLKEM768"
            }
            Self::Certificate => "YARA-Forge certificate verification failed",
            Self::Tcp => "YARA-Forge TCP connection failed",
            Self::Digest => "YARA-Forge SHA-256 digest mismatch",
            Self::Asset => "YARA-Forge release asset missing",
            Self::Http => "YARA-Forge HTTP download failed",
            Self::Other => "YARA-Forge download failed",
        }
    }
}

#[derive(Serialize, Deserialize)]
pub(super) struct Report {
    #[cfg(feature = "endpoint")]
    #[serde(default)]
    pub endpoint_summary: Option<rulec::endpoint::Summary>,
    pub source: String,
    pub error: Option<String>,
    pub input_count: usize,
    pub summary: Option<ConversionSummary>,
    pub accepted_ids: Vec<String>,
    #[serde(default)]
    pub source_commit: Option<String>,
    #[serde(default)]
    pub evaluation_date: Option<jiff::civil::Date>,
    #[serde(default)]
    pub indicator_summary: Option<rulec::indicator::Summary>,
    #[serde(default)]
    pub indicator_error: Option<String>,
}

pub(super) fn included_et(path: &str) -> Option<&str> {
    let name = path.trim_start_matches("./").strip_prefix("rules/")?;
    if name.contains('/')
        || !name.ends_with(".rules")
        || name.starts_with("threatview")
        || matches!(
            name,
            "emerging-retired.rules"
                | "botcc.rules"
                | "botcc.portgrouped.rules"
                | "ciarmy.rules"
                | "compromised.rules"
                | "drop.rules"
                | "dshield.rules"
                | "tor.rules"
        )
    {
        None
    } else {
        Some(name)
    }
}

// Deliberately independent of the library's line iterator: verifies its accounting.
fn logical_lines(bytes: &[u8]) -> Vec<(usize, Vec<u8>)> {
    let mut lines = Vec::new();
    let mut pending = Vec::new();
    let mut first = None;
    for (n, line) in bytes.split_inclusive(|b| *b == b'\n').enumerate() {
        let line = line.strip_suffix(b"\n").unwrap_or(line);
        if first.is_none() && (line.trim_ascii().is_empty() || line.trim_ascii().starts_with(b"#"))
        {
            continue;
        }
        let number = *first.get_or_insert(n + 1);
        if let Some(prefix) = line.trim_ascii_end().strip_suffix(b"\\") {
            pending.extend_from_slice(prefix);
        } else {
            pending.extend_from_slice(line);
            lines.push((number, std::mem::take(&mut pending)));
            first = None;
        }
    }
    if let Some(number) = first {
        lines.push((number, pending));
    }
    lines
}

pub(super) fn et_lines(bytes: &[u8]) -> Result<Vec<Vec<u8>>> {
    let mut archive = tar::Archive::new(MultiGzDecoder::new(bytes));
    let mut result = Vec::new();
    for entry in archive.entries()? {
        let mut entry = entry?;
        let raw_path = entry.path_bytes();
        let included = std::str::from_utf8(&raw_path)
            .ok()
            .and_then(included_et)
            .is_some();
        if !entry.header().entry_type().is_file() || !included {
            continue;
        }
        let mut contents = Vec::new();
        entry.read_to_end(&mut contents)?;
        result.extend(logical_lines(&contents).into_iter().map(|(_, line)| line));
    }
    Ok(result)
}

// Independent physical-line count, including malformed active lines. Never extract paths.
pub(super) fn snort_lines(bytes: &[u8]) -> Result<Vec<Vec<u8>>> {
    let mut decoded = Vec::new();
    MultiGzDecoder::new(bytes)
        .take(32 * 1024 * 1024 + 1)
        .read_to_end(&mut decoded)?;
    if decoded.len() > 32 * 1024 * 1024 {
        return Err("Snort archive exceeds audit limit".into());
    }
    let mut archive = tar::Archive::new(decoded.as_slice());
    let mut file = None;
    for entry in archive.entries()? {
        let mut entry = entry?;
        if entry.header().entry_type().is_file()
            && entry.path_bytes().as_ref() == b"snort3-community-rules/snort3-community.rules"
        {
            if file.is_some() {
                return Err("duplicate Snort rule file".into());
            }
            let mut contents = Vec::new();
            entry.read_to_end(&mut contents)?;
            file = Some(contents);
        }
    }
    Ok(file
        .ok_or("missing Snort rule file")?
        .split(|b| *b == b'\n')
        .map(<[u8]>::trim_ascii)
        .filter(|line| !line.is_empty() && !line.starts_with(b"#"))
        .map(<[u8]>::to_vec)
        .collect())
}

fn sigma_count(bytes: &[u8], emerging: bool) -> Result<usize> {
    let mut zip = zip::ZipArchive::new(Cursor::new(bytes))?;
    let root = if emerging {
        "rules-emerging-threats"
    } else {
        "rules"
    };
    let directory = format!("{root}/");
    let names = zip
        .file_names()
        .collect::<zip::result::ZipResult<Vec<_>>>()?;
    let roots: BTreeSet<_> = names
        .iter()
        .filter_map(|name| name.split_once('/').map(|(root, _)| root))
        .collect();
    let selected = if names.iter().any(|name| name.starts_with(&directory)) {
        directory
    } else if let Some(wrapper) = roots.first().filter(|_| roots.len() == 1) {
        format!("{wrapper}/{directory}")
    } else {
        directory
    };
    let mut count = 0;
    for n in 0..zip.len() {
        let file = zip.by_index_raw(n)?;
        if !file.is_file() {
            continue;
        }
        let name = file.name()?;
        let Some(path) = name.strip_prefix(&selected) else {
            continue;
        };
        let relative: Vec<_> = path.split('/').collect();
        if relative
            .iter()
            .any(|part| matches!(*part, "" | "." | "..") || part.contains('\\'))
        {
            continue;
        }
        let Some(name) = relative.last() else {
            continue;
        };
        if !(name.ends_with(".yml") || name.ends_with(".yaml"))
            || (!emerging && relative[..relative.len() - 1].contains(&"deprecated"))
        {
            continue;
        }
        drop(file);
        let mut file = zip.by_index(n)?;
        let mut text = String::new();
        let parsed = file
            .read_to_string(&mut text)
            .ok()
            .and_then(|_| YamlLoader::load_from_str(&text).ok());
        let skipped = parsed
            .as_ref()
            .filter(|docs| docs.len() == 1)
            .and_then(|docs| docs.first())
            .and_then(|doc| doc["status"].as_str())
            .is_some_and(|status| matches!(status, "deprecated" | "unsupported"));
        count += usize::from(!skipped);
    }
    Ok(count)
}

fn agentic_count(bytes: &[u8], limit: usize) -> Result<usize> {
    let mut zip = zip::ZipArchive::new(Cursor::new(bytes))?;
    let mut count = 0;
    let mut remaining = u64::try_from(limit)?;
    for index in 0..zip.len() {
        let file = zip.by_index_raw(index)?;
        if !file.is_file() {
            continue;
        }
        let name = file.name()?;
        let Some((_, path)) = name.split_once('/') else {
            continue;
        };
        let parts: Vec<_> = path.split('/').collect();
        let Some((name, dirs)) = parts.split_last() else {
            continue;
        };
        if dirs
            .iter()
            .any(|d| ["generated", "lab", "tests", "deploy", "waf"].contains(d))
        {
            continue;
        }
        let sigma = dirs.contains(&"sigma") && (name.ends_with(".yml") || name.ends_with(".yaml"));
        let suricata = dirs.last() == Some(&"suricata") && name.ends_with(".rules");
        if !sigma && !suricata {
            continue;
        }
        drop(file);
        let mut contents = Vec::new();
        // This audit runs before the library's bounded archive reader.
        zip.by_index(index)?
            .take(remaining.saturating_add(1))
            .read_to_end(&mut contents)?;
        remaining = remaining
            .checked_sub(u64::try_from(contents.len())?)
            .ok_or("agentic audit exceeds unpacked source limit")?;
        if suricata {
            count += logical_lines(&contents).len();
        } else {
            let skipped = std::str::from_utf8(&contents)
                .ok()
                .and_then(|s| yaml::load(s).ok())
                .is_some_and(|node| {
                    let yaml::Node::Map(entries) = node else {
                        return false;
                    };
                    let Some(yaml::Node::Str(status)) = entries
                        .iter()
                        .find(|(key, _)| key == "status")
                        .map(|(_, value)| value)
                    else {
                        return false;
                    };
                    matches!(status.as_str(), "deprecated" | "unsupported")
                });
            count += usize::from(!skipped);
        }
    }
    Ok(count)
}

fn validate(input_count: usize, summary: &ConversionSummary, rules: &[rulec::Rule]) -> Result<()> {
    let accepted: usize = summary.accepted.values().sum();
    let dropped: usize = summary.dropped.values().map(Vec::len).sum();
    let by_kind: usize = summary.rules_by_kind.values().sum();
    if accepted + dropped != input_count || by_kind != rules.len() {
        return Err(format!("accounting mismatch: input={input_count}, accepted={accepted}, dropped={dropped}, rules={}", rules.len()).into());
    }
    let mut reasons = BTreeMap::new();
    for (reason, keys) in &summary.dropped {
        for key in keys {
            if reasons.insert(key.as_str(), reason).is_some() {
                return Err(format!("dropped source {key} has more than one reason/entry").into());
            }
        }
    }
    let mut accepted_keys = BTreeSet::new();
    for rule in rules {
        accepted_keys.insert(rule.source_rule_key());
        if reasons.contains_key(rule.source_rule_key()) {
            return Err("retained source also appears in dropped".into());
        }
    }
    for (key, kinds) in &summary.partially_dropped {
        if !accepted_keys.contains(key.as_str())
            || kinds.is_empty()
            || kinds.keys().any(|kind| {
                rules.iter().any(|rule| {
                    rule.source_rule_key() == key
                        && kind.parse::<giganto_client::RawEventKind>().ok() == Some(rule.kind())
                })
            })
        {
            return Err("partial drops must name only missing kinds of retained sources".into());
        }
    }
    let compiled = compile(rules.to_vec())?;
    if compiled.stats().rule_counts_for(summary.source) != summary.rules_by_kind {
        return Err("per-kind counts differ from retained rules".into());
    }
    if !compiled.stats().excluded().is_empty() || compiled.stats().accepted() != rules.len() {
        return Err("accepted rules were excluded on recompilation".into());
    }
    if compiled.stats().accepted_for(summary.source) != summary.accepted {
        return Err("accepted source counts differ from retained rules".into());
    }
    Ok(())
}

// Snort has a narrower publication contract than the other sources.
fn public_report(report: &Report) -> Result<serde_json::Value> {
    let mut value = serde_json::to_value(report)?;
    if report.source == "snort_community" {
        let summary = report.summary.as_ref().map(|summary| {
            let dropped: BTreeMap<_, Vec<_>> = summary
                .dropped
                .iter()
                .map(|(reason, ids)| {
                    // A malformed line with no SID contributes a count, not a filename.
                    (
                        reason,
                        ids.iter()
                            .map(|id| id.parse::<u64>().ok().map(|n| n.to_string()))
                            .collect(),
                    )
                })
                .collect();
            serde_json::json!({
                "source_version": {"version": summary.source_version.version},
                "rulec_version": summary.rulec_version,
                "accepted": summary.accepted, "dropped": dropped,
                "rules_by_kind": summary.rules_by_kind,
                "header_values_partly_missing": summary.header_values_partly_missing
            })
        });
        value = serde_json::json!({"source": report.source, "error": report.error,
            "input_count": report.input_count, "summary": summary, "accepted_ids": report.accepted_ids});
    }
    Ok(value)
}

pub(super) fn run(input: &Path, output: &Path) -> Result<()> {
    fs::create_dir_all(output)
        .map_err(|error| format!("creating output directory {}: {error}", output.display()))?;
    let inputs: Vec<Input> = read(&input.join("sources.json"))?;
    let blocklist = Blocklist::builtin()?;
    let mut reports = Vec::new();
    for item in inputs {
        #[cfg(feature = "yara")]
        if item.source == "yara_forge" {
            let report = super::yara::convert(
                input,
                item.path.as_deref(),
                item.now,
                item.error.as_ref().map(|_| {
                    item.yara_download_failure
                        .as_ref()
                        .map_or("YARA-Forge download failed", YaraDownloadFailure::reason)
                }),
            );
            write(&output.join("yara_forge.json"), &report)?;
            reports.push(report);
            continue;
        }
        let mut report = Report {
            #[cfg(feature = "endpoint")]
            endpoint_summary: None,
            source: item.source.clone(),
            error: item.error.map(|error| {
                if item.source == "snort_community" {
                    item.snort_download_failure
                        .as_ref()
                        .map_or(
                            "Snort Community download failed",
                            SnortDownloadFailure::reason,
                        )
                        .to_owned()
                } else {
                    error
                }
            }),
            input_count: 0,
            summary: None,
            accepted_ids: Vec::new(),
            source_commit: None,
            evaluation_date: item.utc_date,
            indicator_summary: None,
            indicator_error: None,
        };
        if report.error.is_none() {
            let result = (|| -> Result<Conversion> {
                let path = input.join(item.path.ok_or("missing downloaded archive path")?);
                let bytes =
                    fs::read(&path).map_err(|e| format!("reading {}: {e}", path.display()))?;
                let converted = match item.source.as_str() {
                    "et_open" => {
                        report.input_count = et_lines(&bytes)?.len();
                        write(
                            &input.join("et-sha256.json"),
                            &Sha256::digest(&bytes).iter().fold(
                                String::with_capacity(64),
                                |mut hex, byte| {
                                    let _ = write!(hex, "{byte:02x}");
                                    hex
                                },
                            ),
                        )?;
                        rulec::convert_et_open(
                            &bytes,
                            item.version.as_deref().map(str::parse).transpose()?,
                            &blocklist,
                        )?
                    }
                    "snort_community" => {
                        let version = rulec::read_snort_community_version(
                            &bytes,
                            item.now.ok_or("missing fixed download clock")?,
                        )?;
                        report.input_count = snort_lines(&bytes)?.len();
                        let conversion = rulec::convert_snort_community(&bytes, &blocklist)?;
                        if conversion.summary.source_version != version {
                            return Err("version inspection differs from conversion".into());
                        }
                        conversion
                    }
                    "sigma_hq" => {
                        report.input_count = sigma_count(&bytes, false)?;
                        rulec::convert_sigma_hq(&bytes, item.version.as_deref(), &blocklist)?
                    }
                    "sigma_hq_emerging" => {
                        report.input_count = sigma_count(&bytes, true)?;
                        rulec::convert_sigma_hq_emerging(&bytes, &blocklist)?
                    }
                    "agentic_attack_detections" => {
                        let archive = zip::ZipArchive::new(Cursor::new(&bytes))?;
                        report.source_commit =
                            Some(std::str::from_utf8(archive.comment())?.to_owned());
                        report.input_count =
                            agentic_count(&bytes, rulec::indicator::MAX_UNPACKED_BYTES)?;
                        let indicators = item
                            .utc_date
                            .ok_or("missing fixed UTC evaluation date")
                            .map_err(|e| e.to_string())
                            .and_then(|today| {
                                rulec::indicator::extract_agentic_attack_indicators(
                                    &bytes, today, None,
                                )
                                .map_err(|e| e.to_string())
                            });
                        match indicators {
                            Ok(extraction) => {
                                let stored = extraction.bundle.to_bytes()?;
                                let restored =
                                    rulec::indicator::IndicatorBundle::from_bytes(&stored)?;
                                if restored != extraction.bundle {
                                    return Err(
                                        "indicator bundle round trip changed metadata".into()
                                    );
                                }
                                report.indicator_summary = Some(extraction.summary);
                            }
                            Err(error) => report.indicator_error = Some(error),
                        }
                        rulec::convert_agentic_attack_detections(
                            &bytes,
                            item.version.as_deref(),
                            &blocklist,
                        )?
                    }
                    _ => return Err("unknown source".into()),
                };
                // Keep the summary even if the independent audit fails.
                report.summary = Some(converted.summary.clone());
                #[cfg(feature = "endpoint")]
                if matches!(
                    converted.summary.source,
                    rulec::Source::SigmaHq | rulec::Source::SigmaHqEmerging
                ) {
                    let (_, summary) = rulec::endpoint::convert(
                        converted.summary.source,
                        &converted.summary.source_version,
                        &converted.rules,
                    )?;
                    if summary.retained.values().sum::<usize>()
                        + summary.dropped.values().map(Vec::len).sum::<usize>()
                        != converted.rules.len()
                    {
                        return Err("endpoint accounting does not cover converted rules".into());
                    }
                    report.endpoint_summary = Some(summary);
                }
                report.accepted_ids = converted
                    .rules
                    .iter()
                    .map(|r| r.source_rule_id().to_owned())
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect();
                validate(report.input_count, &converted.summary, &converted.rules)?;
                let bundle = RuleBundle::new(converted.summary.source, converted.rules.clone())?;
                let stored = bundle.to_bytes()?;
                if RuleBundle::from_bytes(&stored)? != bundle {
                    return Err("rule bundle round trip changed rules".into());
                }
                if matches!(item.source.as_str(), "et_open" | "snort_community") {
                    let name = if item.source == "et_open" {
                        "et.bundle"
                    } else {
                        "snort.bundle"
                    };
                    let path = input.join(name);
                    let temporary = path.with_extension("bundle.tmp");
                    fs::write(&temporary, &stored).map_err(|error| {
                        format!("writing ephemeral bundle {}: {error}", temporary.display())
                    })?;
                    fs::rename(&temporary, &path).map_err(|error| {
                        format!("replacing ephemeral bundle {}: {error}", path.display())
                    })?;
                }
                if item.source == "snort_community" {
                    write(
                        &input.join("snort-provenance.json"),
                        &serde_json::json!({
                            "archive": super::digest(&bytes),
                            "bundle": super::digest(&stored),
                            "home_net": super::compare::HOME_NET,
                            "external_net": "!$HOME_NET",
                            "rules": converted.rules.iter().map(|r| serde_json::json!({
                                "sid": r.source_rule_id(), "rev": r.source_rule_rev()
                            })).collect::<Vec<_>>()
                        }),
                    )?;
                }
                Ok(converted)
            })();
            if let Err(error) = result {
                report.error = Some(if item.source == "snort_community" {
                    // Parser/compiler errors can carry signature contents.
                    "Snort Community version/conversion/audit failed".to_owned()
                } else {
                    error.to_string()
                });
            }
        }
        let public = public_report(&report)?;
        write(&output.join(format!("{}.json", item.source)), &public)?;
        reports.push(public);
    }
    write(&output.join("conversion.json"), &reports)
}

#[cfg(test)]
mod tests {
    use rulec::Source;

    use super::*;

    #[test]
    fn snort_download_categories_survive_the_public_boundary_without_error_text() {
        let root = tempfile::tempdir().unwrap();
        for (kind, expected) in [
            ("tls", "TLS handshake failed:"),
            ("certificate", "certificate verification failed"),
            ("tcp", "TCP connection failed"),
        ] {
            write(
                &root.path().join("sources.json"),
                &serde_json::json!([{
                    "source": "snort_community", "error": "PRIVATE signed URL or signature",
                    "snort_download_failure": kind
                }]),
            )
            .unwrap();
            let output = root.path().join("results");
            run(root.path(), &output).unwrap();
            let report: serde_json::Value = read(&output.join("snort_community.json")).unwrap();
            assert!(report["error"].as_str().unwrap().contains(expected));
            assert!(
                !fs::read_to_string(output.join("conversion.json"))
                    .unwrap()
                    .contains("PRIVATE")
            );
        }
    }

    #[cfg(feature = "yara")]
    #[test]
    fn yara_download_categories_survive_public_report() {
        let root = tempfile::tempdir().unwrap();
        for (kind, expected) in [
            ("tls", "TLS handshake failed:"),
            ("certificate", "certificate verification failed"),
            ("tcp", "TCP connection failed"),
            ("digest", "SHA-256 digest mismatch"),
            ("asset", "release asset missing"),
            ("http", "HTTP download failed"),
            ("other", "download failed"),
        ] {
            write(
                &root.path().join("sources.json"),
                &serde_json::json!([{
                    "source":"yara_forge", "error":"PRIVATE compiler diagnostic",
                    "yara_download_failure":kind
                }]),
            )
            .unwrap();
            let output = root.path().join("results");
            run(root.path(), &output).unwrap();
            let report: serde_json::Value = read(&output.join("yara_forge.json")).unwrap();
            assert!(report["error"].as_str().unwrap().contains(expected));
            assert!(
                !fs::read_to_string(output.join("conversion.json"))
                    .unwrap()
                    .contains("PRIVATE")
            );
        }
    }

    #[test]
    fn snort_inspection_conversion_independent_count_and_public_allowlist() {
        let root = tempfile::tempdir().unwrap();
        let input = root.path().join("work");
        let output = root.path().join("results");
        fs::create_dir(&input).unwrap();
        let text = b"# comment\n\nalert tcp $EXTERNAL_NET any -> $HOME_NET 80 (msg:\"private fixture message\"; flow:to_server; http_uri; content:\"/private-fixture\"; metadata:policy balanced-ips drop; service:http; sid:1; rev:2;)\nmalformed private fixture\n";
        let encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        let mut archive = tar::Builder::new(encoder);
        let mut header = tar::Header::new_gnu();
        header.set_size(u64::try_from(text.len()).unwrap());
        header.set_mode(0o644);
        header.set_mtime(1_700_000_000);
        archive
            .append_data(
                &mut header,
                "snort3-community-rules/snort3-community.rules",
                text.as_slice(),
            )
            .unwrap();
        let bytes = archive.into_inner().unwrap().finish().unwrap();
        assert_eq!(snort_lines(&bytes).unwrap().len(), 2);
        fs::write(input.join("snort.tar.gz"), &bytes).unwrap();
        for (now, success, download_error) in [
            ("2026-01-01T00:00:00Z", true, None),
            ("1970-01-01T00:00:00Z", false, None),
            (
                "2026-01-01T00:00:00Z",
                false,
                Some("private fixture download error"),
            ),
        ] {
            write(
                &input.join("sources.json"),
                &serde_json::json!([
                    {"source":"snort_community", "path":"snort.tar.gz", "now":now, "error":download_error},
                    {"source":"sigma_hq", "path":null, "error":"independent failure"}
                ]),
            )
            .unwrap();
            run(&input, &output).unwrap();
            let reports: serde_json::Value = read(&output.join("conversion.json")).unwrap();
            assert_eq!(reports[0]["error"].is_null(), success);
            assert_eq!(reports[1]["error"], "independent failure");
            if success {
                assert_eq!(reports[0]["input_count"], 2);
                assert_eq!(reports[0]["summary"]["accepted"]["SnortSignature"], 1);
                assert_eq!(
                    reports[0]["summary"]["dropped"]["format_error"],
                    serde_json::json!([null])
                );
                assert!(input.join("snort.bundle").is_file());
            }
            for name in ["snort_community.json", "conversion.json"] {
                let public = fs::read_to_string(output.join(name)).unwrap();
                for secret in [
                    "private fixture",
                    "/private-fixture",
                    "alert tcp",
                    "snort3-community.rules",
                    "compile_time",
                    "db_size",
                    "content_digest",
                ] {
                    assert!(!public.contains(secret), "{secret}");
                }
            }
        }
    }

    #[test]
    fn agentic_audit_counts_yaml_rejected_by_resource_limits() {
        use std::io::Write;

        use zip::{ZipWriter, write::FullFileOptions};

        let nested = format!(
            "status: deprecated\nnested: {}0{}\n",
            "[".repeat(65),
            "]".repeat(65)
        );
        let aliases = format!(
            "status: unsupported\na: &a {}\nb: [*a, *a, *a]\n",
            "x".repeat(1 << 19)
        );
        for (text, expected) in [
            (nested, 1),
            (aliases, 1),
            ("status: deprecated\nstatus: deprecated\n".into(), 1),
            ("status: deprecated\n".into(), 0),
            ("status: unsupported\n".into(), 0),
            ("label: &status deprecated\nstatus: *status\n".into(), 0),
            ("status: experimental\n".into(), 1),
        ] {
            let mut archive = ZipWriter::new(Cursor::new(Vec::new()));
            archive
                .set_comment("0123456789abcdef0123456789abcdef01234567")
                .unwrap();
            let mut options = FullFileOptions::default();
            let mut mtime = vec![1];
            mtime.extend_from_slice(&1_783_598_400_u32.to_le_bytes());
            options
                .add_extra_field(0x5455, mtime.into_boxed_slice(), false)
                .unwrap();
            archive
                .start_file("wrapper/sigma/limited.yml", options)
                .unwrap();
            archive.write_all(text.as_bytes()).unwrap();
            let bytes = archive.finish().unwrap().into_inner();
            // Invalid documents count as format errors before status filtering.
            assert_eq!(agentic_count(&bytes, text.len()).unwrap(), expected);
            let converted =
                rulec::convert_agentic_attack_detections(&bytes, None, &Blocklist::default())
                    .unwrap();
            validate(expected, &converted.summary, &converted.rules).unwrap();
            if expected == 1 && !text.contains("experimental") {
                assert_eq!(
                    converted.summary.dropped_count(rulec::reason::FORMAT_ERROR),
                    1
                );
            }
        }
    }

    #[test]
    fn agentic_audit_bounds_actual_cumulative_expansion() {
        use std::io::Write;

        use zip::{ZipWriter, write::SimpleFileOptions};

        let mut archive = ZipWriter::new(Cursor::new(Vec::new()));
        for path in [
            "wrapper/suricata/first.rules",
            "wrapper/nested/suricata/second.rules",
            "wrapper/tests/suricata/excluded.rules",
        ] {
            archive
                .start_file(
                    path,
                    SimpleFileOptions::default()
                        .compression_method(zip::CompressionMethod::Deflated),
                )
                .unwrap();
            archive.write_all(b"# ignored comment\n").unwrap();
        }
        let bytes = archive.finish().unwrap().into_inner();
        let one_member = b"# ignored comment\n".len();
        assert_eq!(agentic_count(&bytes, one_member * 2).unwrap(), 0);
        for limit in [0, one_member - 1, one_member, one_member * 2 - 1] {
            let error = agentic_count(&bytes, limit).unwrap_err();
            assert!(error.to_string().contains("unpacked source limit"));
        }
    }

    #[test]
    fn agentic_offline_audit_preserves_independent_indicator_failure() {
        use std::io::Write;

        use zip::{ZipWriter, write::FullFileOptions};

        let root = tempfile::tempdir().unwrap();
        let input = root.path().join("input");
        let output = root.path().join("results");
        fs::create_dir(&input).unwrap();
        for csv in [
            Some(
                "type,value,confidence,context,actor,source,source_url,reported,review_by,framework\nipv4,8.8.8.8,high,,,,,,,\n",
            ),
            Some("malformed CSV"),
            None,
        ] {
            let mut archive = ZipWriter::new(Cursor::new(Vec::new()));
            archive
                .set_comment("0123456789abcdef0123456789abcdef01234567")
                .unwrap();
            let mut files = vec![
                (
                    "wrapper/rearranged/sigma/a.yaml",
                    "id: synthetic\ntitle: synthetic\nlogsource: {category: proxy}\ndetection:\n  s: {c-uri: /probe}\n  condition: s\n",
                ),
                (
                    "wrapper/rearranged/suricata/a-ip.rules",
                    "alert ip $HOME_NET any -> [8.8.8.8] any (msg:\"synthetic\"; sid:1;)\n",
                ),
                ("wrapper/rearranged/lab/sigma/excluded.yml", "invalid"),
                ("wrapper/rearranged/sigma/tests/excluded.yaml", "invalid"),
            ];
            if let Some(csv) = csv {
                files.push(("wrapper/iocs/indicators.csv", csv));
            }
            for (path, text) in files {
                let mut options = FullFileOptions::default();
                let mut extra = vec![1];
                extra.extend_from_slice(&1_783_598_400_u32.to_le_bytes());
                options
                    .add_extra_field(0x5455, extra.into_boxed_slice(), false)
                    .unwrap();
                archive.start_file(path, options).unwrap();
                archive.write_all(text.as_bytes()).unwrap();
            }
            fs::write(
                input.join("agentic.zip"),
                archive.finish().unwrap().into_inner(),
            )
            .unwrap();
            write(
                &input.join("sources.json"),
                &serde_json::json!([{
                    "source": "agentic_attack_detections", "path": "agentic.zip",
                    "version": "v-test", "utc_date": "2026-12-07", "error": null
                }]),
            )
            .unwrap();
            run(&input, &output).unwrap();
            let report: Report = read(&output.join("agentic_attack_detections.json")).unwrap();
            assert!(report.error.is_none(), "{:?}", report.error);
            assert_eq!(report.input_count, 2);
            assert_eq!(
                report.source_commit.as_deref(),
                Some("0123456789abcdef0123456789abcdef01234567")
            );
            assert_eq!(report.evaluation_date, Some("2026-12-07".parse().unwrap()));
            let valid = csv.is_some_and(|csv| csv.starts_with("type,"));
            let summary = report.summary.unwrap();
            assert_eq!(summary.source_version.version, "v-test (2026-07-09)");
            assert_eq!(summary.address_rules_not_in_indicators, usize::from(!valid));
            assert_eq!(
                summary.dropped_count(rulec::reason::GENERATED_FROM_INDICATORS),
                usize::from(valid)
            );
            assert_eq!(report.indicator_error.is_none(), valid);
            assert_eq!(report.indicator_summary.is_some(), valid);
            if let Some(indicators) = report.indicator_summary {
                assert_eq!(
                    indicators
                        .accepted
                        .get(&rulec::indicator::IndicatorKind::IpNetwork),
                    Some(&1)
                );
            }
            let text = fs::read_to_string(output.join("conversion.json")).unwrap();
            assert!(!text.contains("alert ip"));
            assert!(!text.contains("detection:"));
        }
    }

    #[test]
    fn et_selection_matches_shared_path_cases() {
        let cases: Vec<serde_json::Value> =
            serde_json::from_str(include_str!("../../.github/daily/et-path-cases.json")).unwrap();
        for case in cases {
            let path = case["path"].as_str().unwrap();
            assert_eq!(included_et(path).is_some(), case["included"], "{path}");
        }
    }

    #[test]
    fn counts_only_documented_et_scope_and_joins_continuations() {
        assert!(included_et("./rules/emerging-dns.rules").is_some());
        for path in [
            "rules/sub/test.rules",
            "rules/botcc.rules",
            "rules/emerging-retired.rules",
            "rules/threatview1.rules",
        ] {
            assert!(included_et(path).is_none());
        }
        assert_eq!(
            logical_lines(b"# comment\n\nalert \\\n  #literal\nalert two\n"),
            vec![
                (3, b"alert   #literal".to_vec()),
                (5, b"alert two".to_vec())
            ]
        );
    }

    #[test]
    fn rejects_bad_accounting_and_duplicate_drop_reasons() {
        let version = rulec::SourceVersion {
            version: "test".into(),
            release_name: None,
            order_key: rulec::OrderKey {
                date: "2026-01-01".parse().unwrap(),
                number: None,
            },
            content_digest: "test".into(),
        };
        let mut summary = ConversionSummary::new(Source::EtOpen, version);
        summary.record_dropped("a", "1");
        assert!(validate(1, &summary, &[]).is_ok());
        assert!(validate(2, &summary, &[]).is_err());
        summary.record_dropped("b", "1");
        assert!(validate(2, &summary, &[]).is_err());
    }

    #[test]
    fn accepts_multiple_kinds_per_source_and_checks_kind_counts_and_partial_drops() {
        let rule = rulec::Rule::from_yaml("source: sigma_hq\nsource_rule_id: synthetic\nsource_rule_path: first.yml\nmodel: SigmaSignature\ntitle: test\nlogsource: {category: endpoint_amsi}\ndetection:\n  s: {content_text: needle}\n  condition: s").unwrap();
        let other = rulec::Rule::from_yaml("source: sigma_hq\nsource_rule_id: synthetic\nsource_rule_path: first.yml\nmodel: SigmaSignature\ntitle: test\nlogsource: {category: endpoint_windows_event_log}\ndetection:\n  s: {event_data.ScriptBlockText: needle}\n  condition: s").unwrap();
        let compiled = compile([rule.clone(), other.clone()]).unwrap();
        let mut summary = ConversionSummary::new(
            Source::SigmaHq,
            rulec::SourceVersion {
                version: "test".into(),
                release_name: None,
                order_key: rulec::OrderKey {
                    date: "2026-01-01".parse().unwrap(),
                    number: None,
                },
                content_digest: "test".into(),
            },
        );
        summary.apply_compile_stats(compiled.stats());
        assert!(validate(1, &summary, &[rule.clone(), other.clone()]).is_ok());
        let second = rulec::Rule::from_yaml("source: sigma_hq\nsource_rule_id: synthetic\nsource_rule_path: second.yml\nmodel: SigmaSignature\ntitle: test\nlogsource: {category: endpoint_amsi}\ndetection:\n  s: {content_text: needle}\n  condition: s").unwrap();
        let mut duplicates = summary.clone();
        duplicates.apply_compile_stats(compile([rule.clone(), second.clone()]).unwrap().stats());
        assert!(validate(2, &duplicates, &[rule.clone(), second]).is_ok());
        let mut mixed = summary.clone();
        mixed.record_dropped(rulec::reason::UNSUPPORTED_REGEX, "second.yml");
        assert!(validate(2, &mixed, &[rule.clone(), other.clone()]).is_ok());

        let mut wrong_accepted = summary.clone();
        wrong_accepted.accepted.insert(rule.model(), 2);
        assert!(validate(2, &wrong_accepted, &[rule.clone(), other.clone()]).is_err());
        wrong_accepted.accepted = [(rulec::Model::EtSignature, 1)].into();
        assert!(validate(1, &wrong_accepted, &[rule.clone(), other]).is_err());
        summary.rules_by_kind.insert("endpoint_amsi".into(), 2);
        assert!(validate(1, &summary, std::slice::from_ref(&rule)).is_err());
        summary.apply_compile_stats(compile([rule.clone()]).unwrap().stats());
        summary.partially_dropped.insert(
            "first.yml".into(),
            [(
                "endpoint_windows_event_log".into(),
                "unsupported_regex".into(),
            )]
            .into(),
        );
        assert!(validate(1, &summary, std::slice::from_ref(&rule)).is_ok());
        summary
            .partially_dropped
            .get_mut("first.yml")
            .unwrap()
            .insert("endpoint_amsi".into(), "unsupported_regex".into());
        assert!(validate(1, &summary, &[rule]).is_err());
    }

    #[test]
    fn rejects_accepted_rules_excluded_on_recompilation() {
        let rule = rulec::Rule::from_yaml("source: et_open\nsource_rule_id: '1'\nmodel: EtSignature\ntitle: test\nlogsource:\n  category: http\ndetection:\n  s:\n    uri|re: '(?<=a)b'\n  condition: s\n").unwrap();
        let mut summary = ConversionSummary::new(
            Source::EtOpen,
            rulec::SourceVersion {
                version: "test".into(),
                release_name: None,
                order_key: rulec::OrderKey {
                    date: "2026-01-01".parse().unwrap(),
                    number: None,
                },
                content_digest: "test".into(),
            },
        );
        summary.accepted.insert(rule.model(), 1);
        summary.rules_by_kind.insert("http".into(), 1);
        assert!(validate(1, &summary, &[rule]).is_err());
    }

    #[test]
    fn accounting_failure_is_recorded_before_processing_the_next_source() {
        let directory = tempfile::tempdir().unwrap();
        let input = directory.path().join("work");
        let output = directory.path().join("results");
        fs::create_dir(&input).unwrap();
        // Duplicate rejected IDs violate the audit even when totals balance.
        let line = "alert http any any -> any any (msg:\"synthetic\"; flowbits:isset,test; http.uri; content:\"probe\"; sid:1; rev:1; metadata:updated_at 2026_01_01;)\n";
        let text = line.repeat(2);
        let encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        let mut archive = tar::Builder::new(encoder);
        let mut header = tar::Header::new_gnu();
        header.set_size(u64::try_from(text.len()).unwrap());
        header.set_mode(0o644);
        header.set_cksum();
        archive
            .append_data(&mut header, "rules/emerging-dns.rules", text.as_bytes())
            .unwrap();
        fs::write(
            input.join("et.tar.gz"),
            archive.into_inner().unwrap().finish().unwrap(),
        )
        .unwrap();
        write(
            &input.join("sources.json"),
            &serde_json::json!([
                {"source":"et_open", "path":"et.tar.gz", "version":"1", "error":null},
                {"source":"sigma_hq", "path":null, "version":null, "error":"independent download failure"}
            ]),
        )
        .unwrap();
        run(&input, &output).unwrap();
        let reports: Vec<Report> = read(&output.join("conversion.json")).unwrap();
        let et = reports.first().unwrap();
        assert_eq!(et.input_count, 2);
        assert!(
            et.error
                .as_deref()
                .unwrap()
                .contains("more than one reason/entry")
        );
        assert_eq!(
            et.summary
                .as_ref()
                .unwrap()
                .dropped
                .get("needs_state")
                .unwrap()
                .len(),
            2
        );
        assert!(!input.join("et.bundle").exists());
        let next: Report = read(&output.join("sigma_hq.json")).unwrap();
        assert_eq!(next.error.as_deref(), Some("independent download failure"));
        super::super::compare::run(&input, &output).unwrap();
        let differential: serde_json::Value = read(&output.join("differential.json")).unwrap();
        assert_eq!(differential["status"], "skipped");
        assert!(
            differential["reason"]
                .as_str()
                .unwrap()
                .contains("more than one reason/entry")
        );
    }

    #[test]
    fn sigma_count_excludes_statuses_and_deprecated_directories() {
        use std::io::Write;
        let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for (path, text) in [
            ("sigma/rules/a.yml", "status: stable"),
            ("sigma/rules/b.yaml", "status: deprecated"),
            ("sigma/rules/c.yml", "status: unsupported"),
            ("sigma/rules/d.yml", "invalid: ["),
            ("sigma/rules/deprecated/e.yml", "status: stable"),
            ("sigma/rules-emerging-threats/e.yml", "status: experimental"),
        ] {
            zip.start_file(path, zip::write::SimpleFileOptions::default())
                .unwrap();
            zip.write_all(text.as_bytes()).unwrap();
        }
        let bytes = zip.finish().unwrap().into_inner();
        assert_eq!(sigma_count(&bytes, false).unwrap(), 2);
        assert_eq!(sigma_count(&bytes, true).unwrap(), 1);
    }

    #[test]
    fn sigma_count_selects_root_or_sole_wrapper_without_mixing_them() {
        use std::io::Write;
        for (paths, expected) in [
            (vec!["rules/a.yml", "other/rules/b.yml"], 1),
            (vec!["one/rules/a.yml", "two/rules/b.yml"], 0),
            (vec!["only/rules/a.yml", "only/README.md"], 1),
            (vec!["rules/../a.yml", "rules//b.yml", "rules/./c.yml"], 0),
        ] {
            for emerging in [false, true] {
                let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
                for path in &paths {
                    let path = if emerging {
                        path.replace("rules/", "rules-emerging-threats/")
                    } else {
                        (*path).to_owned()
                    };
                    zip.start_file(path, zip::write::SimpleFileOptions::default())
                        .unwrap();
                    zip.write_all(b"status: stable").unwrap();
                }
                let bytes = zip.finish().unwrap().into_inner();
                assert_eq!(
                    sigma_count(&bytes, emerging).unwrap(),
                    expected,
                    "{paths:?}"
                );
            }
        }
    }

    #[test]
    fn sigma_count_does_not_decode_excluded_members() {
        use std::io::Write;
        for path in ["rules/a.yml", "rules-emerging-threats/a.yml"] {
            let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
            for (name, text) in [("outside.bin", "opaque"), (path, "status: stable")] {
                zip.start_file(name, zip::write::SimpleFileOptions::default())
                    .unwrap();
                zip.write_all(text.as_bytes()).unwrap();
            }
            let mut bytes = zip.finish().unwrap().into_inner();
            // The excluded member advertises a codec the crate does not enable.
            for (signature, offset) in [(b"PK\x03\x04", 8), (b"PK\x01\x02", 10)] {
                let header = bytes.windows(4).position(|s| s == signature).unwrap();
                bytes
                    .get_mut(header + offset..header + offset + 2)
                    .unwrap()
                    .copy_from_slice(&12_u16.to_le_bytes());
            }
            assert_eq!(
                sigma_count(&bytes, path.starts_with("rules-emerging")).unwrap(),
                1
            );
        }
    }

    #[test]
    fn source_failures_preserve_other_reports_and_et_skip_reason() {
        use std::io::Write;
        let directory = tempfile::tempdir().unwrap();
        let input = directory.path().join("input");
        let output = directory.path().join("output");
        fs::create_dir(&input).unwrap();
        // A local, handwritten ET fixture; no upstream signature bytes.
        let text = b"alert dns any any -> any any (msg:\"test\"; dns.query; content:\"example.invalid\"; sid:1; rev:1; metadata:updated_at 2026_01_01;)\n";
        let encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        let mut archive = tar::Builder::new(encoder);
        let mut header = tar::Header::new_gnu();
        header.set_size(u64::try_from(text.len()).unwrap());
        header.set_mode(0o644);
        header.set_cksum();
        archive
            .append_data(&mut header, "rules/emerging-dns.rules", text.as_slice())
            .unwrap();
        let mut encoder = archive.into_inner().unwrap();
        encoder.flush().unwrap();
        fs::write(input.join("et.tar.gz"), encoder.finish().unwrap()).unwrap();
        write(
            &input.join("sources.json"),
            &serde_json::json!([
                {"source":"et_open","path":"et.tar.gz","version":"1","error":null},
                {"source":"sigma_hq","path":null,"version":null,"error":"download failed"},
                {"source":"sigma_hq_emerging","path":null,"version":null,"error":"download failed"}
            ]),
        )
        .unwrap();
        run(&input, &output).unwrap();
        let reports: Vec<Report> = read(&output.join("conversion.json")).unwrap();
        assert!(reports.first().unwrap().error.is_none());
        assert_eq!(reports.first().unwrap().input_count, 1);
        assert!(reports.get(1).unwrap().error.is_some());
        assert!(input.join("et.bundle").exists());
        for (path, root, emerging) in [
            ("sigma.zip", "rules", false),
            ("emerging.zip", "rules-emerging-threats", true),
        ] {
            let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
            let mut options = zip::write::FullFileOptions::default();
            if emerging {
                zip.set_comment("0123456789abcdef0123456789abcdef01234567")
                    .unwrap();
                let mut extra = vec![1];
                extra.extend_from_slice(&1_783_598_400_u32.to_le_bytes());
                options
                    .add_extra_field(0x5455, extra.into_boxed_slice(), false)
                    .unwrap();
            }
            zip.start_file(format!("{root}/test.yml"), options).unwrap();
            zip.write_all(b"id: daily-test\ntitle: synthetic daily test\nlogsource: {category: proxy}\ndetection:\n  selection: {c-uri: /probe}\n  condition: selection\n")
                .unwrap();
            if !emerging {
                zip.start_file("version.txt", zip::write::SimpleFileOptions::default())
                    .unwrap();
                zip.write_all(b"Release Date: 2026-07-09\nLabel: test\n")
                    .unwrap();
            }
            fs::write(input.join(path), zip.finish().unwrap().into_inner()).unwrap();
        }
        write(
            &input.join("sources.json"),
            &serde_json::json!([
                {"source":"et_open","path":"et.tar.gz","version":"1","error":null},
                {"source":"sigma_hq","path":"sigma.zip","version":"release-tag","error":null},
                {"source":"sigma_hq_emerging","path":"emerging.zip","version":null,"error":null}
            ]),
        )
        .unwrap();
        fs::write(input.join("et.tar.gz"), b"corrupt").unwrap();
        run(&input, &output).unwrap();
        super::super::compare::run(&input, &output).unwrap();
        let differential: serde_json::Value = read(&output.join("differential.json")).unwrap();
        assert_eq!(differential["status"], "skipped");
        assert!(differential["reason"].as_str().unwrap().contains("ET Open"));
        let reports: Vec<Report> = read(&output.join("conversion.json")).unwrap();
        assert_eq!(reports.len(), 3);
        assert!(reports.first().unwrap().error.is_some());
        for report in reports.iter().skip(1) {
            assert!(report.error.is_none(), "{:?}", report.error);
            assert_eq!(report.input_count, 1);
            assert_eq!(report.accepted_ids, vec!["daily-test"]);
            #[cfg(feature = "endpoint")]
            {
                let endpoint = report.endpoint_summary.as_ref().unwrap();
                assert_eq!(
                    endpoint.retained.values().sum::<usize>()
                        + endpoint.dropped.values().map(Vec::len).sum::<usize>(),
                    report
                        .summary
                        .as_ref()
                        .unwrap()
                        .rules_by_kind
                        .values()
                        .sum::<usize>()
                );
            }
        }
        assert_eq!(
            reports
                .get(1)
                .unwrap()
                .summary
                .as_ref()
                .unwrap()
                .source_version
                .release_name
                .as_deref(),
            Some("release-tag")
        );
    }
}
