//! Handwritten offline source fixtures; no upstream signatures or archives.
use std::io::{Cursor, Write};

use jiff::civil::{Date, date};
use rulec::{
    Blocklist, Model, RuleBundle, SigmaHqError, Source, content_digest,
    convert_agentic_attack_detections,
    indicator::{
        DiscardReason, IndicatorBundle, IndicatorKind, extract_agentic_attack_csv,
        extract_agentic_attack_indicators,
    },
    read_agentic_attack_version, reason,
};
use zip::{ZipWriter, write::FullFileOptions};

const SHA: &str = "0123456789abcdef0123456789abcdef01234567";
const MTIME: u32 = 1_783_598_400;
const HEADER: &str =
    "type,value,confidence,context,actor,source,source_url,reported,review_by,framework\n";
const SIGMA: &str = "id: synthetic\ntitle: synthetic\nstatus: experimental\nlevel: high\nauthor: Example\nreferences: [https://example.com/report]\ntags: [attack.execution, attack.t1059]\nlogsource: {category: proxy}\ndetection:\n  s: {c-uri: /probe}\n  condition: s\n";

fn archive(files: &[(&str, &[u8])], sha: &str, times: &[Option<u32>]) -> Vec<u8> {
    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    zip.set_comment(sha).unwrap();
    for (index, (path, bytes)) in files.iter().enumerate() {
        let mut options =
            FullFileOptions::default().compression_method(zip::CompressionMethod::Stored);
        if let Some(seconds) = times.get(index).copied().flatten() {
            let mut extra = vec![1];
            extra.extend_from_slice(&seconds.to_le_bytes());
            options
                .add_extra_field(0x5455, extra.into_boxed_slice(), false)
                .unwrap();
        }
        zip.start_file(*path, options).unwrap();
        zip.write_all(bytes).unwrap();
    }
    zip.finish().unwrap().into_inner()
}

fn wrapped(files: &[(&str, &str)]) -> Vec<u8> {
    let names: Vec<_> = files.iter().map(|(p, _)| format!("wrapper/{p}")).collect();
    let entries: Vec<_> = names
        .iter()
        .zip(files)
        .map(|(path, (_, text))| (path.as_str(), text.as_bytes()))
        .collect();
    archive(&entries, SHA, &vec![Some(MTIME); entries.len()])
}

fn convert(files: &[(&str, &str)]) -> rulec::Conversion {
    convert_agentic_attack_detections(&wrapped(files), Some("v-test"), &Blocklist::default())
        .unwrap()
}

fn ip_rule(address: &str, id: u32) -> String {
    format!(
        "alert ip $HOME_NET any -> {address} any (msg:\"synthetic\"; sid:{id}; rev:1; metadata:signature_severity Major;)\n"
    )
}
fn csv(rows: &[&str]) -> String {
    format!("{HEADER}{}\n", rows.join("\n"))
}
fn discard(extraction: &rulec::indicator::Extraction, why: DiscardReason) -> usize {
    extraction
        .summary
        .discarded
        .iter()
        .find(|(reason, _)| *reason == why)
        .map_or(0, |(_, count)| *count)
}

#[test]
fn source_model_names_combinations_order_and_rule_bundle() {
    let source = Source::AgenticAttackDetections;
    let model = Model::AgenticAttackSignature;
    assert_eq!(source.to_string(), "agentic_attack_detections");
    assert_eq!(model.to_string(), "AgenticAttackSignature");
    assert_eq!(source.to_string().parse::<Source>().unwrap(), source);
    assert_eq!(model.to_string().parse::<Model>().unwrap(), model);
    assert_eq!(
        serde_json::to_string(&source).unwrap(),
        "\"agentic_attack_detections\""
    );
    assert_eq!(
        serde_json::to_string(&model).unwrap(),
        "\"AgenticAttackSignature\""
    );
    let sources = [
        Source::EtOpen,
        Source::SigmaHq,
        Source::SigmaHqEmerging,
        source,
    ];
    assert!(sources.windows(2).all(|s| s[0] < s[1]));
    for candidate in sources {
        assert_eq!(model.pairs_with(candidate), candidate == source);
    }
    for other in [
        Model::EtSignature,
        Model::EtPolicySignature,
        Model::SigmaSignature,
    ] {
        assert!(!other.pairs_with(source));
    }
    let converted = convert(&[("new/top/sigma/example.yaml", SIGMA)]);
    let rule = converted.rules.first().unwrap();
    assert_eq!(rule.model(), model);
    assert_eq!(rule.source(), source);
    assert_eq!(rule.severity(), Some("high"));
    assert_eq!(rule.source_rule_id(), "synthetic");
    assert_eq!(rule.author(), Some("Example"));
    assert_eq!(rule.techniques(), ["T1059"]);
    let bundle = RuleBundle::new(source, converted.rules).unwrap();
    assert_eq!(
        RuleBundle::from_bytes(&bundle.to_bytes().unwrap()).unwrap(),
        bundle
    );
    let mut summary = serde_json::to_value(&converted.summary).unwrap();
    summary
        .as_object_mut()
        .unwrap()
        .remove("address_rules_not_in_indicators");
    assert_eq!(
        serde_json::from_value::<rulec::ConversionSummary>(summary)
            .unwrap()
            .address_rules_not_in_indicators,
        0
    );
}

#[test]
fn repository_relative_selection_digest_and_commit_contract() {
    let mut entries = vec![
        ("relocated/sigma/a.yaml".to_owned(), SIGMA.to_owned()),
        ("suricata/b.rules".to_owned(), ip_rule("[8.8.8.8]", 1)),
        ("iocs/indicators.csv".to_owned(), HEADER.to_owned()),
    ];
    for excluded in ["generated", "lab", "tests", "deploy", "waf"] {
        for path in [
            format!("{excluded}/sigma/no.yml"),
            format!("upper/sigma/{excluded}/deep/no.yaml"),
            format!("upper/{excluded}/deeper/suricata/no.rules"),
        ] {
            entries.push((path, "invalid".into()));
        }
    }
    entries.extend([
        ("upper/suricata/deep/no.rules".into(), "invalid".into()),
        ("other/no.yml".into(), "invalid".into()),
    ]);
    let refs: Vec<_> = entries
        .iter()
        .map(|(p, b)| (p.as_str(), b.as_str()))
        .collect();
    let bytes = wrapped(&refs);
    let main = read_agentic_attack_version(&bytes, None).unwrap();
    let tag = read_agentic_attack_version(&bytes, Some("v1")).unwrap();
    assert_eq!(main.order_key.date, date(2026, 7, 9));
    assert_eq!(main.order_key, tag.order_key);
    assert_eq!(tag.version, "v1 (2026-07-09)");
    assert_eq!(tag.release_name.as_deref(), Some("v1"));
    assert_eq!(main.version, "main@0123456 (2026-07-09)");
    assert_eq!(
        main.content_digest,
        content_digest(refs.iter().take(3).copied())
    );
    let renamed: Vec<_> = entries
        .iter()
        .rev()
        .map(|(p, _)| format!("different-wrapper/{p}"))
        .collect();
    let reversed: Vec<_> = renamed
        .iter()
        .zip(entries.iter().rev())
        .map(|(p, (_, b))| (p.as_str(), b.as_bytes()))
        .collect();
    let other = archive(&reversed, SHA, &vec![Some(MTIME); reversed.len()]);
    assert_eq!(
        read_agentic_attack_version(&other, Some("v1"))
            .unwrap()
            .content_digest,
        main.content_digest
    );
    let changed_csv = wrapped(&[
        ("relocated/sigma/a.yaml", SIGMA),
        ("suricata/b.rules", &ip_rule("[8.8.8.8]", 1)),
        ("iocs/indicators.csv", "invalid CSV"),
    ]);
    assert_ne!(
        read_agentic_attack_version(&changed_csv, None)
            .unwrap()
            .content_digest,
        main.content_digest
    );
    let changed_rule = wrapped(&[
        (
            "relocated/sigma/a.yaml",
            &SIGMA.replace("/probe", "/changed"),
        ),
        ("suricata/b.rules", &ip_rule("[8.8.8.8]", 1)),
        ("iocs/indicators.csv", HEADER),
    ]);
    assert_ne!(
        read_agentic_attack_version(&changed_rule, None)
            .unwrap()
            .content_digest,
        main.content_digest
    );
    let converted = convert(&refs);
    assert_eq!(
        converted.summary.accepted.values().sum::<usize>()
            + converted
                .summary
                .dropped
                .values()
                .map(Vec::len)
                .sum::<usize>(),
        2
    );
    let files = [("wrapper/sigma/a.yml", SIGMA.as_bytes())];
    for (sha, times) in [
        ("", vec![Some(MTIME)]),
        ("bad", vec![Some(MTIME)]),
        (
            "g123456789abcdef0123456789abcdef01234567",
            vec![Some(MTIME)],
        ),
        (SHA, vec![None]),
    ] {
        assert!(matches!(
            read_agentic_attack_version(&archive(&files, sha, &times), None),
            Err(SigmaHqError::NoCommitInfo)
        ));
    }
    let files = [
        ("wrapper/sigma/a.yml", SIGMA.as_bytes()),
        ("wrapper/ignored", b"ignored"),
    ];
    for times in [vec![Some(MTIME), None], vec![Some(MTIME), Some(MTIME + 1)]] {
        assert!(matches!(
            read_agentic_attack_version(&archive(&files, SHA, &times), None),
            Err(SigmaHqError::NoCommitInfo)
        ));
    }
}

#[test]
fn rule_reasons_metadata_and_compilation_accounting() {
    let experimental = SIGMA;
    let correlation = "id: correlation\ntitle: correlation\ncorrelation: {type: event_count}\n";
    let mac = SIGMA.replace(
        "{category: proxy}",
        "{product: macos, category: process_creation}",
    );
    let mac_unmapped = SIGMA.replace(
        "{category: proxy}",
        "{product: macos, category: file_delete}",
    );
    let no_input = SIGMA.replace("{category: proxy}", "{product: unsupported}");
    let bad_regex = SIGMA.replace("{c-uri: /probe}", "{c-uri|re: '(?<=a)b'}");
    let modifier = SIGMA.replace("c-uri:", "c-uri|minute:");
    let suricata = "alert http any any -> any any (msg:\"synthetic HTTP\"; http.uri; content:\"/probe\"; sid:2; rev:3; metadata:signature_severity Critical; threshold:type limit, track by_src, count 1, seconds 60;)\n";
    let flowbits = suricata.replace("sid:2", "flowbits:isset,state; sid:3");
    let converted = convert(&[
        ("some/sigma/exp.yml", experimental),
        ("some/sigma/corr.yml", correlation),
        ("other/sigma/mac.yml", &mac),
        ("other/sigma/mac-unmapped.yml", &mac_unmapped),
        ("other/sigma/no.yml", &no_input),
        ("other/sigma/regex.yml", &bad_regex),
        ("other/sigma/mod.yml", &modifier),
        ("new/suricata/accepted.rules", suricata),
        ("new/suricata/state.rules", &flowbits),
    ]);
    assert_eq!(
        converted
            .summary
            .accepted
            .get(&Model::AgenticAttackSignature),
        Some(&3)
    );
    for why in [
        reason::CORRELATION_RULE,
        reason::NO_INPUT_KIND_MACOS,
        reason::NO_INPUT_KIND,
        reason::NEEDS_STATE,
        reason::UNSUPPORTED_REGEX,
        "unsupported_modifier:minute",
    ] {
        assert_eq!(
            converted.summary.dropped_count(why),
            1,
            "{why}: {:?}",
            converted.summary.dropped
        );
    }
    assert_eq!(
        converted.summary.accepted.values().sum::<usize>()
            + converted
                .summary
                .dropped
                .values()
                .map(Vec::len)
                .sum::<usize>(),
        9
    );
    let mac = converted
        .rules
        .iter()
        .find(|r| r.source_rule_path() == Some("other/sigma/mac.yml"))
        .unwrap();
    assert_eq!(mac.model(), Model::AgenticAttackSignature);
    assert_eq!(mac.os(), Some(rulec::Os::Macos));
    assert_eq!(
        converted
            .summary
            .rules_by_kind
            .get("endpoint_macos_process_exec"),
        Some(&1)
    );
    let suricata = converted
        .rules
        .iter()
        .find(|r| r.source_rule_id() == "2")
        .unwrap();
    assert_eq!(suricata.severity(), Some("Critical"));
    assert_eq!(suricata.source_rule_rev(), Some(3));
    assert_eq!(suricata.model(), Model::AgenticAttackSignature);
}

#[test]
fn rules_that_can_never_match_are_kept_and_never_conditions_listed() {
    let never = SIGMA.replace("c-uri: /probe", "NoSuchField: x");
    let negated = never.replace("condition: s\n", "condition: not s\n");
    assert_ne!(never, negated);
    let converted = convert(&[("a/sigma/never.yml", &never), ("a/sigma/not.yml", &negated)]);
    let summary = &converted.summary;
    assert_eq!(converted.rules.len(), 2);
    assert!(summary.dropped.is_empty());
    assert_eq!(summary.partly_never_true, 2);
    assert_eq!(summary.partly_never_true_under_not, 1);
    assert_eq!(
        summary.never_true_under_not,
        [(
            "a/sigma/not.yml".into(),
            [("http".into(), ["NoSuchField".into()].into())].into()
        )]
        .into()
    );
}

#[test]
fn generated_ip_elision_is_exact_complete_and_precedes_indicator_filters() {
    let indicators = csv(&[
        "ipv4,8.8.8.8,low,old,,,,,2000-01-01,",
        "ipv6,2606:4700::1,high,,,,,,2000-01-01,",
        "ipv4,127.0.0.1,medium,,,,,,,",
        "ipv6,2606:4700:0:0:0:0:0:2,high,,,,,,,",
    ]);
    let mut rules = String::new();
    for (address, id) in [
        ("[8.8.8.8,2606:4700::1,127.0.0.1]", 1),
        ("[8.8.8.8,1.1.1.1]", 2),
        ("[!8.8.8.8]", 3),
        ("[8.8.8.8/32]", 4),
        ("8.8.8.8", 5),
        ("[2606:4700::2]", 6),
    ] {
        rules.push_str(&ip_rule(address, id));
    }
    rules.push_str(&ip_rule("[8.8.8.8]", 7).replace("msg:", "flowbits:isset,state; msg:"));
    let manual = ip_rule("[8.8.8.8]", 8);
    let reverse = ip_rule("[2606:4700::1]", 9).replace(
        "$HOME_NET any -> [2606:4700::1]",
        "[2606:4700::1] any -> $HOME_NET",
    );
    let converted = convert(&[
        ("new/suricata/a-ip.rules", &rules),
        ("new/suricata/b-ip.rules", &reverse),
        ("new/suricata/manual.rules", &manual),
        ("iocs/indicators.csv", &indicators),
    ]);
    assert_eq!(
        converted
            .summary
            .dropped_count(reason::GENERATED_FROM_INDICATORS),
        2
    );
    assert_eq!(converted.summary.address_rules_not_in_indicators, 2);
    // The manual rule, partial CSV mismatch and differently spelled IPv6 survive.
    for id in ["2", "5", "6", "8"] {
        assert!(
            converted
                .rules
                .iter()
                .any(|rule| rule.source_rule_id() == id),
            "{id}: {:?}",
            converted.summary.dropped
        );
    }
    assert_eq!(converted.summary.dropped_count(reason::NEEDS_STATE), 1);
    assert_eq!(
        converted.summary.accepted.values().sum::<usize>()
            + converted
                .summary
                .dropped
                .values()
                .map(Vec::len)
                .sum::<usize>(),
        9
    );
}

/// `ip6` and `icmpv6` rules convert as they do for ET Open, and only `ip`
/// rules are candidates for replacement by indicators.
#[test]
fn ip6_and_icmpv6_rules_convert_without_counting_as_address_rules() {
    let indicators = csv(&["ipv6,2606:4700::1,high,,,,,,2000-01-01,"]);
    let rules = [
        ip_rule("[2606:4700::1]", 1).replace("alert ip ", "alert ip6 "),
        ip_rule("[2606:4700::9]", 2).replace("alert ip ", "alert ip6 "),
        ip_rule("[2606:4700::1]", 3).replace("alert ip ", "alert icmpv6 "),
    ]
    .concat();
    let converted = convert(&[
        ("new/suricata/a-ip.rules", &rules),
        ("iocs/indicators.csv", &indicators),
    ]);
    assert!(converted.summary.dropped.is_empty());
    assert_eq!(converted.summary.address_rules_not_in_indicators, 0);
    let ids: Vec<_> = converted.rules.iter().map(|r| r.source_rule_id()).collect();
    assert_eq!(ids, ["1", "2", "3"]);
}

#[test]
fn missing_malformed_and_row_invalid_csv_never_cause_partial_elision() {
    let rule = ip_rule("[8.8.8.8]", 1);
    let malformed = format!("{HEADER}ipv4,8.8.8.8,high,,,,,,,\n\"unterminated");
    let late_row_failure = format!("{HEADER}ipv4,8.8.8.8,high,,,,,,,\nshort,row\n");
    for csv_bytes in [
        None,
        Some("invalid headers"),
        Some(malformed.as_str()),
        Some(late_row_failure.as_str()),
    ] {
        let mut files = vec![("suricata/a-ip.rules", rule.as_str())];
        if let Some(csv) = csv_bytes {
            files.push(("iocs/indicators.csv", csv));
        }
        let converted = convert(&files);
        assert_eq!(converted.summary.address_rules_not_in_indicators, 1);
        assert_eq!(
            converted
                .summary
                .dropped_count(reason::GENERATED_FROM_INDICATORS),
            0
        );
        assert_eq!(converted.rules.len(), 1);
        let zip = wrapped(&files);
        assert!(extract_agentic_attack_indicators(&zip, date(2026, 12, 7), None).is_err());
        let expected = content_digest(files.iter().copied());
        assert_eq!(converted.summary.source_version.content_digest, expected);
    }
    let csv = csv(&["ipv4,8.8.8.8,high,,,,,,,", "ipv4,not-ip,high,,,,,,,"]);
    let converted = convert(&[
        ("suricata/a-ip.rules", &rule),
        ("iocs/indicators.csv", &csv),
    ]);
    assert_eq!(
        converted
            .summary
            .dropped_count(reason::GENERATED_FROM_INDICATORS),
        1
    );
    let extraction = extract_agentic_attack_csv(csv.as_bytes(), date(2026, 12, 7), None).unwrap();
    assert_eq!(discard(&extraction, DiscardReason::KindMismatch), 1);
    // Corrupt the actual CSV member while leaving the central directory readable.
    let mut damaged = wrapped(&[("sigma/a.yml", SIGMA), ("iocs/indicators.csv", &csv)]);
    let offset = damaged
        .windows(HEADER.len())
        .position(|w| w == HEADER.as_bytes())
        .unwrap();
    *damaged.get_mut(offset).unwrap() = b'X';
    assert!(convert_agentic_attack_detections(&damaged, None, &Blocklist::default()).is_err());
    assert!(read_agentic_attack_version(&damaged, None).is_err());
    assert!(extract_agentic_attack_indicators(&damaged, date(2026, 12, 7), None).is_err());
}

#[test]
fn late_csv_encoding_errors_never_elide_rules_or_return_partial_indicators() {
    let rule = ip_rule("[8.8.8.8]", 1);
    // Validate every column, including `reported`, which is not retained.
    for column in 0..10 {
        let mut bytes = format!("{HEADER}ipv4,8.8.8.8,high,,,,,,,\n").into_bytes();
        let mut fields = [
            "domain",
            "evil.example.com",
            "high",
            "",
            "",
            "",
            "",
            "",
            "",
            "",
        ]
        .map(|field| field.as_bytes().to_vec());
        fields.get_mut(column).unwrap().push(0xff);
        bytes.extend(fields.join(&b','));
        bytes.push(b'\n');
        let files = [
            ("wrapper/suricata/a-ip.rules", rule.as_bytes()),
            ("wrapper/iocs/indicators.csv", bytes.as_slice()),
        ];
        let zip = archive(&files, SHA, &[Some(MTIME); 2]);
        let converted =
            convert_agentic_attack_detections(&zip, None, &Blocklist::default()).unwrap();
        assert_eq!(converted.rules.len(), 1, "column {column}");
        assert_eq!(converted.summary.address_rules_not_in_indicators, 1);
        assert_eq!(
            converted
                .summary
                .dropped_count(reason::GENERATED_FROM_INDICATORS),
            0
        );
        assert_eq!(
            converted.summary.source_version.content_digest,
            content_digest([
                ("suricata/a-ip.rules", rule.as_bytes()),
                ("iocs/indicators.csv", bytes.as_slice()),
            ])
        );
        assert!(extract_agentic_attack_csv(&bytes, date(2026, 12, 7), None).is_err());
        assert!(extract_agentic_attack_indicators(&zip, date(2026, 12, 7), None).is_err());
    }
}

#[test]
fn csv_filters_scores_context_winner_bundle_and_matching() {
    let rows = csv(&[
        "domain,EVIL.example.com.,medium,first,actor1,source1,https://example.com/1,2026-01-01,,framework1",
        "domain,evil.example.com,high,winner,actor2,source2,https://example.com/2,2026-01-01,2026-12-07,framework2",
        "domain,*.evil.example.com,high,tie,actor3,source3,https://example.com/3,2026-01-01,,framework3",
        "domain,old.example.com,high,,,,,,2026-12-06,",
        "domain,future.example.com,medium,,,,,,2026-12-08,",
        "domain,low.example.com,low,,,,,,,",
        "domain,unknown.example.com,other,,,,,,,",
        "domain,date.example.com,high,,,,,,2026-02-30,",
        "domain,date.example.com,high,,,,,,2026-1-1,",
        "file_hash,abc,high,,,,,,,",
        "uri_string,abc,high,,,,,,,",
        "domain,com,high,,,,,,,",
        "ipv4,127.0.0.1,high,,,,,,,",
        "ipv4,2606:4700::1,high,,,,,,,",
        "ipv6,2606:4700::1,high,,,,,,,",
        "user_agent,  Probe/1  ,medium,,,,,,2026-12-07,",
        "user_agent,probe/1,high,,,,,,,",
        "url,https://EXAMPLE.com/a/../b,high,,,,,,,",
    ]);
    let extraction = extract_agentic_attack_csv(rows.as_bytes(), date(2026, 12, 7), None).unwrap();
    assert_eq!(
        extraction.summary.accepted.get(&IndicatorKind::Domain),
        Some(&2)
    );
    assert_eq!(
        extraction.summary.accepted.get(&IndicatorKind::UserAgent),
        Some(&2)
    );
    for (why, count) in [
        (DiscardReason::Duplicate, 2),
        (DiscardReason::Expired, 1),
        (DiscardReason::LowConfidence, 1),
        (DiscardReason::UnknownConfidence, 1),
        (DiscardReason::InvalidReviewBy, 2),
        (DiscardReason::UnsupportedKind("file_hash".into()), 1),
        (DiscardReason::UnsupportedKind("uri_string".into()), 1),
        (DiscardReason::ForbiddenDomain, 1),
        (DiscardReason::ForbiddenIndicator, 1),
        (DiscardReason::KindMismatch, 1),
    ] {
        assert_eq!(discard(&extraction, why.clone()), count, "{why:?}");
    }
    assert_eq!(
        extraction.summary.accepted.values().sum::<usize>()
            + extraction
                .summary
                .discarded
                .iter()
                .map(|(_, n)| n)
                .sum::<usize>(),
        18
    );
    let restored = IndicatorBundle::from_bytes(&extraction.bundle.to_bytes().unwrap()).unwrap();
    assert_eq!(restored, extraction.bundle);
    let matcher = restored.matcher();
    let matches = matcher.match_domain("sub.evil.example.com");
    let winner = matches.first().unwrap();
    assert_eq!(winner.score, Some(75));
    assert_eq!(winner.reference.as_deref(), Some("winner"));
    assert_eq!(winner.framework.as_deref(), Some("framework2"));
    assert_eq!(winner.actor.as_deref(), Some("actor2"));
    assert_eq!(winner.source.as_deref(), Some("source2"));
    assert_eq!(winner.source_url.as_deref(), Some("https://example.com/2"));
    assert_eq!(winner.review_by.as_deref(), Some("2026-12-07"));
    assert_eq!(
        matcher.match_user_agent(" Probe/1 ").unwrap().score,
        Some(50)
    );
    assert_eq!(matcher.match_user_agent("probe/1").unwrap().score, Some(75));
    assert!(matcher.match_user_agent("PROBE/1").is_none());
    assert_eq!(
        matcher.match_http_url("example.com", "/b").unwrap().score,
        Some(75)
    );
    assert_eq!(matcher.match_ip("2606:4700::1".parse().unwrap()).len(), 1);
    let same =
        extract_agentic_attack_csv(rows.as_bytes(), date(2026, 12, 7), Some(&restored)).unwrap();
    assert_eq!((same.summary.added, same.summary.removed), (0, 0));
    let tomorrow =
        extract_agentic_attack_csv(rows.as_bytes(), date(2026, 12, 8), Some(&restored)).unwrap();
    assert_eq!(discard(&tomorrow, DiscardReason::Expired), 3);
    let zip = wrapped(&[("sigma/a.yml", SIGMA), ("iocs/indicators.csv", &rows)]);
    assert_eq!(
        extract_agentic_attack_indicators(&zip, date(2026, 12, 7), None)
            .unwrap()
            .bundle,
        restored
    );
}

#[test]
fn malformed_csv_is_atomic_and_quoted_context_is_preserved() {
    for bad in [
        "",
        "type,value\nipv4,8.8.8.8\n",
        &format!("{HEADER}ipv4,8.8.8.8,high\n"),
        &format!("{HEADER}domain,evil.example.com,high,\"unterminated"),
        &format!("{HEADER}domain,evil.example.com,high,un\"quoted,,,,,,"),
    ] {
        assert!(extract_agentic_attack_csv(bad.as_bytes(), date(2026, 12, 7), None).is_err());
    }
    let good = format!(
        "{HEADER}domain,evil.example.com,high,\"quoted, multiline\nwith \"\"quote\"\"\",a,s,u,,2026-12-07,f\r\n"
    );
    let result = extract_agentic_attack_csv(good.as_bytes(), date(2026, 12, 7), None).unwrap();
    assert_eq!(
        result
            .bundle
            .indicators()
            .first()
            .unwrap()
            .reference
            .as_deref(),
        Some("quoted, multiline\nwith \"quote\"")
    );
    assert!(rulec::indicator::builtin_definition("agentic_attack_indicators").is_none());
    let _: Date = date(2026, 12, 7);
}

#[test]
fn sha256_rows_remain_unsupported_by_agentic_adapter() {
    let hash = "ab".repeat(32);
    let rows = csv(&[
        &format!("file_hash,{hash},high,,,,,,,"),
        &format!("sha256_hash,{hash},high,,,,,,,"),
    ]);
    let result = extract_agentic_attack_csv(rows.as_bytes(), date(2026, 12, 7), None).unwrap();
    assert!(result.bundle.indicators().is_empty());
    for kind in ["file_hash", "sha256_hash"] {
        assert_eq!(
            discard(&result, DiscardReason::UnsupportedKind(kind.to_owned())),
            1
        );
    }
}
