//! Offline archives and synthetic rules.

mod common;

use std::{
    io::{Cursor, Write},
    net::{IpAddr, Ipv4Addr},
};

use common::{TestEvent, matched_ids};
use giganto_client::{
    RawEventKind,
    ingest::{
        endpoint::OsFamily,
        network::{CaptureOrigin, Conn, Dns, DnsRecordData, DnsResourceRecord, Http, Tls},
    },
};
use jiff::civil::date;
use rulec::{
    Blocklist, Conversion, FieldStatus, Model, Os, SigmaHqError, Source, VERSION,
    catalog_field_prefixes, catalog_fields, compile, content_digest,
    convert_agentic_attack_detections, convert_sigma_hq, convert_sigma_hq_emerging, field_status,
    read_sigma_hq_emerging_version, read_sigma_hq_version, reason, unknown_fields,
};
use zip::{ZipWriter, write::FullFileOptions};

const SHA: &str = "0123456789abcdef0123456789abcdef01234567";
const VERSION_TEXT: &str =
    "Release Date: 2026-07-09\nLabel: r2026-04-01-50-g552f3fee4\nCommit-Hash: ignored\n";
const MTIME: u32 = 1_783_598_400; // A timestamp on 2026-07-09 UTC.

fn archive(files: &[(&str, &[u8])], comment: &str, mtimes: &[Option<u32>]) -> Vec<u8> {
    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    zip.set_comment(comment).unwrap();
    for (index, (name, bytes)) in files.iter().enumerate() {
        let mut options = FullFileOptions::default();
        if let Some(seconds) = mtimes.get(index).copied().flatten() {
            let mut extra = vec![1];
            extra.extend_from_slice(&seconds.to_le_bytes());
            options
                .add_extra_field(0x5455, extra.into_boxed_slice(), false)
                .unwrap();
        }
        zip.start_file(*name, options).unwrap();
        zip.write_all(bytes).unwrap();
    }
    zip.finish().unwrap().into_inner()
}

fn release(files: &[(&str, &str)]) -> Vec<u8> {
    let mut files: Vec<_> = files.iter().map(|(p, t)| (*p, t.as_bytes())).collect();
    files.push(("version.txt", VERSION_TEXT.as_bytes()));
    archive(&files, "", &[])
}

fn source_rule(id: &str, logsource: &str, detection: &str) -> String {
    format!("id: {id}\ntitle: synthetic {id}\nlogsource: {logsource}\ndetection:\n{detection}")
}

fn simple(id: &str, logsource: &str, fields: &str, condition: &str) -> String {
    source_rule(
        id,
        logsource,
        &format!("  selection: {fields}\n  condition: {condition}\n"),
    )
}

fn convert_one(text: &str) -> Conversion {
    convert_sigma_hq(
        &release(&[("rules/synthetic.yml", text)]),
        None,
        &Blocklist::default(),
    )
    .unwrap()
}

fn assert_accepted(conversion: &Conversion, expected: usize) {
    assert_eq!(
        conversion.rules.len(),
        expected,
        "{:?}",
        conversion.summary.dropped
    );
    for rule in &conversion.rules {
        assert!(unknown_fields(rule).unwrap().is_empty());
    }
    let compiled = compile(conversion.rules.clone()).unwrap();
    assert!(compiled.stats().excluded().is_empty());
}

#[test]
fn scope_status_wrapper_digest_and_version_only_parity() {
    let rule = simple("r", "{category: proxy}", "{c-uri: /example}", "selection");
    let deprecated = format!("{rule}status: deprecated\n");
    let unsupported = format!("{rule}status: unsupported\n");
    let files = [
        ("rules/network/a.yml", rule.as_str()),
        ("rules/network/b.yaml", deprecated.as_str()),
        ("rules/c.yml", unsupported.as_str()),
        ("rules/deprecated/x.yml", "invalid"),
        ("rules/windows/deprecated/x.yml", "invalid"),
        ("deprecated/x.yml", "invalid"),
        ("rules-threat-hunting/x.yml", "invalid"),
        ("rules-placeholder/x.yml", "invalid"),
        ("rules-compliance/x.yml", "invalid"),
        ("rules-emerging-threats/x.yml", "invalid"),
        ("rules/x.txt", "invalid"),
    ];
    let bytes = release(&files);
    let converted = convert_sigma_hq(&bytes, Some("r2026-07-01"), &Blocklist::default()).unwrap();
    assert_accepted(&converted, 1);
    assert!(converted.summary.dropped.is_empty());
    let v = read_sigma_hq_version(&bytes, Some("r2026-07-01")).unwrap();
    assert_eq!(converted.summary.source_version, v);
    assert_eq!(v.version, "r2026-04-01-50-g552f3fee4 (2026-07-09)");
    assert_eq!(v.release_name.as_deref(), Some("r2026-07-01"));
    assert_eq!(v.order_key.date, date(2026, 7, 9));
    assert_eq!(v.order_key.number, None);
    assert_eq!(
        v.content_digest,
        content_digest([
            ("network/a.yml", rule.as_bytes()),
            ("network/b.yaml", deprecated.as_bytes()),
            ("c.yml", unsupported.as_bytes())
        ])
    );
    let wrapped: Vec<_> = files
        .iter()
        .map(|(p, t)| (format!("sigma-any/{p}"), t.as_bytes()))
        .chain(std::iter::once((
            "sigma-any/version.txt".into(),
            VERSION_TEXT.as_bytes(),
        )))
        .collect();
    let refs: Vec<_> = wrapped.iter().map(|(p, t)| (p.as_str(), *t)).collect();
    let bytes = archive(&refs, "", &[]);
    let wrapped = convert_sigma_hq(&bytes, None, &Blocklist::default()).unwrap();
    assert_eq!(wrapped.rules, converted.rules);
    assert_eq!(
        wrapped.summary.source_version.content_digest,
        v.content_digest
    );
    assert_eq!(wrapped.summary.source_version.release_name, None);
}

#[test]
fn emerging_uses_comment_and_utc_timestamp_and_hashes_only_its_subtree() {
    let rule = simple(
        "r",
        "{category: dns}",
        "{query: example.invalid}",
        "selection",
    );
    let make = |root: &str, contents: &str, outside: &str| {
        let a = format!("{root}rules-emerging-threats/test/a.yaml");
        let b = format!("{root}rules/outside.yml");
        archive(
            &[(&a, contents.as_bytes()), (&b, outside.as_bytes())],
            SHA,
            &[Some(MTIME), Some(MTIME)],
        )
    };
    let a = make("sigma-master/", &rule, "outside");
    let b = make("sigma-sha/", &rule, "changed outside");
    let c = make("", &rule, "outside");
    let v = read_sigma_hq_emerging_version(&a).unwrap();
    assert_eq!(v.version, "master@0123456 (2026-07-09)");
    assert_eq!(v.order_key.date, date(2026, 7, 9));
    assert_eq!(v.order_key.number, None);
    assert_eq!(v.release_name, None);
    assert_eq!(v, read_sigma_hq_emerging_version(&b).unwrap());
    assert_eq!(v, read_sigma_hq_emerging_version(&c).unwrap());
    let converted = convert_sigma_hq_emerging(&a, &Blocklist::default()).unwrap();
    assert_eq!(converted.summary.source_version, v);
    assert_eq!(converted.summary.source, Source::SigmaHqEmerging);
    assert_eq!(converted.rules[0].source(), Source::SigmaHqEmerging);
    assert_accepted(&converted, 1);
    assert_ne!(
        v.content_digest,
        read_sigma_hq_emerging_version(&make("", &format!("{rule}# changed\n"), "outside"))
            .unwrap()
            .content_digest
    );
}

fn same_archive_error(bytes: &[u8], emerging: bool) -> String {
    let (version, conversion) = if emerging {
        (
            read_sigma_hq_emerging_version(bytes),
            convert_sigma_hq_emerging(bytes, &Blocklist::default()),
        )
    } else {
        (
            read_sigma_hq_version(bytes, None),
            convert_sigma_hq(bytes, None, &Blocklist::default()),
        )
    };
    let a = version.unwrap_err();
    let b = conversion.unwrap_err();
    assert_eq!(std::mem::discriminant(&a), std::mem::discriminant(&b));
    assert_eq!(a.to_string(), b.to_string());
    a.to_string()
}

#[test]
fn emerging_rejects_timestamps_without_the_central_mtime_flag() {
    let original = archive(
        &[("rules-emerging-threats/a.yml", b"bad rule")],
        SHA,
        &[Some(MTIME)],
    );
    assert!(read_sigma_hq_emerging_version(&original).is_ok());
    let mut timestamp = vec![0x55, 0x54, 5, 0, 1];
    timestamp.extend_from_slice(&MTIME.to_le_bytes());
    let offsets: Vec<_> = original
        .windows(timestamp.len())
        .enumerate()
        .filter_map(|(offset, bytes)| (bytes == timestamp).then_some(offset + 4))
        .collect();
    assert_eq!(offsets.len(), 2);
    for flags in [0, 2] {
        // The central header is authoritative even with a valid local mtime.
        for local_flags in [1, flags] {
            let mut bytes = original.clone();
            *bytes.get_mut(*offsets.first().unwrap()).unwrap() = local_flags;
            *bytes.get_mut(*offsets.last().unwrap()).unwrap() = flags;
            assert!(matches!(
                read_sigma_hq_emerging_version(&bytes),
                Err(SigmaHqError::NoCommitInfo)
            ));
            assert!(matches!(
                convert_sigma_hq_emerging(&bytes, &Blocklist::default()),
                Err(SigmaHqError::NoCommitInfo)
            ));
        }
    }
}

#[test]
fn oversized_selected_members_fail_both_apis_but_outside_members_are_ignored() {
    let oversized = vec![b'x'; 8 * 1024 * 1024 + 1];
    for (path, emerging) in [
        ("rules/large.yml", false),
        ("version.txt", false),
        ("rules-emerging-threats/large.yml", true),
    ] {
        let bytes = archive(
            &[("rules/a.yml", b"x"), (path, &oversized)],
            SHA,
            &[Some(MTIME); 2],
        );
        let message = same_archive_error(&bytes, emerging);
        assert!(message.contains("uncompressed data exceeds"), "{message}");
        assert!(message.contains(path), "{message}");
    }
    let rule = simple("r", "{category: proxy}", "{c-uri: /example}", "selection");
    let bytes = archive(
        &[
            ("rules/a.yml", rule.as_bytes()),
            ("version.txt", VERSION_TEXT.as_bytes()),
            ("outside.yml", &oversized),
        ],
        "",
        &[],
    );
    let conversion = convert_sigma_hq(&bytes, None, &Blocklist::default()).unwrap();
    assert_accepted(&conversion, 1);
    assert_eq!(
        read_sigma_hq_version(&bytes, None).unwrap(),
        conversion.summary.source_version
    );
}

#[test]
fn archive_errors_follow_required_priority_for_both_apis() {
    for emerging in [false, true] {
        assert!(same_archive_error(b"not a zip", emerging).contains("cannot read the zip"));
        assert!(
            same_archive_error(&archive(&[("outside.yml", b"x")], "", &[]), emerging)
                .contains("no rule files")
        );
    }
    let path = "rules/a.yml";
    for version in [
        None,
        Some("Label: label"),
        Some("Release Date: 2026-07-09"),
        Some("Label: label\nRelease Date: 2026-7-9"),
        Some("Label: label\nRelease Date: 2026-02-30"),
    ] {
        let mut files = vec![(path, b"bad rule".as_slice())];
        if let Some(text) = version {
            files.push(("version.txt", text.as_bytes()));
        }
        assert!(
            same_archive_error(&archive(&files, "", &[]), false).contains("no version information")
        );
    }
    let files = [
        (
            "sigma-master/rules-emerging-threats/a.yml",
            b"bad rule".as_slice(),
        ),
        ("sigma-master/README", b"x".as_slice()),
    ];
    for (comment, times) in [
        ("", vec![Some(MTIME); 2]),
        ("01234", vec![Some(MTIME); 2]),
        (
            "z123456789abcdef0123456789abcdef01234567",
            vec![Some(MTIME); 2],
        ),
        (SHA, vec![Some(MTIME), Some(MTIME + 1)]),
        (SHA, vec![Some(MTIME), None]),
    ] {
        assert!(
            same_archive_error(&archive(&files, comment, &times), true)
                .contains("exactly as downloaded from GitHub, unmodified")
        );
    }
    assert!(matches!(
        read_sigma_hq_emerging_version(&release(&[
            ("rules/a.yml", "bad"),
            ("rules-emerging-threats/a.yml", "bad")
        ])),
        Err(SigmaHqError::NoCommitInfo)
    ));
}

#[test]
fn fieldref_both_sides_map_and_unmapped_reference_is_never() {
    let good = simple(
        "ref",
        "{product: windows, category: process_creation}",
        "{Image|fieldref: ParentImage}",
        "selection",
    );
    let c = convert_one(&good);
    assert_accepted(&c, 1);
    let compiled = compile(c.rules).unwrap();
    let event = TestEvent::new(RawEventKind::ProcessCreate)
        .os(OsFamily::Windows)
        .text("image", &["same"])
        .text("parent_image", &["SAME"]);
    assert_eq!(matched_ids(&compiled, &event, &[]), ["ref"]);
    let event = TestEvent::new(RawEventKind::ProcessCreate)
        .os(OsFamily::Windows)
        .text("image", &["same"])
        .text("parent_image", &["different"]);
    assert!(matched_ids(&compiled, &event, &[]).is_empty());
    let missing = good.replace("ParentImage", "NoSuchField").replace(
        "condition: selection",
        "other: {Image: x}\n  condition: selection or other",
    );
    let c = convert_one(&missing);
    assert_accepted(&c, 1);
    assert_eq!(c.summary.partly_never_true, 1);
    assert_eq!(c.summary.unmapped_fields.get("NoSuchField"), Some(&1));
    assert!(matched_ids(&compile(c.rules).unwrap(), &event, &[]).is_empty());
}

#[test]
fn added_conditions_guard_ps_channels_event_ids_and_registry_types() {
    for (category, id) in [("ps_module", 4103), ("ps_script", 4104)] {
        for condition in [
            "1 of them",
            "all of them",
            "1 of sel*",
            "selection",
            "[selection, '1 of sel*']",
        ] {
            let rule = simple(
                "ps",
                &format!("{{product: windows, category: {category}}}"),
                "{ScriptBlockText|contains: needle}",
                condition,
            );
            let c = convert_one(&rule);
            assert_accepted(&c, if category == "ps_script" { 2 } else { 1 });
            let compiled = compile(c.rules).unwrap();
            for channel in [
                "Microsoft-Windows-PowerShell/Operational",
                "PowerShellCore/Operational",
                "Other",
            ] {
                for event_id in [id, 1] {
                    for value in ["needle", "other"] {
                        let event = TestEvent::new(RawEventKind::WindowsEventLog)
                            .os(OsFamily::Windows)
                            .text("channel", &[channel])
                            .int("event_id", event_id)
                            .text("event_data.ScriptBlockText", &[value]);
                        assert_eq!(
                            !matched_ids(&compiled, &event, &[]).is_empty(),
                            channel != "Other" && event_id == id && value == "needle",
                            "{category} {condition} {channel} {event_id} {value}"
                        );
                    }
                }
            }
        }
    }
    for (category, allowed) in [
        ("registry_add", vec!["CreateKey"]),
        ("registry_delete", vec!["DeleteKey", "DeleteValue"]),
    ] {
        let c = convert_one(&simple(
            "reg",
            &format!("{{product: windows, category: {category}}}"),
            "{TargetObject: target}",
            "1 of them",
        ));
        assert_accepted(&c, 1);
        let compiled = compile(c.rules).unwrap();
        for event_type in ["CreateKey", "DeleteKey", "DeleteValue", "SetValue"] {
            let event = TestEvent::new(RawEventKind::RegistryObjectAddDel)
                .os(OsFamily::Windows)
                .text("event_type", &[event_type])
                .text("target_object", &["target"]);
            assert_eq!(
                !matched_ids(&compiled, &event, &[]).is_empty(),
                allowed.contains(&event_type)
            );
        }
    }
}

#[test]
fn added_conditions_preserve_them_exclusions_and_explicit_auxiliary_references() {
    for (condition, expected) in [
        ("1 of them", [true, true, true, false, false, true]),
        ("all of them", [false, false, true, false, false, true]),
        (
            "[all of them, _aux]",
            [false, true, true, false, true, true],
        ),
        ("all of *", [false, false, false, false, false, true]),
        ("all of _*", [false, true, false, false, true, true]),
        ("_aux", [false, true, false, false, true, true]),
    ] {
        for (logsource, kind, field, guarded) in [
            (
                "{product: windows, category: process_creation}",
                RawEventKind::ProcessCreate,
                "command_line",
                false,
            ),
            (
                "{product: windows, service: security}",
                RawEventKind::WindowsEventLog,
                "event_data.CommandLine",
                true,
            ),
        ] {
            let rule = source_rule(
                "aux",
                logsource,
                &format!(
                    "  selection: {{CommandLine|contains: needle}}\n  _aux: {{CommandLine|contains: other}}\n  secondary: {{CommandLine|contains: second}}\n  condition: {condition}\n"
                ),
            );
            let conversion = convert_one(&rule);
            assert_accepted(&conversion, 1);
            let compiled = compile(conversion.rules).unwrap();
            for (value, matches) in [
                "needle",
                "needle other",
                "needle second",
                "neither",
                "other",
                "needle other second",
            ]
            .into_iter()
            .zip(expected)
            {
                for channel in ["Security", "System"] {
                    let event = TestEvent::new(kind)
                        .os(OsFamily::Windows)
                        .text(field, &[value])
                        .text("channel", &[channel]);
                    assert_eq!(
                        !matched_ids(&compiled, &event, &[]).is_empty(),
                        matches && (!guarded || channel == "Security"),
                        "{logsource} {condition} {value} {channel}"
                    );
                }
            }
        }
    }
}

#[test]
fn never_counts_follow_referenced_identifiers_and_not_parity() {
    let logsource = "{product: windows, category: process_creation}";
    for (condition, partly, under_not) in [
        ("selection", 0, 0),
        ("selection and not filter", 1, 1),
        ("absent or not not filter", 1, 0),
        ("selection or filter or not filter", 1, 1),
        ("absent or (1 of filter*)", 1, 0),
    ] {
        let rule = source_rule(
            "r",
            logsource,
            &format!(
                "  selection: {{Image: image}}\n  absent: {{Image: other}}\n  filter: {{NoSuchField: first, NoSuchField|contains: second}}\n  condition: {condition}\n"
            ),
        );
        let c = convert_one(&rule);
        assert_accepted(&c, 1);
        assert_eq!(c.summary.partly_never_true, partly, "{condition}");
        assert_eq!(
            c.summary.partly_never_true_under_not, under_not,
            "{condition}"
        );
        assert_eq!(c.summary.unmapped_fields.get("NoSuchField"), Some(&1));
        let event = TestEvent::new(RawEventKind::ProcessCreate)
            .os(OsFamily::Windows)
            .text("image", &["image"]);
        let compiled = compile(c.rules).unwrap();
        assert_eq!(
            !matched_ids(&compiled, &event, &[]).is_empty(),
            under_not == 1 || partly == 0
        );
        for m in compiled.matcher().matches(&event, &[]).unwrap() {
            assert!(!m.fields().contains(&"NoSuchField"));
        }
    }
    let list = source_rule(
        "list",
        logsource,
        "  selection:\n    - NoSuchField: x\n    - Image: image\n  condition: selection\n",
    );
    let c = convert_one(&list);
    assert_eq!(c.summary.partly_never_true, 1);
    assert_eq!(c.summary.partly_never_true_under_not, 0);
    assert_accepted(&c, 1);
}

#[test]
fn journald_keywords_and_named_fields_and_audit_prefixes() {
    let keywords = source_rule(
        "keywords",
        "{product: linux, service: auth}",
        "  selection: ['failed login', 'bad password']\n  condition: selection\n",
    );
    let c = convert_one(&keywords);
    assert_accepted(&c, 1);
    assert_eq!(c.rules[0].os(), Some(Os::Linux));
    let compiled = compile(c.rules).unwrap();
    for facility in ["4", "10", "9"] {
        let event = TestEvent::new(RawEventKind::Journald)
            .os(OsFamily::Linux)
            .text("fields.MESSAGE", &["a FAILED LOGIN attempt"])
            .text("fields.SYSLOG_FACILITY", &[facility]);
        assert_eq!(
            !matched_ids(&compiled, &event, &[]).is_empty(),
            facility != "9"
        );
    }
    for (logsource, fields, expected) in [
        ("{product: linux}", "{MESSAGE: x}", None),
        (
            "{product: linux, service: auditd}",
            "{type: EXECVE, a0: command}",
            Some(vec!["record_type", "fields.a0"]),
        ),
        (
            "{product: windows, service: security}",
            "{EventID: 1, Channel: Security, Provider_Name: P, Computer: C, Level: 2, Task: 3, Opcode: 4, Version: 5, EventRecordID: 6, CommandLine: x}",
            Some(vec![
                "event_id",
                "channel",
                "provider",
                "computer",
                "level",
                "task",
                "opcode",
                "version",
                "record_id",
                "event_data.CommandLine",
            ]),
        ),
    ] {
        // Negated, so the rule with only an unmapped field can match.
        let condition = if expected.is_some() {
            "selection"
        } else {
            "not selection"
        };
        let c = convert_one(&simple("r", logsource, fields, condition));
        assert_accepted(&c, 1);
        let json = serde_json::to_string(&c.rules[0]).unwrap();
        if let Some(fields) = expected {
            for field in fields {
                assert!(json.contains(&format!("\"{field}\"")), "{json}");
            }
        } else {
            assert_eq!(c.summary.unmapped_fields.get("MESSAGE"), Some(&1));
        }
    }
}

#[test]
fn dropped_reasons_paths_and_priority() {
    let mut cases = vec![
        (
            "blocked",
            simple("blocked", "{product: macos}", "{x|minute: 1}", "selection"),
            reason::BLOCKLIST,
        ),
        (
            "format",
            "id: format\ntitle: x\nlogsource: {category: proxy}\ndetection: bad\n".into(),
            reason::FORMAT_ERROR,
        ),
        (
            "correlation",
            "id: correlation\ntitle: x\ncorrelation: {type: event_count}\n".into(),
            reason::CORRELATION_RULE,
        ),
        (
            "mac",
            simple("mac", "{product: macos}", "{x|minute: 1}", "selection"),
            reason::NO_INPUT_KIND_MACOS,
        ),
        (
            "mac-mapped",
            simple(
                "mac-mapped",
                "{product: macos, category: process_creation}",
                "{Image|minute: 1}",
                "selection",
            ),
            "unsupported_modifier:minute",
        ),
        (
            "kube",
            simple(
                "kube",
                "{product: kubernetes, service: audit}",
                "{x: y}",
                "selection",
            ),
            reason::NO_INPUT_KIND,
        ),
        (
            "registry",
            simple(
                "registry",
                "{product: windows, category: registry_event}",
                "{x: y}",
                "selection",
            ),
            reason::NO_INPUT_KIND,
        ),
        (
            "modifier",
            simple(
                "modifier",
                "{category: proxy}",
                "{Unknown|minute: 1}",
                "selection",
            ),
            "unsupported_modifier:minute",
        ),
        (
            "placeholder",
            simple(
                "placeholder",
                "{category: proxy}",
                "{c-uri|expand: '%missing%'}",
                "selection",
            ),
            reason::PLACEHOLDER_VALUE_MISSING,
        ),
        (
            "keywords",
            source_rule(
                "keywords",
                "{category: webserver}",
                "  selection: [keyword]\n  condition: selection\n",
            ),
            reason::KEYWORDS_WITHOUT_FIELD,
        ),
        (
            "regex",
            simple(
                "regex",
                "{category: proxy}",
                "{c-uri|re: '(x)\\1'}",
                "selection",
            ),
            reason::UNSUPPORTED_REGEX,
        ),
        (
            "missing-title",
            "id: missing-title\n".into(),
            reason::MISSING_ATTRIBUTE,
        ),
    ];
    // The first unsupported name in document order wins; it also wins over placeholders.
    cases.push((
        "first-mod",
        simple(
            "first-mod",
            "{category: proxy}",
            "{c-uri|expand: '%missing%', Unknown|minute: 1, Other|hour: 2}",
            "selection",
        ),
        "unsupported_modifier:minute",
    ));
    cases.push((
        "bad-and-mac",
        simple("bad-and-mac", "{product: macos}", "{x: []}", "selection"),
        reason::FORMAT_ERROR,
    ));
    let mut files: Vec<_> = cases
        .iter()
        .map(|(name, body, _)| (format!("rules/{name}.yml"), body.clone()))
        .collect();
    files.push(("rules/no-id.yml".into(), "title: no id\n".into()));
    files.push(("rules/bad-yaml.yml".into(), "id: [unterminated".into()));
    files.push((
        "rules/multi.yml".into(),
        "id: multi\n---\nid: another\n".into(),
    ));
    let refs: Vec<_> = files
        .iter()
        .map(|(p, t)| (p.as_str(), t.as_str()))
        .collect();
    let c = convert_sigma_hq(
        &release(&refs),
        None,
        &Blocklist::parse("sigma_hq blocked\n").unwrap(),
    )
    .unwrap();
    assert_accepted(&c, 0);
    for (id, _, why) in cases {
        assert!(
            c.summary
                .dropped
                .get(why)
                .is_some_and(|ids| ids.iter().any(|actual| actual == &format!("{id}.yml"))),
            "{id}: {why} {:?}",
            c.summary.dropped
        );
    }
    for (why, path) in [
        (reason::MISSING_ATTRIBUTE, "no-id.yml"),
        (reason::FORMAT_ERROR, "bad-yaml.yml"),
        (reason::FORMAT_ERROR, "multi.yml"),
    ] {
        assert!(
            c.summary
                .dropped
                .get(why)
                .unwrap()
                .iter()
                .any(|id| id == path)
        );
    }
    let invalid_utf8 = archive(
        &[
            ("rules/bad.yml", &[0xff]),
            ("version.txt", VERSION_TEXT.as_bytes()),
        ],
        "",
        &[],
    );
    let c = convert_sigma_hq(&invalid_utf8, None, &Blocklist::default()).unwrap();
    assert_eq!(
        c.summary.dropped.get(reason::FORMAT_ERROR).unwrap(),
        &["bad.yml"]
    );
}

#[test]
fn attributes_tactics_techniques_prefilter_and_summary_json() {
    let mut rule = simple(
        "attrs",
        "{product: windows, category: process_creation}",
        "{CommandLine|contains: ['a*longest\\?literal?tail', 'equalLengthHere'], Image|re: 'ignored.*expression', ProcessId: 123}",
        "selection",
    );
    rule.push_str("author: author\nlevel: critical\nreferences: [https://example.invalid]\ntags: [attack.initial-access, attack.initial_access, attack.t1059, attack.t1059.001, other.tag]\n");
    let c = convert_one(&rule);
    assert_accepted(&c, 1);
    let r = &c.rules[0];
    assert_eq!(r.source(), Source::SigmaHq);
    assert_eq!(r.source_rule_id(), "attrs");
    assert_eq!(r.model(), Model::SigmaSignature);
    assert_eq!(r.title(), "synthetic attrs");
    assert_eq!(r.author(), Some("author"));
    assert_eq!(r.severity(), Some("critical"));
    assert_eq!(r.references(), ["https://example.invalid"]);
    assert_eq!(r.techniques(), ["T1059", "T1059.001"]);
    assert_eq!(r.tactics(), ["TA0001"]);
    assert_eq!(r.license(), Some("DRL-1.1"));
    assert_eq!(r.os(), Some(Os::Windows));
    assert_eq!(r.source_rule_rev(), None);
    assert_eq!(r.classification(), None);
    assert_eq!(r.prefilter(), Some(b"longest?literal".as_slice()));
    assert_eq!(c.summary.accepted.get(&Model::SigmaSignature), Some(&1));
    assert_eq!(c.summary.rulec_version, VERSION);
    assert_eq!(c.summary.header_values_partly_missing, 0);
    assert!(c.summary.db_size > 0);
    assert!(!c.summary.compile_time.is_zero());
    serde_json::to_string(&c.summary).unwrap();
}

#[test]
fn host_catalog_dynamic_names_and_fixed_columns() {
    for (kind, fixed, prefix, dynamic) in [
        (
            RawEventKind::WindowsEventLog,
            vec![
                "channel",
                "provider",
                "event_id",
                "version",
                "level",
                "task",
                "opcode",
                "keywords",
                "record_id",
                "computer",
                "user_sid",
                "user_data_xml",
            ],
            "event_data.",
            "event_data.CommandLine",
        ),
        (RawEventKind::Journald, vec![], "fields.", "fields.MESSAGE"),
        (
            RawEventKind::Auditd,
            vec!["serial", "record_type"],
            "fields.",
            "fields.a0",
        ),
    ] {
        assert_eq!(catalog_fields(kind).unwrap(), fixed);
        assert_eq!(catalog_field_prefixes(kind), &[prefix]);
        for field in fixed.iter().copied().chain([dynamic]) {
            assert_eq!(field_status(kind, field), FieldStatus::Known);
        }
        for field in [prefix, "unknown"] {
            assert_eq!(field_status(kind, field), FieldStatus::NotInKind);
        }
    }
    for kind in [
        RawEventKind::Conn,
        RawEventKind::Dns,
        RawEventKind::Http,
        RawEventKind::Tls,
        RawEventKind::Ssh,
        RawEventKind::Smb,
        RawEventKind::Ftp,
        RawEventKind::Log,
    ] {
        assert!(catalog_field_prefixes(kind).is_empty());
    }
    assert_eq!(
        field_status(RawEventKind::Log, "x"),
        FieldStatus::KindNotCataloged
    );
    assert_eq!(
        field_status(RawEventKind::ProcessCreate, "logon_id_full"),
        FieldStatus::Known
    );
    assert_eq!(
        field_status(RawEventKind::ProcessCreate, "endpoint"),
        FieldStatus::NotInKind
    );
}

#[test]
fn converted_network_rules_match_giganto_records() {
    let specs = [
        (
            "http",
            "{category: proxy}",
            "{c-uri|contains: /a, cs-host: example.com}",
        ),
        ("dns", "{category: dns}", "{query: evil.example.com}"),
        (
            "tls",
            "{product: zeek, service: ssl}",
            "{server_name: example.com}",
        ),
        ("conn", "{product: zeek, service: conn}", "{service: http}"),
    ];
    let texts: Vec<_> = specs
        .iter()
        .map(|(id, logsource, fields)| {
            (
                format!("rules/{id}.yml"),
                simple(id, logsource, fields, "selection"),
            )
        })
        .collect();
    let refs: Vec<_> = texts
        .iter()
        .map(|(p, t)| (p.as_str(), t.as_str()))
        .collect();
    let c = convert_sigma_hq(&release(&refs), None, &Blocklist::default()).unwrap();
    assert_accepted(&c, 4);
    let compiled = compile(c.rules).unwrap();
    let mut http = http();
    http.uri = "/a/unchanged%2fraw".into();
    http.host = "example.com".into();
    let dns = dns();
    let mut tls = tls();
    tls.server_name = "example.com".into();
    let conn = conn();
    let mut matcher = compiled.matcher();
    for (event, id) in [
        (&http as &dyn rulec::Event, "http"),
        (&dns, "dns"),
        (&tls, "tls"),
        (&conn, "conn"),
    ] {
        let matched = matcher.matches(event, &[]).unwrap();
        assert_eq!(matched.len(), 1);
        assert_eq!(matched[0].rule().source_rule_id(), id);
    }
}
fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(a, b, c, d))
}

fn conn() -> Conn {
    Conn {
        orig_addr: v4(10, 1, 2, 3),
        orig_port: 49152,
        resp_addr: "2001:db8::1".parse().unwrap(),
        resp_port: 443,
        proto: 6,
        conn_state: "SF".to_string(),
        start_time: 1_700_000_000_000_000_000,
        duration: 1_500_000_000,
        service: "http".to_string(),
        orig_bytes: 1200,
        resp_bytes: u64::MAX,
        orig_pkts: 10,
        resp_pkts: 12,
        orig_l2_bytes: 1500,
        resp_l2_bytes: 1_600,
        continued: false,
        orig_missed_bytes: 0,
        resp_missed_bytes: 0,
        origin: CaptureOrigin::default(),
    }
}

fn dns_record(data: DnsRecordData, ttl: u32) -> DnsResourceRecord {
    DnsResourceRecord {
        name: "example.com".to_string(),
        rtype: 0,
        class: 1,
        ttl,
        data,
    }
}

fn dns() -> Dns {
    Dns {
        orig_addr: v4(10, 0, 0, 5),
        orig_port: 53_000,
        resp_addr: v4(8, 8, 8, 8),
        resp_port: 53,
        proto: 17,
        start_time: 1,
        duration: 2,
        orig_pkts: 1,
        resp_pkts: 1,
        orig_l2_bytes: 80,
        resp_l2_bytes: 120,
        query: "evil.example.com".to_string(),
        trans_id: 4660,
        rtt: 15,
        qclass: 1,
        qtype: 1,
        rcode: 0,
        aa_flag: true,
        tc_flag: false,
        rd_flag: true,
        ra_flag: false,
        ad_flag: false,
        cd_flag: false,
        answers: vec![
            dns_record(DnsRecordData::Address(v4(192, 0, 2, 1)), 300),
            dns_record(DnsRecordData::Address(v4(192, 0, 2, 2)), u32::MAX),
        ],
        authorities: Vec::new(),
        additionals: Vec::new(),
        edns: None,
        origin: CaptureOrigin::default(),
    }
}

fn http() -> Http {
    Http {
        orig_addr: v4(192, 168, 1, 10),
        orig_port: 50_000,
        resp_addr: v4(203, 0, 113, 7),
        resp_port: 8080,
        proto: 6,
        start_time: 3,
        duration: 4,
        orig_pkts: 5,
        resp_pkts: 6,
        orig_l2_bytes: 700,
        resp_l2_bytes: 800,
        method: "POST".to_string(),
        host: "Example.COM:8080".to_string(),
        uri: "/a/./b/../c//%41dmin.php?x=%2e%2e".to_string(),
        referer: "http://ref.example/".to_string(),
        version: "1.1".to_string(),
        user_agent: "Mozilla/5.0 (rulec)".to_string(),
        request_len: 512,
        response_len: usize::MAX,
        status_code: 200,
        status_msg: "OK".to_string(),
        username: "alice".to_string(),
        password: "secret".to_string(),
        cookie: "session=1".to_string(),
        content_encoding: "gzip".to_string(),
        content_type: "application/x-www-form-urlencoded".to_string(),
        cache_control: "no-cache".to_string(),
        filenames: vec!["a.txt".to_string(), "b.exe".to_string()],
        mime_types: vec!["text/plain".to_string()],
        body: gzip(b"cmd=whoami&token=abc"),
        state: "done".to_string(),
        request_header_names: vec![
            "Host".to_string(),
            "user-agent".to_string(),
            "Cookie".to_string(),
            "X-Custom".to_string(),
            "Accept".to_string(),
            "Connection".to_string(),
            "Accept-Encoding".to_string(),
            "Accept-Language".to_string(),
            "Pragma".to_string(),
            "Referer".to_string(),
            "Content-Type".to_string(),
            "Content-Encoding".to_string(),
            "Cache-Control".to_string(),
            "HOST".to_string(),
        ],
        accept: "*/*".to_string(),
        connection: "keep-alive".to_string(),
        accept_encoding: "gzip, deflate".to_string(),
        accept_language: "en-US".to_string(),
        pragma: "no-cache".to_string(),
        // One entry per file name; empty is unknown.
        file_sha256: vec![String::new(), String::new()],
        omitted_files: 0,
        origin: CaptureOrigin::default(),
    }
}

fn tls() -> Tls {
    Tls {
        orig_addr: v4(10, 0, 0, 1),
        orig_port: 51_000,
        resp_addr: v4(198, 51, 100, 2),
        resp_port: 443,
        proto: 6,
        start_time: 7,
        duration: 8,
        orig_pkts: 9,
        resp_pkts: 10,
        orig_l2_bytes: 11,
        resp_l2_bytes: 12,
        server_name: "www.example.com".to_string(),
        alpn_protocol: "h2".to_string(),
        ja3: "771,4865-4866,0-23,29,0".to_string(),
        version: "TLSv1.3".to_string(),
        client_cipher_suites: vec![4865, 4866],
        client_extensions: vec![0, 23],
        cipher: 4865,
        extensions: vec![43, 51],
        ja3s: "771,4865,43-51".to_string(),
        serial: "01AB".to_string(),
        subject_country: "US".to_string(),
        subject_org_name: "Example Org".to_string(),
        subject_common_name: "www.example.com".to_string(),
        validity_not_before: 1_600_000_000,
        validity_not_after: 1_900_000_000,
        subject_alt_name: "www.example.com".to_string(),
        issuer_country: "US".to_string(),
        issuer_org_name: "Example CA".to_string(),
        issuer_org_unit_name: "Issuing".to_string(),
        issuer_common_name: "Example CA R1".to_string(),
        last_alert: 0,
        ja4: String::new(),
        origin: CaptureOrigin::default(),
    }
}

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

#[test]
fn single_wrapper_allows_root_files_but_two_wrappers_are_not_selected() {
    let rule = simple("r", "{category: proxy}", "{c-uri: /x}", "selection");
    let files = [
        ("sigma-master/rules/a.yml", rule.as_bytes()),
        ("sigma-master/version.txt", VERSION_TEXT.as_bytes()),
        ("README", b"outside".as_slice()),
    ];
    let c = convert_sigma_hq(&archive(&files, "", &[]), None, &Blocklist::default()).unwrap();
    assert_accepted(&c, 1);
    let files = [
        ("one/rules/a.yml", rule.as_bytes()),
        ("two/README", b"outside".as_slice()),
    ];
    assert!(matches!(
        read_sigma_hq_version(&archive(&files, "", &[]), None),
        Err(SigmaHqError::NoRuleFiles)
    ));
}

#[test]
fn emerging_status_and_source_specific_blocklist() {
    let rule = simple("shared", "{category: proxy}", "{c-uri: /x}", "selection");
    let skipped = format!("{rule}status: unsupported\n");
    let paths = [
        (
            "rules-emerging-threats/deprecated/kept.yaml",
            rule.as_bytes(),
        ),
        ("rules-emerging-threats/skipped.yml", skipped.as_bytes()),
        ("rules/a.yml", rule.as_bytes()),
    ];
    let bytes = archive(&paths, SHA, &[Some(MTIME); 3]);
    let blocklist = Blocklist::parse("sigma_hq shared\n").unwrap();
    let c = convert_sigma_hq_emerging(&bytes, &blocklist).unwrap();
    assert_accepted(&c, 1);
    assert!(c.summary.dropped.is_empty());
    let blocked = Blocklist::parse("sigma_hq_emerging shared\n").unwrap();
    let c = convert_sigma_hq_emerging(&bytes, &blocked).unwrap();
    assert_accepted(&c, 0);
    assert_eq!(
        c.summary.dropped.get(reason::BLOCKLIST).unwrap(),
        &["deprecated/kept.yaml"]
    );
    assert_eq!(
        c.summary.source_version.content_digest,
        content_digest([
            ("deprecated/kept.yaml", rule.as_bytes()),
            ("skipped.yml", skipped.as_bytes())
        ])
    );
}

#[test]
fn version_inspection_does_not_parse_malformed_rules() {
    let bytes = release(&[("rules/a.yml", "not: [valid")]);
    let version = read_sigma_hq_version(&bytes, None).unwrap();
    let conversion = convert_sigma_hq(&bytes, None, &Blocklist::default()).unwrap();
    assert_eq!(version, conversion.summary.source_version);
    assert_eq!(
        conversion
            .summary
            .dropped
            .get(reason::FORMAT_ERROR)
            .unwrap(),
        &["a.yml"]
    );
}

#[test]
fn blocklist_matches_only_source_ids_not_fallback_paths() {
    let missing = "title: missing id\n";
    let invalid = "id: [not, a, string]\ntitle: invalid id\n";
    let blocked = "id: blocked\n";
    let bytes = release(&[
        ("rules/missing.yml", missing),
        ("rules/invalid.yml", invalid),
        ("rules/blocked.yml", blocked),
    ]);
    let blocklist =
        Blocklist::parse("sigma_hq missing.yml\nsigma_hq invalid.yml\nsigma_hq blocked\n").unwrap();
    let conversion = convert_sigma_hq(&bytes, None, &blocklist).unwrap();
    assert_accepted(&conversion, 0);
    assert_eq!(
        conversion.summary.dropped.get(reason::BLOCKLIST).unwrap(),
        &["blocked.yml"]
    );
    assert_eq!(
        conversion
            .summary
            .dropped
            .get(reason::MISSING_ATTRIBUTE)
            .unwrap(),
        &["missing.yml"]
    );
    assert_eq!(
        conversion
            .summary
            .dropped
            .get(reason::FORMAT_ERROR)
            .unwrap(),
        &["invalid.yml"]
    );
}

#[test]
fn added_conditions_rename_operator_names_used_as_pattern_targets() {
    for name in ["and", "or", "not", "of", "all", "1"] {
        for quantifier in ["1", "all"] {
            let rule = source_rule(
                "guarded",
                "{product: windows, service: security}",
                &format!(
                    "  {name}: {{CommandLine: needle}}\n  condition: {quantifier} of {name} or {quantifier} of {name}\n"
                ),
            );
            let converted = convert_one(&rule);
            assert_accepted(&converted, 1);
            let compiled = compile(converted.rules).unwrap();
            for channel in ["Security", "System"] {
                for command in ["needle", "other"] {
                    let event = TestEvent::new(RawEventKind::WindowsEventLog)
                        .os(OsFamily::Windows)
                        .text("channel", &[channel])
                        .text("event_data.CommandLine", &[command]);
                    assert_eq!(
                        !matched_ids(&compiled, &event, &[]).is_empty(),
                        channel == "Security" && command == "needle",
                        "{quantifier} of {name}, {channel}, {command}"
                    );
                }
            }
        }
    }
}

#[test]
fn excluded_members_do_not_need_a_supported_compression_method() {
    let rule = simple("r", "{category: proxy}", "{c-uri: /x}", "selection");
    for emerging in [false, true] {
        let path = if emerging {
            "rules-emerging-threats/a.yml"
        } else {
            "rules/a.yml"
        };
        let mut bytes = archive(
            &[
                ("outside.bin", b"not decoded"),
                (path, rule.as_bytes()),
                ("version.txt", VERSION_TEXT.as_bytes()),
            ],
            SHA,
            &[Some(MTIME); 3],
        );
        // Only the excluded first member uses BZip2, a disabled codec.
        // Its payload is deliberately opaque to both inspection APIs.
        for (signature, method_offset) in [(b"PK\x03\x04", 8), (b"PK\x01\x02", 10)] {
            let header = bytes.windows(4).position(|s| s == signature).unwrap();
            bytes[header + method_offset..header + method_offset + 2]
                .copy_from_slice(&12_u16.to_le_bytes());
        }
        let conversion = if emerging {
            convert_sigma_hq_emerging(&bytes, &Blocklist::default()).unwrap()
        } else {
            convert_sigma_hq(&bytes, None, &Blocklist::default()).unwrap()
        };
        assert_accepted(&conversion, 1);
        let version = if emerging {
            read_sigma_hq_emerging_version(&bytes).unwrap()
        } else {
            read_sigma_hq_version(&bytes, None).unwrap()
        };
        assert_eq!(version, conversion.summary.source_version);
    }
}

#[test]
fn utf8_and_cp437_member_names_preserve_rules_and_source_versions() {
    let rule = simple("r", "{category: proxy}", "{c-uri: /x}", "selection");
    for emerging in [false, true] {
        let directory = if emerging {
            "rules-emerging-threats"
        } else {
            "rules"
        };
        let make = |name: &str| {
            archive(
                &[
                    (name, rule.as_bytes()),
                    ("sigma/version.txt", VERSION_TEXT.as_bytes()),
                ],
                SHA,
                &[Some(MTIME); 2],
            )
        };
        let utf8 = make(&format!("sigma/{directory}/café.yml"));
        let mut cp437 = make(&format!("sigma/{directory}/cafe.yml"));
        // Replace the ASCII name in both headers with CP437 é (0x82).
        let offsets: Vec<_> = cp437
            .windows(b"/cafe.yml".len())
            .enumerate()
            .filter_map(|(offset, bytes)| (bytes == b"/cafe.yml").then_some(offset + 4))
            .collect();
        assert_eq!(offsets.len(), 2);
        for offset in offsets {
            *cp437.get_mut(offset).unwrap() = 0x82;
        }
        let convert = |bytes: &[u8]| {
            if emerging {
                convert_sigma_hq_emerging(bytes, &Blocklist::default()).unwrap()
            } else {
                convert_sigma_hq(bytes, None, &Blocklist::default()).unwrap()
            }
        };
        let expected = convert(&utf8);
        let actual = convert(&cp437);
        assert_accepted(&actual, 1);
        assert_eq!(actual.rules, expected.rules);
        assert_eq!(
            actual.summary.source_version,
            expected.summary.source_version
        );
        let version = if emerging {
            read_sigma_hq_emerging_version(&cp437).unwrap()
        } else {
            read_sigma_hq_version(&cp437, None).unwrap()
        };
        assert_eq!(version, actual.summary.source_version);
        assert_eq!(
            version.content_digest,
            content_digest([("café.yml", rule.as_bytes())])
        );
    }
}

#[test]
fn selected_members_with_bad_crc_fail_both_apis_as_invalid_zip() {
    for (path, emerging) in [
        ("rules/a.yml", false),
        ("version.txt", false),
        ("rules-emerging-threats/a.yml", true),
    ] {
        let mut bytes = archive(&[(path, b"corrupt member")], SHA, &[Some(MTIME)]);
        // Keep the local and central headers consistent, but make their CRC
        // disagree with the decoded payload to exercise the member read error.
        for (signature, crc_offset) in [(b"PK\x03\x04", 14), (b"PK\x01\x02", 16)] {
            let header = bytes.windows(4).position(|s| s == signature).unwrap();
            *bytes.get_mut(header + crc_offset).unwrap() ^= 1;
        }
        let message = same_archive_error(&bytes, emerging);
        assert!(message.starts_with("cannot read the zip:"), "{message}");
        assert!(message.contains(&format!("reading {path}:")), "{message}");
    }
}

#[test]
fn ps_script_emits_both_kinds_with_shared_attributes_and_amsi_guard() {
    let text = format!(
        "{}level: high\ntags: [attack.t1059.001, attack.execution]\nauthor: synthetic\n",
        simple(
            "ps-both",
            "{product: windows, category: ps_script}",
            "{ScriptBlockText|contains: needle}",
            "selection"
        )
    );
    let converted = convert_one(&text);
    assert_accepted(&converted, 2);
    assert_eq!(
        converted
            .rules
            .iter()
            .map(rulec::Rule::kind)
            .collect::<Vec<_>>(),
        [RawEventKind::WindowsEventLog, RawEventKind::Amsi]
    );
    let mut attributes: Vec<_> = converted
        .rules
        .iter()
        .map(|rule| {
            let mut value = serde_json::to_value(rule).unwrap();
            let object = value.as_object_mut().unwrap();
            for key in ["kind", "detection", "fields"] {
                object.remove(key);
            }
            value
        })
        .collect();
    assert_eq!(attributes.pop(), attributes.pop());
    for rule in &converted.rules {
        assert_eq!(rule.source(), Source::SigmaHq);
        assert_eq!(rule.source_rule_id(), "ps-both");
        assert_eq!(rule.os(), Some(Os::Windows));
        assert_eq!(rule.severity(), Some("high"));
        assert_eq!(rule.techniques(), &["T1059.001"]);
    }
    assert_eq!(
        converted.summary.accepted.get(&Model::SigmaSignature),
        Some(&1)
    );
    assert_eq!(
        converted.summary.rules_by_kind,
        [
            ("endpoint_windows_event_log".into(), 1),
            ("endpoint_amsi".into(), 1)
        ]
        .into()
    );
    assert!(converted.summary.partially_dropped.is_empty());
    let compiled = compile(converted.rules).unwrap();
    assert_eq!(compiled.stats().accepted(), 2);
    assert_eq!(
        compiled
            .stats()
            .accepted_for(Source::SigmaHq)
            .get(&Model::SigmaSignature),
        Some(&1)
    );
    for state in ["full", "rate_limited", "repeat", "omitted", "suppressed"] {
        for family in ["powershell", "vbscript"] {
            for content in [Some("prefix needle suffix"), Some("other"), None] {
                let mut event = TestEvent::new(RawEventKind::Amsi)
                    .os(OsFamily::Windows)
                    .text("app_family", &[family])
                    .text("content_state", &[state]);
                if let Some(content) = content {
                    event = event.text("content_text", &[content]);
                }
                assert_eq!(
                    !matched_ids(&compiled, &event, &[]).is_empty(),
                    family == "powershell" && content == Some("prefix needle suffix")
                );
            }
        }
    }
}

#[test]
fn ps_script_unmapped_counts_only_retained_rules_and_used_negation_parity() {
    for (condition, partly, under_not) in [
        ("selection or other", 1, 0),
        ("other", 0, 0),
        ("not selection", 1, 1),
        ("not not selection or other", 1, 0),
        ("selection or not selection", 1, 1),
    ] {
        let text = source_rule(
            "ps-path",
            "{product: windows, category: ps_script}",
            &format!(
                "  selection: {{Path: example}}\n  other: {{ScriptBlockText: needle}}\n  duplicate: {{Path: another}}\n  condition: {condition}\n"
            ),
        );
        let converted = convert_one(&text);
        assert_accepted(&converted, 2);
        assert_eq!(
            converted.summary.unmapped_fields,
            [("Path".into(), 1)].into()
        );
        assert_eq!(converted.summary.partly_never_true, partly, "{condition}");
        assert_eq!(
            converted.summary.partly_never_true_under_not, under_not,
            "{condition}"
        );
        let amsi = converted
            .rules
            .iter()
            .find(|r| r.kind() == RawEventKind::Amsi)
            .unwrap();
        assert!(!amsi.fields().iter().any(|f| f == "Path"));
        let windows = converted
            .rules
            .iter()
            .find(|r| r.kind() == RawEventKind::WindowsEventLog)
            .unwrap();
        assert!(windows.fields().iter().any(|f| f == "event_data.Path"));
    }
}

#[test]
fn ps_script_partial_and_total_rejections_preserve_source_accounting() {
    for (field, expected_rules, expected_dropped) in [("Path", 1, 0), ("ScriptBlockText", 0, 1)] {
        let converted = convert_one(&simple(
            "bad-regex",
            "{product: windows, category: ps_script}",
            // AMSI has no `Path`, so only the other list item can match there.
            &format!("[{{ScriptBlockText: needle}}, {{{field}|re: '(?<=a)b'}}]"),
            "selection",
        ));
        assert_accepted(&converted, expected_rules);
        assert_eq!(
            converted.summary.dropped_count(reason::UNSUPPORTED_REGEX),
            expected_dropped
        );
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
        assert_eq!(
            converted.summary.rules_by_kind.values().sum::<usize>(),
            converted.rules.len()
        );
        if field == "Path" {
            assert_eq!(converted.rules.first().unwrap().kind(), RawEventKind::Amsi);
            assert_eq!(
                converted.summary.partially_dropped,
                [(
                    "synthetic.yml".into(),
                    [(
                        "endpoint_windows_event_log".into(),
                        reason::UNSUPPORTED_REGEX.into()
                    )]
                    .into()
                )]
                .into()
            );
            assert_eq!(converted.summary.unmapped_fields.get("Path"), Some(&1));
            assert_eq!(converted.summary.partly_never_true, 1);
        } else {
            assert!(converted.summary.partially_dropped.is_empty());
            assert!(converted.summary.unmapped_fields.is_empty());
            assert_eq!(converted.summary.partly_never_true, 0);
        }
    }
    let excluded_partial = convert_one(&simple(
        "excluded-partial",
        "{product: windows, category: ps_script}",
        "{Path: example, ScriptBlockText|re: '(?<=a)b'}",
        "selection",
    ));
    assert_accepted(&excluded_partial, 0);
    // AMSI never matches and the Windows event log regex is unsupported; the
    // earlier reason is kept.
    assert_eq!(
        excluded_partial.summary.dropped,
        [(reason::NEVER_MATCHES.into(), vec!["synthetic.yml".into()])].into()
    );
    assert!(excluded_partial.summary.unmapped_fields.is_empty());
    assert_eq!(excluded_partial.summary.partly_never_true, 0);
    let keywords = convert_one(&source_rule(
        "keywords",
        "{product: windows, category: ps_script}",
        "  selection: [needle]\n  condition: selection\n",
    ));
    assert_accepted(&keywords, 0);
    assert_eq!(
        keywords
            .summary
            .dropped
            .get(reason::KEYWORDS_WITHOUT_FIELD)
            .unwrap(),
        &["synthetic.yml"]
    );
    assert!(keywords.summary.partially_dropped.is_empty());
    let unsupported = convert_one(&simple(
        "modifier",
        "{product: windows, category: ps_script}",
        "{Path|unknown: x}",
        "selection",
    ));
    assert_eq!(
        unsupported
            .summary
            .dropped
            .get("unsupported_modifier:unknown")
            .unwrap(),
        &["synthetic.yml"]
    );
}

#[test]
fn duplicate_sigma_ids_are_accounted_for_by_source_file() {
    let make = |fields: &str| {
        simple(
            "shared",
            "{product: windows, category: ps_script}",
            fields,
            "selection",
        )
    };
    let mapped = make("{ScriptBlockText: needle}");
    let unmapped = make("[{ScriptBlockText: needle}, {Path: example}]");
    let partial = make("[{ScriptBlockText: needle}, {Path|re: '(?<=a)b'}]");
    let rejected = make("{ScriptBlockText|re: '(?<=a)b'}");
    let keywords = source_rule(
        "shared",
        "{product: windows, category: ps_script}",
        "  selection: [needle]\n  condition: selection\n",
    );
    for source in [Source::SigmaHq, Source::SigmaHqEmerging] {
        for (first, second, accepted, dropped, unmapped_count, partial_path) in [
            (&unmapped, &mapped, 2, 0, 1, None),
            (&mapped, &unmapped, 2, 0, 1, None),
            (&unmapped, &unmapped, 2, 0, 2, None),
            (&mapped, &rejected, 1, 1, 0, None),
            (&rejected, &mapped, 1, 1, 0, None),
            (&keywords, &mapped, 1, 1, 0, None),
            (&mapped, &keywords, 1, 1, 0, None),
            (&partial, &rejected, 1, 1, 1, Some("first/shared.yml")),
            (&rejected, &partial, 1, 1, 1, Some("second/shared.yml")),
            (&keywords, &rejected, 0, 2, 0, None),
            (&rejected, &keywords, 0, 2, 0, None),
            (&rejected, &rejected, 0, 2, 0, None),
        ] {
            let converted = if source == Source::SigmaHq {
                convert_sigma_hq(
                    &release(&[
                        ("rules/first/shared.yml", first),
                        ("rules/second/shared.yml", second),
                    ]),
                    None,
                    &Blocklist::default(),
                )
            } else {
                convert_sigma_hq_emerging(
                    &archive(
                        &[
                            (
                                "sigma/rules-emerging-threats/first/shared.yml",
                                first.as_bytes(),
                            ),
                            (
                                "sigma/rules-emerging-threats/second/shared.yml",
                                second.as_bytes(),
                            ),
                        ],
                        SHA,
                        &[Some(MTIME); 2],
                    ),
                    &Blocklist::default(),
                )
            }
            .unwrap();
            let summary = &converted.summary;
            assert_eq!(summary.accepted.values().sum::<usize>(), accepted);
            assert_eq!(
                summary.dropped.values().map(Vec::len).sum::<usize>(),
                dropped
            );
            assert_eq!(accepted + dropped, 2);
            assert_eq!(
                summary.unmapped_fields,
                if unmapped_count == 0 {
                    Default::default()
                } else {
                    [("Path".into(), unmapped_count)].into()
                }
            );
            if let Some(path) = partial_path {
                assert_eq!(
                    summary.partially_dropped,
                    [(
                        path.into(),
                        [(
                            "endpoint_windows_event_log".into(),
                            reason::UNSUPPORTED_REGEX.into()
                        )]
                        .into()
                    )]
                    .into()
                );
            } else {
                assert!(summary.partially_dropped.is_empty());
            }
            let mut expected_drops = std::collections::BTreeMap::<String, Vec<String>>::new();
            for (path, text) in [("first/shared.yml", first), ("second/shared.yml", second)] {
                let why = if text == &keywords {
                    Some(reason::KEYWORDS_WITHOUT_FIELD)
                } else if text == &rejected {
                    Some(reason::UNSUPPORTED_REGEX)
                } else {
                    None
                };
                if let Some(why) = why {
                    expected_drops
                        .entry(why.into())
                        .or_default()
                        .push(path.into());
                }
            }
            assert_eq!(summary.dropped, expected_drops);
            for rule in &converted.rules {
                assert_eq!(rule.source_rule_id(), "shared");
                assert!(matches!(
                    rule.source_rule_path(),
                    Some("first/shared.yml" | "second/shared.yml")
                ));
            }
            // Source identity must survive persisted bundles and recompilation.
            let bundle = rulec::RuleBundle::new(source, converted.rules.clone()).unwrap();
            let restored = rulec::RuleBundle::from_bytes(&bundle.to_bytes().unwrap()).unwrap();
            assert_eq!(restored.rules(), converted.rules);
            let compiled = compile(restored.into_rules()).unwrap();
            assert_eq!(compiled.stats().accepted_for(source), summary.accepted);
        }
    }
}

const ZEEK_HTTP: &str = "{product: zeek, service: http}";

/// Returns whether the one rule of `conversion` matches `event`.
fn matches(conversion: &Conversion, event: &dyn rulec::Event) -> bool {
    assert_accepted(conversion, 1);
    let compiled = compile(conversion.rules.clone()).unwrap();
    let mut matcher = compiled.matcher();
    !matcher.matches(event, &[]).unwrap().is_empty()
}

#[test]
fn zeek_http_header_names_and_body_length_match_records() {
    let header = |condition: &str| {
        convert_one(&simple(
            "names",
            ZEEK_HTTP,
            &format!("{{{condition}}}"),
            "selection",
        ))
    };
    let record = |names: &[&str], request_len: usize| Http {
        request_header_names: names.iter().map(|name| (*name).to_string()).collect(),
        request_len,
        ..http()
    };
    for (condition, names, expected) in [
        ("client_header_names: HOST", &["Accept", "hOsT"][..], true),
        ("client_header_names: HOST", &["Accept", "X-Host"], false),
        ("client_header_names: HOST", &[], false),
        (
            "client_header_names|contains: AUTH",
            &["Host", "Proxy-Authorization"],
            true,
        ),
        ("client_header_names|cased: HOST", &["Host"], false),
        ("client_header_names|cased: HOST", &["Accept", "HOST"], true),
    ] {
        assert_eq!(
            matches(&header(condition), &record(names, 0)),
            expected,
            "{condition} {names:?}"
        );
    }
    for (condition, request_len, expected) in [
        ("request_body_len: 0", 0, true),
        ("request_body_len: 0", 1, false),
        ("request_body_len|gte: 100", 100, true),
        ("request_body_len|gte: 100", 99, false),
    ] {
        assert_eq!(
            matches(&header(condition), &record(&[], request_len)),
            expected,
            "{condition} {request_len}"
        );
    }
}

#[test]
fn unauthenticated_request_rule_keeps_its_core_conditions() {
    let c = convert_one(&source_rule(
        "no-auth",
        ZEEK_HTTP,
        "  request: {status_code: 200, uri: /wsman, method: POST}\n  auth: {client_header_names|contains: AUTHORIZATION}\n  empty: {request_body_len: 0}\n  condition: request and not auth and not empty\n",
    ));
    assert_eq!(c.summary.partly_never_true, 0);
    assert_eq!(c.summary.partly_never_true_under_not, 0);
    assert!(c.summary.never_true_under_not.is_empty());
    assert!(c.summary.unmapped_fields.is_empty());
    let request = |names: &[&str], request_len, status_code| Http {
        uri: "/wsman".into(),
        method: "POST".into(),
        request_header_names: names.iter().map(|name| (*name).to_string()).collect(),
        request_len,
        status_code,
        ..http()
    };
    for (names, request_len, status_code, expected) in [
        (&["Host", "Content-Length"][..], 1, 200, true),
        (&[], 512, 200, true),
        (&["Host", "Authorization"], 512, 200, false),
        (&["AUTHORIZATION"], 512, 200, false),
        (&["authorization", "Host"], 512, 200, false),
        (&["Host"], 0, 200, false),
        (&["Host"], 512, 401, false),
    ] {
        assert_eq!(
            matches(&c, &request(names, request_len, status_code)),
            expected,
            "{names:?} {request_len} {status_code}"
        );
    }
}

#[test]
fn builtin_blocklist_drops_the_dns_z_flag_rule_from_releases() {
    let text = simple(
        "ede05abc-2c9e-4624-9944-9ff17fdc0bf5",
        "{product: zeek, service: dns}",
        "{Z: 0}",
        "not selection",
    );
    let bytes = release(&[("rules/network/z.yml", &text)]);
    let c = convert_sigma_hq(&bytes, None, &Blocklist::builtin().unwrap()).unwrap();
    assert_accepted(&c, 0);
    assert_eq!(
        c.summary.dropped,
        [(reason::BLOCKLIST.into(), vec!["network/z.yml".into()])].into()
    );
    // Without the list it is a rule whose core condition is gone.
    assert_accepted(&convert_one(&text), 1);
}

#[test]
fn summary_lists_the_fields_of_never_conditions_under_not() {
    let logsource = "{product: windows, category: process_creation}";
    let searches = "  selection: {Image: image}\n  one: {Missing|contains: x, Image: y}\n  two:\n    - {Image: z}\n    - {AgentName: a, Absent|re: b}\n  reference: {Image|fieldref: Elsewhere}\n  _unused: {Unused: x}\n";
    for (condition, expected) in [
        ("selection", &[][..]),
        ("selection or one", &[]),
        ("selection and not one", &["Missing"]),
        ("selection and not not one or selection", &[]),
        ("selection and not not not one", &["Missing"]),
        (
            "selection and not (selection and not one) or selection",
            &[],
        ),
        ("selection and not two", &["Absent", "AgentName"]),
        (
            "selection and not 1 of t* and not one",
            &["Absent", "AgentName", "Missing"],
        ),
        ("selection and not reference", &["Elsewhere", "Image"]),
        ("(selection or one) and not two", &["Absent", "AgentName"]),
        ("selection or one or not one", &["Missing"]),
        (
            "not (1 of them)",
            &["Absent", "AgentName", "Elsewhere", "Image", "Missing"],
        ),
    ] {
        let c = convert_one(&source_rule(
            "r",
            logsource,
            &format!("{searches}  condition: {condition}\n"),
        ));
        assert_accepted(&c, 1);
        let listed = if expected.is_empty() {
            Default::default()
        } else {
            let fields = expected.iter().map(|name| (*name).to_string()).collect();
            [(
                "synthetic.yml".to_string(),
                [("process_create".to_string(), fields)].into(),
            )]
            .into()
        };
        assert_eq!(c.summary.never_true_under_not, listed, "{condition}");
        assert_eq!(
            c.summary.partly_never_true_under_not,
            usize::from(!expected.is_empty()),
            "{condition}"
        );
    }
}

#[test]
fn summary_lists_never_conditions_under_not_by_kind_with_added_conditions() {
    // Each event log kind of `ps_script` lacks other fields, and both
    // entries add a condition, which renames the search identifiers.
    let text = source_rule(
        "kinds",
        "{product: windows, category: ps_script}",
        "  selection: {ScriptBlockText: needle}\n  filter_path: {Path: p}\n  _filter_other: {MessageNumber: 1}\n  condition: selection and not 1 of filter_* and not 1 of _filter*\n",
    );
    let c = convert_one(&text);
    assert_accepted(&c, 2);
    assert_eq!(
        c.summary.never_true_under_not,
        [(
            "synthetic.yml".to_string(),
            [(
                "endpoint_amsi".to_string(),
                ["MessageNumber".to_string(), "Path".to_string()].into()
            )]
            .into()
        )]
        .into()
    );
    assert_eq!(c.summary.partly_never_true_under_not, 1);

    // One source rule retained for two kinds with such a condition in both.
    let both = convert_one(&source_rule(
        "both",
        "{product: windows, category: sysmon_status}",
        "  selection: [needle]\n  filter: {NoSuchField: x}\n  condition: selection and not filter\n",
    ));
    assert_accepted(&both, 2);
    let kinds = both
        .summary
        .never_true_under_not
        .get("synthetic.yml")
        .unwrap();
    assert_eq!(
        kinds.keys().map(String::as_str).collect::<Vec<_>>(),
        ["sysmon_config_change", "sysmon_service_state_change"]
    );
    for fields in kinds.values() {
        assert_eq!(*fields, ["NoSuchField".to_string()].into());
    }
    assert_eq!(both.summary.partly_never_true_under_not, 2);
}

#[test]
fn rules_that_can_never_match_are_dropped() {
    let logsource = "{product: windows, category: process_creation}";
    let searches = "  known: {Image: image}\n  mixed: {Image: image, Missing: x}\n  lost_a: {Missing: x}\n  lost_b: [{Missing: x}, {Absent: y}]\n  half: [{Missing: x}, {Image: image}]\n";
    for (condition, dropped) in [
        ("known", false),
        ("lost_a", true),
        ("mixed", true),
        ("known and lost_a", true),
        ("known and mixed", true),
        ("known or lost_a", false),
        ("lost_a or lost_b", true),
        ("lost_b", true),
        ("half", false),
        ("1 of lost_*", true),
        ("all of lost_*", true),
        ("1 of them", false),
        ("all of them", true),
        ("not lost_a", false),
        ("known and not lost_a", false),
        ("known and not not lost_a", true),
        ("known and not (known or not lost_a)", true),
        ("known and not (known and not lost_a)", false),
        ("lost_a and not lost_b", true),
        // Only never conditions have a known value.
        ("known and not known", false),
    ] {
        let text = source_rule(
            "r",
            logsource,
            &format!("{searches}  condition: {condition}\n"),
        );
        let emerging = archive(
            &[("rules-emerging-threats/synthetic.yml", text.as_bytes())],
            SHA,
            &[Some(MTIME)],
        );
        for c in [
            convert_one(&text),
            convert_sigma_hq_emerging(&emerging, &Blocklist::default()).unwrap(),
        ] {
            assert_accepted(&c, usize::from(!dropped));
            let summary = &c.summary;
            assert_eq!(
                summary.accepted.values().sum::<usize>(),
                usize::from(!dropped)
            );
            assert!(summary.partially_dropped.is_empty());
            if dropped {
                assert_eq!(
                    summary.dropped,
                    [(reason::NEVER_MATCHES.into(), vec!["synthetic.yml".into()])].into(),
                    "{condition}"
                );
                assert!(summary.rules_by_kind.is_empty());
                assert_eq!(summary.partly_never_true, 0);
                assert_eq!(summary.partly_never_true_under_not, 0);
                assert!(summary.never_true_under_not.is_empty());
                assert!(summary.unmapped_fields.is_empty());
            } else {
                assert!(summary.dropped.is_empty(), "{condition}");
            }
        }
    }
    // Any item of a list of conditions may match.
    for (conditions, accepted) in [("[lost_a, known]", 1), ("[lost_a, lost_b]", 0)] {
        let c = convert_one(&source_rule(
            "r",
            logsource,
            &format!("{searches}  condition: {conditions}\n"),
        ));
        assert_accepted(&c, accepted);
        assert_eq!(c.summary.dropped_count(reason::NEVER_MATCHES), 1 - accepted);
    }
}

#[test]
fn a_kind_that_can_never_match_is_dropped_alone() {
    // AMSI has no `Path`; the Windows event log takes any field name.
    let c = convert_one(&simple(
        "kind",
        "{product: windows, category: ps_script}",
        "{ScriptBlockText: needle, Path: p}",
        "selection",
    ));
    assert_accepted(&c, 1);
    assert_eq!(
        c.rules.first().unwrap().kind(),
        RawEventKind::WindowsEventLog
    );
    assert_eq!(c.summary.accepted, [(Model::SigmaSignature, 1)].into());
    assert!(c.summary.dropped.is_empty());
    assert_eq!(
        c.summary.partially_dropped,
        [(
            "synthetic.yml".into(),
            [("endpoint_amsi".into(), reason::NEVER_MATCHES.into())].into()
        )]
        .into()
    );
    assert_eq!(
        c.summary.rules_by_kind,
        [("endpoint_windows_event_log".into(), 1)].into()
    );
    assert_eq!(c.summary.partly_never_true, 0);
    assert!(c.summary.unmapped_fields.is_empty());

    // Dropped as a whole if it can match for neither kind.
    let both = convert_one(&simple(
        "both",
        "{product: windows, category: sysmon_status}",
        "{NoSuchField: x}",
        "selection",
    ));
    assert_accepted(&both, 0);
    assert_eq!(
        both.summary.dropped,
        [(reason::NEVER_MATCHES.into(), vec!["synthetic.yml".into()])].into()
    );
    assert!(both.summary.partially_dropped.is_empty());
}

#[cfg(feature = "endpoint")]
#[test]
fn endpoint_powershell_script_preserves_two_kinds_and_metadata() {
    let text = format!(
        "{}level: high\nauthor: Example\nlicense: Apache-2.0\ntags: [attack.t1059.001, attack.execution]\n",
        simple(
            "ps",
            "{product: windows, category: ps_script}",
            "{ScriptBlockText|contains: evil}",
            "selection"
        )
    );
    let c = convert_one(&text);
    assert_eq!(c.rules.len(), 2);
    let (rules, summary) =
        rulec::endpoint::convert(Source::SigmaHq, &c.summary.source_version, &c.rules).unwrap();
    assert_eq!(
        rules.iter().map(|r| r.kind).collect::<Vec<_>>(),
        [1000, 1001]
    );
    for r in rules {
        assert_eq!(r.header.source_rule_id, "ps");
        assert_eq!(r.header.source_version, c.summary.source_version.version);
        assert_eq!(r.header.author.as_deref(), Some("Example"));
        assert_eq!(r.header.license.as_deref(), Some("DRL-1.1"));
        assert_eq!(r.header.techniques, ["T1059.001"]);
        assert_eq!(r.header.tactics, ["TA0002"]);
    }
    assert_eq!(summary.retained.values().sum::<usize>(), 2);
    assert!(summary.dropped.is_empty());
}

/// Converts one rule for each web logsource and checks whether it matches a
/// request for each target.
fn check_targets(detection: &str, targets: &[(&str, bool)]) {
    for logsource in ["{category: webserver}", "{category: proxy}"] {
        let c = convert_one(&source_rule("web", logsource, detection));
        assert!(c.summary.unmapped_fields.is_empty(), "{detection}");
        assert_eq!(c.summary.partly_never_true, 0, "{detection}");
        for (uri, expected) in targets {
            let request = Http {
                uri: (*uri).to_string(),
                ..http()
            };
            assert_eq!(matches(&c, &request), *expected, "{detection} {uri}");
        }
    }
}

#[test]
fn a_query_without_a_stem_is_the_whole_request_target() {
    check_targets(
        "  s: {cs-method: POST, cs-uri-query|endswith: /mgmt/tm/util/bash}\n  condition: s\n",
        &[
            ("/mgmt/tm/util/bash", true),
            ("http://example.com/mgmt/tm/util/bash", true),
            ("/x?next=/mgmt/tm/util/bash", true),
            ("/mgmt/tm/util/bash?a=1", false),
        ],
    );
    check_targets(
        "  s: {cs-uri-query|contains|all: ['/debug/dump\\?', 'cmd=']}\n  condition: s\n",
        &[
            ("/debug/dump?cmd=1", true),
            ("/x/debug/dump?a=1&cmd=1", true),
            ("/debug/dump/cmd=1", false),
        ],
    );
    // `uri` always has a value.
    check_targets(
        "  s: {c-uri|startswith: /a}\n  none: {cs-uri-query: null}\n  condition: s and not none\n",
        &[("/a", true), ("/a?b", true)],
    );
}

#[test]
fn a_query_beside_a_stem_is_what_follows_the_question_mark() {
    let starts = "cs-uri-query|startswith: cmd=";
    let targets = [
        ("/irj/helper.jsp?cmd=whoami", true),
        ("http://example.com/irj/helper.jsp?cmd=whoami", true),
        ("/irj/cmd=/helper.jsp", false),
        ("cmd=/helper.jsp", false),
        ("/irj/helper.jsp?a=1&cmd=whoami", false),
        ("/irj/helper.jsp?a=1?cmd=whoami", false),
        ("/irj/helper.jsp?", false),
    ];
    for detection in [
        format!("  s: {{cs-uri-stem|endswith: .jsp, {starts}}}\n  condition: s\n"),
        // In another search identifier, in a list of maps, or in one that
        // the condition leaves out, the stem is used all the same.
        format!("  p: {{cs-uri-stem|contains: .jsp}}\n  q: {{{starts}}}\n  condition: p and q\n"),
        format!("  s: [{{cs-uri-stem: /none}}, {{{starts}}}]\n  condition: s\n"),
        format!("  p: {{cs-uri-stem: /none}}\n  q: {{{starts}}}\n  condition: q\n"),
    ] {
        check_targets(&detection, &targets);
    }
    // Under `not`, the two fields are the same parts.
    check_targets(
        "  s: {cs-method: POST}\n  path: {cs-uri-stem|startswith: /static/}\n  query: {cs-uri-query|startswith: v=}\n  condition: s and not path and not query\n",
        &[
            ("/a", true),
            ("/a?next=/static/", true),
            ("/v=?a", true),
            ("/static/a?a", false),
            ("http://example.com/static/a", false),
            ("/a?v=1", false),
        ],
    );
}

#[test]
fn a_null_query_beside_a_stem_is_a_target_without_a_question_mark() {
    check_targets(
        "  s: {cs-uri-stem|endswith: .jsp, cs-uri-query: null}\n  condition: s\n",
        &[
            ("/a.jsp", true),
            ("http://example.com/a.jsp", true),
            ("/a.jsp?", false),
            ("/a.jsp?b=1", false),
        ],
    );
    check_targets(
        "  s: {cs-uri-stem|endswith: .jsp}\n  none: {cs-uri-query: null}\n  condition: s and not none\n",
        &[("/a.jsp", false), ("/a.jsp?", true), ("/a.jsp?b=1", true)],
    );
}

#[test]
fn a_stem_is_the_path_whatever_the_query() {
    check_targets(
        "  s: {cs-uri-stem: /+CSCOL+/csvrloader.jar}\n  condition: s\n",
        &[
            ("/+CSCOL+/csvrloader.jar", true),
            ("/+CSCOL+/csvrloader.jar?v=1", true),
            ("https://example.com:8443/+CSCOL+/csvrloader.jar?v=1", true),
            ("/a/+CSCOL+/csvrloader.jar", false),
            ("/a?/+CSCOL+/csvrloader.jar", false),
        ],
    );
    check_targets(
        "  s: {cs-uri-stem|endswith: loader.jar}\n  condition: s\n",
        &[
            ("/+CSCOL+/csvrloader.jar?v=1", true),
            ("/a?f=loader.jar", false),
            ("http://example.com", false),
            ("http://example.com?loader.jar", false),
            ("", false),
        ],
    );
}

#[test]
fn escapes_in_request_targets_are_compared_as_written() {
    for field in ["cs-uri-stem", "cs-uri-query"] {
        check_targets(
            &format!("  s: {{{field}|contains: '..%2f'}}\n  condition: s\n"),
            &[
                ("/a/..%2fb", true),
                ("/a/..%2Fb", true),
                ("/a/../b", false),
                ("/a/..%252fb", false),
            ],
        );
        // The limit the source rules have too.
        check_targets(
            &format!("  s: {{{field}|contains: /ecp/}}\n  condition: s\n"),
            &[("/ecp/a", true), ("/%65cp/a", false)],
        );
    }
}

#[test]
fn regeorg_requires_absent_request_headers() {
    let rule = source_rule(
        "2ea44a60-cfda-11ea-87d0-0242ac130003",
        "{category: webserver}",
        "  selection: {cs-uri-query|contains: ['cmd=read', 'connect&target', 'cmd=connect', 'cmd=disconnect', 'cmd=forward']}\n  filter: {cs-referer: null, cs-user-agent: null, cs-method: POST}\n  condition: selection and filter\n",
    );
    let c = convert_one(&rule);
    assert_accepted(&c, 1);
    let mut request = Http {
        uri: "/tunnel?cmd=connect".into(),
        referer: String::new(),
        user_agent: String::new(),
        request_header_names: vec!["Host".into()],
        ..http()
    };
    assert!(matches(&c, &request));
    let compiled = compile(c.rules.clone()).unwrap();
    let matched = compiled.matcher().matches(&request, &[]).unwrap();
    assert_eq!(
        matched.first().unwrap().fields(),
        ["method", "request_header_names", "uri"]
    );
    for names in [
        vec!["Host", "rEfErEr"],
        vec!["Host", "uSeR-aGeNt"],
        vec!["Referer", "User-Agent"],
        vec![],
    ] {
        request.request_header_names = names.into_iter().map(String::from).collect();
        assert!(!matches(&c, &request));
    }
}

#[test]
fn fortiweb_excludes_requests_without_a_referer() {
    let rule = source_rule(
        "f425637f-891c-4191-a6c4-3bb1b70513b4",
        "{category: webserver}",
        "  selection: {cs-uri-query|contains: '/api/v2.0/user/remoteserver.saml', cs-method: POST}\n  filter1: {cs-referer|contains: '/root/user/remote-user/saml-user/'}\n  filter2: {cs-referer: null}\n  condition: selection and not filter1 and not filter2\n",
    );
    let c = convert_sigma_hq_emerging(
        &archive(
            &[("rules-emerging-threats/fortiweb.yml", rule.as_bytes())],
            SHA,
            &[Some(MTIME)],
        ),
        &Blocklist::default(),
    )
    .unwrap();
    assert_accepted(&c, 1);
    let mut request = Http {
        uri: "/api/v2.0/user/remoteserver.saml".into(),
        referer: String::new(),
        request_header_names: vec!["Host".into()],
        ..http()
    };
    assert!(!matches(&c, &request));
    request.request_header_names.push("rEfErEr".into());
    assert!(matches(&c, &request));
    let compiled = compile(c.rules.clone()).unwrap();
    let mut matcher = compiled.matcher();
    let matched = matcher.matches(&request, &[]).unwrap();
    assert_eq!(
        matched.first().unwrap().fields(),
        ["method", "request_header_names", "uri"]
    );
    request.referer = "/root/user/remote-user/saml-user/".into();
    assert!(!matches(&c, &request));
    request.referer.clear();
    request.request_header_names.clear();
    assert!(matches(&c, &request));
    let matched = matcher.matches(&request, &[]).unwrap();
    assert_eq!(matched.first().unwrap().fields(), ["method", "uri"]);
}

/// Exercises the shared Sigma path through all three archive converters.
fn web_conversions(rule: &str) -> [Conversion; 3] {
    [
        convert_one(rule),
        convert_sigma_hq_emerging(
            &archive(
                &[("rules-emerging-threats/web.yml", rule.as_bytes())],
                SHA,
                &[Some(MTIME)],
            ),
            &Blocklist::default(),
        )
        .unwrap(),
        convert_agentic_attack_detections(
            &archive(
                &[("wrapper/sigma/web.yml", rule.as_bytes())],
                SHA,
                &[Some(MTIME)],
            ),
            Some("v-test"),
            &Blocklist::default(),
        )
        .unwrap(),
    ]
}

#[test]
fn web_header_null_distinguishes_missing_empty_and_unknown_in_all_sources() {
    for logsource in ["{category: proxy}", "{category: webserver}", ZEEK_HTTP] {
        let fields: &[(&str, &str, &str)] = if logsource == ZEEK_HTTP {
            &[
                ("referrer", "referer", "rEfErEr"),
                ("user_agent", "user_agent", "uSeR-aGeNt"),
            ]
        } else {
            &[
                ("cs-referer", "referer", "rEfErEr"),
                ("cs-referrer", "referer", "rEfErEr"),
                ("cs-user-agent", "user_agent", "uSeR-aGeNt"),
                ("c-useragent", "user_agent", "uSeR-aGeNt"),
                ("cs-cookie", "cookie", "cOoKiE"),
            ]
        };
        for (source_field, target, header) in fields {
            for condition in ["selection", "not selection", "not not selection"] {
                let rule = simple(
                    "header",
                    logsource,
                    &format!("{{{source_field}: null}}"),
                    condition,
                );
                for c in web_conversions(&rule) {
                    assert_accepted(&c, 1);
                    let rule = c.rules.first().unwrap();
                    let mut expected_fields = ["request_header_names", *target];
                    expected_fields.sort_unstable();
                    assert_eq!(rule.fields(), expected_fields);
                    let bundle = rulec::RuleBundle::new(rule.source(), c.rules).unwrap();
                    let bundle =
                        rulec::RuleBundle::from_bytes(&bundle.to_bytes().unwrap()).unwrap();
                    let compiled = compile(bundle.into_rules()).unwrap();
                    let mut matcher = compiled.matcher();
                    for value in ["", "recorded value"] {
                        for (names, absent) in [
                            (
                                vec!["Host", "X-Referer", "User-Agent-Extra", "Cookie-Extra"],
                                true,
                            ),
                            (vec!["Host", *header], false),
                            (vec![], false),
                        ] {
                            let request = Http {
                                referer: value.into(),
                                user_agent: value.into(),
                                cookie: value.into(),
                                request_header_names: names
                                    .iter()
                                    .map(|name| (*name).into())
                                    .collect(),
                                ..http()
                            };
                            let expected = if condition == "not selection" {
                                !absent
                            } else {
                                absent
                            };
                            let matched = matcher.matches(&request, &[]).unwrap();
                            assert_eq!(
                                !matched.is_empty(),
                                expected,
                                "{logsource} {source_field} {target} {condition} {value:?} {names:?}"
                            );
                            if let Some(matched) = matched.first() {
                                let expected_fields: &[&str] = if names.is_empty() {
                                    &[]
                                } else {
                                    &["request_header_names"]
                                };
                                assert_eq!(
                                    matched.fields(),
                                    expected_fields,
                                    "{logsource} {source_field} {condition} {names:?}"
                                );
                            }
                        }
                    }
                    // Custom events still use the original null semantics when names are unknown.
                    let matched = matcher.matches(&TestEvent::http(), &[]).unwrap();
                    assert_eq!(!matched.is_empty(), condition != "not selection");
                    if let Some(matched) = matched.first() {
                        let mut expected_fields = ["request_header_names", *target];
                        expected_fields.sort_unstable();
                        assert_eq!(matched.fields(), expected_fields);
                    }
                }
            }
        }
    }
}

#[test]
fn web_header_value_conditions_keep_stored_values_when_headers_are_missing() {
    for field in ["cs-referer", "cs-user-agent", "cs-cookie"] {
        for (key, value, stored, expected) in [
            (field.to_string(), "''", "", true),
            (field.to_string(), "'*'", "", true),
            (format!("{field}|exists"), "true", "", true),
            (format!("{field}|exists"), "false", "", false),
            (format!("{field}|contains"), "value", "recorded value", true),
            (format!("{field}|neq"), "other", "recorded value", true),
            (field.to_string(), "['', 'other']", "", true),
        ] {
            for c in web_conversions(&simple(
                "value",
                "{category: webserver}",
                &format!("{{{key}: {value}}}"),
                "selection",
            )) {
                let request = Http {
                    referer: stored.into(),
                    user_agent: stored.into(),
                    cookie: stored.into(),
                    request_header_names: vec!["Host".into()],
                    ..http()
                };
                assert_eq!(matches(&c, &request), expected, "{key}: {value}");
            }
        }
    }
}

#[test]
fn header_nulls_in_alternative_maps_preserve_other_conditions() {
    let rule = source_rule(
        "alternatives",
        "{category: webserver}",
        "  selection:\n    - {cs-cookie: null, cs-method: POST}\n    - {cs-referer: null, cs-method: GET}\n  condition: selection\n",
    );
    for c in web_conversions(&rule) {
        for (method, names, expected) in [
            ("POST", vec!["Host", "Referer"], true),
            ("POST", vec!["Host", "Cookie"], false),
            ("GET", vec!["Host", "Cookie"], true),
            ("GET", vec!["Host", "Referer"], false),
            ("DELETE", vec!["Host"], false),
        ] {
            let request = Http {
                method: method.into(),
                referer: String::new(),
                cookie: String::new(),
                request_header_names: names.into_iter().map(String::from).collect(),
                ..http()
            };
            assert_eq!(matches(&c, &request), expected);
        }
    }
}

fn linux_event(
    image: Option<&str>,
    command: &str,
    parent: &str,
    parent_command: &str,
) -> TestEvent {
    let mut event = TestEvent::new(RawEventKind::ProcessCreate)
        .os(OsFamily::Linux)
        .text("command_line", &[command])
        .text("parent_image", &[parent])
        .text("parent_command_line", &[parent_command]);
    if let Some(image) = image {
        event = event.text("image", &[image]);
    }
    event
}

#[test]
fn linux_alternatives_do_not_require_the_original_prefilter_to_match() {
    for field in ["Image", "ParentImage"] {
        let conversion = convert_one(&simple(
            "synthetic-prefilter",
            "{product: linux, category: process_creation}",
            &format!("{{{field}: /usr/bin/fixture-quill}}"),
            "selection",
        ));
        assert_accepted(&conversion, 1);
        assert_eq!(
            conversion.rules.first().unwrap().prefilter(),
            Some(b"/usr/bin/fixture-quill".as_slice())
        );
        let compiled = compile(conversion.rules).unwrap();
        for (image, command) in [
            ("/usr/lib/cargo/bin/coreutils/fixture-quill", "other"),
            ("/opt/fixture-real", "fixture-quill --fixture-marker"),
        ] {
            let event = if field == "Image" {
                linux_event(Some(image), command, "", "")
            } else {
                linux_event(None, "", image, command)
            };
            assert!(
                !matched_ids(&compiled, &event, &[]).is_empty(),
                "{field}: {image}: {command}"
            );
        }
    }
}

#[test]
fn linux_image_expansion_preserves_rules_at_the_detection_depth_limit() {
    for (path, depth) in [("/usr/bin/fixture-quill", 32), ("/fixture-prism", 32)] {
        let condition = format!("{}selection", "not ".repeat(depth));
        let source = simple(
            "synthetic-depth-boundary",
            "{product: linux, category: process_creation}",
            &format!("{{Image|endswith: {path}}}"),
            &condition,
        );
        // The equivalent detection before conversion is within the reader's
        // supported depth and matches the original image path.
        let original = rulec::Rule::from_yaml(&common::rule_text_with(
            "synthetic-depth-boundary",
            "process_create",
            "os: linux\n",
            &format!("  selection: {{image|endswith: {path}}}\n  condition: {condition}\n"),
        ))
        .unwrap();
        let event = linux_event(Some(path), path, "", "");
        assert!(!matched_ids(&compile(vec![original]).unwrap(), &event, &[]).is_empty());
        let conversion = convert_one(&source);
        assert_accepted(&conversion, 1);
        let bundle = rulec::RuleBundle::new(Source::SigmaHq, conversion.rules).unwrap();
        let restored = rulec::RuleBundle::from_bytes(&bundle.to_bytes().unwrap()).unwrap();
        assert_eq!(restored.rules(), bundle.rules());
        let compiled = compile(restored.into_rules()).unwrap();
        assert!(!matched_ids(&compiled, &event, &[]).is_empty());
        let name = path.rsplit('/').next().unwrap();
        let invoked = linux_event(Some("/opt/fixture-real"), name, "", "");
        assert!(!matched_ids(&compiled, &invoked, &[]).is_empty());
        if path.starts_with("/usr/bin/") {
            let real_file = format!("/usr/lib/cargo/bin/coreutils/{name}");
            let event = linux_event(Some(&real_file), "other", "", "");
            assert!(!matched_ids(&compiled, &event, &[]).is_empty());
        }
    }
}

#[test]
fn linux_negated_file_expansion_preserves_depth_boundary_and_source_limit() {
    let source = source_rule(
        "synthetic-negated-depth",
        "{product: linux, category: process_creation}",
        &format!(
            "  selection: {{Image: /usr/bin/fixture-quill, User: fixture-user}}\n  condition: {}selection\n",
            "not ".repeat(31)
        ),
    );
    let conversion = convert_one(&source);
    assert_accepted(&conversion, 1);
    let bundle = rulec::RuleBundle::new(Source::SigmaHq, conversion.rules).unwrap();
    let restored = rulec::RuleBundle::from_bytes(&bundle.to_bytes().unwrap()).unwrap();
    assert_eq!(restored.rules(), bundle.rules());
    let compiled = compile(restored.into_rules()).unwrap();
    for (image, expected) in [
        ("/usr/bin/fixture-quill", false),
        ("/usr/lib/cargo/bin/coreutils/fixture-quill", false),
        ("/opt/fixture-real", true),
    ] {
        let event =
            linux_event(Some(image), "fixture-quill", "", "").text("user", &["fixture-user"]);
        assert_eq!(!matched_ids(&compiled, &event, &[]).is_empty(), expected);
    }
    for (fields, not_depth) in [
        ("{Image: /usr/bin/fixture-quill}", 33),
        ("{Image: /usr/bin/fixture-quill, User: fixture-user}", 32),
    ] {
        let too_deep = simple(
            "synthetic-invalid-depth",
            "{product: linux, category: process_creation}",
            fields,
            &format!("{}selection", "not ".repeat(not_depth)),
        );
        let conversion = convert_one(&too_deep);
        assert_eq!(conversion.summary.dropped_count(reason::FORMAT_ERROR), 1);
        assert!(conversion.rules.is_empty());
    }
}

#[test]
fn linux_invocation_budget_retains_rules_and_real_file_matches() {
    let keys = [
        "Image",
        "Image|endswith",
        "Image|cased",
        "Image|expand",
        "Image|endswith|cased",
        "Image|cased|endswith",
        "Image|endswith|expand",
        "Image|expand|endswith",
        "Image|cased|expand",
        "Image|expand|cased",
        "Image|endswith|cased|expand",
    ];
    let fields = keys
        .iter()
        .map(|key| format!("{key}: /bin/rm"))
        .chain(std::iter::once("ParentImage: /bin/cat".into()))
        .collect::<Vec<_>>()
        .join(", ");
    let rule = source_rule(
        "budget",
        "{product: linux, category: process_creation}",
        &format!(
            "  selection_a: {{{fields}}}\n  selection_b: {{Image: /bin/nc}}\n  condition: 1 of selection*\n"
        ),
    );
    let conversion = convert_one(&rule);
    assert_eq!(conversion.rules.len(), 1);
    assert!(conversion.summary.dropped.is_empty());
    let compiled = compile(conversion.rules).unwrap();
    for (image, command, parent, expected) in [
        ("/bin/rm", "rm", "/bin/cat", true),
        (
            "/usr/bin/gnurm",
            "rm",
            "/usr/lib/cargo/bin/coreutils/cat",
            true,
        ),
        ("/opt/renamed", "rm", "/bin/cat", false),
        ("/bin/nc", "nc", "", true),
        ("/usr/lib/cargo/bin/coreutils/nc", "nc", "", true),
        ("/usr/bin/nc.openbsd", "nc", "", false),
    ] {
        assert_eq!(
            !matched_ids(
                &compiled,
                &linux_event(Some(image), command, parent, "cat"),
                &[]
            )
            .is_empty(),
            expected,
            "{image}"
        );
    }
}

#[test]
fn linux_image_alternatives_match_only_whole_names_and_allowed_invocations() {
    for (condition, images) in [
        (
            "{Image|endswith: /rm}",
            vec!["/usr/bin/rm", "/usr/bin/gnurm"],
        ),
        (
            "{Image: /usr/bin/id}",
            vec!["/usr/bin/id", "/usr/lib/cargo/bin/coreutils/id"],
        ),
        (
            "{Image|endswith: /bin/cat}",
            vec!["/bin/cat", "/usr/lib/cargo/bin/coreutils/cat"],
        ),
        ("{Image: '*/rm'}", vec!["/usr/bin/rm", "/usr/bin/gnurm"]),
    ] {
        let conversion = convert_one(&simple(
            "x",
            "{product: linux, category: process_creation}",
            condition,
            "selection",
        ));
        let compiled = compile(conversion.rules).unwrap();
        for image in images {
            assert!(
                !matched_ids(&compiled, &linux_event(Some(image), image, "", ""), &[]).is_empty(),
                "{condition} {image}"
            );
        }
        for image in [
            "/usr/bin/gnurmdir",
            "/usr/bin/xgnurm",
            "/opt/gnu/rm-helper",
            "/home/a/coreutils/id",
        ] {
            assert!(
                matched_ids(&compiled, &linux_event(Some(image), image, "", ""), &[]).is_empty(),
                "{condition} {image}"
            );
        }
    }
    for field in ["Image", "ParentImage"] {
        let conversion = convert_one(&simple(
            "x",
            "{product: linux, category: process_creation}",
            &format!("{{{field}|endswith: /nc}}"),
            "selection",
        ));
        let compiled = compile(conversion.rules).unwrap();
        for (command, matched) in [
            ("nc -l 1", true),
            ("/bin/nc -l 1", true),
            ("nc", true),
            ("/usr/bin/nc", true),
            ("/sbin/nc", true),
            ("/usr/sbin/nc", true),
            ("ncat -l", false),
            ("echo nc", false),
            ("/tmp/nc", false),
            ("x/nc", false),
            ("nc\t-l", false),
            ("/bin/sub/nc", false),
            ("NC -l", true),
        ] {
            let event = if field == "Image" {
                linux_event(Some("/usr/bin/nc.openbsd"), command, "", "")
            } else {
                linux_event(Some("/bin/true"), "true", "/usr/bin/nc.openbsd", command)
            };
            assert_eq!(
                !matched_ids(&compiled, &event, &[]).is_empty(),
                matched,
                "{field} {command}"
            );
        }
        for busybox in ["/bin/busybox", "/usr/bin/busybox"] {
            let event = if field == "Image" {
                linux_event(Some(busybox), "nc", "", "")
            } else {
                linux_event(Some("/bin/true"), "true", busybox, "nc")
            };
            assert!(matched_ids(&compiled, &event, &[]).is_empty());
        }
        let missing = if field == "Image" {
            linux_event(None, "nc", "", "")
        } else {
            TestEvent::new(RawEventKind::ProcessCreate)
                .os(OsFamily::Linux)
                .text("parent_command_line", &["nc"])
        };
        assert!(matched_ids(&compiled, &missing, &[]).is_empty());
    }
    for (condition, command, expected) in [
        ("{Image|endswith: /sh}", "-sh", true),
        ("{Image|endswith|cased: /sh}", "SH", false),
        ("{Image|endswith: /sh}", "SH", true),
        ("{Image: '/bin/n.c+[x]'}", "n.c+[x]", true),
        ("{Image: '/bin/n.c+[x]'}", "nXcccx", false),
        ("{Image|expand: '/bin/n\\%'}", "n%", true),
    ] {
        let c = convert_one(&simple(
            "x",
            "{product: linux, category: process_creation}",
            condition,
            "selection",
        ));
        let compiled = compile(c.rules).unwrap();
        assert_eq!(
            !matched_ids(
                &compiled,
                &linux_event(Some("/opt/other"), command, "", ""),
                &[]
            )
            .is_empty(),
            expected,
            "{condition} {command}"
        );
    }
}

#[test]
fn linux_image_map_alternatives_preserve_conjunctions_and_selection_patterns() {
    for condition in ["1 of selection*", "all of selection*"] {
        let source = source_rule(
            "map-alternatives",
            "{product: linux, category: process_creation}",
            &format!(
                "  selection_a: [{{Image|endswith: /nc, ParentImage|endswith: /sh, User: root, CommandLine|contains: ' -l'}}, {{Image: /bin/cat, User: other}}]\n  selection_b: {{CommandLine|contains: ' -l'}}\n  condition: {condition}\n"
            ),
        );
        let c = convert_one(&source);
        assert_accepted(&c, 1);
        let compiled = compile(c.rules).unwrap();
        for image in ["/usr/bin/nc", "/usr/bin/nc.openbsd"] {
            for parent in ["/usr/bin/sh", "/usr/bin/dash"] {
                let event = linux_event(Some(image), "nc -l", parent, "sh").text("user", &["root"]);
                assert!(!matched_ids(&compiled, &event, &[]).is_empty());
            }
        }
        let event = linux_event(Some("/usr/lib/cargo/bin/coreutils/cat"), "cat -l", "", "")
            .text("user", &["other"]);
        assert!(!matched_ids(&compiled, &event, &[]).is_empty());
        for (image, command, parent, parent_command, user) in [
            (
                "/usr/bin/nc.openbsd",
                "nc -l",
                "/usr/bin/dash",
                "sh",
                "other",
            ),
            (
                "/usr/bin/nc.openbsd",
                "ncat -l",
                "/usr/bin/dash",
                "sh",
                "root",
            ),
            (
                "/usr/bin/nc.openbsd",
                "nc -l",
                "/opt/other",
                "other",
                "root",
            ),
            ("/usr/bin/nc.openbsd", "nc", "/usr/bin/dash", "sh", "root"),
            ("/usr/bin/busybox", "nc -l", "/usr/bin/dash", "sh", "root"),
            ("/usr/bin/nc.openbsd", "nc -l", "/bin/busybox", "sh", "root"),
            ("/usr/lib/cargo/bin/coreutils/cat", "cat -l", "", "", "root"),
        ] {
            let event =
                linux_event(Some(image), command, parent, parent_command).text("user", &[user]);
            // selection_b deliberately matches: `1 of` must still retain
            // its independent OR semantics, while `all of` requires both.
            let expected = condition == "1 of selection*" && command.contains(" -l");
            assert_eq!(
                !matched_ids(&compiled, &event, &[]).is_empty(),
                expected,
                "{condition}: {image} {command} {parent} {user}"
            );
        }
    }
}

#[test]
fn linux_image_alternatives_preserve_all_expand_and_shared_negation() {
    for (fields, condition, image, command, expected) in [
        (
            "{Image|all: [/bin/rm, /usr/bin/rm]}",
            "selection",
            "/usr/bin/gnurm",
            "gnurm",
            true,
        ),
        (
            "{Image|all: [/bin/rm, /usr/bin/rm]}",
            "selection",
            "/opt/other",
            "rm",
            false,
        ),
        (
            "{Image|expand: '/bin/n\\%'}",
            "selection",
            "/usr/lib/cargo/bin/coreutils/n%",
            "other",
            true,
        ),
        (
            "{Image|endswith: /nc}",
            "not not selection",
            "/usr/bin/nc.openbsd",
            "nc",
            true,
        ),
        (
            "{Image|endswith: /nc}",
            "selection or (other and not selection)",
            "/usr/bin/nc.openbsd",
            "nc",
            false,
        ),
        (
            "{Image|endswith: /nc}",
            "selection or (other and not selection)",
            "/usr/bin/nc",
            "nc",
            true,
        ),
    ] {
        let source = source_rule(
            "semantics",
            "{product: linux, category: process_creation}",
            &format!("  selection: {fields}\n  other: {{User: root}}\n  condition: {condition}\n"),
        );
        let c = convert_one(&source);
        assert_accepted(&c, 1);
        let compiled = compile(c.rules).unwrap();
        let event = linux_event(Some(image), command, "", "").text("user", &["other"]);
        assert_eq!(
            !matched_ids(&compiled, &event, &[]).is_empty(),
            expected,
            "{fields} {condition} {image}"
        );
    }
}

#[test]
fn linux_invocation_budget_is_separate_for_each_rule() {
    let fields = ["Image", "ParentImage"]
        .into_iter()
        .flat_map(|field| {
            [
                "",
                "|endswith",
                "|cased",
                "|expand",
                "|endswith|cased",
                "|cased|endswith",
            ]
            .map(|modifiers| format!("{field}{modifiers}: /bin/nc"))
        })
        .collect::<Vec<_>>()
        .join(", ");
    let oversized = simple(
        "oversized",
        "{product: linux, category: process_creation}",
        &format!("{{{fields}}}"),
        "selection",
    );
    let ordinary = simple(
        "ordinary",
        "{product: linux, category: process_creation}",
        "{Image: /bin/nc}",
        "selection",
    );
    let c = convert_sigma_hq(
        &release(&[
            ("rules/oversized.yml", &oversized),
            ("rules/ordinary.yml", &ordinary),
        ]),
        None,
        &Blocklist::default(),
    )
    .unwrap();
    assert_accepted(&c, 2);
    assert!(c.summary.dropped.is_empty());
    let compiled = compile(c.rules).unwrap();
    for image in ["/bin/nc", "/usr/lib/cargo/bin/coreutils/nc"] {
        let ids = matched_ids(&compiled, &linux_event(Some(image), "nc", image, "nc"), &[]);
        assert_eq!(ids.len(), 2, "{image}");
    }
    let ids = matched_ids(
        &compiled,
        &linux_event(
            Some("/usr/bin/nc.openbsd"),
            "nc",
            "/usr/bin/nc.openbsd",
            "nc",
        ),
        &[],
    );
    assert_eq!(ids.len(), 1);
    assert!(ids.first().unwrap().starts_with("ordinary"));
}

#[test]
fn linux_real_file_exclusions_do_not_trust_invoked_names() {
    for negative in ["Image|endswith: /rm", "Image|endswith|neq: /rm"] {
        let condition = if negative.contains("neq") {
            "selection"
        } else {
            "not selection"
        };
        let c = convert_one(&simple(
            "x",
            "{product: linux, category: process_creation}",
            &format!("{{{negative}}}"),
            condition,
        ));
        let compiled = compile(c.rules).unwrap();
        for (image, command, expected) in [
            ("/usr/bin/rm", "rm", false),
            ("/usr/bin/gnurm", "rm", false),
            ("/opt/other", "rm", true),
        ] {
            assert_eq!(
                !matched_ids(&compiled, &linux_event(Some(image), command, "", ""), &[]).is_empty(),
                expected
            );
        }
    }
}

// These rules are invented regression cases. Real source archives are
// compared locally and are never embedded in the repository's fixtures.
#[test]
fn synthetic_linux_path_lists_preserve_original_and_alternative_matches() {
    for (fields, image, command) in [
        (
            "{Image|endswith: [/rm, /cp, /mv, /df, /true]}",
            "/usr/bin/gnurm",
            "rm",
        ),
        (
            "{Image|endswith: [/rm, /cp, /mv, /df, /true]}",
            "/usr/bin/gnucp",
            "cp",
        ),
        (
            "{Image|endswith: [/rm, /cp, /mv, /df, /true]}",
            "/usr/bin/gnumv",
            "mv",
        ),
        (
            "{Image|endswith: [/rm, /cp, /mv, /df, /true]}",
            "/usr/bin/gnudf",
            "df",
        ),
        (
            "{Image|endswith: [/rm, /cp, /mv, /df, /true]}",
            "/usr/bin/gnutrue",
            "true",
        ),
        (
            "{Image: [/bin/fixture-quill, /usr/bin/fixture-quill]}",
            "/usr/lib/cargo/bin/coreutils/fixture-quill",
            "fixture-quill",
        ),
        (
            "{Image: ['*/fixture-prism', /usr/bin/fixture-quill]}",
            "/opt/fixture-prism.real",
            "fixture-prism",
        ),
        (
            "{Image|endswith: [/fixture-quill, /fixture-prism]}",
            "/opt/fixture-quill.real",
            "fixture-quill",
        ),
    ] {
        let source = source_rule(
            "synthetic-path-list",
            "{product: linux, category: process_creation}",
            &format!(
                "  selection_path: {fields}\n  selection_marker: {{CommandLine|contains: ' --fixture-marker'}}\n  condition: all of selection_*\n"
            ),
        );
        let conversion = convert_one(&source);
        assert_accepted(&conversion, 1);
        let compiled = compile(conversion.rules).unwrap();
        for path in [image.to_owned(), format!("/usr/bin/{command}")] {
            let event = linux_event(Some(&path), &format!("{command} --fixture-marker"), "", "");
            assert!(
                !matched_ids(&compiled, &event, &[]).is_empty(),
                "{fields}: {path}"
            );
            let missing_marker = linux_event(Some(&path), command, "", "");
            assert!(matched_ids(&compiled, &missing_marker, &[]).is_empty());
        }
    }
}

#[test]
fn synthetic_linux_filters_expand_paths_without_trusting_invocations() {
    let source = source_rule(
        "synthetic-exclusion-pair",
        "{product: linux, category: process_creation}",
        "  selection: {Image|endswith: /rm, CommandLine|contains: ' --fixture-prune'}\n  filter_saved: {Image|endswith: /rm, CommandLine|contains: ' --fixture-save'}\n  filter_account: {User: fixture-operator}\n  condition: selection and not 1 of filter_*\n",
    );
    let compiled = compile(convert_one(&source).rules).unwrap();
    for (image, command, user, expected) in [
        ("/usr/bin/rm", "rm --fixture-prune", "fixture-user", true),
        ("/usr/bin/gnurm", "rm --fixture-prune", "fixture-user", true),
        (
            "/usr/bin/rm",
            "rm --fixture-prune --fixture-save",
            "fixture-user",
            false,
        ),
        (
            "/usr/bin/gnurm",
            "rm --fixture-prune --fixture-save",
            "fixture-user",
            false,
        ),
        (
            "/opt/fixture-other",
            "rm --fixture-prune --fixture-save",
            "fixture-user",
            true,
        ),
        (
            "/usr/bin/gnurm",
            "rm --fixture-prune",
            "fixture-operator",
            false,
        ),
    ] {
        let event = linux_event(Some(image), command, "", "").text("user", &[user]);
        assert_eq!(
            !matched_ids(&compiled, &event, &[]).is_empty(),
            expected,
            "{image}: {command}: {user}"
        );
    }
}

#[test]
fn synthetic_linux_invocations_exclude_busybox_but_keep_original_image_matches() {
    for field in ["Image", "ParentImage"] {
        let source = simple(
            "synthetic-multicall",
            "{product: linux, category: process_creation}",
            &format!("{{{field}|endswith: [/fixture-quill, /fixture-prism]}}"),
            "selection",
        );
        let compiled = compile(convert_one(&source).rules).unwrap();
        for image in [
            None,
            Some("/bin/busybox"),
            Some("/usr/bin/busybox"),
            Some("/opt/fixture-real"),
        ] {
            let mut event = TestEvent::new(RawEventKind::ProcessCreate).os(OsFamily::Linux);
            let (image_field, command_field) = if field == "Image" {
                ("image", "command_line")
            } else {
                ("parent_image", "parent_command_line")
            };
            if let Some(image) = image {
                event = event.text(image_field, &[image]);
            }
            event = event.text(command_field, &["fixture-prism --fixture-marker"]);
            assert_eq!(
                !matched_ids(&compiled, &event, &[]).is_empty(),
                image == Some("/opt/fixture-real"),
                "{field}: {image:?}"
            );
        }
        // The busybox guard belongs only to the added invocation branch.
        let explicit = simple(
            "synthetic-explicit-multicall",
            "{product: linux, category: process_creation}",
            &format!("{{{field}: [/bin/busybox, /usr/bin/busybox]}}"),
            "selection",
        );
        let compiled = compile(convert_one(&explicit).rules).unwrap();
        for busybox in ["/bin/busybox", "/usr/bin/busybox"] {
            let event = linux_event(Some(busybox), "fixture-prism", busybox, "fixture-prism");
            assert!(!matched_ids(&compiled, &event, &[]).is_empty());
        }
    }
}

#[test]
fn linux_invocation_exception_is_selected_by_id_with_synthetic_conditions() {
    // Only the ID is real: the names, paths, and detection are invented.
    for (id, invocation) in [
        ("3be619f4-d9ec-4ea8-a173-18fdd01996ab", false),
        ("synthetic-firewall-control", true),
    ] {
        let source = simple(
            id,
            "{product: linux, category: process_creation}",
            "{Image|endswith: [/fixture-firewall, /fixture-firewall-legacy], CommandLine|contains: ' --fixture-reload'}",
            "selection",
        );
        let compiled = compile(convert_one(&source).rules).unwrap();
        for (image, expected) in [
            ("/usr/sbin/fixture-firewall", true),
            ("/usr/sbin/fixture-firewall-legacy", true),
            ("/usr/sbin/fixture-firewall-multi", invocation),
        ] {
            let event = linux_event(Some(image), "fixture-firewall --fixture-reload", "", "");
            assert_eq!(
                !matched_ids(&compiled, &event, &[]).is_empty(),
                expected,
                "{id}: {image}"
            );
        }
    }
}

#[cfg(feature = "endpoint")]
#[test]
fn synthetic_linux_invocation_regexes_keep_large_name_lists_within_endpoint_limits() {
    // Expanding each name into twelve strings would exceed 256 conditions.
    let names = (0..24)
        .map(|index| format!("/fixture-tool-{index}"))
        .collect::<Vec<_>>()
        .join(", ");
    let source = simple(
        "synthetic-many-names",
        "{product: linux, category: process_creation}",
        &format!("{{Image|endswith: [{names}]}}"),
        "selection",
    );
    let conversion = convert_one(&format!("level: medium\n{source}"));
    assert_accepted(&conversion, 1);
    let (pack, summary) = rulec::endpoint::convert(
        Source::SigmaHq,
        &conversion.summary.source_version,
        &conversion.rules,
    )
    .unwrap();
    assert_eq!(pack.len(), 1, "{summary:?}");
    let rule = pack.first().unwrap();
    let conditions = rule
        .detection
        .selections
        .values()
        .flatten()
        .map(Vec::len)
        .sum::<usize>();
    assert!(conditions <= 256, "{conditions}");
    let compiled = compile(conversion.rules).unwrap();
    for index in 0..24 {
        let event = linux_event(
            Some("/opt/fixture-real"),
            &format!("fixture-tool-{index} --fixture-marker"),
            "",
            "",
        );
        assert!(!matched_ids(&compiled, &event, &[]).is_empty());
    }
}

#[test]
fn agentic_linux_rules_share_image_alternatives() {
    let rule = simple(
        "agentic",
        "{product: linux, category: process_creation}",
        "{Image: /bin/rm}",
        "selection",
    );
    let bytes = archive(
        &[("wrapper/sigma/linux.yml", rule.as_bytes())],
        SHA,
        &[Some(MTIME)],
    );
    let c = convert_agentic_attack_detections(&bytes, None, &Blocklist::default()).unwrap();
    assert_accepted(&c, 1);
    assert_eq!(
        c.rules.first().unwrap().source(),
        Source::AgenticAttackDetections
    );
    let compiled = compile(c.rules).unwrap();
    for (image, command) in [
        ("/usr/bin/gnurm", "gnurm /tmp/x"),
        ("/opt/other", "rm /tmp/x"),
    ] {
        assert!(
            !matched_ids(&compiled, &linux_event(Some(image), command, "", ""), &[]).is_empty()
        );
    }
}
