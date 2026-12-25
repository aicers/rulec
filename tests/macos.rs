//! Reads `giganto-client`'s macOS records as events, and converts and
//! matches macOS SigmaHQ rules. The rules and records are synthetic.

mod common;

use std::io::{Cursor, Write};

use common::rule_text_with;
use giganto_client::{
    RawEventKind,
    ingest::{
        endpoint::{CollectionMode, EndpointHeader, NetStateSource, OsFamily},
        log::{LogField, LogValue},
        macos::{MacosEvent, MacosFile, MacosNetwork, MacosProcessExec, MacosProcessExit},
    },
};
use rulec::{
    Blocklist, Conversion, Event, FieldStatus, FieldValue, Os, Rule, RuleBundle, Source,
    catalog_field_prefixes, catalog_fields, compile, convert_sigma_hq, field_status, reason,
};
use zip::{ZipWriter, write::FullFileOptions};

const KINDS: [(RawEventKind, &str); 5] = [
    (
        RawEventKind::MacosProcessExec,
        "endpoint_macos_process_exec",
    ),
    (
        RawEventKind::MacosProcessExit,
        "endpoint_macos_process_exit",
    ),
    (RawEventKind::MacosFile, "endpoint_macos_file"),
    (RawEventKind::MacosNetwork, "endpoint_macos_network"),
    (RawEventKind::MacosEvent, "endpoint_macos_event"),
];
const PROCESS_CREATION: &str = "{product: macos, category: process_creation}";
const FILE_EVENT: &str = "{product: macos, category: file_event}";
const FLOW_ID: &str = "abcdef01-2345-6789-abcd-ef0123456789";

fn header(os: OsFamily) -> EndpointHeader {
    EndpointHeader {
        endpoint_id: Default::default(),
        stream: Default::default(),
        seq: 1,
        event_time: 0,
        collected_at: 0,
        clock_offset: None,
        hostname: "mac01.example.test".to_string(),
        ips: Vec::new(),
        default_route_ip: None,
        net_state_source: NetStateSource::Unknown,
        os_family: os,
        os_version: String::new(),
        collection_mode: CollectionMode::Essential,
        process_key: None,
        schema: 1,
    }
}

/// An `exec` record with only its required columns.
fn exec() -> MacosProcessExec {
    MacosProcessExec {
        action: "exec".to_string(),
        process_id: None,
        image: None,
        signing_id: None,
        team_id: None,
        platform_binary: None,
        user_id: None,
        user: None,
        command_line: None,
        args: Vec::new(),
        args_truncated: None,
        current_directory: None,
        script_path: None,
        tty: None,
        cdhash: None,
        sha256: None,
        quarantined: None,
        previous_process_key: None,
        parent_process_key: None,
        parent_process_id: None,
        parent_image: None,
        parent_command_line: None,
        responsible_process_key: None,
        responsible_image: None,
        endpoint: header(OsFamily::Macos),
    }
}

/// An `exit` record with only its required columns.
fn exit() -> MacosProcessExit {
    MacosProcessExit {
        action: "exit".to_string(),
        process_id: None,
        image: None,
        signing_id: None,
        team_id: None,
        platform_binary: None,
        user_id: None,
        user: None,
        exit_code: None,
        signal: None,
        endpoint: header(OsFamily::Macos),
    }
}

/// A `create` record with only its required columns.
fn file() -> MacosFile {
    MacosFile {
        action: "create".to_string(),
        process_id: None,
        image: None,
        signing_id: None,
        team_id: None,
        platform_binary: None,
        user_id: None,
        user: None,
        target_filename: None,
        previous_filename: None,
        endpoint: header(OsFamily::Macos),
    }
}

/// A `connect` record with only its required columns.
fn network() -> MacosNetwork {
    MacosNetwork {
        action: "connect".to_string(),
        flow_id: FLOW_ID.to_uppercase().parse().unwrap(),
        process_id: None,
        image: None,
        signing_id: None,
        team_id: None,
        platform_binary: None,
        user_id: None,
        user: None,
        via_process_id: None,
        via_image: None,
        protocol: None,
        initiated: None,
        local_ip: None,
        local_port: None,
        remote_ip: None,
        remote_port: None,
        remote_hostname: None,
        dns_query: None,
        dns_count: None,
        ended_at: None,
        bytes_in: None,
        bytes_out: None,
        endpoint: header(OsFamily::Macos),
    }
}

/// A unified log record with only its required columns.
fn event() -> MacosEvent {
    MacosEvent {
        senta_kind: 1211,
        event: "log".to_string(),
        process_id: None,
        image: None,
        signing_id: None,
        team_id: None,
        platform_binary: None,
        user_id: None,
        user: None,
        submitter_image: None,
        fields: Vec::new(),
        endpoint: header(OsFamily::Macos),
    }
}

fn some(value: &str) -> Option<String> {
    Some(value.to_string())
}

fn text(value: &str) -> Vec<FieldValue<'_>> {
    vec![FieldValue::from(value)]
}

fn int(value: i64) -> Vec<FieldValue<'static>> {
    vec![FieldValue::Int(value)]
}

fn addr(value: &str) -> Vec<FieldValue<'static>> {
    vec![FieldValue::Addr(value.parse().unwrap())]
}

/// Checks the values of every fixed column of `event`: `expected`, and no
/// value for the columns it leaves out.
fn assert_columns(event: &dyn Event, expected: &[(&str, Vec<FieldValue<'_>>)]) {
    let kind = event.kind();
    let catalog = catalog_fields(kind).unwrap();
    for (name, _) in expected {
        assert!(catalog.contains(name), "{kind:?} {name}");
    }
    for name in catalog {
        let values = expected
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, values)| values.clone())
            .unwrap_or_default();
        assert_eq!(event.field(name), values, "{kind:?} {name}");
    }
}

/// Checks that `event` with no value for its optional columns matches only
/// `null` and `exists: false` on them.
fn assert_absent_columns(event: &dyn Event, kind_name: &str) {
    let mut rules = Vec::new();
    let mut expected = Vec::new();
    for name in catalog_fields(event.kind()).unwrap() {
        if !event.field(name).is_empty() {
            continue;
        }
        for (condition, holds) in [
            (format!("{name}: null"), true),
            (format!("{name}|exists: false"), true),
            (format!("{name}|exists: true"), false),
            (format!("{name}: ''"), false),
            (format!("{name}: '*'"), false),
            (format!("{name}|neq: 'x'"), false),
        ] {
            let detection = format!("    s: {{{condition}}}\n    condition: s\n");
            // The ID stands in the title too, where `: ` would not read.
            let id = condition.replace(": ", " = ").replace('\'', "");
            rules.push(Rule::from_yaml(&rule_text_with(&id, kind_name, "", &detection)).unwrap());
            if holds {
                expected.push(id);
            }
        }
    }
    assert!(!expected.is_empty());
    let mut ids = matched(&rules, event);
    ids.sort_unstable();
    expected.sort_unstable();
    assert_eq!(ids, expected);
}

/// Returns the ids of the `rules` that `event` matches.
fn matched(rules: &[Rule], event: &dyn Event) -> Vec<String> {
    let compiled = compile(rules.to_vec()).unwrap();
    assert!(compiled.stats().excluded().is_empty());
    compiled
        .matcher()
        .matches(event, &[])
        .unwrap()
        .iter()
        .map(|m| m.rule().source_rule_id().to_string())
        .collect()
}

#[test]
fn kind_names_agree_in_rules_summaries_and_bundles() {
    let rules: Vec<_> = KINDS
        .iter()
        .map(|(kind, name)| {
            assert_eq!(name.parse::<RawEventKind>().unwrap(), *kind);
            let detection = "    s: {image: /bin/sh}\n    condition: s\n";
            let rule =
                Rule::from_yaml(&rule_text_with(name, name, "os: macos\n", detection)).unwrap();
            assert_eq!(rule.kind(), *kind);
            rule
        })
        .collect();
    let bundle = RuleBundle::new(Source::SigmaHq, rules.clone()).unwrap();
    let read = RuleBundle::from_bytes(&bundle.to_bytes().unwrap()).unwrap();
    assert_eq!(read.rules(), rules);
    let compiled = compile(read.into_rules()).unwrap();
    for rule in compiled.rules() {
        assert_eq!(
            rule.source_rule_id().parse::<RawEventKind>().unwrap(),
            rule.kind()
        );
    }
    assert_eq!(
        compiled.stats().rule_counts_for(Source::SigmaHq),
        KINDS.map(|(_, name)| (name.to_string(), 1)).into()
    );
}

#[test]
fn only_macos_events_have_dynamic_fields_and_none_have_the_header() {
    for (kind, _) in KINDS {
        let dynamic = kind == RawEventKind::MacosEvent;
        assert_eq!(
            catalog_field_prefixes(kind),
            if dynamic { &["fields."][..] } else { &[] }
        );
        assert_eq!(
            field_status(kind, "fields.path") == FieldStatus::Known,
            dynamic
        );
        for name in ["fields.", "fields", "endpoint", "os_family", "Image"] {
            assert_eq!(field_status(kind, name), FieldStatus::NotInKind, "{name}");
        }
    }
    let samples: [Box<dyn Event>; 5] = [
        Box::new(exec()),
        Box::new(exit()),
        Box::new(file()),
        Box::new(network()),
        Box::new(event()),
    ];
    for (sample, (kind, _)) in samples.iter().zip(KINDS) {
        assert_eq!(sample.kind(), kind);
        assert_eq!(sample.os_family(), Some(&OsFamily::Macos));
        for name in ["fields.", "fields", "endpoint", "os_family", "Image"] {
            assert!(sample.field(name).is_empty(), "{kind:?} {name}");
        }
    }
    let other = MacosFile {
        endpoint: header(OsFamily::Other("bsd".to_string())),
        ..file()
    };
    assert_eq!(other.os_family(), Some(&OsFamily::Other("bsd".to_string())));
}

#[test]
fn process_exec_columns_follow_the_value_forms() {
    let key = [0x00, 0xff, 0x2a];
    let full = MacosProcessExec {
        action: "fork".to_string(),
        process_id: Some(u32::MAX),
        image: some("/bin/zsh"),
        signing_id: some("com.example.zsh"),
        team_id: some("TEAM123456"),
        platform_binary: Some(true),
        user_id: Some(0),
        user: some("root"),
        command_line: some("zsh -c  a b"),
        args: ["zsh", "-c", "", "a b"].map(str::to_string).to_vec(),
        args_truncated: Some(false),
        current_directory: some("/private/tmp"),
        script_path: some("/private/tmp/run.sh"),
        tty: some("/dev/ttys001"),
        cdhash: some("00ff"),
        sha256: some("abcd"),
        quarantined: Some(true),
        previous_process_key: Some(key.to_vec()),
        parent_process_key: Some(vec![1]),
        parent_process_id: Some(1),
        parent_image: some("/sbin/launchd"),
        parent_command_line: some("launchd -s"),
        responsible_process_key: Some(vec![2]),
        responsible_image: some("/Applications/Terminal"),
        endpoint: header(OsFamily::Macos),
    };
    let expected = [
        ("action", text("fork")),
        ("process_id", int(4_294_967_295)),
        ("image", text("/bin/zsh")),
        ("signing_id", text("com.example.zsh")),
        ("team_id", text("TEAM123456")),
        ("platform_binary", text("true")),
        ("user_id", int(0)),
        ("user", text("root")),
        ("command_line", text("zsh -c  a b")),
        (
            "args",
            ["zsh", "-c", "", "a b"].map(FieldValue::from).into(),
        ),
        ("args_truncated", text("false")),
        ("current_directory", text("/private/tmp")),
        ("script_path", text("/private/tmp/run.sh")),
        ("tty", text("/dev/ttys001")),
        ("cdhash", text("00ff")),
        ("sha256", text("abcd")),
        ("quarantined", text("true")),
        ("previous_process_key", vec![FieldValue::from(&key[..])]),
        ("parent_process_key", vec![FieldValue::from(&[1][..])]),
        ("parent_process_id", int(1)),
        ("parent_image", text("/sbin/launchd")),
        ("parent_command_line", text("launchd -s")),
        ("responsible_process_key", vec![FieldValue::from(&[2][..])]),
        ("responsible_image", text("/Applications/Terminal")),
    ];
    assert_eq!(
        expected.len(),
        catalog_fields(RawEventKind::MacosProcessExec)
            .unwrap()
            .len()
    );
    assert_columns(&full, &expected);

    assert_columns(&exec(), &[("action", text("exec"))]);
    assert_absent_columns(&exec(), "endpoint_macos_process_exec");

    let empty = MacosProcessExec {
        action: String::new(),
        image: some(""),
        signing_id: some(""),
        team_id: some(""),
        user: some(""),
        command_line: some(""),
        current_directory: some(""),
        script_path: some(""),
        tty: some(""),
        cdhash: some(""),
        sha256: some(""),
        previous_process_key: Some(Vec::new()),
        parent_process_key: Some(Vec::new()),
        parent_image: some(""),
        parent_command_line: some(""),
        responsible_process_key: Some(Vec::new()),
        responsible_image: some(""),
        ..exec()
    };
    assert_columns(
        &empty,
        &[
            "action",
            "image",
            "signing_id",
            "team_id",
            "user",
            "command_line",
            "current_directory",
            "script_path",
            "tty",
            "cdhash",
            "sha256",
            "previous_process_key",
            "parent_process_key",
            "parent_image",
            "parent_command_line",
            "responsible_process_key",
            "responsible_image",
        ]
        .map(|name| (name, text(""))),
    );
}

#[test]
fn process_exit_columns_follow_the_value_forms() {
    let full = MacosProcessExit {
        action: "exit".to_string(),
        process_id: Some(501),
        image: some("/bin/zsh"),
        signing_id: some("com.example.zsh"),
        team_id: some(""),
        platform_binary: Some(false),
        user_id: Some(501),
        user: some("alice"),
        exit_code: Some(-1),
        signal: Some(9),
        endpoint: header(OsFamily::Macos),
    };
    let expected = [
        ("action", text("exit")),
        ("process_id", int(501)),
        ("image", text("/bin/zsh")),
        ("signing_id", text("com.example.zsh")),
        ("team_id", text("")),
        ("platform_binary", text("false")),
        ("user_id", int(501)),
        ("user", text("alice")),
        ("exit_code", int(-1)),
        ("signal", int(9)),
    ];
    assert_eq!(
        expected.len(),
        catalog_fields(RawEventKind::MacosProcessExit)
            .unwrap()
            .len()
    );
    assert_columns(&full, &expected);
    assert_columns(&exit(), &[("action", text("exit"))]);
    assert_absent_columns(&exit(), "endpoint_macos_process_exit");
}

#[test]
fn file_columns_follow_the_value_forms() {
    let full = MacosFile {
        action: "rename".to_string(),
        process_id: Some(501),
        image: some("/bin/mv"),
        signing_id: some("com.example.mv"),
        team_id: some("TEAM123456"),
        platform_binary: Some(true),
        user_id: Some(501),
        user: some("alice"),
        target_filename: some("/private/tmp/new"),
        previous_filename: some("/private/tmp/old"),
        endpoint: header(OsFamily::Macos),
    };
    let expected = [
        ("action", text("rename")),
        ("process_id", int(501)),
        ("image", text("/bin/mv")),
        ("signing_id", text("com.example.mv")),
        ("team_id", text("TEAM123456")),
        ("platform_binary", text("true")),
        ("user_id", int(501)),
        ("user", text("alice")),
        ("target_filename", text("/private/tmp/new")),
        ("previous_filename", text("/private/tmp/old")),
    ];
    assert_eq!(
        expected.len(),
        catalog_fields(RawEventKind::MacosFile).unwrap().len()
    );
    assert_columns(&full, &expected);
    assert_columns(&file(), &[("action", text("create"))]);
    assert_absent_columns(&file(), "endpoint_macos_file");
    let empty = MacosFile {
        target_filename: some(""),
        previous_filename: some(""),
        ..file()
    };
    assert_columns(
        &empty,
        &[
            ("action", text("create")),
            ("target_filename", text("")),
            ("previous_filename", text("")),
        ],
    );
}

#[test]
fn network_columns_follow_the_value_forms() {
    let full = MacosNetwork {
        action: "disconnect".to_string(),
        flow_id: FLOW_ID.to_uppercase().parse().unwrap(),
        process_id: Some(501),
        image: some("/usr/bin/curl"),
        signing_id: some("com.example.curl"),
        team_id: some("TEAM123456"),
        platform_binary: Some(true),
        user_id: Some(501),
        user: some("alice"),
        via_process_id: Some(77),
        via_image: some("/usr/libexec/via"),
        protocol: Some(17),
        initiated: Some(true),
        local_ip: Some("192.0.2.1".parse().unwrap()),
        local_port: Some(50_000),
        remote_ip: Some("2001:db8::1".parse().unwrap()),
        remote_port: Some(443),
        remote_hostname: some("www.example.test"),
        dns_query: some(""),
        dns_count: Some(3),
        ended_at: Some(-1),
        bytes_in: Some(u64::MAX),
        bytes_out: Some(9_223_372_036_854_775_807),
        endpoint: header(OsFamily::Macos),
    };
    let expected = [
        ("action", text("disconnect")),
        ("flow_id", text(FLOW_ID)),
        ("process_id", int(501)),
        ("image", text("/usr/bin/curl")),
        ("signing_id", text("com.example.curl")),
        ("team_id", text("TEAM123456")),
        ("platform_binary", text("true")),
        ("user_id", int(501)),
        ("user", text("alice")),
        ("via_process_id", int(77)),
        ("via_image", text("/usr/libexec/via")),
        ("protocol", int(17)),
        ("initiated", text("true")),
        ("local_ip", addr("192.0.2.1")),
        ("local_port", int(50_000)),
        ("remote_ip", addr("2001:db8::1")),
        ("remote_port", int(443)),
        ("remote_hostname", text("www.example.test")),
        ("dns_query", text("")),
        ("dns_count", int(3)),
        ("ended_at", int(-1)),
        ("bytes_in", text("18446744073709551615")),
        ("bytes_out", int(i64::MAX)),
    ];
    assert_eq!(
        expected.len(),
        catalog_fields(RawEventKind::MacosNetwork).unwrap().len()
    );
    assert_columns(&full, &expected);
    assert_columns(
        &network(),
        &[("action", text("connect")), ("flow_id", text(FLOW_ID))],
    );
    assert_absent_columns(&network(), "endpoint_macos_network");
}

#[test]
fn event_columns_and_named_fields() {
    let field = |name: &str, value: &str| LogField {
        name: name.to_string(),
        value: LogValue::Text(value.to_string()),
    };
    let full = MacosEvent {
        senta_kind: 1204,
        event: "mount".to_string(),
        process_id: Some(501),
        image: some("/sbin/mount"),
        signing_id: some("com.example.mount"),
        team_id: some("TEAM123456"),
        platform_binary: Some(true),
        user_id: Some(0),
        user: some("root"),
        submitter_image: some("/usr/libexec/submitd"),
        fields: vec![
            field("path", "/z"),
            field("empty", ""),
            field("path", "/a"),
            field("Path", "/other"),
            field("image", "not the column"),
            field("", "unnamed"),
        ],
        endpoint: header(OsFamily::Macos),
    };
    let expected = [
        ("senta_kind", int(1204)),
        ("event", text("mount")),
        ("process_id", int(501)),
        ("image", text("/sbin/mount")),
        ("signing_id", text("com.example.mount")),
        ("team_id", text("TEAM123456")),
        ("platform_binary", text("true")),
        ("user_id", int(0)),
        ("user", text("root")),
        ("submitter_image", text("/usr/libexec/submitd")),
    ];
    assert_eq!(
        expected.len(),
        catalog_fields(RawEventKind::MacosEvent).unwrap().len()
    );
    assert_columns(&full, &expected);
    for (name, values) in [
        ("fields.path", ["/z", "/a"].map(FieldValue::from).to_vec()),
        ("fields.Path", text("/other")),
        ("fields.empty", text("")),
        ("fields.image", text("not the column")),
        ("fields.missing", Vec::new()),
        ("fields.pat", Vec::new()),
        ("fields.", Vec::new()),
        ("fields", Vec::new()),
        ("path", Vec::new()),
    ] {
        assert_eq!(full.field(name), values, "{name}");
    }
    assert_columns(
        &event(),
        &[("senta_kind", int(1211)), ("event", text("log"))],
    );
    assert_absent_columns(&event(), "endpoint_macos_event");
}

fn convert(rules: &[(&str, &str, &str)]) -> Conversion {
    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    let mut add = |path: &str, text: &str| {
        zip.start_file(path, FullFileOptions::default()).unwrap();
        zip.write_all(text.as_bytes()).unwrap();
    };
    add(
        "version.txt",
        "Release Date: 2026-07-09\nLabel: r2026-07-09\n",
    );
    for (id, logsource, detection) in rules {
        add(
            &format!("rules/{id}.yml"),
            &format!(
                "id: {id}\ntitle: synthetic {id}\nlevel: high\nlogsource: {logsource}\ndetection:\n{detection}"
            ),
        );
    }
    let zip = zip.finish().unwrap().into_inner();
    convert_sigma_hq(&zip, None, &Blocklist::default()).unwrap()
}

/// Converts one rule whose detection must be accepted.
fn convert_one(logsource: &str, detection: &str) -> Conversion {
    let conversion = convert(&[("r", logsource, detection)]);
    assert_eq!(
        conversion.rules.len(),
        1,
        "{detection}: {:?}",
        conversion.summary.dropped
    );
    conversion
}

#[test]
fn process_creation_matches_only_exec_records_of_macos() {
    let c = convert_one(
        PROCESS_CREATION,
        "  selection:\n    Image|endswith: /curl\n    CommandLine|contains: example.test\n    ParentImage: /bin/zsh\n    ParentCommandLine: zsh\n    CurrentDirectory: /Users/alice\n    User: alice\n  condition: selection\n",
    );
    let rule = c.rules.first().unwrap();
    assert_eq!(rule.kind(), RawEventKind::MacosProcessExec);
    assert_eq!(rule.os(), Some(Os::Macos));
    assert_eq!(
        c.summary.rules_by_kind,
        [("endpoint_macos_process_exec".to_string(), 1)].into()
    );
    let bundle = RuleBundle::new(Source::SigmaHq, c.rules.clone()).unwrap();
    assert_eq!(
        RuleBundle::from_bytes(&bundle.to_bytes().unwrap()).unwrap(),
        bundle
    );
    let record = |action: &str, os| MacosProcessExec {
        action: action.to_string(),
        image: some("/usr/bin/curl"),
        command_line: some("curl https://www.example.test"),
        parent_image: some("/bin/zsh"),
        parent_command_line: some("zsh"),
        current_directory: some("/Users/alice"),
        user: some("alice"),
        endpoint: header(os),
        ..exec()
    };
    for (action, os, hit) in [
        ("exec", OsFamily::Macos, true),
        ("fork", OsFamily::Macos, false),
        ("", OsFamily::Macos, false),
        ("exec", OsFamily::Linux, false),
        ("exec", OsFamily::Windows, false),
    ] {
        assert_eq!(
            matched(&c.rules, &record(action, os)).len(),
            usize::from(hit),
            "{action}"
        );
    }
}

#[test]
fn file_event_matches_creations_and_renames_but_not_deletions() {
    let c = convert_one(
        FILE_EVENT,
        "  selection: {Image: /bin/cp, TargetFilename|endswith: .plist, User: alice}\n  condition: selection\n",
    );
    assert_eq!(
        c.summary.rules_by_kind,
        [("endpoint_macos_file".to_string(), 1)].into()
    );
    for (action, os, hit) in [
        ("create", OsFamily::Macos, true),
        ("rename", OsFamily::Macos, true),
        ("delete", OsFamily::Macos, false),
        ("create", OsFamily::Linux, false),
    ] {
        let record = MacosFile {
            action: action.to_string(),
            image: some("/bin/cp"),
            target_filename: some("/Library/LaunchDaemons/a.plist"),
            user: some("alice"),
            endpoint: header(os),
            ..file()
        };
        assert_eq!(
            matched(&c.rules, &record).len(),
            usize::from(hit),
            "{action}"
        );
    }
}

#[test]
fn unmapped_macos_fields_are_never_true_and_counted() {
    let c = convert_one(
        PROCESS_CREATION,
        "  a: {Image: /bin/ls}\n  b: {OriginalFileName: ls}\n  condition: a or b\n",
    );
    assert_eq!(
        c.summary.unmapped_fields,
        [("OriginalFileName".to_string(), 1)].into()
    );
    assert_eq!(c.summary.partly_never_true, 1);
    let ls = |image: &str| MacosProcessExec {
        image: some(image),
        ..exec()
    };
    assert_eq!(matched(&c.rules, &ls("/bin/ls")).len(), 1);
    assert!(matched(&c.rules, &ls("ls")).is_empty());
}

#[test]
fn macos_drop_reasons_and_their_priority() {
    let body = "  s: {x: y}\n  condition: s\n";
    let unknown = "  s: {Image|minute: 1}\n  condition: s\n";
    let cases = [
        ("no-category", "{product: macos}", body),
        (
            "other-category",
            "{product: macos, category: file_delete}",
            body,
        ),
        ("service", "{product: macos, service: x}", body),
        (
            "extra-service",
            "{product: macos, category: process_creation, service: x}",
            body,
        ),
        // Before an unknown modifier, as for any unmapped logsource.
        (
            "unmapped-modifier",
            "{product: macos, category: file_delete}",
            unknown,
        ),
    ];
    for (id, logsource, detection) in cases {
        let c = convert(&[(id, logsource, detection)]);
        assert!(c.rules.is_empty(), "{id}");
        assert_eq!(
            c.summary.dropped,
            [(
                reason::NO_INPUT_KIND_MACOS.to_string(),
                vec![format!("{id}.yml")]
            )]
            .into()
        );
    }
    for logsource in [PROCESS_CREATION, FILE_EVENT] {
        for (detection, why) in [
            (unknown, "unsupported_modifier:minute"),
            (
                "  s: {Image|expand: '/tmp/%x%'}\n  condition: s\n",
                reason::PLACEHOLDER_VALUE_MISSING,
            ),
            (
                "  s: [keyword]\n  condition: s\n",
                reason::KEYWORDS_WITHOUT_FIELD,
            ),
            (
                "  s: {Image|re: '(x)\\1'}\n  condition: s\n",
                reason::UNSUPPORTED_REGEX,
            ),
            ("  s: {Image: []}\n  condition: s\n", reason::FORMAT_ERROR),
            // The `/private` forms do not make a malformed condition read.
            (
                "  s: {Image|all: /tmp/a}\n  condition: s\n",
                reason::FORMAT_ERROR,
            ),
            (
                "  s: {Image|all|neq: [/tmp/a, /tmp/b]}\n  condition: s\n",
                reason::FORMAT_ERROR,
            ),
            (
                "  s: {Image: [/tmp/a, null]}\n  condition: s\n",
                reason::FORMAT_ERROR,
            ),
        ] {
            let c = convert(&[("r", logsource, detection)]);
            assert!(c.rules.is_empty(), "{detection}");
            assert_eq!(c.summary.dropped_count(why), 1, "{:?}", c.summary.dropped);
        }
    }
}

/// Which of the three path fields a case compares, with its Sigma name.
#[derive(Clone, Copy, Debug)]
enum PathField {
    Image,
    ParentImage,
    TargetFilename,
}

impl PathField {
    /// Returns whether a rule with the detection `body`, in which `PATH`
    /// stands for this field, matches a record with `path` in it.
    fn matches(self, body: &str, paths: &[&str]) -> Vec<bool> {
        let (logsource, name) = match self {
            Self::Image => (PROCESS_CREATION, "Image"),
            Self::ParentImage => (PROCESS_CREATION, "ParentImage"),
            Self::TargetFilename => (FILE_EVENT, "TargetFilename"),
        };
        let c = convert_one(logsource, &body.replace("PATH", name));
        paths
            .iter()
            .map(|path| {
                let record: Box<dyn Event> = match self {
                    Self::Image => Box::new(MacosProcessExec {
                        image: some(path),
                        ..exec()
                    }),
                    Self::ParentImage => Box::new(MacosProcessExec {
                        parent_image: some(path),
                        ..exec()
                    }),
                    Self::TargetFilename => Box::new(MacosFile {
                        target_filename: some(path),
                        ..file()
                    }),
                };
                !matched(&c.rules, record.as_ref()).is_empty()
            })
            .collect()
    }
}

/// Checks which paths the selection `fields` under `condition` matches.
fn assert_paths(field: PathField, fields: &str, condition: &str, yes: &[&str], no: &[&str]) {
    let body = format!("  s: {{{fields}}}\n  condition: {condition}\n");
    for (paths, want) in [(yes, true), (no, false)] {
        for (path, hit) in paths.iter().zip(field.matches(&body, paths)) {
            assert_eq!(hit, want, "{field:?} {fields} ({condition}) {path}");
        }
    }
}

#[test]
fn private_paths_match_in_every_field_and_directory() {
    for field in [
        PathField::Image,
        PathField::ParentImage,
        PathField::TargetFilename,
    ] {
        for dir in ["/tmp", "/var", "/etc"] {
            assert_paths(
                field,
                &format!("PATH: '{dir}/6202033'"),
                "s",
                &[
                    &format!("/private{dir}/6202033"),
                    &format!("{dir}/6202033"),
                    &format!("/PRIVATE{}/6202033", dir.to_uppercase()),
                ],
                &[
                    &format!("/private{dir}/62020330"),
                    &format!("/x{dir}/6202033"),
                    &format!("/private/private{dir}/6202033"),
                    &format!("private{dir}/6202033"),
                ],
            );
        }
        assert_paths(
            field,
            "PATH|startswith: /tmp/",
            "s",
            &["/tmp/a", "/private/tmp/a"],
            &["/x/tmp/a", "/private/tmpa", "/private/var/a"],
        );
    }
}

#[test]
fn private_paths_follow_boundaries_wildcards_and_case() {
    let field = PathField::TargetFilename;
    for (fields, yes, no) in [
        (
            "PATH: /tmp",
            &["/tmp", "/private/tmp"][..],
            &["/private/tmp/a", "/private/tmpa"][..],
        ),
        (
            "PATH|startswith: /tmp",
            &["/tmp", "/private/tmp/a", "/private/tmpa"],
            &["/private/var"],
        ),
        (
            "PATH: '/tmp/*'",
            &["/tmp/a", "/private/tmp/a/b"],
            &["/private/tmp", "/x/private/tmp/a"],
        ),
        (
            "PATH: '/tmp*.sh'",
            &["/tmp/a.sh", "/private/tmp/a.sh", "/private/tmpa.sh"],
            &["/private/tmp/a.py"],
        ),
        (
            "PATH: '/tmp?a'",
            &["/tmp/a", "/private/tmp/a"],
            &["/private/tmpa"],
        ),
        (
            "PATH: '/variable/x'",
            &["/variable/x"],
            &["/private/variable/x"],
        ),
        (
            "PATH|startswith: /etcetera",
            &["/etcetera/x"],
            &["/private/etcetera/x"],
        ),
        // An escaped wildcard is a character of the name.
        (r"PATH: '/tmp\*'", &["/tmp*"], &["/private/tmp*"]),
        (
            "PATH: /private/tmp/a",
            &["/private/tmp/a"],
            &["/tmp/a", "/private/private/tmp/a"],
        ),
        ("PATH: /TMP/a", &["/tmp/A", "/private/tmp/a"], &["/x/tmp/a"]),
        (
            "PATH|cased: /tmp/a",
            &["/tmp/a", "/private/tmp/a"],
            &["/tmp/A", "/private/TMP/a", "/Private/tmp/a"],
        ),
        (
            "PATH|cased: /TMP/a",
            &["/TMP/a"],
            &["/private/TMP/a", "/private/tmp/a"],
        ),
        (
            "PATH|cased|startswith: /tmp/A",
            &["/private/tmp/Ab"],
            &["/private/tmp/ab"],
        ),
        (
            "PATH: !bytes '/tmp/a*'",
            &["/tmp/a*", "/private/tmp/a*"],
            &["/private/tmp/ab"],
        ),
    ] {
        assert_paths(field, fields, "s", yes, no);
    }
}

#[test]
fn private_paths_in_lists_all_neq_and_not() {
    let field = PathField::TargetFilename;
    for (fields, condition, yes, no) in [
        (
            "PATH: [/tmp/a, /opt/b, /etc/c]",
            "s",
            &[
                "/tmp/a",
                "/private/tmp/a",
                "/opt/b",
                "/etc/c",
                "/private/etc/c",
            ][..],
            &["/private/opt/b", "/private/tmp/c"][..],
        ),
        (
            "PATH|startswith|all: [/tmp/, '/tmp/a*b', /TMP/a]",
            "s",
            &["/tmp/a1b", "/private/tmp/a1b2"],
            &["/tmp/a1", "/private/tmp/b", "/private/x"],
        ),
        // One value with a `/private` form beside one without: each still
        // has to match in one of its own forms.
        (
            "PATH|all: ['/tmp/*', '*/a']",
            "s",
            &["/tmp/a", "/private/tmp/x/a"],
            &["/private/tmp/b", "/opt/a"],
        ),
        (
            "PATH|startswith|all: [/tmp/a, /private/]",
            "s",
            &["/private/tmp/a"],
            &["/tmp/a", "/private/x"],
        ),
        (
            "PATH|neq: /tmp/a",
            "s",
            &["/tmp/b", "/private/tmp/b", "/x/tmp/a"],
            &["/tmp/a", "/private/tmp/a"],
        ),
        (
            "PATH|startswith|neq: [/tmp/, /opt/]",
            "s",
            &["/private/opt/a", "/usr/a"],
            &["/tmp/a", "/private/tmp/a", "/opt/a"],
        ),
        (
            "PATH: /tmp/a",
            "not s",
            &["/tmp/b", "/private/tmp/b"],
            &["/tmp/a", "/private/tmp/a"],
        ),
        (
            "PATH|startswith|all: [/tmp/, /tmp/a]",
            "not s",
            &["/private/tmp/b"],
            &["/tmp/a", "/private/tmp/ab"],
        ),
    ] {
        assert_paths(field, fields, condition, yes, no);
    }
    // Other conditions of the map still apply, and a list of maps works.
    let c = convert_one(
        FILE_EVENT,
        "  s:\n    - {TargetFilename|startswith|all: [/tmp/, /tmp/a], User: alice}\n    - {Image: /var/x}\n  condition: s\n",
    );
    // Splitting `all` lists one key twice; a stored rule still reads back.
    let bundle = RuleBundle::new(Source::SigmaHq, c.rules.clone()).unwrap();
    assert_eq!(
        RuleBundle::from_bytes(&bundle.to_bytes().unwrap()).unwrap(),
        bundle
    );
    let record = |target: &str, user: &str, image: &str| MacosFile {
        target_filename: some(target),
        user: some(user),
        image: some(image),
        ..file()
    };
    for (record, hit) in [
        (record("/private/tmp/a", "alice", "/bin/cp"), true),
        (record("/private/tmp/a", "bob", "/bin/cp"), false),
        (record("/private/tmp/b", "alice", "/bin/cp"), false),
        (record("/x", "bob", "/private/var/x"), true),
    ] {
        assert_eq!(!matched(&c.rules, &record).is_empty(), hit);
    }
}

#[test]
fn private_paths_leave_other_fields_and_the_prefilter_alone() {
    let c = convert_one(
        PROCESS_CREATION,
        "  s: {CommandLine|startswith: /tmp/a}\n  condition: s\n",
    );
    for (command_line, hit) in [("/tmp/a -x", true), ("/private/tmp/a -x", false)] {
        let record = MacosProcessExec {
            command_line: some(command_line),
            ..exec()
        };
        assert_eq!(!matched(&c.rules, &record).is_empty(), hit);
    }
    let c = convert_one(
        FILE_EVENT,
        "  s: {TargetFilename: /tmp/6202033}\n  condition: s\n",
    );
    assert_eq!(
        c.rules.first().unwrap().prefilter(),
        Some(&b"/tmp/6202033"[..])
    );
}

#[cfg(feature = "endpoint")]
#[test]
fn endpoint_drops_every_macos_rule_as_no_kind() {
    use rulec::endpoint::{self, Reason};

    let c = convert(&[
        (
            "exec",
            PROCESS_CREATION,
            "  s: {Image: /bin/ls}\n  condition: s\n",
        ),
        (
            "file",
            FILE_EVENT,
            "  s: {TargetFilename: /tmp/a}\n  condition: s\n",
        ),
        (
            "lnx",
            "{product: linux, category: process_creation}",
            "  s: {Image: /bin/ls}\n  condition: s\n",
        ),
    ]);
    assert_eq!(c.rules.len(), 3);
    let mut rules = c.rules;
    for (_, name) in KINDS {
        // No OS and no severity either: the kind is the first reason.
        let detection = "    s: {image: /bin/ls}\n    condition: s\n";
        rules.push(Rule::from_yaml(&rule_text_with(name, name, "", detection)).unwrap());
    }
    let (translated, summary) =
        endpoint::convert(Source::SigmaHq, &c.summary.source_version, &rules).unwrap();
    assert_eq!(translated.len(), 1);
    assert_eq!(summary.retained, [("process_create".to_string(), 1)].into());
    assert_eq!(summary.dropped.len(), 1);
    let dropped: Vec<_> = summary
        .dropped
        .get(&Reason::NoKind)
        .unwrap()
        .iter()
        .map(|rule| (rule.source_rule_id.as_str(), rule.kind.as_str()))
        .collect();
    let mut expected: Vec<_> = KINDS.iter().map(|(_, name)| (*name, *name)).collect();
    expected.extend([
        ("exec", "endpoint_macos_process_exec"),
        ("file", "endpoint_macos_file"),
    ]);
    expected.sort_unstable();
    assert_eq!(dropped, expected);
}
