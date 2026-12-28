//! Detection scenarios: reading their two YAML documents, what is refused
//! and where, matching records, and the values they count.

mod common;

use std::{fmt::Write, time::Duration};

use common::{
    TestEvent,
    network::{
        conn, dce_rpc, dns, ftp, http, kerberos, ldap, ntlm, rdp, smb, ssh, strings, tls, v4,
    },
    rule_text_with,
};
use giganto_client::RawEventKind;
use rulec::{
    CompiledScenarios, CountMethod, CountedValues, Event, FieldValue, GroupBy, Rule, Scenario,
    ScenarioError, Source, SuppliedValues, catalog_fields, compile, compile_scenarios,
    unknown_fields,
};

const EXAMPLE: &str = "\
title: 외부로 대량 업로드
name: base
logsource:
  category: conn
detection:
  c1:
    orig_addr|cidr: 10.20.0.0/16
  c2:
    resp_addr|cidr:
      - 10.0.0.0/8
      - 198.51.100.192/26
  condition: c1 and not c2
---
title: 외부로 대량 업로드
correlation:
  type: value_sum
  rules: [base]
  group-by: [orig_addr, resp_addr]
  timespan: 24h
  condition:
    field: orig_bytes
    gte: 5000000000
";

const CATEGORIES: [&str; 12] = [
    "conn", "dns", "http", "tls", "ssh", "smb", "rdp", "ldap", "kerberos", "ntlm", "dce_rpc", "ftp",
];

const NOTHING_SUPPLIED: SuppliedValues<'static> = SuppliedValues {
    signature_sources: &[],
    indicator_lists: &[],
};

/// The form of the values a field gives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Type {
    Text,
    Int,
    Addr,
}
use Type::{Addr, Int, Text};

/// The fields the issue's table gives every record.
const CONNECTION: &[(&str, Type)] = &[
    ("orig_addr", Addr),
    ("orig_port", Int),
    ("resp_addr", Addr),
    ("resp_port", Int),
    ("proto", Int),
    ("duration", Int),
    ("orig_pkts", Int),
    ("resp_pkts", Int),
    ("orig_l2_bytes", Int),
    ("resp_l2_bytes", Int),
];

/// The fields the table gives one record besides [`CONNECTION`].
fn own_fields(category: &str) -> &'static [(&'static str, Type)] {
    match category {
        "conn" => &[
            ("conn_state", Text),
            ("service", Text),
            ("orig_bytes", Int),
            ("resp_bytes", Int),
        ],
        "dns" => &[
            ("query", Text),
            ("answer", Text),
            ("qtype", Int),
            ("rcode", Int),
        ],
        "http" => &[
            ("method", Text),
            ("host", Text),
            ("uri", Text),
            ("referer", Text),
            ("user_agent", Text),
            ("status_code", Int),
            ("request_len", Int),
            ("response_len", Int),
            ("username", Text),
            ("content_type", Text),
            ("filenames", Text),
            ("mime_types", Text),
        ],
        "tls" => &[
            ("server_name", Text),
            ("version", Text),
            ("cipher", Int),
            ("alpn_protocol", Text),
            ("ja3", Text),
            ("ja3s", Text),
            ("ja4", Text),
            ("subject_country", Text),
            ("subject_org_name", Text),
            ("subject_common_name", Text),
            ("issuer_country", Text),
            ("issuer_org_name", Text),
            ("issuer_org_unit_name", Text),
            ("issuer_common_name", Text),
            ("serial", Text),
            ("validity_not_after", Int),
        ],
        "ssh" => &[
            ("client", Text),
            ("server", Text),
            ("cipher_alg", Text),
            ("mac_alg", Text),
            ("compression_alg", Text),
            ("kex_alg", Text),
            ("host_key_alg", Text),
            ("hassh", Text),
            ("hassh_server", Text),
        ],
        "smb" => &[
            ("command", Int),
            ("path", Text),
            ("service", Text),
            ("file_name", Text),
            ("file_size", Int),
        ],
        "rdp" => &[("cookie", Text)],
        "ldap" => &[
            ("version", Int),
            ("result", Text),
            ("diagnostic_message", Text),
            ("object", Text),
        ],
        "kerberos" => &[
            ("msg_type", Int),
            ("error_code", Int),
            ("client_realm", Text),
            ("cname", Text),
            ("realm", Text),
            ("sname", Text),
            ("ticket_etype", Int),
        ],
        "ntlm" => &[
            ("username", Text),
            ("hostname", Text),
            ("domainname", Text),
            ("success", Text),
        ],
        "dce_rpc" => &[("operation", Text)],
        "ftp" => &[
            ("user", Text),
            ("commands.command", Text),
            ("commands.reply_code", Text),
            ("commands.file", Text),
            ("commands.file_size", Int),
        ],
        other => panic!("no record {other}"),
    }
}

/// The fields the issue refuses as sensitive.
const SENSITIVE: [(&str, &str); 7] = [
    ("http", "password"),
    ("http", "cookie"),
    ("http", "body"),
    ("http", "body.request"),
    ("http", "body.response"),
    ("ftp", "password"),
    ("ldap", "argument"),
];

/// Returns a filled record of the category.
fn record(category: &str) -> Box<dyn Event> {
    match category {
        "conn" => Box::new(conn()),
        "dns" => Box::new(dns()),
        "http" => Box::new(http()),
        "tls" => Box::new(tls()),
        "ssh" => Box::new(ssh()),
        "smb" => Box::new(smb()),
        "rdp" => Box::new(rdp()),
        "ldap" => Box::new(ldap()),
        "kerberos" => Box::new(kerberos()),
        "ntlm" => Box::new(ntlm()),
        "dce_rpc" => Box::new(dce_rpc()),
        "ftp" => Box::new(ftp()),
        other => panic!("no record {other}"),
    }
}

/// The parts of a scenario's text.
#[derive(Clone)]
struct Parts {
    title: String,
    category: String,
    /// The lines of `detection`, indented by two spaces.
    detection: String,
    method: String,
    group_by: String,
    timespan: String,
    /// The lines of the count's `condition`, indented by four spaces.
    condition: String,
}

impl Parts {
    /// A scenario with one condition, `entry` being its `key: value`.
    fn new(category: &str, entry: &str) -> Self {
        Self::with_detection(category, &format!("  c1:\n    {entry}\n  condition: c1\n"))
    }

    fn with_detection(category: &str, detection: &str) -> Self {
        Self {
            title: "t".to_string(),
            category: category.to_string(),
            detection: detection.to_string(),
            method: "event_count".to_string(),
            group_by: "[orig_addr]".to_string(),
            timespan: "1h".to_string(),
            condition: "    gte: 1\n".to_string(),
        }
    }

    /// A scenario on the category with any one condition.
    fn any(category: &str) -> Self {
        Self::new(category, "orig_port|gte: 0")
    }

    fn count(mut self, method: &str, field: Option<&str>, gte: &str) -> Self {
        self.method = method.to_string();
        self.condition = field.map_or_else(String::new, |f| format!("    field: {f}\n"));
        writeln!(self.condition, "    gte: {gte}").unwrap();
        self
    }

    fn group_by(mut self, group_by: &str) -> Self {
        self.group_by = group_by.to_string();
        self
    }

    fn timespan(mut self, timespan: &str) -> Self {
        self.timespan = timespan.to_string();
        self
    }

    fn title(mut self, title: &str) -> Self {
        self.title = title.to_string();
        self
    }

    fn text(&self) -> String {
        format!(
            "title: {title}\nname: base\nlogsource:\n  category: {}\ndetection:\n{}---\n\
             title: {title}\ncorrelation:\n  type: {}\n  rules: [base]\n  group-by: {}\n  \
             timespan: {}\n  condition:\n{}",
            self.category,
            self.detection,
            self.method,
            self.group_by,
            self.timespan,
            self.condition,
            title = self.title,
        )
    }

    fn try_read(&self) -> Result<Scenario, ScenarioError> {
        Scenario::from_yaml(&self.text())
    }

    fn read(&self) -> Scenario {
        read(&self.text())
    }
}

fn read(text: &str) -> Scenario {
    Scenario::from_yaml(text).unwrap_or_else(|e| panic!("{e}\n{text}"))
}

/// Asserts that `text` is refused at `location` for a reason holding
/// `reason`, and that the error's text names both.
fn assert_refused(text: &str, location: Option<&str>, reason: &str) {
    let error = match Scenario::from_yaml(text) {
        Ok(_) => panic!("read:\n{text}"),
        Err(error) => error,
    };
    assert!(
        matches!(error, ScenarioError::Invalid { .. }),
        "{error:?}\n{text}"
    );
    assert_eq!(error.location(), location, "{error}\n{text}");
    let message = error.to_string();
    assert!(message.contains(reason), "{message}\n{text}");
    if let Some(location) = location {
        assert!(message.contains(location), "{message}");
    }
}

/// Asserts that the condition `entry` is refused.
fn assert_condition_refused(category: &str, entry: &str, reason: &str) {
    assert_refused(
        &Parts::new(category, entry).text(),
        Some("detection.c1"),
        reason,
    );
}

fn assert_unknown_field(parts: &Parts, field: &str, location: &str) {
    let error = parts.try_read().unwrap_err();
    assert_eq!(
        error,
        ScenarioError::UnknownField {
            field: field.to_string(),
            location: location.to_string(),
        }
    );
    assert_eq!(error.location(), Some(location));
    let message = error.to_string();
    assert!(
        message.contains(field) && message.contains(location),
        "{message}"
    );
}

/// Compiles scenarios none of which is left out.
fn compiled(scenarios: Vec<Scenario>) -> CompiledScenarios {
    let compiled = compile_scenarios(scenarios).unwrap();
    assert_eq!(compiled.excluded(), []);
    compiled
}

fn matched<E: Event + ?Sized>(
    compiled: &CompiledScenarios,
    record: &E,
    supplied: SuppliedValues<'_>,
) -> Vec<usize> {
    compiled
        .matcher()
        .matches(record, supplied)
        .unwrap()
        .iter()
        .map(rulec::ScenarioMatch::index)
        .collect()
}

/// Returns whether the condition `entry` holds for the record, checking
/// that `not` in front of it gives the opposite.
fn holds_with<E: Event + ?Sized>(
    category: &str,
    entry: &str,
    record: &E,
    supplied: SuppliedValues<'_>,
) -> bool {
    let negated = format!("  c1:\n    {entry}\n  condition: not c1\n");
    let compiled = compiled(vec![
        Parts::new(category, entry).read(),
        Parts::with_detection(category, &negated).read(),
    ]);
    match matched(&compiled, record, supplied).as_slice() {
        [0] => true,
        [1] => false,
        other => panic!("{entry}: matched {other:?}"),
    }
}

fn holds<E: Event + ?Sized>(category: &str, entry: &str, record: &E) -> bool {
    holds_with(category, entry, record, NOTHING_SUPPLIED)
}

/// Returns whether a signature rule with the condition `entry` matches.
fn rule_holds<E: Event + ?Sized>(category: &str, entry: &str, record: &E) -> bool {
    let detection = format!("    sel:\n        {entry}\n    condition: sel\n");
    let rule = Rule::from_yaml(&rule_text_with("r", category, "", &detection)).unwrap();
    let compiled = compile(vec![rule]).unwrap();
    assert!(compiled.stats().excluded().is_empty(), "{entry}");
    !compiled.matcher().matches(record, &[]).unwrap().is_empty()
}

fn text_values(values: &[&str]) -> CountedValues<'static> {
    CountedValues::Distinct(
        values
            .iter()
            .map(|v| FieldValue::from(v.as_bytes().to_vec()))
            .collect(),
    )
}

#[test]
fn the_example_reads_and_matches() {
    let scenario = read(EXAMPLE);
    assert_eq!(scenario.name(), "외부로 대량 업로드");
    assert_eq!(scenario.kind(), RawEventKind::Conn);
    assert_eq!(scenario.fields(), ["orig_addr", "resp_addr"]);
    assert_eq!(scenario.group_by(), GroupBy::OrigAndResp);
    assert_eq!(scenario.group_by().fields(), ["orig_addr", "resp_addr"]);
    assert_eq!(scenario.timespan(), Duration::from_secs(24 * 60 * 60));
    assert_eq!(
        scenario.count(),
        CountMethod::ValueSum {
            field: "orig_bytes"
        }
    );
    assert_eq!(scenario.count().field(), Some("orig_bytes"));
    assert_eq!(scenario.threshold(), 5_000_000_000);

    let compiled = compiled(vec![scenario.clone()]);
    let mut upload = conn();
    upload.orig_addr = v4(10, 20, 3, 4);
    upload.resp_addr = v4(203, 0, 113, 5);
    let mut matcher = compiled.matcher();
    let matches = matcher.matches(&upload, NOTHING_SUPPLIED).unwrap();
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0].index(), 0);
    assert_eq!(matches[0].scenario(), &scenario);
    assert_eq!(
        scenario.counted_values(&upload),
        Some(CountedValues::Sum(vec![1200]))
    );

    for (orig, resp) in [
        (v4(10, 21, 3, 4), v4(203, 0, 113, 5)),
        (v4(10, 20, 3, 4), v4(10, 9, 9, 9)),
        (v4(10, 20, 3, 4), v4(198, 51, 100, 200)),
    ] {
        let mut other = upload.clone();
        other.orig_addr = orig;
        other.resp_addr = resp;
        assert!(matched(&compiled, &other, NOTHING_SUPPLIED).is_empty());
    }
    // A record of another kind with the same addresses.
    let mut other = dns();
    other.orig_addr = upload.orig_addr;
    other.resp_addr = upload.resp_addr;
    assert!(matched(&compiled, &other, NOTHING_SUPPLIED).is_empty());
    assert_eq!(scenario.counted_values(&other), None);
}

#[test]
fn every_type_and_grouping_reads() {
    let base = Parts::any("ftp");
    let events = base.clone().count("event_count", None, "3").read();
    assert_eq!(events.count(), CountMethod::EventCount);
    assert_eq!(events.count().field(), None);
    assert_eq!(events.threshold(), 3);
    assert_eq!(events.counted_values(&ftp()), Some(CountedValues::Record));

    let values = base
        .clone()
        .count("value_count", Some("commands.file"), "2")
        .read();
    assert_eq!(
        values.count(),
        CountMethod::ValueCount {
            field: "commands.file"
        }
    );
    // The second command's file is empty.
    assert_eq!(values.counted_values(&ftp()), Some(text_values(&["a.txt"])));

    let sum = base
        .clone()
        .count("value_sum", Some("commands.file_size"), "1")
        .read();
    assert_eq!(
        sum.count(),
        CountMethod::ValueSum {
            field: "commands.file_size"
        }
    );
    // Every number is given, one past `i64::MAX` included.
    assert_eq!(
        sum.counted_values(&ftp()),
        Some(CountedValues::Sum(vec![10, u64::MAX]))
    );
    let mut silent = ftp();
    silent.commands.clear();
    assert_eq!(
        sum.counted_values(&silent),
        Some(CountedValues::Sum(Vec::new()))
    );

    for (text, group_by, fields) in [
        ("[orig_addr]", GroupBy::Orig, &["orig_addr"][..]),
        ("[resp_addr]", GroupBy::Resp, &["resp_addr"]),
        (
            "[orig_addr, resp_addr]",
            GroupBy::OrigAndResp,
            &["orig_addr", "resp_addr"],
        ),
    ] {
        let scenario = base.clone().group_by(text).read();
        assert_eq!(scenario.group_by(), group_by);
        assert_eq!(group_by.fields(), fields);
    }
}

#[test]
fn every_record_and_field_takes_the_comparisons_of_its_type() {
    for category in CATEGORIES {
        let record = record(category);
        for (field, ty) in CONNECTION.iter().chain(own_fields(category)) {
            let first = record.field(field).remove(0);
            let (entry, other) = match ty {
                Text => {
                    let FieldValue::Bytes(bytes) = &first else {
                        panic!("{category} {field} is not text: {first:?}");
                    };
                    let text = std::str::from_utf8(bytes).unwrap();
                    assert!(!text.is_empty(), "{category} {field}");
                    let text = ['\\', '*', '?']
                        .iter()
                        .fold(text.to_string(), |t, c| t.replace(*c, &format!("\\{c}")))
                        .replace('\'', "''");
                    (format!("{field}: '{text}'"), format!("{field}: '{text}x'"))
                }
                Int => {
                    // `resp_l2_bytes` past `i64::MAX` reads as no integer.
                    let FieldValue::Int(n) = first else {
                        assert_eq!(first, FieldValue::from("18446744073709551615"));
                        assert!(holds(category, &format!("{field}|exists: true"), &*record));
                        assert!(!holds(category, &format!("{field}|gte: 0"), &*record));
                        continue;
                    };
                    (format!("{field}|gte: {n}"), format!("{field}|gt: {n}"))
                }
                Addr => {
                    let FieldValue::Addr(addr) = first else {
                        panic!("{category} {field} is not an address: {first:?}");
                    };
                    (
                        format!("{field}|cidr: '{addr}'"),
                        format!("{field}|cidr: 192.0.2.99"),
                    )
                }
            };
            assert!(holds(category, &entry, &*record), "{category} {entry}");
            if record.field(field).len() == 1 {
                assert!(!holds(category, &other, &*record), "{category} {other}");
            }
            assert!(
                holds(category, &format!("{field}|exists: true"), &*record),
                "{category} {field}"
            );
        }
    }
}

#[test]
fn only_the_listed_fields_are_known() {
    let mut refused = 0;
    for category in CATEGORIES {
        let kind = record(category).kind();
        let listed: Vec<&str> = CONNECTION
            .iter()
            .chain(own_fields(category))
            .map(|(name, _)| *name)
            .collect();
        for name in &listed {
            assert!(catalog_fields(kind).unwrap().contains(name));
            let scenario = Parts::new(category, &format!("{name}|exists: true")).read();
            assert_eq!(scenario.fields(), [*name]);
            assert_eq!(scenario.kind(), kind);
            let group_by = if *name == "orig_addr" {
                "[resp_addr]"
            } else {
                "[orig_addr]"
            };
            let scenario = Parts::any(category)
                .group_by(group_by)
                .count("value_count", Some(name), "2")
                .read();
            assert_eq!(scenario.count().field(), Some(*name));
        }
        for name in catalog_fields(kind).unwrap() {
            if listed.contains(name) || SENSITIVE.contains(&(category, name)) {
                continue;
            }
            refused += 1;
            assert_unknown_field(
                &Parts::new(category, &format!("{name}|exists: true")),
                name,
                "detection.c1",
            );
            for method in ["value_count", "value_sum"] {
                assert_unknown_field(
                    &Parts::any(category).count(method, Some(name), "2"),
                    name,
                    "correlation.condition.field",
                );
            }
        }
        for name in ["start_time", "no_such_field", "password.x", "Orig_addr"] {
            assert_unknown_field(
                &Parts::new(category, &format!("{name}: 1")),
                name,
                "detection.c1",
            );
        }
    }
    assert!(refused > CATEGORIES.len());
    // A field of another record.
    assert_unknown_field(&Parts::new("dns", "uri: x"), "uri", "detection.c1");
    assert_unknown_field(
        &Parts::new("conn", "password: x"),
        "password",
        "detection.c1",
    );
}

#[test]
fn new_smb_and_dce_rpc_columns_are_unknown_in_scenarios() {
    for (category, fields) in [
        (
            "smb",
            &[
                "min_write_offset",
                "set_file_size",
                "rename_replaces",
                "create_options",
                "file_attributes",
                "server_flags",
            ][..],
        ),
        ("dce_rpc", &["pipe", "session_id", "fid", "server_guid"]),
    ] {
        let unknown_group = Parts::any(category)
            .group_by("[no_such_field]")
            .try_read()
            .unwrap_err();
        for name in fields {
            assert_unknown_field(
                &Parts::new(category, &format!("{name}|exists: true")),
                name,
                "detection.c1",
            );
            for method in ["value_count", "value_sum"] {
                assert_unknown_field(
                    &Parts::any(category).count(method, Some(name), "2"),
                    name,
                    "correlation.condition.field",
                );
            }
            // Grouping accepts only the three address combinations, so an
            // unknown name gives the existing group-by format error.
            assert_eq!(
                Parts::any(category)
                    .group_by(&format!("[{name}]"))
                    .try_read()
                    .unwrap_err(),
                unknown_group,
                "{category} {name}"
            );
        }
    }
}

/// An older version of the crate has to say that it does not know a field
/// even if the field comes with something else it does not know.
#[test]
fn an_unknown_field_is_reported_before_its_condition() {
    for entry in ["new_field|new_modifier: x", "new_field: [a, 1, null]"] {
        assert_unknown_field(&Parts::new("http", entry), "new_field", "detection.c1");
    }
}

#[test]
fn sensitive_fields_are_refused() {
    for (category, field) in SENSITIVE {
        for entry in [
            format!("{field}: x"),
            format!("{field}|contains: x"),
            format!("{field}|exists: true"),
        ] {
            assert_condition_refused(category, &entry, "sensitive");
        }
        for method in ["value_count", "value_sum"] {
            assert_refused(
                &Parts::any(category).count(method, Some(field), "2").text(),
                Some("correlation.condition.field"),
                "sensitive",
            );
        }
    }
}

#[test]
fn text_comparisons() {
    let mut record = http();
    record.uri = r#"/a*b?c\d"e'f"#.to_string();
    let http = |entry: &str| {
        let scenario = holds("http", entry, &record);
        assert_eq!(scenario, rule_holds("http", entry, &record), "{entry}");
        scenario
    };
    // The case of ASCII letters is ignored, except by `re`.
    assert!(http("method: post"));
    assert!(!http("method: pos"));
    assert!(http("host|contains: 'ample.com:'"));
    assert!(!http("host|contains: 'ample.org'"));
    assert!(http("host|startswith: example"));
    assert!(!http("host|startswith: xample"));
    assert!(http("host|endswith: ':8080'"));
    assert!(!http("host|endswith: ':808'"));
    assert!(http("host|re: '^Example\\.COM:[0-9]+$'"));
    assert!(!http("host|re: '^example'"));
    assert!(http("host|re: '(?i)^example'"));
    // Escapes and quotes.
    assert!(http(r#"uri: '/a\*b\?c\d"e''f'"#));
    assert!(http(r#"uri: '/a\*b\?c\\d"e''f'"#));
    assert!(!http(r"uri: '/a\*b'"));
    assert!(http(r"uri|contains: 'a\*b'"));
    assert!(!http(r"uri|contains: 'b\*c'"));
    assert!(http(r"uri|startswith: '/a\*'"));
    assert!(http(r#"uri|endswith: "\\\\d\"e'f""#));
    assert!(http(r"uri|re: 'a\*b\?c\\d'"));
    // `*` in a regular expression is not a wildcard of the value.
    assert!(http("uri|re: '^/.*f$'"));
    // Any of several values, and any value of several.
    assert!(http("method: [GET, POST]"));
    assert!(!http("method: [GET, PUT]"));
    assert!(http("host|contains: [nothing, example]"));
    assert!(http("host|re: [nothing, 'COM']"));
    assert!(http("filenames: b.exe"));
    assert!(http("filenames|endswith: [.dll, .exe]"));
    assert!(!http("filenames: c.exe"));
}

#[test]
fn number_and_address_comparisons() {
    let record = conn();
    let conn = |entry: &str| {
        let scenario = holds("conn", entry, &record);
        assert_eq!(scenario, rule_holds("conn", entry, &record), "{entry}");
        scenario
    };
    for (entry, expected) in [
        ("resp_port: 443", true),
        ("resp_port: 444", false),
        ("resp_port: [80, 443]", true),
        ("resp_port: [80, 8443]", false),
        ("resp_port|gt: 442", true),
        ("resp_port|gt: 443", false),
        ("resp_port|gte: 443", true),
        ("resp_port|gte: 444", false),
        ("resp_port|lt: 444", true),
        ("resp_port|lt: 443", false),
        ("resp_port|lte: 443", true),
        ("resp_port|lte: 442", false),
        ("resp_port|gt: [500, 100]", true),
        ("orig_addr|cidr: 10.0.0.0/8", true),
        ("orig_addr|cidr: 10.1.2.3", true),
        ("orig_addr|cidr: 10.1.2.4", false),
        ("orig_addr|cidr: [192.0.2.0/24, 10.1.0.0/16]", true),
        ("orig_addr|cidr: '::/0'", false),
        ("resp_addr|cidr: '2001:db8::/32'", true),
        ("resp_addr|cidr: '2001:db9::/32'", false),
        ("resp_addr|cidr: 0.0.0.0/0", false),
    ] {
        assert_eq!(conn(entry), expected, "{entry}");
    }
}

#[test]
fn fields_without_a_value() {
    let mut record = ftp();
    record.commands.clear();
    for entry in [
        "commands.file: ''",
        "commands.file: x",
        "commands.file|contains: x",
        "commands.file|re: x",
        "commands.file_size|gte: 0",
        "commands.file_size: 0",
        "commands.file|exists: true",
        "commands.file_size|exists: true",
    ] {
        assert!(!holds("ftp", entry, &record), "{entry}");
        assert!(!rule_holds("ftp", entry, &record), "{entry}");
    }
    let mut record = kerberos();
    record.ticket_etype = None;
    assert!(!holds("kerberos", "ticket_etype|exists: true", &record));
}

/// An empty string is no value to `exists` and to `value_count`, though it
/// is one to every other comparison and to a signature rule's `exists`.
#[test]
fn empty_strings_are_no_value() {
    let count = |field: &str| {
        Parts::any("http")
            .count("value_count", Some(field), "2")
            .read()
    };

    let mut empty = http();
    empty.username.clear();
    empty.filenames.clear();
    assert!(!holds("http", "username|exists: true", &empty));
    assert!(rule_holds("http", "username|exists: true", &empty));
    assert_eq!(
        count("username").counted_values(&empty),
        Some(text_values(&[]))
    );
    // Equality still finds the empty string, and nothing else does.
    assert!(holds("http", "username: ''", &empty));
    assert!(holds("http", "username: [x, '']", &empty));
    assert!(!holds("http", "username: ''", &http()));

    assert!(!holds("http", "filenames|exists: true", &empty));
    assert!(!rule_holds("http", "filenames|exists: true", &empty));
    assert_eq!(
        count("filenames").counted_values(&empty),
        Some(text_values(&[]))
    );
    empty.filenames = strings(&["", ""]);
    assert!(!holds("http", "filenames|exists: true", &empty));
    assert!(rule_holds("http", "filenames|exists: true", &empty));
    assert_eq!(
        count("filenames").counted_values(&empty),
        Some(text_values(&[]))
    );

    let mut mixed = http();
    mixed.filenames = strings(&["", "a.txt"]);
    assert!(holds("http", "filenames|exists: true", &mixed));
    assert_eq!(
        count("filenames").counted_values(&mixed),
        Some(text_values(&["a.txt"]))
    );

    // Zero is a value.
    let mut zero = http();
    zero.status_code = 0;
    zero.orig_addr = v4(0, 0, 0, 0);
    assert!(holds("http", "status_code|exists: true", &zero));
    assert!(holds("http", "orig_addr|exists: true", &zero));
    assert_eq!(
        count("status_code").counted_values(&zero),
        Some(CountedValues::Distinct(vec![FieldValue::Int(0)]))
    );
}

#[test]
fn supplied_fields_are_judged_by_the_supplied_values_alone() {
    let sources = SuppliedValues {
        signature_sources: &[Source::EtOpen, Source::SigmaHqEmerging],
        ..SuppliedValues::default()
    };
    let lists = SuppliedValues {
        indicator_lists: &["feodo", "17"],
        ..SuppliedValues::default()
    };
    for category in CATEGORIES {
        let record = record(category);
        let check = |entry: &str, supplied| holds_with(category, entry, &*record, supplied);
        assert!(check("indicator.list|exists: true", lists));
        assert!(!check("indicator.list|exists: true", sources));
        assert!(!check("indicator.list|exists: true", NOTHING_SUPPLIED));
        assert!(check("indicator.list: '17'", lists));
        assert!(check("indicator.list: [other, feodo]", lists));
        assert!(!check("indicator.list: other", lists));
        assert!(!check("indicator.list: '17'", NOTHING_SUPPLIED));

        if !["conn", "dns", "http", "tls", "ssh"].contains(&category) {
            assert_condition_refused(category, "signature.source|exists: true", category);
            assert_condition_refused(category, "signature.source: et_open", category);
            continue;
        }
        assert!(check("signature.source|exists: true", sources));
        assert!(!check("signature.source|exists: true", lists));
        assert!(!check("signature.source|exists: true", NOTHING_SUPPLIED));
        assert!(check("signature.source: et_open", sources));
        assert!(check(
            "signature.source: [sigma_hq, sigma_hq_emerging]",
            sources
        ));
        assert!(!check("signature.source: sigma_hq", sources));
        assert!(!check("signature.source: et_open", NOTHING_SUPPLIED));
    }
    // A field of that name in the event itself counts for nothing.
    let event = TestEvent::http()
        .text("indicator.list", &["17"])
        .text("signature.source", &["et_open"]);
    assert!(!holds("http", "indicator.list|exists: true", &event));
    assert!(!holds("http", "signature.source: et_open", &event));

    for source in [
        Source::EtOpen,
        Source::SigmaHq,
        Source::SigmaHqEmerging,
        Source::AgenticAttackDetections,
    ] {
        let scenario = Parts::new("conn", &format!("signature.source: {source}")).read();
        assert_eq!(scenario.fields(), ["signature.source"]);
    }
    for bad in ["sigmahq", "ET_OPEN", "''"] {
        assert_condition_refused("conn", &format!("signature.source: {bad}"), "source");
    }
    for field in ["signature.source", "indicator.list"] {
        for modifier in ["contains", "startswith", "endswith", "re", "cidr", "gt"] {
            assert_condition_refused("conn", &format!("{field}|{modifier}: et_open"), field);
        }
        assert_condition_refused("conn", &format!("{field}|exists: false"), "`true`");
        for method in ["value_count", "value_sum"] {
            assert_refused(
                &Parts::any("conn").count(method, Some(field), "2").text(),
                Some("correlation.condition.field"),
                "cannot be counted",
            );
        }
    }
}

#[test]
fn signature_rules_do_not_know_the_supplied_fields() {
    for field in ["signature.source", "indicator.list"] {
        let detection =
            format!("    sel:\n        {field}: et_open\n        uri: x\n    condition: sel\n");
        let rule = Rule::from_yaml(&rule_text_with("r", "http", "", &detection)).unwrap();
        assert_eq!(unknown_fields(&rule), Ok(vec![field]));
    }
    assert!(Rule::from_yaml(EXAMPLE).is_err());
}

#[test]
fn several_conditions_combine() {
    let detection = "  a:\n    resp_port: 443\n  b:\n    service: ssh\n  \
                     condition: not b and a\n";
    let scenario = Parts::with_detection("conn", detection).read();
    assert_eq!(scenario.fields(), ["resp_port", "service"]);
    let compiled = compiled(vec![scenario]);
    let mut record = conn();
    assert_eq!(matched(&compiled, &record, NOTHING_SUPPLIED), [0]);
    record.service = "ssh".to_string();
    assert!(matched(&compiled, &record, NOTHING_SUPPLIED).is_empty());
    record.service = "http".to_string();
    record.resp_port = 80;
    assert!(matched(&compiled, &record, NOTHING_SUPPLIED).is_empty());
}

#[test]
fn names_have_1_to_64_characters() {
    for title in ["가".repeat(64), "a".repeat(64), "x".to_string()] {
        assert_eq!(Parts::any("conn").title(&title).read().name(), title);
    }
    for title in [
        "가".repeat(65),
        "a".repeat(65),
        "''".to_string(),
        "\"a\\nb\"".to_string(),
        "\"a\\tb\"".to_string(),
        "\"a\\x7Fb\"".to_string(),
        "\"a\\u0085b\"".to_string(),
        "\"a\\u2028b\"".to_string(),
        "\"a\\u2029b\"".to_string(),
        "5".to_string(),
        "~".to_string(),
        "[a]".to_string(),
    ] {
        assert_refused(&Parts::any("conn").title(&title).text(), Some("title"), "");
    }
    assert_refused(
        &EXAMPLE.replacen("title: 외부로 대량 업로드", "title: 다른 이름", 1),
        Some("title"),
        "not the same",
    );
}

#[test]
fn the_text_is_at_most_16_kib() {
    let text = Parts::any("conn").text();
    let padded = |len: usize| format!("{text}#{}", "x".repeat(len - text.len() - 1));
    assert_eq!(padded(16_384).len(), 16_384);
    assert_eq!(read(&padded(16_384)), read(&text));
    assert_refused(&padded(16_385), None, "16384");
}

#[test]
fn a_scenario_has_1_to_20_conditions() {
    let detection = |n: usize| {
        let mut text = String::new();
        for i in 0..n {
            writeln!(text, "  c{i}:\n    resp_port|gte: {i}").unwrap();
        }
        let ids: Vec<String> = (0..n).map(|i| format!("c{i}")).collect();
        writeln!(text, "  condition: {}", ids.join(" and ")).unwrap();
        text
    };
    let scenario = Parts::with_detection("conn", &detection(20)).read();
    assert_eq!(
        matched(&compiled(vec![scenario]), &conn(), NOTHING_SUPPLIED),
        [0]
    );
    for n in [0, 21] {
        assert_refused(
            &Parts::with_detection("conn", &detection(n)).text(),
            Some("detection"),
            "1 to 20",
        );
    }
}

#[test]
fn a_condition_has_1_to_200_values() {
    let entry = |n: usize| {
        let ports: Vec<String> = (0..n).map(|i| i.to_string()).collect();
        format!("resp_port: [{}]", ports.join(", "))
    };
    let mut record = conn();
    record.resp_port = 199;
    assert!(holds("conn", &entry(200), &record));
    for n in [0, 201] {
        assert_condition_refused("conn", &entry(n), "1 to 200");
    }
}

#[test]
fn thresholds_have_limits() {
    for (method, field, low, high) in [
        ("event_count", None, 1_u64, 1_000_000_u64),
        ("value_count", Some("resp_port"), 2, 1_000),
        ("value_sum", Some("orig_bytes"), 1, 1_000_000_000_000_000),
    ] {
        let parts = |gte: &str| Parts::any("conn").count(method, field, gte);
        for gte in [low, high] {
            assert_eq!(parts(&gte.to_string()).read().threshold(), gte);
        }
        let bad = [
            (low - 1).to_string(),
            (high + 1).to_string(),
            "-1".to_string(),
            "2.5".to_string(),
            "'5'".to_string(),
            "[5]".to_string(),
            "~".to_string(),
        ];
        for gte in bad {
            assert_refused(&parts(&gte).text(), Some("correlation.condition.gte"), "");
        }
    }
}

#[test]
fn windows_last_1_minute_to_24_hours() {
    for (timespan, minutes) in [
        ("1m", 1),
        ("90m", 90),
        ("1h", 60),
        ("24h", 1440),
        ("1d", 1440),
        ("1440m", 1440),
    ] {
        assert_eq!(
            Parts::any("conn").timespan(timespan).read().timespan(),
            Duration::from_secs(minutes * 60)
        );
    }
    for timespan in [
        "0m",
        "59s",
        "1441m",
        "25h",
        "2d",
        "0h",
        "0d",
        "60",
        "m",
        "1.5h",
        "+1h",
        "-1h",
        "1 h",
        "1H",
        "1w",
        "1M",
        "''",
        "99999999999999999999m",
        "18446744073709551615d",
        "[1h]",
    ] {
        assert_refused(
            &Parts::any("conn").timespan(timespan).text(),
            Some("correlation.timespan"),
            "",
        );
    }
}

#[test]
fn the_two_documents_have_a_fixed_shape() {
    let text = Parts::any("conn").text();
    let (first, second) = text.split_once("---\n").unwrap();
    for (bad, reason) in [
        (first.to_string(), "is 1, not 2"),
        (String::new(), "is 0, not 2"),
        (format!("{text}---\n{second}"), "is 3, not 2"),
        (format!("{text}---\n"), "is 3, not 2"),
        (format!("- a\n---\n{second}"), "first document is a list"),
        (format!("{first}---\nx\n"), "second document is a string"),
        (text.replace("rules: [base]", "rules: [base"), "YAML"),
        // A key given twice is not YAML.
        (format!("{text}correlation: 1\n"), "line 18"),
    ] {
        assert_refused(&bad, None, reason);
    }
    // The end of the last document may be marked.
    assert_eq!(read(&format!("--- # first\n{text}...\n")), read(&text));

    for (from, to, location) in [
        ("name: base", "name: other", "name"),
        ("name: base", "name: [base]", "name"),
        ("name: base\n", "", "name"),
        ("name: base\n", "name: base\nid: 1\n", "id"),
        ("logsource:\n  category: conn\n", "", "logsource"),
        ("category: conn", "category: smtp", "logsource.category"),
        (
            "category: conn",
            "category: process_create",
            "logsource.category",
        ),
        ("category: conn", "category: dce rpc", "logsource.category"),
        ("category: conn", "category: [conn]", "logsource.category"),
        ("  category: conn\n", "  {}\n", "logsource.category"),
        (
            "category: conn",
            "category: conn\n  product: zeek",
            "logsource.product",
        ),
        (
            "logsource:\n  category: conn",
            "logsource: conn",
            "logsource",
        ),
        ("rules: [base]", "rules: [other]", "correlation.rules"),
        ("rules: [base]", "rules: [base, base]", "correlation.rules"),
        ("rules: [base]", "rules: []", "correlation.rules"),
        ("rules: [base]", "rules: base", "correlation.rules"),
        ("  rules: [base]\n", "", "correlation.rules"),
        ("  type: event_count\n", "", "correlation.type"),
        ("type: event_count", "type: temporal", "correlation.type"),
        ("type: event_count", "type: value_avg", "correlation.type"),
        ("  group-by: [orig_addr]\n", "", "correlation.group-by"),
        ("  timespan: 1h\n", "", "correlation.timespan"),
        ("  condition:\n    gte: 1\n", "", "correlation.condition"),
        (
            "  condition:\n    gte: 1\n",
            "  condition: 1\n",
            "correlation.condition",
        ),
        (
            "  timespan: 1h\n",
            "  timespan: 1h\n  generate: true\n",
            "correlation.generate",
        ),
        ("    gte: 1\n", "    lt: 1\n", "correlation.condition.lt"),
        (
            "    gte: 1\n",
            "    gte: 1\n    lte: 9\n",
            "correlation.condition.lte",
        ),
        ("    gte: 1\n", "    gt: 1\n", "correlation.condition.gt"),
        ("    gte: 1\n", "    {}\n", "correlation.condition.gte"),
    ] {
        assert!(text.contains(from), "{from}");
        assert_refused(&text.replacen(from, to, 1), Some(location), "");
    }
    for (bad, location) in [
        (format!("{first}status: test\n---\n{second}"), "status"),
        (format!("{text}level: high\n"), "level"),
        (format!("{text}name: base\n"), "name"),
        (
            format!("{first}---\n{}", second.replace("title: t\n", "")),
            "title",
        ),
        (
            format!("{}---\n{second}", first.replace("title: t\n", "")),
            "title",
        ),
        (format!("{first}---\ntitle: t\n"), "correlation"),
        (
            format!("{first}---\ntitle: t\ncorrelation: x\n"),
            "correlation",
        ),
        (
            format!("title: t\nname: base\nlogsource:\n  category: conn\n---\n{second}"),
            "detection",
        ),
    ] {
        assert_refused(&bad, Some(location), "");
    }
}

#[test]
fn anchors_are_known_in_their_own_document_only() {
    let text = Parts::any("conn").text();
    let anchored = text.replacen("title: t", "title: &a t", 1);
    assert_eq!(read(&anchored), read(&text));
    let (first, second) = anchored.split_once("---\n").unwrap();
    assert_refused(
        &format!("{first}---\n{}", second.replace("title: t", "title: *a")),
        None,
        "anchor",
    );
    // Within a document an alias stands for what it names, and a name can
    // be used again in the other.
    let first = "title: t\nname: base\nlogsource:\n  category: conn\ndetection:\n  c1:\n    \
                 resp_port: &a 443\n  c2:\n    orig_port|gt: *a\n  condition: c1 and c2\n";
    let second = second.replace("[orig_addr]", "&a [orig_addr]");
    let scenario = read(&format!("{first}---\n{second}"));
    assert_eq!(
        matched(&compiled(vec![scenario]), &conn(), NOTHING_SUPPLIED),
        [0]
    );
}

#[test]
fn the_condition_joins_identifiers_with_and() {
    let text = |condition: &str| {
        Parts::with_detection(
            "conn",
            &format!(
                "  c1:\n    resp_port: 1\n  c2:\n    resp_port: 2\n  condition: {condition}\n"
            ),
        )
        .text()
    };
    for good in ["c1 and c2", "c2 and not c1", "not c1 and not c2"] {
        read(&text(good));
    }
    for (bad, reason) in [
        ("c1 or c2", "`or`"),
        ("(c1 and c2)", "`(c1`"),
        ("c1 and (c2)", "`(c2)`"),
        ("not (c1 and c2)", "`(c1`"),
        ("1 of c*", "`1`"),
        ("all of them", "`all`"),
        ("c1", "`c2`"),
        ("c1 and c2 and c1", "more than once"),
        ("c1 and c1", "more than once"),
        ("c1 and c3", "`c3`"),
        ("not not c1 and c2", "`not`"),
        ("c1 and", "ends early"),
        ("c1 and not", "ends early"),
        ("c1 c2", "`c2`"),
        ("c1 AND c2", "`AND`"),
        ("''", "ends early"),
        ("[c1 and c2]", "a list"),
        ("~", "null"),
        ("1", "an integer"),
    ] {
        assert_refused(&text(bad), Some("detection.condition"), reason);
    }
    assert_refused(
        &Parts::with_detection("conn", "  c1:\n    resp_port: 1\n").text(),
        Some("detection.condition"),
        "missing",
    );
    for word in ["and", "or", "not", "of", "them"] {
        assert_refused(
            &Parts::with_detection(
                "conn",
                &format!("  {word}:\n    resp_port: 1\n  condition: {word}\n"),
            )
            .text(),
            Some(&format!("detection.{word}")),
            word,
        );
    }
    // Parentheses are refused as part of a name too.
    for (id, condition) in [
        ("(c1)", "(c1)"),
        ("(c1", "(c1"),
        ("c1)", "c1)"),
        ("c 1", "c 1"),
        ("''", "''"),
    ] {
        assert_refused(
            &Parts::with_detection(
                "conn",
                &format!("  {id}:\n    resp_port: 1\n  condition: {condition}\n"),
            )
            .text(),
            Some(&format!("detection.{}", id.trim_matches('\''))),
            "without spaces and parentheses",
        );
    }
}

#[test]
fn an_identifier_holds_one_condition() {
    for (body, reason) in [
        ("    resp_port: 1\n    orig_port: 2\n", "2 field conditions"),
        ("    - resp_port: 1\n    - orig_port: 2\n", "a list"),
        ("    - resp_port: 1\n", "a list"),
        ("    - keyword\n", "a list"),
        ("    keyword\n", "a string"),
        ("    {}\n", "0 field conditions"),
        ("    ~\n", "null"),
        ("    '|contains': x\n", "names no field"),
    ] {
        assert_refused(
            &Parts::with_detection("conn", &format!("  c1:\n{body}  condition: c1\n")).text(),
            Some("detection.c1"),
            reason,
        );
    }
}

#[test]
fn other_conditions_are_refused() {
    for entry in [
        // Wildcards.
        "service: 'a*'",
        "service: '?'",
        r"service: '\\*'",
        "service|contains: 'a*b'",
        "service|startswith: 'a?'",
        "service|endswith: [a, '*b']",
        // `exists` and `null`.
        "service|exists: false",
        "service|exists: 'true'",
        "service|exists: [true]",
        "service|exists: ~",
        "service: null",
        "service: [a, null]",
        // An empty string, alone and in a list.
        "service|contains: ''",
        "service|startswith: ''",
        "service|endswith: ''",
        "service|re: ''",
        "service|contains: [a, '']",
        "service|startswith: [a, '']",
        "service|endswith: ['', a]",
        "service|re: [a, '']",
        // Modifiers.
        "service|all: [a, b]",
        "service|contains|all: [a, b]",
        "service|neq: a",
        "service|cased: a",
        "service|fieldref: conn_state",
        "service|windash: a",
        "service|base64: a",
        "service|wide: a",
        "service|len: 3",
        "resp_addr|expand: '%home_net%'",
        "resp_addr|expand|cidr: '%home_net%'",
        "service|re|i: a",
        "service|re|m: a",
        "service|re|s: a",
        "service|i: a",
        "service|contains|contains: a",
        "service|bogus: a",
        "service|: a",
        "resp_addr|cidr|neq: 10.0.0.0/8",
        // Comparisons of another type.
        "service|gt: 1",
        "service|cidr: 10.0.0.0/8",
        "resp_port|contains: '4'",
        "resp_port|startswith: '4'",
        "resp_port|endswith: '4'",
        "resp_port|re: '4'",
        "resp_port|cidr: 10.0.0.0/8",
        "resp_addr: 10.0.0.1",
        "resp_addr|contains: '10.'",
        "resp_addr|re: '10'",
        "resp_addr|gt: 1",
        // Values of another type.
        "service: 1",
        "service: true",
        "service: 1.5",
        "service|re: 1",
        "service: [a, [b]]",
        "service: {a: b}",
        "resp_port: '443'",
        "resp_port: 1.5",
        "resp_port|gt: '1'",
        "resp_port: [443, x]",
        "resp_port: 99999999999999999999",
        "resp_addr|cidr: 10.0.0.0/33",
        "resp_addr|cidr: '%home_net%'",
        "resp_addr|cidr: host",
        "resp_addr|cidr: 1",
        "resp_addr|cidr: ''",
        // Tags of Clumit Sigma.
        "service: !bytes 'a'",
        "service|contains: [a, !bytes 'b']",
        "service: !never ''",
        "service|exists: !never ''",
    ] {
        assert_condition_refused("conn", entry, "");
    }
    // The tags are refused wherever they stand.
    let text = Parts::any("conn").text();
    for (from, to, location) in [
        ("title: t", "title: !bytes t", "title"),
        ("name: base", "name: !bytes base", "name"),
        (
            "category: conn",
            "category: !bytes conn",
            "logsource.category",
        ),
        ("rules: [base]", "rules: [!bytes base]", "correlation.rules"),
        ("gte: 1\n", "gte: !never ''\n", "correlation.condition.gte"),
    ] {
        let at = text.rfind(from).unwrap();
        let at = if from == "title: t" { 0 } else { at };
        let bad = format!("{}{to}{}", &text[..at], &text[at + from.len()..]);
        assert_refused(&bad, Some(location), "");
    }
}

#[test]
fn counts_outside_the_format_are_refused() {
    const FIELD: Option<&str> = Some("correlation.condition.field");

    let refused = |parts: Parts, location, reason| {
        assert_refused(&parts.text(), location, reason);
    };
    let any = || Parts::any("http");
    refused(
        any().count("event_count", Some("uri"), "2"),
        FIELD,
        "no field",
    );
    refused(any().count("value_count", None, "2"), FIELD, "missing");
    refused(any().count("value_sum", None, "2"), FIELD, "missing");
    refused(
        any().count("value_count", Some("[uri]"), "2"),
        FIELD,
        "a list",
    );
    refused(any().count("value_sum", Some("1"), "2"), FIELD, "integer");
    for (group_by, grouped, free) in [
        ("[orig_addr]", &["orig_addr"][..], &["resp_addr"][..]),
        ("[resp_addr]", &["resp_addr"], &["orig_addr"]),
        ("[orig_addr, resp_addr]", &["orig_addr", "resp_addr"], &[]),
    ] {
        let count = |field| {
            any()
                .group_by(group_by)
                .count("value_count", Some(field), "2")
        };
        for field in grouped {
            refused(count(field), FIELD, "group-by");
        }
        for field in free {
            assert_eq!(count(field).read().count().field(), Some(*field));
        }
    }
    for bad in [
        "[resp_addr, orig_addr]",
        "[orig_addr, orig_addr]",
        "[]",
        "orig_addr",
        "[orig_port]",
        "[orig_addr, resp_addr, proto]",
        "[orig_addr, 1]",
        "[~]",
        "~",
    ] {
        refused(any().group_by(bad), Some("correlation.group-by"), "");
    }
}

#[test]
fn only_the_listed_fields_can_be_summed() {
    for category in CATEGORIES {
        let mut summable = vec!["orig_pkts", "resp_pkts", "orig_l2_bytes", "resp_l2_bytes"];
        summable.extend(match category {
            "conn" => &["orig_bytes", "resp_bytes"][..],
            "http" => &["request_len", "response_len"],
            "smb" => &["file_size"],
            "ftp" => &["commands.file_size"],
            _ => &[],
        });
        for (field, _) in CONNECTION.iter().chain(own_fields(category)) {
            let parts = Parts::any(category).count("value_sum", Some(field), "1");
            if summable.contains(field) {
                let scenario = parts.read();
                assert_eq!(scenario.count(), CountMethod::ValueSum { field });
                let record = record(category);
                let Some(CountedValues::Sum(values)) = scenario.counted_values(&*record) else {
                    panic!("{category} {field} gives no sum");
                };
                assert_eq!(values.len(), record.field(field).len());
            } else {
                assert_refused(
                    &parts.text(),
                    Some("correlation.condition.field"),
                    "cannot be summed",
                );
            }
        }
    }
}

#[test]
fn scenarios_compile_together_and_matches_say_which() {
    let scenarios = vec![
        Parts::new("http", "host|contains: example").read(),
        Parts::new("conn", "resp_port: 443").read(),
        Parts::new("http", r"uri|re: '(a)\1'").read(),
        // The same name and patterns as the first.
        Parts::new("http", "host|contains: example").read(),
        Parts::with_detection(
            "http",
            "  ok:\n    host|contains: example\n  bad:\n    uri|re: [fine, 'x*']\n  \
             condition: ok and not bad\n",
        )
        .read(),
        Parts::new("http", "host|contains: other").read(),
    ];
    let compiled = compile_scenarios(scenarios.clone()).unwrap();
    let indices: Vec<usize> = compiled.scenarios().map(|(index, _)| index).collect();
    assert_eq!(indices, [0, 1, 3, 5]);
    for (index, scenario) in compiled.scenarios() {
        assert_eq!(scenario, &scenarios[index]);
    }
    assert_eq!(matched(&compiled, &http(), NOTHING_SUPPLIED), [0, 3]);
    assert_eq!(matched(&compiled, &conn(), NOTHING_SUPPLIED), [1]);
    assert!(matched(&compiled, &dns(), NOTHING_SUPPLIED).is_empty());

    let [backref, empty] = compiled.excluded() else {
        panic!("{:?}", compiled.excluded());
    };
    assert_eq!(backref.index, 2);
    assert_eq!(backref.error.location(), Some("detection.c1"));
    assert!(backref.error.to_string().contains("detection.c1"));
    assert!(backref.error.to_string().contains(r"(a)"));
    assert_eq!(empty.index, 4);
    assert_eq!(empty.error.location(), Some("detection.bad"));
    assert!(empty.error.to_string().contains("x*"), "{}", empty.error);

    let none = compile_scenarios(Vec::new()).unwrap();
    assert_eq!(none.scenarios().count(), 0);
    assert!(matched(&none, &http(), NOTHING_SUPPLIED).is_empty());
}

#[test]
fn only_the_name_and_threshold_can_differ() {
    let base = || {
        Parts::with_detection(
            "conn",
            "  c1:\n    service: [a, b]\n  c2:\n    resp_port: 1\n  condition: c1 and not c2\n",
        )
        .count("value_count", Some("resp_addr"), "5")
        .timespan("24h")
    };
    let scenario = base().read();
    let same = |parts: &Parts| {
        let other = parts.read();
        let same = scenario.eq_ignoring_name_and_threshold(&other);
        assert_eq!(same, other.eq_ignoring_name_and_threshold(&scenario));
        same
    };
    assert!(same(&base()));
    assert!(same(&base().title("other")));
    assert!(same(&base().count("value_count", Some("resp_addr"), "6")));
    assert_ne!(scenario, base().title("other").read());
    // Other ways to write the same.
    assert!(same(&base().timespan("1d")));
    let with_detection = |detection: &str| Parts {
        detection: detection.to_string(),
        ..base()
    };
    assert!(same(&with_detection(
        "  x:\n    resp_port: 1\n  y:\n    service: [b, a]\n  condition: not x and y\n"
    )));

    for detection in [
        "  c1:\n    service: [a, b]\n  c2:\n    resp_port: 1\n  condition: c1 and c2\n",
        "  c1:\n    service: [a]\n  c2:\n    resp_port: 1\n  condition: c1 and not c2\n",
        "  c1:\n    service: [a, b, c]\n  c2:\n    resp_port: 1\n  condition: c1 and not c2\n",
        "  c1:\n    service|contains: [a, b]\n  c2:\n    resp_port: 1\n  condition: c1 and not c2\n",
        "  c1:\n    service|exists: true\n  c2:\n    resp_port: 1\n  condition: c1 and not c2\n",
        "  c1:\n    conn_state: [a, b]\n  c2:\n    resp_port: 1\n  condition: c1 and not c2\n",
        "  c1:\n    service: [a, b]\n  c2:\n    resp_port|gte: 1\n  condition: c1 and not c2\n",
        "  c1:\n    service: [a, b]\n  condition: c1\n",
    ] {
        assert!(!same(&with_detection(detection)), "{detection}");
    }
    assert!(!same(&base().timespan("23h")));
    assert!(!same(&base().count("value_count", Some("proto"), "5")));
    assert!(!same(&base().count("event_count", None, "5")));
    let ports = |method, group_by| {
        Parts::any("conn")
            .count(method, Some("orig_pkts"), "5")
            .group_by(group_by)
            .read()
    };
    let one = ports("value_sum", "[orig_addr]");
    assert!(!one.eq_ignoring_name_and_threshold(&ports("value_count", "[orig_addr]")));
    assert!(!one.eq_ignoring_name_and_threshold(&ports("value_sum", "[resp_addr]")));
    assert!(
        !Parts::any("conn")
            .read()
            .eq_ignoring_name_and_threshold(&Parts::any("dns").read())
    );
}

fn assert_send_sync<T: Send + Sync>() {}

#[test]
fn threads_share_compiled_scenarios() {
    assert_send_sync::<CompiledScenarios>();

    let compiled = compiled(vec![
        Parts::new("http", "host|contains: example").read(),
        Parts::new("http", "indicator.list: '17'").read(),
    ]);
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                let mut matcher = compiled.matcher();
                for _ in 0..50 {
                    let supplied = SuppliedValues {
                        indicator_lists: &["17"],
                        ..SuppliedValues::default()
                    };
                    assert_eq!(matcher.matches(&http(), supplied).unwrap().len(), 2);
                    let matches = matcher.matches(&http(), NOTHING_SUPPLIED).unwrap();
                    assert_eq!(matches.len(), 1);
                }
            });
        }
    });
}
