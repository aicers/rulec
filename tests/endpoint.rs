#![cfg(feature = "endpoint")]
use std::collections::BTreeMap;

use giganto_client::{RawEventKind, ingest::endpoint::OsFamily};
use rulec::{
    Event, Rule, Source, SourceVersion,
    endpoint::{Reason, convert},
};
use senta_protocol::{
    rule_pack::EndpointRulePack,
    rules::Engine,
    telemetry::fields::{Data, FieldValue},
};

fn version() -> SourceVersion {
    serde_json::from_value(serde_json::json!({"version":"test", "release_name":null,"order_key":{"date":"2026-12-18","number":null},"content_digest":"test"})).unwrap()
}
fn rule(selection: &str) -> Rule {
    Rule::from_yaml(&format!("source: sigma_hq\nsource_rule_id: test\nmodel: SigmaSignature\ntitle: test\nseverity: high\nos: windows\nlogsource:\n  category: process_create\ndetection:\n  s:\n{selection}\n  condition: s\n")).unwrap()
}
struct Sample {
    fields: BTreeMap<String, Vec<FieldValue>>,
}
impl senta_protocol::telemetry::fields::Event for Sample {
    fn kind(&self) -> u16 {
        1
    }
    fn os(&self) -> &senta_protocol::host::OsFamily {
        &senta_protocol::host::OsFamily::Windows
    }
    fn values(&self, field: &str) -> &[FieldValue] {
        self.fields.get(field).map_or(&[], Vec::as_slice)
    }
    fn field_names(&self) -> Vec<&str> {
        self.fields.keys().map(String::as_str).collect()
    }
}
impl Event for Sample {
    fn kind(&self) -> RawEventKind {
        RawEventKind::ProcessCreate
    }
    fn os_family(&self) -> Option<&OsFamily> {
        Some(&OsFamily::Windows)
    }
    fn field(&self, name: &str) -> Vec<rulec::FieldValue<'_>> {
        self.fields
            .get(name)
            .into_iter()
            .flatten()
            .map(|v| rulec::FieldValue::from(v.data.bytes().into_owned()))
            .collect()
    }
}
fn differential(selection: &str, cases: &[(&[u8], bool)]) {
    let r = rule(selection);
    let (rules, summary) = convert(Source::SigmaHq, &version(), std::slice::from_ref(&r)).unwrap();
    assert_eq!(rules.len(), 1, "{selection}: {summary:?}");
    let pack = EndpointRulePack {
        format: 1,
        sources: vec![],
        rules,
    };
    pack.validate().unwrap();
    let endpoint = Engine::compile(pack).unwrap();
    let compiled = rulec::compile([r]).unwrap();
    assert!(compiled.stats().excluded().is_empty());
    let mut hog = compiled.matcher();
    for (value, want) in cases {
        let data = Data::Bytes(value.to_vec());
        let sample = Sample {
            fields: BTreeMap::from([
                (
                    "image".into(),
                    vec![FieldValue {
                        original_len: value.len(),
                        data: data.clone(),
                    }],
                ),
                (
                    "other".into(),
                    vec![FieldValue {
                        original_len: value.len(),
                        data,
                    }],
                ),
            ]),
        };
        let h = hog.matches(&sample, &[]).unwrap();
        let e = endpoint.evaluate(&sample, None).unwrap();
        assert_eq!(!h.is_empty(), *want, "Hog {selection} {value:?}");
        assert_eq!(!e.is_empty(), *want, "endpoint {selection} {value:?}");
        for hit in h {
            for field in hit.fields() {
                assert!(e[0].matched_fields.iter().any(|f| f == field));
            }
        }
    }
}
#[test]
fn modifiers_and_values() {
    for (selection, yes, no) in [
        ("    image: 'evil.exe'", "EVIL.EXE", "evil.exe.bak"),
        ("    image|cased: 'evil.exe'", "evil.exe", "EVIL.EXE"),
        ("    image|contains: 'evil'", "EVIL.exe", "good.exe"),
        ("    image|startswith: 'evil'", "evil.exe", "xevil"),
        ("    image|endswith: '.exe'", "evil.EXE", "evil.txt"),
        ("    image|contains|all: ['ev', 'il']", "evil", "ev"),
        ("    image|neq: 'good'", "evil", "good"),
        ("    image|re|i: 'evil'", "EVIL", "good"),
        ("    image|base64|contains: 'evil'", "ZXZpbA==", "evil"),
        ("    image|base64offset|contains: 'evil'", "ZXZpb", "evil"),
        ("    image|utf16le|contains: 'ab'", "a\0b\0", "ab"),
        ("    image|utf16be|contains: 'ab'", "\0a\0b", "ab"),
        ("    image|wide|contains: 'ab'", "a\0b\0", "ab"),
        ("    image|windash: '-x'", "/x", "+x"),
        ("    image|len: 4", "evil", "evils"),
        ("    image|len|gt: 3", "evil", "ev"),
        ("    image|len|gte: 4", "evil", "ev"),
        ("    image|len|lt: 4", "ev", "evil"),
        ("    image|len|lte: 3", "ev", "evil"),
        ("    image: !bytes 'a\\x00b'", "a\0b", "ab"),
        ("    image: !bytes 'a*'", "a*", "abc"),
        ("    image: 42", "+00042", "42x"),
        ("    image|gt: 3", "4", "bad"),
        ("    image|gte: 3", "3", "2"),
        ("    image|lt: 3", "2", "3"),
        ("    image|lte: 3", "3", "4"),
        ("    image: -42", "-00042", "+42"),
        ("    image: 0", "-000", "9223372036854775808"),
        ("    image: 'a*b'", "a\nb", "ac"),
        ("    image: 'é'", "é", "É"),
        (
            "    image|cidr: '10.0.0.0/8'",
            "::ffff:10.1.2.3",
            "11.1.2.3",
        ),
    ] {
        differential(selection, &[(yes.as_bytes(), true), (no.as_bytes(), false)]);
    }
    differential("    image|fieldref: other", &[(b"anything", true)]);
    differential("    image|fieldref: missing", &[(b"anything", false)]);
    differential("    missing: null", &[(b"anything", true)]);
    differential("    missing|exists: true", &[(b"anything", false)]);
    differential(
        "    image|re|m: '^foo$'",
        &[(b"x\nfoo\nx", true), (b"xfoo", false)],
    );
    differential("    image|re|s: 'a.b'", &[(b"a\nb", true), (b"ab", false)]);
    differential("    image|re: 'a.b'", &[(b"acb", true), (b"a\nb", false)]);
    differential("    image: null", &[(b"", false)]);
    differential("    image|exists: true", &[(b"", true)]);
    differential("    image: !never ''", &[(b"", false)]);
}
#[test]
fn pcre_mapping() {
    for (pattern, yes, no) in [
        (r"foo$", "abcfoo\n", "foo\nx"),
        (r"xa{01}y", "xay", "xaay"),
        (r"xa{1,}y", "xaaay", "xy"),
        (r"xa{1,2}y", "xaay", "xaaay"),
        (r"xa{2}?y", "xaay", "xay"),
        (r"xa\{1}y", "xa{1}y", "xay"),
        (r"x[{}]y", "x{y", "xy"),
        (r"xa}y", "xa}y", "xay"),
        (r"a\>", "a>", "a"),
        (r"\<a", "<a", "a"),
        (r"x[]a]y", "x]y", "xby"),
        (r"x[^]a]y", "xby", "x]y"),
        (r"(?m:^foo$)", "x\nfoo\nx", "xfoo"),
        (r"(?i)evil", "EVIL", "good"),
        (r"(?s:a.b)", "a\nb", "ab"),
        (r"foo\Z", "abcfoo\n", "foo\nx"),
        (r"foo\z", "abcfoo", "foo\n"),
        (r"\Q[x].\E", "[x].", "x"),
        (r"\014", "\x0c", "b"),
        (r"\141", "a", "b"),
        (r"\o{141}", "a", "b"),
        (r"\bevil\b", " evil ", "devil"),
        (r"\Bevil\B", "devils", "evil"),
        (r"[a-c]\d\s\w.", "b2 x!", "d2 x!"),
    ] {
        differential(
            &format!("    image|re: '{pattern}'"),
            &[(yes.as_bytes(), true), (no.as_bytes(), false)],
        );
    }
}
#[test]
fn pcre_byte_literals() {
    for pattern in ["xé+y", r"x\Qé\E+y"] {
        differential(
            &format!("    image|re: '{pattern}'"),
            &[(b"x\xc3\xa9\xa9y", true), (b"x\xc3\xa9\xc3\xa9y", false)],
        );
    }
    differential(
        r"    image|re: 'x\x{e9}y'",
        &[(b"x\xe9y", true), ("xéy".as_bytes(), false)],
    );
    differential(
        "    image|re: 'x[é]y'",
        &[(b"x\xa9y", true), ("xéy".as_bytes(), false)],
    );
}

#[test]
fn wildcard_anchors_and_native_operations() {
    use senta_protocol::rule_pack::Op;
    for (value, op, rc) in [
        ("*evil*", Op::Contains, None),
        ("evil*", Op::Startswith, None),
        ("*evil", Op::Endswith, None),
        ("*ev*il*", Op::Regex, Some(false)),
        ("ev*il*", Op::Regex, Some(false)),
        ("*ev*il", Op::Regex, Some(true)),
        ("ev*il", Op::Regex, Some(true)),
    ] {
        let selection = format!("    image: '{value}'");
        differential(&selection, &[(b"evil", true), (b"good", false)]);
        let (rules, _) = convert(Source::SigmaHq, &version(), &[rule(&selection)]).unwrap();
        let predicate = rules[0]
            .detection
            .selections
            .values()
            .flatten()
            .flatten()
            .next()
            .unwrap();
        assert_eq!(predicate.op, op);
        assert_eq!(predicate.right_context, rc);
    }
}

#[test]
fn rejection_and_accounting() {
    for (selection, why) in [
        ("    image|re: '(?=a)'", Reason::Regex),
        ("    image|re: 'x{ 1}y'", Reason::Regex),
        ("    image|re: 'x{1, 2}y'", Reason::Regex),
        ("    image|re: 'xa{1 }y'", Reason::Regex),
        ("    image|re: 'xa{1,2 }y'", Reason::Regex),
        (r"    image|re: 'a\b{start}'", Reason::Regex),
        (r"    image|re: 'a\b{end}'", Reason::Regex),
        (r"    image|re: 'x[]&&a]y'", Reason::Regex),
        (r"    image|re: 'x[^]&&a]y'", Reason::Regex),
        (r"    image|re: 'x[]--a]y'", Reason::Regex),
        (r"    image|re: 'x[]~~a]y'", Reason::Regex),
        (r"    image|re: 'x\x{100}y'", Reason::Regex),
        ("    image|re: 'foo$\\n'", Reason::Regex),
        ("    image|re: 'foo\\Z\\n'", Reason::Regex),
        ("    image: '??'", Reason::Regex),
        ("    image|utf16le|contains: 'é'", Reason::Construct),
        ("    image|utf16: 'ab'", Reason::Construct),
        ("    image: !bytes '\\xff'", Reason::Construct),
        ("    image|contains|neq: 'a'", Reason::Construct),
        ("    image|re|neq: '(?=a)'", Reason::Construct),
        ("    image|cidr|neq: '10.0.0.0/8'", Reason::Construct),
        ("    image|len|neq: 3", Reason::Construct),
        ("    image|fieldref|neq: other", Reason::Construct),
        ("    image|neq: 42", Reason::Construct),
        ("    image|re: '(?u)a'", Reason::Regex),
        ("    image|re: '(a)\\1'", Reason::Regex),
        ("    image|re: '(?>a)'", Reason::Regex),
        ("    image|re: 'a++'", Reason::Regex),
        ("    image|expand|cidr: '%home_net%'", Reason::Placeholder),
    ] {
        let (_, s) = convert(Source::SigmaHq, &version(), &[rule(selection)]).unwrap();
        assert_eq!(
            s.dropped.get(&why).map(Vec::len),
            Some(1),
            "{selection}: {s:?}"
        );
    }
    let r = rule("    image: evil");
    let (_, s) = convert(Source::SigmaHq, &version(), &[r.clone(), r.clone()]).unwrap();
    assert_eq!(s.dropped.get(&Reason::Construct).unwrap().len(), 2);
    assert!(convert(Source::EtOpen, &version(), &[]).is_err());
    assert!(convert(Source::SigmaHqEmerging, &version(), &[r]).is_err());
}
#[test]
fn right_context() {
    for (p, rc) in [
        (r"foo$", true),
        (r"foo\z", true),
        (r"foo\Z", true),
        (r"\bfoo", true),
        (r"\Bfoo", true),
        (r"evil\.exe", false),
        (r"^cmd", false),
    ] {
        let (rs, _) = convert(
            Source::SigmaHq,
            &version(),
            &[rule(&format!("    image|re: '{p}'"))],
        )
        .unwrap();
        assert_eq!(
            rs[0]
                .detection
                .selections
                .values()
                .flatten()
                .flatten()
                .next()
                .unwrap()
                .right_context,
            Some(rc)
        );
    }
}

fn changed(r: &Rule, key: &str, value: serde_json::Value) -> Rule {
    let mut json = serde_json::to_value(r).unwrap();
    json[key] = value;
    serde_json::from_value(json).unwrap()
}
#[test]
fn limits_headers_order_and_priority() {
    let r = rule("    image: evil");
    let cases = [
        (
            changed(&r, "severity", serde_json::Value::Null),
            Reason::Construct,
        ),
        (
            changed(&r, "severity", serde_json::json!("invalid")),
            Reason::Construct,
        ),
        (changed(&r, "os", serde_json::Value::Null), Reason::Os),
        (changed(&r, "os", serde_json::json!("macos")), Reason::Os),
        (
            rule(&format!("    image|fieldref: '{}'", "a".repeat(4097))),
            Reason::TooLarge,
        ),
        (
            rule(&format!(
                "    image|contains|all: [{}]",
                (0..257)
                    .map(|n| format!("'{n}'"))
                    .collect::<Vec<_>>()
                    .join(",")
            )),
            Reason::TooLarge,
        ),
    ];
    for (r, why) in cases {
        let (rs, s) = convert(Source::SigmaHq, &version(), &[r]).unwrap();
        assert!(rs.is_empty());
        assert_eq!(s.dropped.get(&why).unwrap().len(), 1);
    }
    let no_os = changed(
        &rule("    image|expand|cidr: '%home_net%'"),
        "os",
        serde_json::Value::Null,
    );
    let (_, s) = convert(Source::SigmaHq, &version(), &[no_os]).unwrap();
    assert!(s.dropped.contains_key(&Reason::Os));
    let a = changed(&r, "source_rule_id", serde_json::json!("a"));
    let b = changed(&r, "source_rule_id", serde_json::json!("b"));
    let first = convert(Source::SigmaHq, &version(), &[b.clone(), a.clone()]).unwrap();
    assert_eq!(
        first,
        convert(Source::SigmaHq, &version(), &[a, b]).unwrap()
    );
    assert_eq!(first.0[0].header.source_version, "test");
    assert_eq!(first.0[0].header.title, r.title());
    assert_eq!(first.1.converter_version, rulec::VERSION);
    let linux = changed(
        &changed(&r, "kind", serde_json::json!("FileCreate")),
        "os",
        serde_json::json!("linux"),
    );
    assert_eq!(
        convert(Source::SigmaHq, &version(), &[linux]).unwrap().0[0].kind,
        11
    );
}
#[test]
fn windows_event_id_exclusion() {
    for (selection, retain) in [
        ("    event_id: 4688", false),
        ("    event_id: [4688, 4624]", true),
        ("    event_id: 4104", true),
    ] {
        let r = changed(
            &rule(selection),
            "kind",
            serde_json::json!("WindowsEventLog"),
        );
        let (rs, s) = convert(Source::SigmaHq, &version(), &[r]).unwrap();
        assert_eq!(!rs.is_empty(), retain, "{s:?}");
        if !retain {
            assert!(s.dropped.contains_key(&Reason::NoKind));
        }
    }
    let r=Rule::from_yaml("source: sigma_hq\nsource_rule_id: test\nmodel: SigmaSignature\ntitle: test\nseverity: high\nos: windows\nlogsource: {category: endpoint_windows_event_log}\ndetection:\n  ids: {event_id: 4688}\n  other: {image: evil}\n  condition: ids or other\n").unwrap();
    assert_eq!(
        convert(Source::SigmaHq, &version(), &[r]).unwrap().0.len(),
        1
    );
}

#[test]
fn patterns_excluded_by_hog_are_not_retained() {
    for pattern in ["a*", "a?", "foo|", "[a-z]{0,2}"] {
        let r = rule(&format!("    image|re: '{pattern}'"));
        let compiled = rulec::compile([r.clone()]).unwrap();
        assert_eq!(compiled.stats().excluded().len(), 1, "{pattern}");
        let (rules, summary) = convert(Source::SigmaHq, &version(), &[r]).unwrap();
        assert!(rules.is_empty(), "Hog excludes {pattern}: {summary:?}");
        assert_eq!(summary.dropped.get(&Reason::Regex).map(Vec::len), Some(1));
    }
}

#[test]
fn source_kind_and_size_boundaries() {
    assert!(convert(Source::AgenticAttackDetections, &version(), &[]).is_err());
    let r = rule("    image: evil");
    for kind in ["Http", "Etw"] {
        let r = changed(&r, "kind", serde_json::json!(kind));
        let (rules, summary) = convert(Source::SigmaHq, &version(), &[r]).unwrap();
        assert!(rules.is_empty());
        assert_eq!(summary.dropped.get(&Reason::NoKind).map(Vec::len), Some(1));
    }
    for (n, reason) in [(4096, Reason::Regex), (4097, Reason::TooLarge)] {
        let (rules, summary) = convert(
            Source::SigmaHq,
            &version(),
            &[rule(&format!("    image: '{}'", "a".repeat(n)))],
        )
        .unwrap();
        assert!(rules.is_empty(), "{summary:?}");
        // Both fail Hog compilation, but the oversized value is rejected first.
        assert_eq!(summary.dropped.get(&reason).map(Vec::len), Some(1));
        let hog = rulec::compile([rule(&format!("    image: '{}'", "a".repeat(n)))]).unwrap();
        assert_eq!(hog.stats().excluded().len(), 1);
    }
    let (rules, _) = convert(Source::SigmaHq, &version(), &[rule("    image: 'a*b'")]).unwrap();
    assert_eq!(
        rules[0]
            .detection
            .selections
            .values()
            .flatten()
            .flatten()
            .next()
            .unwrap()
            .right_context,
        Some(true)
    );
}

#[test]
fn neq_construct_errors_precede_operand_size_errors() {
    for values in [
        format!("['{}', 42]", "a".repeat(4097)),
        format!("[42, '{}']", "a".repeat(4097)),
    ] {
        let (_, summary) = convert(
            Source::SigmaHq,
            &version(),
            &[rule(&format!("    image|neq: {values}"))],
        )
        .unwrap();
        assert_eq!(
            summary.dropped.get(&Reason::Construct).map(Vec::len),
            Some(1),
            "{summary:?}"
        );
    }
}

#[test]
fn boolean_conditions_and_repeated_field_values() {
    for condition in ["a and b", "a or b", "not a", "all of them", "1 of them"] {
        let r = Rule::from_yaml(&format!("source: sigma_hq\nsource_rule_id: test\nmodel: SigmaSignature\ntitle: test\nseverity: high\nos: windows\nlogsource: {{category: process_create}}\ndetection:\n  a: {{image|neq: good}}\n  b: {{other|fieldref: image}}\n  condition: {condition}\n")).unwrap();
        let (rules, summary) =
            convert(Source::SigmaHq, &version(), std::slice::from_ref(&r)).unwrap();
        assert_eq!(rules.len(), 1, "{summary:?}");
        let engine = Engine::compile(EndpointRulePack {
            format: 1,
            sources: vec![],
            rules,
        })
        .unwrap();
        let compiled = rulec::compile([r]).unwrap();
        let mut matcher = compiled.matcher();
        for (values, other) in [
            (vec!["good", "evil"], Some("EVIL")),
            (vec!["good"], Some("different")),
            (vec!["evil"], None),
            (vec![], None),
        ] {
            let value = |s: &str| FieldValue {
                original_len: s.len(),
                data: Data::Bytes(s.as_bytes().to_vec()),
            };
            let mut fields =
                BTreeMap::from([("image".into(), values.iter().map(|s| value(s)).collect())]);
            if let Some(other) = other {
                fields.insert("other".into(), vec![value(other)]);
            }
            let sample = Sample { fields };
            let hog = matcher.matches(&sample, &[]).unwrap();
            let endpoint = engine.evaluate(&sample, None).unwrap();
            let a = values.iter().any(|s| *s != "good");
            let b = other.is_some_and(|o| values.iter().any(|s| s.eq_ignore_ascii_case(o)));
            let expected = match condition {
                "a and b" | "all of them" => a && b,
                "a or b" | "1 of them" => a || b,
                "not a" => !a,
                _ => unreachable!(),
            };
            assert_eq!(!hog.is_empty(), expected, "{condition}");
            assert_eq!(!endpoint.is_empty(), expected, "{condition}");
            for hit in hog {
                assert!(
                    hit.fields()
                        .iter()
                        .all(|f| endpoint[0].matched_fields.iter().any(|e| e == f))
                );
            }
        }
    }
}

#[test]
fn regex_size_boundary() {
    use senta_protocol::rule_pack::MAX_REGEX_BYTES;

    // PCRE translation wraps the pattern in (?:...), adding four bytes.
    for size in [MAX_REGEX_BYTES, MAX_REGEX_BYTES + 1] {
        let r = rule(&format!("    image|re: '{}'", "a".repeat(size - 4)));
        let (rules, summary) = convert(Source::SigmaHq, &version(), &[r]).unwrap();
        if size == MAX_REGEX_BYTES {
            assert_eq!(rules.len(), 1, "{summary:?}");
            let pack = EndpointRulePack {
                format: 1,
                sources: vec![],
                rules,
            };
            pack.validate().unwrap();
            Engine::compile(pack).unwrap();
        } else {
            assert!(rules.is_empty());
            assert_eq!(
                summary.dropped.get(&Reason::TooLarge).map(Vec::len),
                Some(1)
            );
        }
    }
}

#[test]
fn question_mark_cases_are_conservatively_rejected() {
    for (pattern, bytes, expected) in [
        ("??", &b"\xe3\x81"[..], true),
        ("?", &b"\xc3\xa9"[..], true),
        ("??", &b"\xc3\xa9"[..], false),
    ] {
        let r = rule(&format!("    image: '{pattern}'"));
        let compiled = rulec::compile([r.clone()]).unwrap();
        let mut matcher = compiled.matcher();
        let sample = Sample {
            fields: BTreeMap::from([(
                "image".into(),
                vec![FieldValue {
                    original_len: bytes.len(),
                    data: Data::Bytes(bytes.to_vec()),
                }],
            )]),
        };
        assert_eq!(!matcher.matches(&sample, &[]).unwrap().is_empty(), expected);
        let (rules, summary) = convert(Source::SigmaHq, &version(), &[r]).unwrap();
        assert!(rules.is_empty());
        assert_eq!(summary.dropped.get(&Reason::Regex).map(Vec::len), Some(1));
    }
}
