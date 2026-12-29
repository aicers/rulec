//! Synthetic rules exercising the public outline contract.
mod common;

use common::{TestEvent, matched_ids, rule_text, rule_text_with};
use rulec::{Os, OutlineCondition as C, OutlineText, Rule, RuleBundle, Source, compile};

fn text(value: &str, open_start: bool, open_end: bool, cased: bool) -> C {
    C::Text(OutlineText {
        field: "uri.normalized".into(),
        text: value.into(),
        open_start,
        open_end,
        case_sensitive: cased,
    })
}

fn read(key: &str, value: &str, nots: usize) -> Rule {
    Rule::from_yaml(&rule_text(
        "outline",
        &format!(
            "    s:\n        {key}: {value}\n    condition: {}s\n",
            "not ".repeat(nots)
        ),
    ))
    .unwrap()
}

fn wrap(mut condition: C, nots: usize) -> C {
    for _ in 0..nots {
        condition = C::Not(Box::new(condition));
    }
    condition
}

fn assert_case(key: &str, value: &str, positive: C, negative: C) {
    assert_case_depths(key, value, positive, negative, &[0, 1, 2, 5, 32]);
}

fn assert_case_depths(key: &str, value: &str, positive: C, negative: C, depths: &[usize]) {
    for &depth in depths {
        let rule = read(key, value, depth);
        let expected = if depth == 0 { &positive } else { &negative };
        let outline = rule.outline();
        assert_eq!(
            outline.condition,
            wrap(expected.clone(), depth),
            "{key}: {value}, depth {depth}"
        );
        assert_eq!(rule.outline(), outline);
        let bundle = RuleBundle::new(rule.source(), vec![rule]).unwrap();
        let restored = RuleBundle::from_bytes(&bundle.to_bytes().unwrap()).unwrap();
        assert_eq!(restored.rules().first().unwrap().outline(), outline);
    }
}

#[test]
fn boundaries_modifiers_and_escaped_wildcards() {
    for (modifier, left, right) in [
        ("", false, false),
        ("|contains", true, true),
        ("|startswith", false, true),
        ("|endswith", true, false),
    ] {
        for (value, start, end) in [
            ("abc", false, false),
            ("abc*", false, true),
            ("*abc", true, false),
            ("*abc*", true, true),
        ] {
            for cased in [false, true] {
                let key = format!(
                    "uri.normalized{modifier}{}",
                    if cased { "|cased" } else { "" }
                );
                let expected = text("abc", left || start, right || end, cased);
                assert_case(&key, &format!("'{value}'"), expected.clone(), expected);
            }
        }
    }
    let expected = text("a*b?c", false, false, false);
    assert_case("uri.normalized", r"'a\*b\?c'", expected.clone(), expected);
}

#[test]
fn wildcard_splits_and_invalid_fragments() {
    for (value, expected) in [
        (
            "'ab*cd'",
            C::And(vec![
                text("ab", false, true, false),
                text("cd", true, false, false),
            ]),
        ),
        (
            "'*ab?cd*'",
            C::And(vec![
                text("ab", true, true, false),
                text("cd", true, true, false),
            ]),
        ),
        ("'?ab?'", text("ab", true, true, false)),
        ("'???'", C::Unread),
    ] {
        assert_case("uri.normalized", value, expected, C::Unread);
    }
    assert_case("uri.normalized", r"!bytes '\xff'", C::Unread, C::Unread);
    let expected = text("a\0b\0", false, false, false);
    assert_case("uri.normalized|utf16le", "'ab'", expected.clone(), expected);
    let expected = text("YWJj", false, false, false);
    assert_case("uri.normalized|base64", "'abc'", expected.clone(), expected);
    // The UTF-16 BOM and some encoded non-ASCII characters are not UTF-8.
    assert_case("uri.normalized|utf16", "'abc'", C::Unread, C::Unread);
    assert_case("uri.normalized|utf16le", "'é'", C::Unread, C::Unread);
    assert_case(
        "uri.normalized|utf16le",
        "'é*ab'",
        C::And(vec![C::Unread, text("a\0b\0", true, false, false)]),
        C::Unread,
    );
    let rule = read("uri.normalized|utf16be", "'a*b'", 0);
    // UTF-16 encoding preserves wildcard positions and exposes the produced bytes.
    assert_eq!(
        rule.outline().condition,
        C::And(vec![
            text("\0a", false, true, false),
            text("\0b", true, false, false)
        ])
    );
}

#[test]
fn unread_and_never_are_distinct() {
    for (key, value) in [
        ("uri.normalized|re", "'abc'"),
        ("uri.normalized", "12"),
        ("uri.normalized|len", "3"),
        ("orig_addr|cidr", "'192.0.2.0/24'"),
        ("orig_addr|expand|cidr", "'%home_net%'"),
        ("uri.normalized|exists", "true"),
        ("uri.normalized|exists", "false"),
        ("uri.normalized", "null"),
        ("uri.normalized", "''"),
        ("uri.normalized|contains", "''"),
        ("uri.normalized", "'*'"),
        ("uri.normalized|neq", "'abc'"),
        ("uri.normalized|fieldref", "'uri'"),
    ] {
        assert_case(key, value, C::Unread, C::Unread);
    }
    assert_case("uri.normalized", "!never ''", C::Never, C::Never);
}

#[test]
fn windash_choices_and_limit() {
    let dashes = ['-', '/', '\u{2013}', '\u{2014}', '\u{2015}'];
    let all = C::Or(
        dashes
            .iter()
            .flat_map(|a| {
                dashes
                    .iter()
                    .map(move |b| text(&format!("a{a}b{b}c"), false, false, false))
            })
            .collect(),
    );
    assert_case(
        "uri.normalized|windash",
        "'a-b/c'",
        text("a-b-c", false, false, false),
        all,
    );
    assert_case(
        "uri.normalized|windash",
        "'abc'",
        text("abc", false, false, false),
        text("abc", false, false, false),
    );
    assert_case(
        "uri.normalized|windash",
        "'a-*b'",
        C::And(vec![
            text("a-", false, true, false),
            text("b", true, false, false),
        ]),
        C::Unread,
    );
    assert_case(
        "uri.normalized|windash",
        "'-----'",
        text("-----", false, false, false),
        C::Unread,
    );
    let permitted = read("uri.normalized|windash", "'----'", 1).outline();
    let C::Not(inner) = permitted.condition else {
        panic!("missing not")
    };
    let C::Or(items) = *inner else {
        panic!("missing alternatives")
    };
    assert_eq!(items.len(), 625);
}

#[test]
fn windash_choices_survive_encoding() {
    for (modifiers, first, alternatives) in [
        (
            "windash|base64",
            "YS1i",
            ["YS1i", "YS9i", "YeKAk2I=", "YeKAlGI=", "YeKAlWI="],
        ),
        (
            "windash|utf16le|base64",
            "YQAtAGIA",
            ["YQAtAGIA", "YQAvAGIA", "YQATIGIA", "YQAUIGIA", "YQAVIGIA"],
        ),
        (
            "windash|utf16le",
            "a\0-\0b\0",
            [
                "a\0-\0b\0",
                "a\0/\0b\0",
                "a\0\u{13} b\0",
                "a\0\u{14} b\0",
                "a\0\u{15} b\0",
            ],
        ),
    ] {
        let key = format!("uri.normalized|{modifiers}");
        let all = C::Or(
            alternatives
                .iter()
                .map(|value| text(value, false, false, false))
                .collect(),
        );
        // Encoded alternatives add an Or, leaving room for 31 Not nodes.
        assert_case_depths(
            &key,
            "'a-b'",
            text(first, false, false, false),
            all,
            &[0, 1, 2, 5, 31],
        );
        // Outlining selects one branch; matching still accepts every branch,
        // both before and after serialization.
        let rule = read(&key, "'a-b'", 0);
        let fields = rule.fields();
        let prefilter = rule.prefilter();
        let bundle = RuleBundle::new(rule.source(), vec![rule.clone()]).unwrap();
        let restored = RuleBundle::from_bytes(&bundle.to_bytes().unwrap()).unwrap();
        assert_eq!(restored.rules().first().unwrap().fields(), fields);
        assert_eq!(restored.rules().first().unwrap().prefilter(), prefilter);
        for rules in [vec![rule], restored.into_rules()] {
            let compiled = compile(rules).unwrap();
            assert_eq!(compiled.stats().accepted(), 1);
            for value in alternatives {
                let event = TestEvent::http().text("uri.normalized", &[value]);
                assert_eq!(matched_ids(&compiled, &event, &[]), ["outline"]);
            }
            let event = TestEvent::http().text("uri.normalized", &["different"]);
            assert!(matched_ids(&compiled, &event, &[]).is_empty());
        }
    }
    let offsets = [
        "IC1lbm",
        "AtZW5j",
        "gLWVuY",
        "IC9lbm",
        "AvZW5j",
        "gL2VuY",
        "IOKAk2VuY",
        "DigJNlbm",
        "g4oCTZW5j",
        "IOKAlGVuY",
        "DigJRlbm",
        "g4oCUZW5j",
        "IOKAlWVuY",
        "DigJVlbm",
        "g4oCVZW5j",
    ];
    assert_case_depths(
        "uri.normalized|windash|base64offset|contains",
        "' -enc'",
        C::Or(
            offsets
                .iter()
                .take(3)
                .map(|s| text(s, true, true, false))
                .collect(),
        ),
        C::Or(offsets.iter().map(|s| text(s, true, true, false)).collect()),
        &[0, 1, 2, 5, 31],
    );
    // Short offset forms can become Any rather than Str; their provenance
    // must still distinguish selected and unselected windash alternatives.
    let short_offsets = [
        "L", "", "t", "L", "", "v", "4oCT", "KAk", "igJ", "4oCU", "KAl", "igJ", "4oCV", "KAl",
        "igJ",
    ];
    let short_text = |value: &&str| {
        if value.is_empty() {
            C::Unread
        } else {
            text(value, true, true, false)
        }
    };
    assert_case_depths(
        "uri.normalized|windash|base64offset|contains",
        "'-'",
        C::Or(short_offsets.iter().take(3).map(short_text).collect()),
        C::Or(short_offsets.iter().map(short_text).collect()),
        &[0, 1, 2, 5, 31],
    );
    // The provenance belongs to each value, including a conjunction of values.
    assert_eq!(
        read("uri.normalized|windash|base64|all", "['a-b', 'c/d']", 0)
            .outline()
            .condition,
        C::And(vec![
            text("YS1i", false, false, false),
            text("Yy1k", false, false, false)
        ])
    );
    // Every dash position uses its first choice before the value is encoded.
    assert_eq!(
        read("uri.normalized|windash|base64", "'a-b/c'", 0)
            .outline()
            .condition,
        text("YS1iLWM=", false, false, false)
    );
}

#[test]
fn boolean_structure_and_complete_metadata() {
    let rule = Rule::from_yaml(&rule_text(
        "outline",
        "    a:\n        uri.normalized: abc\n    b:\n        method: GET\n    c:\n        uri: !never ''\n    condition: a and (b or not c)\n",
    )).unwrap();
    let method = C::Text(OutlineText {
        field: "method".into(),
        text: "GET".into(),
        open_start: false,
        open_end: false,
        case_sensitive: false,
    });
    assert_eq!(
        rule.outline().condition,
        C::And(vec![
            text("abc", false, false, false),
            C::Or(vec![method, C::Not(Box::new(C::Never))])
        ])
    );
    for length in [0, 1_024, 1_025] {
        let author = "a".repeat(length);
        let extra = format!(
            "author: '{author}'\nclassification: example\ntechniques: [T1059]\nseverity: Minor\nos: windows\n"
        );
        let rule = Rule::from_yaml(&rule_text_with(
            "metadata",
            "http",
            &extra,
            "    s:\n        uri.normalized: abc\n    condition: s\n",
        ))
        .unwrap();
        let outline = rule.outline();
        assert_eq!(outline.source, rule.source());
        assert_eq!(outline.source, Source::SigmaHq);
        assert_eq!(outline.source_rule_id, rule.source_rule_id());
        assert_eq!(outline.title, rule.title());
        assert_eq!(outline.author.as_deref(), Some(author.as_str()));
        assert_eq!(outline.classification.as_deref(), rule.classification());
        assert_eq!(outline.techniques, rule.techniques());
        assert_eq!(outline.severity.as_deref(), rule.severity());
        assert_eq!(outline.os, Some(Os::Windows));
        assert_eq!(outline.kind, rule.kind());
        let bundle = RuleBundle::new(rule.source(), vec![rule]).unwrap();
        let restored = RuleBundle::from_bytes(&bundle.to_bytes().unwrap()).unwrap();
        assert_eq!(restored.rules().first().unwrap().outline(), outline);
    }
    assert_eq!(read("uri.normalized", "'abc'", 0).outline().author, None);
}
