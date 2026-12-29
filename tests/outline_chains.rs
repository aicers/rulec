//! Original, synthetic content chains shared by both source converters.
mod common;

use std::io::Write as _;

use common::{TestEvent, matched_ids, rule_text};
use flate2::{Compression, write::GzEncoder};
use rulec::{
    Blocklist, OutlineCondition as C, OutlineText, Rule, RuleBundle, Source, compile,
    convert_et_open, convert_snort_community,
};

fn archive(path: &str, text: &str) -> Vec<u8> {
    let mut tar = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    header.set_size(u64::try_from(text.len()).unwrap());
    header.set_mode(0o644);
    header.set_mtime(1_798_050_310);
    header.set_cksum();
    tar.append_data(&mut header, path, text.as_bytes()).unwrap();
    let mut gzip = GzEncoder::new(Vec::new(), Compression::default());
    gzip.write_all(&tar.into_inner().unwrap()).unwrap();
    gzip.finish().unwrap()
}

fn converted(source: Source, options: &str) -> Rule {
    let result = match source {
        Source::EtOpen => {
            let text = format!(
                "alert http any any -> any any (msg:\"synthetic outline\"; sid:90001; rev:1; metadata:updated_at 2026_11_25; http.uri.raw; {options})\n"
            );
            convert_et_open(
                &archive("rules/emerging-malware.rules", &text),
                Some(1),
                &Blocklist::default(),
            )
            .unwrap()
        }
        Source::SnortCommunity => {
            let text = format!(
                "alert http (msg:\"synthetic outline\"; sid:90001; rev:1; metadata:policy balanced-ips drop; http_raw_uri; {options})\n"
            );
            convert_snort_community(
                &archive("snort3-community-rules/snort3-community.rules", &text),
                &Blocklist::default(),
            )
            .unwrap()
        }
        _ => unreachable!(),
    };
    assert!(result.summary.dropped.is_empty(), "{:?}", result.summary);
    assert_eq!(result.rules.len(), 1);
    result.rules.into_iter().next().unwrap()
}

fn text(value: &str, start: bool, end: bool, cased: bool) -> C {
    C::Text(OutlineText {
        field: "uri".into(),
        text: value.into(),
        open_start: start,
        open_end: end,
        case_sensitive: cased,
    })
}

fn contains(tree: &C, expected: &C) -> bool {
    tree == expected
        || match tree {
            C::And(items) | C::Or(items) => items.iter().any(|item| contains(item, expected)),
            C::Not(item) => contains(item, expected),
            C::Unread | C::Never | C::Text(_) => false,
        }
}

fn assert_chain(rule: &Rule, expected: C, matching: &[u8], nonmatching: &[u8]) {
    let before = rule.outline();
    assert!(
        contains(&before.condition, &expected),
        "{:?}",
        before.condition
    );
    assert_eq!(rule.outline(), before);
    let bundle = RuleBundle::new(rule.source(), vec![rule.clone()]).unwrap();
    let restored = RuleBundle::from_bytes(&bundle.to_bytes().unwrap()).unwrap();
    let restored_rule = restored.rules().first().unwrap();
    assert_eq!(restored_rule.outline(), before);
    assert_eq!(restored_rule.fields(), rule.fields());
    assert_eq!(restored_rule.prefilter(), rule.prefilter());
    for rules in [vec![rule.clone()], restored.into_rules()] {
        let compiled = compile(rules).unwrap();
        assert_eq!(compiled.stats().accepted(), 1);
        assert_eq!(
            matched_ids(&compiled, &TestEvent::http().bytes("uri", matching), &[]),
            ["90001"]
        );
        assert!(
            matched_ids(&compiled, &TestEvent::http().bytes("uri", nonmatching), &[]).is_empty()
        );
    }
}

#[test]
fn content_provenance_for_both_sources() {
    for source in [Source::EtOpen, Source::SnortCommunity] {
        let snort = source == Source::SnortCommunity;
        let rule = converted(
            source,
            if snort {
                r#"content:"Ab",nocase,offset 1,depth 3; content:"Cd",distance 0,within 3;"#
            } else {
                r#"content:"Ab"; nocase; offset:1; depth:3; content:"Cd"; distance:0; within:3;"#
            },
        );
        assert_chain(
            &rule,
            C::And(vec![
                text("Ab", true, true, false),
                text("Cd", true, true, true),
            ]),
            b"xaB-Cd",
            b"xaB-cd",
        );
        let rule = converted(
            source,
            if snort {
                r#"content:"abc",offset 1,depth 4;"#
            } else {
                r#"content:"abc"; offset:1; depth:4;"#
            },
        );
        assert_chain(&rule, text("abc", true, true, true), b"xabc", b"abc");
        let rule = converted(
            source,
            if snort {
                r#"content:"abc",depth 3;"#
            } else {
                r#"content:"abc"; depth:3;"#
            },
        );
        assert_chain(&rule, text("abc", false, true, true), b"abcx", b"xabc");
        let rule = converted(
            source,
            if snort {
                r#"content:"abc",offset 0,depth 3; pcre:"/D/R"; content:"ef",distance 0,within 2;"#
            } else {
                r#"content:"abc"; offset:0; depth:3; pcre:"/D/R"; content:"ef"; distance:0; within:2;"#
            },
        );
        assert_chain(
            &rule,
            C::And(vec![
                text("abc", false, true, true),
                C::Unread,
                text("ef", true, true, true),
            ]),
            b"abcDef",
            b"abcDxef",
        );
        let rule = converted(
            source,
            if snort {
                r#"content:"abc"; content:"|ff|",distance 0,within 1; content:"de",distance 0,within 2;"#
            } else {
                r#"content:"abc"; content:"|ff|"; distance:0; within:1; content:"de"; distance:0; within:2;"#
            },
        );
        assert_chain(
            &rule,
            C::And(vec![
                text("abc", true, true, true),
                C::Unread,
                text("de", true, true, true),
            ]),
            b"abc\xffde",
            b"abc_de",
        );
        let rule = converted(
            source,
            if snort {
                r#"content:"a*?",offset 1;"#
            } else {
                r#"content:"a*?"; offset:1;"#
            },
        );
        assert_chain(&rule, text("a*?", true, true, true), b"xa*?", b"xabc");
    }
}

#[test]
fn buffer_anchors_and_pcre_remain_distinct() {
    let rule = converted(
        Source::EtOpen,
        r#"content:"ab"; startswith; content:"cd"; distance:0; within:3; endswith;"#,
    );
    assert_chain(
        &rule,
        C::And(vec![
            text("ab", false, true, true),
            text("cd", true, false, true),
        ]),
        b"ab-cd",
        b"xab-cd",
    );
    let rule = converted(Source::EtOpen, r#"content:"abc"; startswith; endswith;"#);
    assert_chain(&rule, text("abc", false, false, true), b"abc", b"abcx");
    for source in [Source::EtOpen, Source::SnortCommunity] {
        let rule = converted(source, r#"pcre:"/\x61\x62\x63/";"#);
        let outlined = rule.outline();
        assert_eq!(
            outlined.condition,
            C::And(vec![C::Or(vec![C::Unread, C::Unread]), C::Unread]),
            "{source:?}: the PCRE must remain unread after the endpoint conditions"
        );
        // This is exactly the expression emitted for content:"abc" with
        // depth 3; authored regexes still have no content provenance.
        let direct = Rule::from_yaml(&rule_text(
            "regex",
            "    s:\n        uri|re: '\\A\\x61\\x62\\x63'\n    condition: s\n",
        ))
        .unwrap();
        assert_eq!(direct.outline().condition, C::Unread);
    }
}

#[test]
fn initial_relative_content_retains_boundaries_and_case() {
    for source in [Source::EtOpen, Source::SnortCommunity] {
        let snort = source == Source::SnortCommunity;
        for (options, expected, matching, nonmatching) in [
            (
                if snort {
                    r#"content:"AbC",nocase,distance 0,within 3;"#
                } else {
                    r#"content:"AbC"; nocase; distance:0; within:3;"#
                },
                text("AbC", false, true, false),
                b"aBcX".as_slice(),
                b"xaBc".as_slice(),
            ),
            (
                if snort {
                    r#"content:"AbC",nocase,distance 1,within 3;"#
                } else {
                    r#"content:"AbC"; nocase; distance:1; within:3;"#
                },
                text("AbC", true, true, false),
                b"xaBc".as_slice(),
                b"aBc".as_slice(),
            ),
            (
                if snort {
                    r#"content:"AbC",nocase,within 4;"#
                } else {
                    r#"content:"AbC"; nocase; within:4;"#
                },
                text("AbC", true, true, false),
                b"xaBc".as_slice(),
                b"xxaBc".as_slice(),
            ),
        ] {
            assert_chain(&converted(source, options), expected, matching, nonmatching);
        }
    }
}
