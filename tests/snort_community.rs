//! Synthetic rules authored for these tests; no upstream rule fixtures.
mod common;
use std::{fmt::Write as _, io::Write as _};

use common::{TestEvent, matched_ids};
use flate2::{Compression, write::GzEncoder};
use rulec::{
    Blocklist, Conversion, Model, RuleBundle, SnortCommunityError, Source, compile,
    convert_snort_community, read_snort_community_version,
};
use sha2::{Digest, Sha256};
const PATH: &str = "snort3-community-rules/snort3-community.rules";
const TIME: u64 = 1_798_050_310;
fn archive(files: &[(&str, &[u8], u64)]) -> Vec<u8> {
    let mut tar = tar::Builder::new(Vec::new());
    for (path, bytes, time) in files {
        let mut header = tar::Header::new_gnu();
        header.set_size(u64::try_from(bytes.len()).unwrap());
        header.set_mode(0o644);
        header.set_mtime(*time);
        tar.append_data(&mut header, *path, *bytes).unwrap();
    }
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(&tar.into_inner().unwrap()).unwrap();
    gz.finish().unwrap()
}
fn rule(id: u64, header: &str, options: &str) -> String {
    format!(
        "alert {header} (msg:\"synthetic\"; sid:{id}; rev:2; metadata:policy balanced-ips drop; {options})\n"
    )
}
fn convert(text: &str) -> Conversion {
    convert_snort_community(
        &archive(&[(PATH, text.as_bytes(), TIME)]),
        &Blocklist::builtin().unwrap(),
    )
    .unwrap()
}
fn accepted(options: &str) -> Conversion {
    convert(&rule(1, "http", options))
}
fn dropped(options: &str, why: &str) {
    let text = rule(1, "http", options) + &rule(2, "http", "http_uri; content:\"sentinel\";");
    let result = convert(&text);
    assert_eq!(
        result
            .summary
            .dropped
            .get(why)
            .unwrap_or_else(|| panic!("{options}: {:?}", result.summary.dropped)),
        &["1"]
    );
    assert_eq!(result.rules.len(), 1);
}
fn matches(options: &str, field: &str, value: &[u8]) -> bool {
    let converted = accepted(options);
    let compiled = compile(converted.rules).unwrap();
    !matched_ids(&compiled, &TestEvent::http().bytes(field, value), &[]).is_empty()
}
#[test]
fn buffers_and_fields() {
    for (buffer, field) in [
        ("http_method", "method"),
        ("http_uri", "uri.normalized"),
        ("http_raw_uri", "uri"),
        ("http_header", "header_block"),
        ("http_cookie", "cookie"),
        ("http_raw_cookie", "cookie"),
        ("http_client_body", "body.request"),
        ("http_stat_code", "status_code"),
        ("http_stat_msg", "status_msg"),
        ("file_data", "body.request"),
        ("flow:to_client; file_data", "body.response"),
        ("http_header:field USER-AGENT", "user_agent"),
        ("http_header:field host", "host"),
        ("http_header:field content-type", "content_type"),
        ("http_header:field referer", "referer"),
        ("http_header:field accept", "accept"),
        ("http_header:field accept-encoding", "accept_encoding"),
        ("http_header:field accept-language", "accept_language"),
        ("http_header:field connection", "connection"),
    ] {
        let options = format!("{buffer}; content:\"Abc\";");
        assert!(matches(&options, field, b"Abc"), "{buffer}");
        assert!(!matches(&options, field, b"abc"), "{buffer}");
    }
    dropped(
        "flow:to_client; http_uri; content:\"x\";",
        "direction_mismatch",
    );
    dropped(
        "flow:to_client; http_header; content:\"x\";",
        "no_response_value",
    );
    dropped(
        "http_uri; content:\"x\"; http_stat_msg; content:\"x\";",
        "mixed_directions",
    );
}

#[test]
fn headers_requiring_as_sent_spacing_are_rejected() {
    for literal in [
        "Host:probe.invalid",
        "hOsT:probe.invalid",
        "User-Agent:  synthetic",
        "Accept:|09|synthetic",
        "Cookie: |09|synthetic",
        "Referer:|09 20|synthetic",
        "Content-Length:  12",
        "Authorization:synthetic",
        "Host|3a|probe.invalid",
        "Host:  ",
        "Host:|09|",
        "Host: |0d 0a|",
        "|0d 0a|X-Synthetic:value",
        "prefix|0d 0a|X-Synthetic:  value",
        "Host: value|0d 0a|X-Synthetic:|09|value",
        "|0d 0a|!#$%&'*+.^_`~0-9A-Za-z-:value",
        "|0d 0a|X|7c|Synthetic:value",
        "Host:|0d 0a|",
    ] {
        for negation in ["", "!"] {
            for modifier in ["", ",nocase"] {
                dropped(
                    &format!(r#"http_header; content:{negation}"{literal}"{modifier};"#),
                    rulec::reason::NEEDS_HEADER_AS_SENT,
                );
            }
        }
    }
    let text = rule(1, "http", r#"http_header; content:"Host:synthetic";"#)
        + &rule(2, "http", r#"http_header; content:!"Accept:  synthetic";"#)
        + &rule(3, "http", r#"http_uri; content:"sentinel";"#);
    let converted = convert(&text);
    assert_eq!(
        converted
            .summary
            .dropped
            .get(rulec::reason::NEEDS_HEADER_AS_SENT),
        Some(&vec!["1".to_owned(), "2".to_owned()])
    );
    assert_eq!(converted.rules.len(), 1);
    assert_eq!(
        converted.summary.accepted.get(&Model::SnortSignature),
        Some(&1)
    );
    assert_eq!(converted.summary.rules_by_kind.get("http"), Some(&1));
    assert_eq!(converted.summary.header_values_partly_missing, 0);
}

#[test]
fn header_fragments_and_value_colons_remain_accepted() {
    for literal in [
        "Host:",
        "Host: ",
        "Host: value",
        "Host: |c3 a9|",
        "Name:",
        "Name: ",
        "Name: value",
        "Name:value",
        "http://probe.invalid/",
        "urn:synthetic",
        "C:/synthetic",
        ":443",
        "Host: http://probe.invalid/",
        "value Host:synthetic",
        "prefix:Host:synthetic",
        "|0d 0a|Name:",
        "|0d 0a|Name: ",
        "|0d 0a|Name: value",
        "|0d 0a|Bad Name:value",
        "|0d 0a|Bad/Name:value",
        "|0d 0a|:443",
        "|0a|Host:value",
        "|0d|Host:value",
    ] {
        for negation in ["", "!"] {
            let converted = accepted(&format!(r#"http_header; content:{negation}"{literal}";"#));
            assert!(converted.summary.dropped.is_empty(), "{literal}");
            assert_eq!(converted.rules.len(), 1, "{literal}");
        }
    }
    for buffer in [
        "http_uri",
        "http_header:field user-agent",
        "http_client_body",
    ] {
        assert!(
            accepted(&format!(r#"{buffer}; content:"Host:value";"#))
                .summary
                .dropped
                .is_empty()
        );
    }
    accepted(r#"http_header; pcre:"/Host:value/";"#);
    accepted(r#"http_header; content:"Host:"; content:"value",distance 0;"#);
    accepted(r#"http_header; content:"Host: value"; http_uri; content:"Host:value";"#);
}

#[test]
fn later_header_content_requires_as_sent_spacing() {
    for negation in ["", "!"] {
        dropped(
            &format!(
                r#"http_uri; content:"sentinel"; http_header; content:"Host: value"; content:{negation}"Accept:synthetic";"#
            ),
            rulec::reason::NEEDS_HEADER_AS_SENT,
        );
    }
}

#[test]
fn existing_rejections_precede_as_sent_headers() {
    let header = r#"http_header; content:"Host:synthetic";"#;
    for (options, reason) in [
        ("flowbits:set,synthetic;".to_owned(), "needs_state"),
        ("icmp_id:1;".to_owned(), "payload_or_packet_condition"),
        ("surprise:1;".to_owned(), "unsupported_keyword:surprise"),
        (
            "http_raw_header;".to_owned(),
            "unsupported_buffer:http_raw_header",
        ),
        (r#"pkt_data; content:"x";"#.to_owned(), "raw_payload"),
        ("flow:to_server,to_client;".to_owned(), "mixed_directions"),
        ("flow:to_client;".to_owned(), "no_response_value"),
        (
            r#"http_uri; pcre:"/x(?=y)/";"#.to_owned(),
            "unsupported_regex",
        ),
        (r#"http_uri; pcre:"/x/z";"#.to_owned(), "unsupported_regex"),
        (
            r#"content:"x",offset 3,distance 2;"#.to_owned(),
            "format_error",
        ),
        (r#"content:"x",offset 2049;"#.to_owned(), "limit_exceeded"),
        (r#"pcre:"/x{2049}/";"#.to_owned(), "limit_exceeded"),
        (r#"content:"x";"#.repeat(64), "limit_exceeded"),
    ] {
        dropped(&format!("{header} {options}"), reason);
    }
    let baseline = rule(1, "http", header);
    for (text, reason, sid) in [
        (
            baseline.replace("sid:1;", "sid:26576;"),
            "blocklist",
            "26576",
        ),
        (
            baseline.replace("balanced-ips", "security-ips"),
            "not_selected",
            "1",
        ),
        (baseline.replacen("http", "smtp", 1), "other_service", "1"),
        (
            baseline.replace("msg:\"synthetic\"; ", ""),
            "missing_attribute",
            "1",
        ),
        (
            baseline.replace("http (", "http $UNKNOWN any -> any any ("),
            "placeholder_value_missing",
            "1",
        ),
        (
            rule(
                1,
                "http",
                &format!("{header} rem:\"{}\";", "x".repeat(8192)),
            ),
            "limit_exceeded",
            "1",
        ),
    ] {
        let converted = convert(&(text + &rule(2, "http", r#"http_uri; content:"sentinel";"#)));
        assert_eq!(converted.summary.dropped.get(reason).unwrap(), &[sid]);
        assert_eq!(converted.summary.dropped.len(), 1);
    }
}
#[test]
fn cursor_and_syntax() {
    assert!(matches(
        "http_uri; content:\"abc\",distance 2,within 3;",
        "uri.normalized",
        b"xxabc"
    ));
    assert!(!matches(
        "http_uri; content:\"abc\",distance 2,within 3;",
        "uri.normalized",
        b"xxxabc"
    ));
    assert!(matches(
        "http_uri; content:\"z\"; http_uri; bufferlen:6; content:\"abc\",distance 0,within 3;",
        "uri.normalized",
        b"abcxxz"
    ));
    assert!(matches(
        "http_uri; pcre:\"/abc/R\";",
        "uri.normalized",
        b"xabc"
    ));
    assert!(matches(
        "http_uri; content:\"a,b\\\"c\",nocase;",
        "uri.normalized",
        b"A,B\"C"
    ));
    for (range, yes, no) in [
        ("2<>4", b"abc".as_slice(), b"ab".as_slice()),
        ("2<=>3", b"ab", b"a"),
    ] {
        assert!(matches(
            &format!("http_uri; bufferlen:{range};"),
            "uri.normalized",
            yes
        ));
        assert!(!matches(
            &format!("http_uri; bufferlen:{range};"),
            "uri.normalized",
            no
        ));
    }
    assert!(
        accepted("http_uri; bufferlen:2<>3;")
            .summary
            .dropped
            .is_empty()
    );
    for options in [
        "http_uri; isdataat:!1,relative;",
        "http_uri; isdataat:!0,relative;",
        "http_uri; bufferlen:2,relative;",
        "",
    ] {
        dropped(options, "payload_or_packet_condition");
    }
    dropped("http_uri; bufferlen:4<>2;", "format_error");
    dropped(
        "http_uri; content:\"x\"; surprise:1;",
        "unsupported_keyword:surprise",
    );
    dropped(
        "http_uri:path; content:\"x\";",
        "unsupported_buffer:http_uri",
    );
    dropped(
        "http_header:field x-no; content:\"x\";",
        "unsupported_buffer:http_header",
    );
    dropped("http_uri; pcre:\"/x/U\";", "unsupported_regex");
    dropped("http_uri; content:\"x\"; flowbits:set,a;", "needs_state");
    dropped("content:\"x\";", "raw_payload");
}
#[test]
fn selection_attributes_and_ports() {
    let mut text = rule(
        1,
        "http",
        "http_uri; content:\"x\"; priority:1; reference:url,attack.mitre.org/techniques/T1071/001;",
    );
    for (id, policy) in [(2, "security-ips"), (3, "max-detect-ips"), (4, "none")] {
        text += &rule(id, "http", "http_uri; content:\"x\";").replace("balanced-ips", policy);
    }
    text += &rule(5, "smtp", "http_uri; content:\"x\";");
    text += &rule(26576, "smtp", "flowbits:set,x;").replace("balanced-ips", "none");
    let result = convert(&text);
    assert_eq!(result.summary.dropped.get("not_selected").unwrap().len(), 3);
    assert_eq!(result.summary.dropped.get("other_service").unwrap(), &["5"]);
    assert_eq!(result.summary.dropped.get("blocklist").unwrap(), &["26576"]);
    let r = &result.rules[0];
    assert_eq!(r.model(), Model::SnortSignature);
    assert_eq!(r.severity(), Some("Major"));
    assert_eq!(r.techniques(), ["T1071.001"]);
    assert_eq!(r.license(), Some("GPL-2.0"));
    let bundle = RuleBundle::new(Source::SnortCommunity, result.rules).unwrap();
    assert_eq!(
        RuleBundle::from_bytes(&bundle.to_bytes().unwrap())
            .unwrap()
            .source(),
        Source::SnortCommunity
    );
    let r = convert(&rule(
        1,
        "tcp any $UNKNOWN -> any $HTTP_PORTS",
        "service:http; http_uri; content:\"x\";",
    ));
    assert!(
        !matched_ids(
            &compile(r.rules).unwrap(),
            &TestEvent::http()
                .bytes("uri.normalized", b"x")
                .int("resp_port", 8080),
            &[]
        )
        .is_empty()
    );
    for (options, severity) in [
        ("priority:2;", "Minor"),
        ("priority:3;", "Informational"),
        ("classtype:web-application-attack;", "Major"),
        ("classtype:policy-violation;", "Minor"),
        ("classtype:unknown;", "Informational"),
    ] {
        assert_eq!(
            accepted(&format!("http_uri; content:\"x\"; {options}")).rules[0].severity(),
            Some(severity)
        );
    }
    assert_eq!(
        "snort_community".parse::<Source>().unwrap(),
        Source::SnortCommunity
    );
    assert_eq!(
        "SnortSignature".parse::<Model>().unwrap(),
        Model::SnortSignature
    );
}
#[test]
fn versions_and_errors() {
    let text = rule(1, "http", "http_uri; content:\"x\";");
    let bytes = archive(&[(PATH, text.as_bytes(), TIME)]);
    let now = jiff::Timestamp::from_second(i64::try_from(TIME).unwrap() - 86400).unwrap();
    let v = read_snort_community_version(&bytes, now).unwrap();
    let mut hash = String::new();
    for byte in Sha256::digest(&bytes).iter().take(6) {
        write!(hash, "{byte:02x}").unwrap();
    }
    assert_eq!(v.version, format!("2026-12-23T18:25:10Z {hash}"));
    assert_eq!(v.order_key.date, jiff::civil::date(2026, 12, 23));
    assert_eq!(
        v.content_digest,
        rulec::content_digest([(PATH, text.as_bytes())])
    );
    assert_eq!(v.order_key.number, Some(TIME));
    assert!(v.release_name.is_none());
    assert!(matches!(
        read_snort_community_version(
            &bytes,
            now.checked_sub(jiff::SignedDuration::from_secs(1)).unwrap()
        ),
        Err(SnortCommunityError::FutureVersion)
    ));
    assert!(convert_snort_community(&bytes, &Blocklist::default()).is_ok());
    let other = archive(&[(PATH, text.as_bytes(), TIME + 1)]);
    assert_eq!(
        v.content_digest,
        read_snort_community_version(
            &other,
            now.checked_add(jiff::SignedDuration::from_secs(1)).unwrap()
        )
        .unwrap()
        .content_digest
    );
    for (files, which) in [
        (vec![(PATH, text.as_bytes(), 0)], 0),
        (
            vec![("community-rules/community.rules", text.as_bytes(), TIME)],
            1,
        ),
        (
            vec![(PATH, text.as_bytes(), TIME), (PATH, text.as_bytes(), TIME)],
            2,
        ),
    ] {
        let error = convert_snort_community(&archive(&files), &Blocklist::default()).unwrap_err();
        assert!(matches!(
            (which, error),
            (0, SnortCommunityError::NoVersionInfo)
                | (1, SnortCommunityError::NoRuleFile)
                | (2, SnortCommunityError::DuplicateRuleFile)
        ));
    }
    assert!(matches!(
        convert_snort_community(&archive(&[(PATH, b"", TIME)]), &Blocklist::default()),
        Err(SnortCommunityError::NoAcceptedRules)
    ));
}
#[test]
fn per_rule_limits_and_precedence() {
    dropped(
        &format!("http_uri; {}", "content:\"x\";".repeat(65)),
        "limit_exceeded",
    );
    assert!(
        accepted(&format!("http_uri; {}", "content:\"x\";".repeat(64)))
            .summary
            .dropped
            .is_empty()
    );
    dropped("http_uri; content:\"x\",offset 2049;", "limit_exceeded");
    assert!(
        accepted("http_uri; content:\"x\",offset 2048;")
            .summary
            .dropped
            .is_empty()
    );
    dropped("http_uri; pcre:\"/x{2049}/\";", "limit_exceeded");
    dropped(
        "http_uri; pcre:\"/x{2049}/\"; flowbits:set,x;",
        "needs_state",
    );
    dropped("http_uri; pcre:\"/x(?=y)/\";", "unsupported_regex");
}

#[test]
fn line_limit_and_rejection_order() {
    let base = rule(1, "http", "http_uri; content:\"x\"; rem:\"\";");
    let length = base.trim_end_matches('\n').len();
    let exact = base.replace(
        "rem:\"\"",
        &format!("rem:\"{}\"", "x".repeat(8192 - length)),
    );
    assert_eq!(exact.trim_end_matches('\n').len(), 8192);
    assert_eq!(convert(&exact).rules.len(), 1);
    let text = exact.replace("rem:\"", "rem:\"x") + &rule(2, "http", "http_uri; content:\"y\";");
    assert_eq!(
        convert(&text)
            .summary
            .dropped
            .get("limit_exceeded")
            .unwrap(),
        &["1"]
    );
    let mut bad = b"alert http (msg:\"bad\"; sid:3; rem:\"".to_vec();
    bad.push(255);
    bad.extend_from_slice(b"\";)\n");
    bad.extend_from_slice(rule(2, "http", "http_uri; content:\"y\";").as_bytes());
    let converted = convert_snort_community(
        &archive(&[(PATH, &bad, TIME)]),
        &Blocklist::builtin().unwrap(),
    )
    .unwrap();
    assert_eq!(
        converted.summary.dropped.get("format_error").unwrap(),
        &["3"]
    );
    dropped(
        "http_uri; content:\"x\",distance 2049; flowbits:set,a;",
        "needs_state",
    );
    for modifier in ["offset", "depth", "distance", "within"] {
        dropped(
            &format!("http_uri; content:\"x\",{modifier} 2049;"),
            "limit_exceeded",
        );
        assert!(
            accepted(&format!("http_uri; content:\"x\",{modifier} 2048;"))
                .summary
                .dropped
                .is_empty()
        );
    }
    for expr in ["x{2049}", "x{2049,}", "x{1,2049}"] {
        dropped(&format!("http_uri; pcre:\"/{expr}/\";"), "limit_exceeded");
    }
    assert!(
        accepted("http_uri; pcre:\"/x{2048}/\";")
            .summary
            .dropped
            .is_empty()
    );
}

#[test]
fn addresses_headers_and_reference_validation() {
    for variable in [
        "HTTP_SERVERS",
        "SMTP_SERVERS",
        "SQL_SERVERS",
        "DNS_SERVERS",
        "TELNET_SERVERS",
        "FTP_SERVERS",
        "SIP_SERVERS",
        "SSH_SERVERS",
    ] {
        let result = convert(&rule(
            1,
            &format!("http ${variable} any -> any any"),
            "http_uri; content:\"x\";",
        ));
        let compiled = compile(result.rules).unwrap();
        let home = ["10.0.0.0/8".parse().unwrap()];
        assert!(
            !matched_ids(
                &compiled,
                &TestEvent::http()
                    .bytes("uri.normalized", b"x")
                    .addr("orig_addr", "10.1.2.3"),
                &home
            )
            .is_empty()
        );
        assert!(
            matched_ids(
                &compiled,
                &TestEvent::http()
                    .bytes("uri.normalized", b"x")
                    .addr("orig_addr", "192.0.2.1"),
                &home
            )
            .is_empty()
        );
    }
    let text = rule(
        1,
        "http $UNDEFINED any -> any any",
        "http_uri; content:\"x\";",
    ) + &rule(2, "http", "http_uri; content:\"y\";");
    assert_eq!(
        convert(&text)
            .summary
            .dropped
            .get("placeholder_value_missing")
            .unwrap(),
        &["1"]
    );
    let result = accepted("http_header; content:\"X-Unknown|3a 20|value\";");
    assert_eq!(result.summary.header_values_partly_missing, 1);
    let result = accepted(
        "http_uri; content:\"x\"; reference:url,attack.mitre.org/techniques/T12; reference:url,attack.mitre.org/techniques/T1071.001; reference:url,attack.mitre.org/techniques/T1234.12;",
    );
    assert_eq!(result.rules[0].techniques(), ["T1071.001"]);
    dropped("bufferlen:2;", "raw_payload");
    dropped("raw_data; bufferlen:2;", "unsupported_buffer:raw_data");
}

#[test]
fn policy_cursor_resets_and_fallback_ids() {
    let text = rule(1, "http", "http_uri; content:\"x\";")
        .replace("balanced-ips drop", "connectivity-ips alert");
    assert_eq!(convert(&text).rules.len(), 1);
    assert!(matches(
        "http_uri; content:\"z\"; http_uri; pcre:\"/^abc/R\";",
        "uri.normalized",
        b"abcz"
    ));
    assert!(matches(
        "http_uri; bufferlen:4; pcre:\"/^abc/R\";",
        "uri.normalized",
        b"abcz"
    ));
    assert!(
        accepted("http_uri; bufferlen:2<>2;")
            .summary
            .dropped
            .is_empty()
    );
    assert!(matches(
        "http_uri; content:\"abc\",fast_pattern_offset 1,fast_pattern_length 1; detection_filter:track by_src,count 2,seconds 1; gid:1; rem:\"ignored\";",
        "uri.normalized",
        b"abc"
    ));
    let text = rule(1, "http", "http_uri; content:\"x\";") + "invalid header\n";
    assert_eq!(
        convert(&text).summary.dropped.get("format_error").unwrap(),
        &["snort3-community.rules:2"]
    );
    for model in [
        Model::EtSignature,
        Model::EtPolicySignature,
        Model::SigmaSignature,
        Model::AgenticAttackSignature,
    ] {
        assert!(!model.pairs_with(Source::SnortCommunity));
    }
    for source in [
        Source::EtOpen,
        Source::SigmaHq,
        Source::SigmaHqEmerging,
        Source::AgenticAttackDetections,
    ] {
        assert!(!Model::SnortSignature.pairs_with(source));
    }
}

#[test]
fn repetition_limits_follow_pcre_literals() {
    for expression in [
        r"\Q{2049}\E",
        r"[]{2049}]",
        r"x{a,2049}",
        r"\{2049\}",
        r"[^{2049}]",
        r"[[:alpha:]{2049}]",
    ] {
        assert!(
            accepted(&format!(r#"http_uri; pcre:"/{expression}/";"#))
                .summary
                .dropped
                .is_empty()
        );
    }
    dropped(r#"http_uri; pcre:"/\Q[\Ex{2049}/";"#, "limit_exceeded");
}

#[test]
fn rejection_accounting_and_raw_buffer_reset() {
    let text = rule(1, "http", "http_uri; content:\"x\";")
        + &rule(
            2,
            "http",
            "http_uri; content:\"x\"; pkt_data; content:\"y\";",
        )
        + &rule(3, "http", "http_uri; pcre:\"/x(?=y)/\";")
        + &rule(4, "smtp", "content:\"x\";")
        + &rule(5, "http", "http_uri; content:\"x\";").replace("balanced-ips", "security-ips");
    let result = convert(&text);
    assert_eq!(result.rules.len(), 1);
    assert_eq!(result.summary.dropped.get("raw_payload").unwrap(), &["2"]);
    assert_eq!(
        result.summary.dropped.get("unsupported_regex").unwrap(),
        &["3"]
    );
    assert_eq!(result.summary.dropped.get("other_service").unwrap(), &["4"]);
    assert_eq!(result.summary.dropped.get("not_selected").unwrap(), &["5"]);
    assert_eq!(
        result.rules.len() + result.summary.dropped.values().map(Vec::len).sum::<usize>(),
        5
    );
}

#[test]
fn partial_headers_count_only_compiled_rules() {
    let text = rule(1, "http", "http_header; content:\"X-Unknown: value\";")
        + &rule(
            2,
            "http",
            "http_header; content:\"X-Unknown: value\"; http_uri; pcre:\"/x(?=y)/\";",
        );
    let result = convert(&text);
    assert_eq!(result.rules.len(), 1);
    assert_eq!(result.summary.header_values_partly_missing, 1);
    assert_eq!(
        result.summary.dropped.get("unsupported_regex").unwrap(),
        &["2"]
    );

    let invalid = rule(2, "http", "http_uri; pcre:\"/x(?=y)/\";");
    assert!(matches!(
        convert_snort_community(
            &archive(&[(PATH, invalid.as_bytes(), TIME)]),
            &Blocklist::default(),
        ),
        Err(SnortCommunityError::NoAcceptedRules)
    ));
}

#[test]
fn pcre_rejects_content_modifiers() {
    for modifier in [
        "offset 5,depth 1",
        "distance 1",
        "within 1",
        "nocase",
        "fast_pattern",
        "fast_pattern_offset 1",
        "fast_pattern_length 1",
        "",
    ] {
        dropped(
            &format!(r#"http_uri; content:"a"; pcre:"/b/",{modifier};"#),
            "format_error",
        );
    }
    assert!(matches(
        r#"http_uri; pcre:"/a,b/i";"#,
        "uri.normalized",
        b"A,B"
    ));
}

#[test]
fn packet_keywords_share_et_reasons_and_precedence() {
    for keyword in ["icmp_id", "icmp_seq", "geoip"] {
        dropped(
            &format!(r#"http_uri; content:"x"; {keyword}:1; surprise:1;"#),
            "payload_or_packet_condition",
        );
        dropped(
            &format!(r#"http_uri; content:"x"; {keyword}:1; flowbits:set,x;"#),
            "needs_state",
        );
    }
}

#[test]
fn snort_header_actions() {
    for header in ["http", "http any any -> any any"] {
        let baseline = rule(1, header, r#"http_uri; content:"x";"#);
        let expected = convert(&baseline).rules;
        for action in [
            "alert", "block", "drop", "log", "pass", "reject", "react", "rewrite",
        ] {
            let text = baseline.replacen("alert", action, 1);
            assert_eq!(convert(&text).rules, expected, "{action} {header}");
        }
    }
}

#[test]
fn new_actions_preserve_selection_and_rejection_reasons() {
    for header in ["http", "http any any -> any any"] {
        for action in ["react", "rewrite"] {
            let baseline =
                rule(1, header, r#"http_uri; content:"x";"#).replacen("alert", action, 1);
            let cases = [
                (
                    baseline.replace("sid:1;", "sid:26576;"),
                    "blocklist",
                    "26576",
                ),
                (
                    baseline.replace("balanced-ips", "security-ips"),
                    "not_selected",
                    "1",
                ),
                (
                    baseline.replace("metadata:policy balanced-ips drop; ", ""),
                    "not_selected",
                    "1",
                ),
                (baseline.replacen("http", "smtp", 1), "other_service", "1"),
            ];
            for (text, reason, id) in cases {
                let result =
                    convert(&(text + &rule(2, "http", r#"http_uri; content:"sentinel";"#)));
                assert_eq!(
                    result.summary.dropped.get(reason).unwrap(),
                    &[id],
                    "{action} {header}"
                );
                assert_eq!(result.rules.len(), 1);
            }
        }
        let text = rule(1, header, r#"http_uri; content:"x"; replace:"y";"#)
            .replacen("alert", "rewrite", 1);
        let result = convert(&(text + &rule(2, "http", r#"http_uri; content:"sentinel";"#)));
        assert_eq!(
            result
                .summary
                .dropped
                .get("unsupported_keyword:replace")
                .unwrap(),
            &["1"]
        );
        for action in ["unknown", "$BLOCK_PAGE_1"] {
            let text = rule(1, header, r#"http_uri; content:"x";"#).replacen("alert", action, 1);
            let result = convert(&(text + &rule(2, "http", r#"http_uri; content:"sentinel";"#)));
            assert_eq!(result.summary.dropped.get("format_error").unwrap(), &["1"]);
        }
    }
}

#[test]
fn classtype_severity_table() {
    for (classes, severity) in [
        (
            "attempted-user unsuccessful-user successful-user attempted-admin successful-admin shellcode-detect trojan-activity web-application-attack inappropriate-content file-format malware-cnc client-side-exploit",
            "Major",
        ),
        (
            "not-suspicious unknown string-detect network-scan protocol-command-decode misc-activity icmp-event tcp-connection",
            "Informational",
        ),
        ("policy-violation misc-attack unrecognized-class", "Minor"),
    ] {
        for class in classes.split_whitespace() {
            let options = format!(r#"http_uri; content:"x"; classtype:{class};"#);
            assert_eq!(
                accepted(&options).rules[0].severity(),
                Some(severity),
                "{class}"
            );
            assert_eq!(
                accepted(&(options + " priority:2;")).rules[0].severity(),
                Some("Minor"),
                "priority overrides {class}"
            );
        }
    }
    assert_eq!(
        accepted(r#"http_uri; content:"x";"#).rules[0].severity(),
        Some("Minor")
    );
}

#[test]
fn repetition_limits_distinguish_comments_codes_and_ambiguous_braces() {
    for expression in [
        r"(?#{4000})a",
        r"(?x)a\#{40}",
        r"(?x:a)(?-x)#{40}",
        r"\Q{4000}[\E",
        r"[#{4000}]",
    ] {
        accepted(&format!(r#"http_uri; pcre:"/{expression}/";"#));
    }
    for expression in [
        r"^(?#[)b{2049}$",
        r"(?#\Q)a{2049}",
        r"^[[:a]b{2049}$",
        r"\[a{2049}",
        r"[]a]{2049}",
        r"(?x:a)(?-x)#{2049}",
        r"(?x:a)(?-x:a{2049})",
        r"(?x:(?-x:a))#{2049}",
    ] {
        // x does not leak out of scoped groups: # is literal and {2049} repeats it.
        dropped(
            &format!(r#"http_uri; pcre:"/{expression}/";"#),
            "limit_exceeded",
        );
    }
    for expression in [
        r"(?x)a#{4000}",
        r"(?x:a#{4000})",
        r"\x{4000}",
        r"a{,4000}",
        r"a{ 2,4000 }",
    ] {
        dropped(
            &format!(r#"http_uri; pcre:"/{expression}/";"#),
            "unsupported_regex",
        );
    }
}

#[test]
fn repetition_limits_handle_control_escapes_and_named_groups() {
    for expression in [r"\c[a{40}", r"\c(a", r"\c)a", r"\c[a{2048}]"] {
        accepted(&format!(r#"http_uri; pcre:"/{expression}/";"#));
    }
    dropped(r#"http_uri; pcre:"/\c[a{2049}]/";"#, "limit_exceeded");
    dropped(r#"http_uri; pcre:"/\c/";"#, "unsupported_regex");
    for expression in [r"(?<n>a)", r"(?P<n>a)", r"(?'n'a)"] {
        let options = format!(r#"http_uri; pcre:"/^{expression}$/";"#);
        assert!(matches(&options, "uri.normalized", b"a"), "{expression}");
        assert!(!matches(&options, "uri.normalized", b"b"), "{expression}");
        dropped(
            &format!(r#"http_uri; pcre:"/{expression}{{2049}}/";"#),
            "limit_exceeded",
        );
    }
    for expression in [r"(?P<n>a)(?P=n)", r"(?P<n>a)(?P>n)"] {
        dropped(
            &format!(r#"http_uri; pcre:"/{expression}/";"#),
            "unsupported_regex",
        );
    }
}

#[test]
fn techniques_require_a_url_reference_to_the_mitre_host() {
    for value in [
        "url,notattack.mitre.org/techniques/T1071",
        "url,evil.example/attack.mitre.org/techniques/T1071",
        "url,example.com/?u=https://attack.mitre.org/techniques/T1071",
        "url,user@attack.mitre.org/techniques/T1071",
        "cve,attack.mitre.org/techniques/T1071",
        "url,https://attack.mitre.org.evil.example/techniques/T1071",
    ] {
        let result = accepted(&format!(r#"http_uri; content:"x"; reference:{value};"#));
        assert!(result.rules[0].techniques().is_empty(), "{value}");
        assert_eq!(result.rules[0].references().len(), 1);
    }
    for value in [
        "attack.mitre.org/techniques/T1071/001",
        "http://attack.mitre.org/techniques/T1071.001",
        "https://attack.mitre.org/techniques/T1071/001/",
    ] {
        let result = accepted(&format!(r#"http_uri; content:"x"; reference:url,{value};"#));
        assert_eq!(result.rules[0].techniques(), ["T1071.001"]);
    }
}

#[test]
fn content_rejects_mixed_and_duplicate_position_modifiers() {
    for prefix in [
        "http_uri;",
        "http_uri; content:\"x\";",
        "http_uri; content:\"x\"; http_uri;",
    ] {
        for absolute in ["offset 5", "depth 3"] {
            for relative in ["distance 0", "within 8"] {
                for modifiers in [
                    format!("{absolute},{relative}"),
                    format!("{relative},{absolute}"),
                ] {
                    dropped(
                        &format!("{prefix} content:\"abc\",{modifiers};"),
                        "format_error",
                    );
                }
            }
        }
        for modifier in ["offset", "depth", "distance", "within"] {
            dropped(
                &format!("{prefix} content:\"abc\",{modifier} 3,{modifier} 9;"),
                "format_error",
            );
        }
    }
    assert!(!matches(
        r#"http_uri; content:"abc",distance 5,within 3;"#,
        "uri.normalized",
        b"abc"
    ));
    assert!(matches(
        r#"http_uri; content:"abc",distance 5,within 3;"#,
        "uri.normalized",
        b"12345abc"
    ));
}
