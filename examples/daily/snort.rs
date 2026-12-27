//! Private matching boundary. No signatures, records or field values leave daily-work.
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};

use giganto_client::{
    RawEventKind,
    ingest::{endpoint::OsFamily, network::Http},
};
use rulec::{Cidr, Event, FieldValue, RuleBundle, compile};
use serde::Deserialize;
use serde_json::json;

use super::{Result, compare::HOME_NET, read, write};

#[derive(Deserialize)]
struct Inputs {
    raw_cookie_rules: BTreeSet<String>,
    file_data_rules: BTreeSet<String>,
    probes: BTreeMap<String, Probe>,
}

#[derive(Deserialize)]
struct Probe {
    record: Http,
    // Each variant eliminates a specific subset of representation differences.
    variants: Vec<Variant>,
}

#[derive(Clone, Deserialize)]
struct Variant {
    marks: Vec<String>,
    fields: BTreeMap<String, Option<Vec<u8>>>,
}

struct Aligned<'a> {
    record: &'a Http,
    fields: &'a BTreeMap<String, Option<Vec<u8>>>,
}

impl Event for Aligned<'_> {
    fn kind(&self) -> RawEventKind {
        self.record.kind()
    }
    fn field(&self, name: &str) -> Vec<FieldValue<'_>> {
        self.fields.get(name).map_or_else(
            || self.record.field(name),
            |bytes| {
                bytes.as_deref().map_or_else(Vec::new, |bytes| {
                    vec![FieldValue::Bytes(Cow::Borrowed(bytes))]
                })
            },
        )
    }
    fn os_family(&self) -> Option<&OsFamily> {
        None
    }
}

fn percent_decode(bytes: &[u8]) -> Vec<u8> {
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut remaining = bytes;
    while let Some((&first, rest)) = remaining.split_first() {
        if first == b'%'
            && let Some((&high, tail)) = rest.split_first()
            && let Some((&low, tail)) = tail.split_first()
            && let (Some(high), Some(low)) =
                (char::from(high).to_digit(16), char::from(low).to_digit(16))
        {
            decoded.push(u8::try_from(high * 16 + low).expect("two hex digits fit in a byte"));
            remaining = tail;
            continue;
        }
        decoded.push(first);
        remaining = rest;
    }
    decoded
}

fn align_bodies(variant: &mut Variant, decode_percent: bool) {
    for name in ["body.request", "body.response"] {
        let Some(Some(bytes)) = variant.fields.get_mut(name) else {
            continue;
        };
        // Only multipart projection replaces the buffer with file bytes.
        // Other marks preserve the library's ordinary body decoding.
        let body = if name == "body.request" && variant.marks.iter().any(|m| m == "multipart_file")
        {
            Cow::Borrowed(bytes.as_slice())
        } else {
            rulec::decode_body(bytes)
        };
        if decode_percent && variant.marks.iter().any(|m| m == "percent_encoding") {
            // The pinned Snort HTTP inspector decodes at most two layers.
            *bytes = percent_decode(&percent_decode(&body));
        } else {
            *bytes = body.into_owned();
        }
    }
}

pub(super) fn run(input: &Path) -> Result<()> {
    let path = input.join("snort.bundle");
    let bytes = fs::read(&path).map_err(|error| format!("reading {}: {error}", path.display()))?;
    let bundle = RuleBundle::from_bytes(&bytes)?;
    if bundle.source() != rulec::Source::SnortCommunity {
        return Err("wrong Snort bundle source".into());
    }
    let compiled = compile(bundle.rules().to_vec())?;
    if compiled.stats().accepted() != bundle.rules().len()
        || !compiled.stats().excluded().is_empty()
    {
        return Err("Snort bundle recompilation excluded rules".into());
    }
    let mut matcher = compiled.matcher();
    let home = HOME_NET
        .iter()
        .map(|n| n.parse::<Cidr>())
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let inputs: Inputs = read(&input.join("snort-records.json"))?;
    let mut results = BTreeMap::new();
    for (sid, probe) in inputs.probes {
        let hits = matcher
            .matches(&probe.record, &home)?
            .iter()
            .map(|m| m.rule().source_rule_id().to_owned())
            .collect::<Vec<_>>();
        let mut variants = Vec::new();
        for variant in probe.variants {
            let mut hits = Vec::new();
            for file_data in [false, true] {
                if file_data && inputs.file_data_rules.is_empty() {
                    continue;
                }
                let mut aligned = variant.clone();
                // Snort file_data never percent-decodes the body, even when a
                // header in the same rule requires percent alignment.
                align_bodies(&mut aligned, !file_data);
                if let Some(Some(uri)) = aligned.fields.remove("__uri_plus") {
                    aligned.fields.insert(
                        "uri.normalized".to_owned(),
                        Some(rulec::normalize_uri(&uri)),
                    );
                }
                for raw_cookie in [false, true] {
                    if raw_cookie {
                        if inputs.raw_cookie_rules.is_empty() {
                            continue;
                        }
                        aligned.fields.remove("cookie");
                    }
                    let event = Aligned {
                        record: &probe.record,
                        fields: &aligned.fields,
                    };
                    hits.extend(
                        matcher
                            .matches(&event, &home)?
                            .iter()
                            .map(|m| m.rule().source_rule_id())
                            .filter(|sid| {
                                inputs.file_data_rules.contains(*sid) == file_data
                                    && inputs.raw_cookie_rules.contains(*sid) == raw_cookie
                            })
                            .map(str::to_owned),
                    );
                }
            }
            variants.push(json!({"marks": variant.marks, "hits": hits}));
        }
        results.insert(sid, json!({"hits": hits, "variants": variants}));
    }
    write(
        &input.join("snort-rulec.json"),
        &json!({
            "bundle": super::digest(&bytes),
            "home_net": HOME_NET, "external_net": "!$HOME_NET",
            "rules": bundle.rules().iter().map(|r| json!({"sid": r.source_rule_id(), "rev": r.source_rule_rev()})).collect::<Vec<_>>(),
            "probes": results
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record() -> Http {
        let mut data = serde_json::Map::new();
        for name in "method host uri referer version user_agent status_msg username password cookie content_encoding content_type cache_control state accept connection accept_encoding accept_language pragma".split_whitespace() {
            data.insert(name.to_owned(), json!(""));
        }
        for name in "orig_port resp_port proto start_time duration orig_pkts resp_pkts orig_l2_bytes resp_l2_bytes request_len response_len status_code omitted_files".split_whitespace() {
            data.insert(name.to_owned(), json!(0));
        }
        for name in [
            "filenames",
            "mime_types",
            "body",
            "request_header_names",
            "file_sha256",
        ] {
            data.insert(name.to_owned(), json!([]));
        }
        data.insert("orig_addr".to_owned(), json!("198.51.100.1"));
        data.insert("resp_addr".to_owned(), json!("10.0.0.1"));
        data.insert(
            "origin".to_owned(),
            json!({"input_port":"", "channel_vlan":null, "vlan":null}),
        );
        serde_json::from_value(data.into()).unwrap()
    }

    #[test]
    fn rejudges_real_matcher_for_single_combined_and_unrelated_differences() {
        let mut record = record();
        record.method = "POST".to_owned();
        record.uri = "/a+b".to_owned();
        record.body = b"%41".to_vec();
        let rules = [
            ("1", "uri.normalized|contains: 'a b'"),
            ("2", "body.request|contains: 'A'"),
            ("3", "uri.normalized|contains: 'unrelated'"),
            ("4", "uri.normalized|contains: 'a b'\n    body.request|contains: 'A'"),
        ].into_iter().map(|(sid, field)| rulec::Rule::from_yaml(&format!(
            "title: handwritten\nsource: snort_community\nmodel: SnortSignature\nsource_rule_id: '{sid}'\nlogsource: {{category: http}}\ndetection:\n  s:\n    {field}\n  condition: s\n"
        )).unwrap()).collect::<Vec<_>>();
        let compiled = compile(rules).unwrap();
        let mut matcher = compiled.matcher();
        assert!(matcher.matches(&record, &[]).unwrap().is_empty());
        let fields = [
            ("uri.normalized".to_owned(), Some(b"/a b".to_vec())),
            ("body.request".to_owned(), Some(b"A".to_vec())),
        ]
        .into();
        let event = Aligned {
            record: &record,
            fields: &fields,
        };
        let hits = matcher
            .matches(&event, &[])
            .unwrap()
            .into_iter()
            .map(|m| m.rule().source_rule_id())
            .collect::<Vec<_>>();
        assert_eq!(hits, ["1", "2", "4"]);
        for (field, value, expected) in [
            ("uri.normalized", b"/a b".to_vec(), "1"),
            ("body.request", b"A".to_vec(), "2"),
        ] {
            let single = [(field.to_owned(), Some(value))].into();
            let event = Aligned {
                record: &record,
                fields: &single,
            };
            let single_hits = matcher
                .matches(&event, &[])
                .unwrap()
                .into_iter()
                .map(|m| m.rule().source_rule_id())
                .collect::<Vec<_>>();
            assert_eq!(single_hits, [expected]);
        }
        // Presence of + and % cannot explain the unrelated rule's missing hit.
        assert!(!hits.contains(&"3"));
    }

    #[test]
    fn rejudges_headers_multipart_and_method_hidden_body() {
        let cases = [
            (
                "header_block|contains: 'X-Unknown: fixture'",
                "header_block",
                Some(b"X-Unknown: fixture\r\n".to_vec()),
                false,
                true,
            ),
            (
                "header_block|re: 'fixture\\r\\n$'",
                "header_block",
                Some(b"User-Agent: fixture".to_vec()),
                true,
                false,
            ),
            (
                "body.request|contains: 'Content-Disposition'",
                "body.request",
                Some(b"uploaded bytes".to_vec()),
                true,
                false,
            ),
            (
                "body.request|contains: 'uploaded bytes'",
                "body.request",
                Some(b"uploaded bytes".to_vec()),
                false,
                true,
            ),
        ];
        for (condition, field, aligned, before, after) in cases {
            let mut record = record();
            record.method = if before { "POST" } else { "PUT" }.to_owned();
            record.body = b"Content-Disposition: file\r\n\r\nuploaded bytes".to_vec();
            record.user_agent = "fixture".to_owned();
            record.request_header_names = vec!["X-Unknown".to_owned(), "User-Agent".to_owned()];
            let rule = rulec::Rule::from_yaml(&format!("title: handwritten\nsource: snort_community\nmodel: SnortSignature\nsource_rule_id: '1'\nlogsource: {{category: http}}\ndetection:\n  s:\n    {condition}\n  condition: s\n")).unwrap();
            let compiled = compile([rule]).unwrap();
            let mut matcher = compiled.matcher();
            assert_eq!(
                !matcher.matches(&record, &[]).unwrap().is_empty(),
                before,
                "{condition}"
            );
            let fields = [(field.to_owned(), aligned)].into();
            let event = Aligned {
                record: &record,
                fields: &fields,
            };
            assert_eq!(
                !matcher.matches(&event, &[]).unwrap().is_empty(),
                after,
                "{condition}"
            );
        }
    }

    #[test]
    fn private_match_boundary_preserves_records_and_binds_inputs() {
        let root = tempfile::tempdir().unwrap();
        let rules = vec![rulec::Rule::from_yaml("title: private fixture message\nsource: snort_community\nmodel: SnortSignature\nsource_rule_id: '1'\nsource_rule_rev: 2\nlogsource: {category: http}\ndetection:\n  s:\n    uri.normalized|contains: 'a b'\n  condition: s\n").unwrap()];
        let bundle = RuleBundle::new(rulec::Source::SnortCommunity, rules)
            .unwrap()
            .to_bytes()
            .unwrap();
        fs::write(root.path().join("snort.bundle"), &bundle).unwrap();
        let mut record = record();
        record.uri = "/a+b".to_owned();
        record.body = vec![b'x'; 40_000];
        write(
            &root.path().join("snort-records.json"),
            &json!({"raw_cookie_rules": [], "file_data_rules": [], "probes": {"1": {
                "record": record,
                "variants": [{"marks": ["uri_plus"], "fields": {"__uri_plus": b"/a b"}}]
            }}}),
        )
        .unwrap();
        run(root.path()).unwrap();
        let result: serde_json::Value = read(&root.path().join("snort-rulec.json")).unwrap();
        assert_eq!(result["bundle"], super::super::digest(&bundle));
        assert_eq!(result["home_net"], json!(HOME_NET));
        assert_eq!(result["external_net"], "!$HOME_NET");
        assert_eq!(result["rules"], json!([{"sid":"1", "rev":2}]));
        assert_eq!(result["probes"]["1"]["hits"], json!([]));
        assert_eq!(result["probes"]["1"]["variants"][0]["hits"], json!(["1"]));
    }

    #[test]
    fn percent_alignment_does_not_restore_chunk_framing_as_body_content() {
        let root = tempfile::tempdir().unwrap();
        let rules = [
            ("1", "body.request|re: '^3\\r\\n'"),
            ("2", "body.request: 'A'"),
        ]
        .into_iter()
        .map(|(sid, condition)| {
            rulec::Rule::from_yaml(&format!(
                "title: handwritten\nsource: snort_community\nmodel: SnortSignature\nsource_rule_id: '{sid}'\nlogsource: {{category: http}}\ndetection:\n  s:\n    {condition}\n  condition: s\n"
            ))
            .unwrap()
        })
        .collect();
        let bundle = RuleBundle::new(rulec::Source::SnortCommunity, rules)
            .unwrap()
            .to_bytes()
            .unwrap();
        fs::write(root.path().join("snort.bundle"), bundle).unwrap();
        let mut record = record();
        record.method = "POST".to_owned();
        record.body = b"3\r\n%41\r\n0\r\n\r\n".to_vec();
        write(
            &root.path().join("snort-records.json"),
            &json!({"raw_cookie_rules": [], "file_data_rules": [], "probes": {"1": {
                "record": record,
                "variants": [
                    {"marks": ["percent_encoding"], "fields": {"body.request": record.body}},
                    {"marks": ["percent_encoding", "uri_plus"], "fields": {"body.request": record.body, "__uri_plus": b"/a b"}}
                ]
            }}}),
        )
        .unwrap();
        run(root.path()).unwrap();
        let result: serde_json::Value = read(&root.path().join("snort-rulec.json")).unwrap();
        assert_eq!(result["probes"]["1"]["hits"], json!([]));
        for variant in result["probes"]["1"]["variants"].as_array().unwrap() {
            // Only the percent difference is eliminated. A mismatch caused by
            // ordinary chunk decoding cannot acquire a percent explanation.
            assert_eq!(variant["hits"], json!(["2"]));
        }
    }

    #[test]
    fn double_percent_body_and_unknown_header_require_combined_alignment() {
        let root = tempfile::tempdir().unwrap();
        let rules = [("1", "A"), ("2", "unrelated")]
            .into_iter()
            .map(|(sid, header)| {
                rulec::Rule::from_yaml(&format!(
                    "title: handwritten\nsource: snort_community\nmodel: SnortSignature\nsource_rule_id: '{sid}'\nlogsource: {{category: http}}\ndetection:\n  s:\n    header_block|contains: 'X-Unknown: {header}'\n    body.request: 'B'\n  condition: s\n"
                ))
                .unwrap()
            })
            .collect();
        let bundle = RuleBundle::new(rulec::Source::SnortCommunity, rules)
            .unwrap()
            .to_bytes()
            .unwrap();
        fs::write(root.path().join("snort.bundle"), bundle).unwrap();
        let mut record = record();
        record.method = "POST".to_owned();
        record.body = b"%2542".to_vec();
        record.request_header_names = vec!["X-Unknown".to_owned()];
        write(
            &root.path().join("snort-records.json"),
            &json!({"raw_cookie_rules": [], "file_data_rules": [], "probes": {"1": {
                "record": record,
                "variants": [
                    {"marks": ["percent_encoding"], "fields": {"body.request": record.body}},
                    {"marks": ["unknown_header_value"], "fields": {"header_block": b"X-Unknown: %2541\r\n"}},
                    {"marks": ["percent_encoding", "unknown_header_value"], "fields": {"body.request": record.body, "header_block": b"X-Unknown: A\r\n"}}
                ]
            }}}),
        )
        .unwrap();
        run(root.path()).unwrap();
        let result: serde_json::Value = read(&root.path().join("snort-rulec.json")).unwrap();
        assert_eq!(result["probes"]["1"]["hits"], json!([]));
        let variants = &result["probes"]["1"]["variants"];
        assert_eq!(variants[0]["hits"], json!([]));
        assert_eq!(variants[1]["hits"], json!([]));
        assert_eq!(variants[2]["hits"], json!(["1"]));
    }

    #[test]
    fn body_alignment_orders_decoding_percent_and_presence_projections() {
        use std::io::Write as _;

        let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gzip.write_all(b"%2541+%4g%25%252541").unwrap();
        let gzip = gzip.finish().unwrap();
        for body in [
            b"%2541+%4g%25%252541".to_vec(),
            b"13\r\n%2541+%4g%25%252541\r\n0\r\n\r\n".to_vec(),
            gzip,
        ] {
            for field in ["body.request", "body.response"] {
                for percent in [false, true] {
                    let mut marks = vec!["missing_record_body".to_owned()];
                    if percent {
                        marks.push("percent_encoding".to_owned());
                    }
                    let mut variant = Variant {
                        marks,
                        fields: [(field.to_owned(), Some(body.clone()))].into(),
                    };
                    align_bodies(&mut variant, true);
                    assert_eq!(
                        variant.fields.get(field).unwrap().as_deref(),
                        Some(if percent {
                            b"A+%4g%%41".as_slice()
                        } else {
                            b"%2541+%4g%25%252541".as_slice()
                        })
                    );
                }
            }
        }
        let mut variant = Variant {
            marks: vec!["multipart_file".to_owned(), "percent_encoding".to_owned()],
            fields: [(
                "body.request".to_owned(),
                Some(b"3\r\n%41\r\n0\r\n\r\n".to_vec()),
            )]
            .into(),
        };
        align_bodies(&mut variant, false);
        assert_eq!(
            variant.fields.get("body.request").unwrap().as_deref(),
            Some(b"3\r\n%41\r\n0\r\n\r\n".as_slice())
        );
    }

    #[test]
    fn percent_alignment_preserves_raw_cookies_in_single_and_combined_variants() {
        for field in ["body.request", "user_agent"] {
            let root = tempfile::tempdir().unwrap();
            let rules = [("1", "%41"), ("2", "A"), ("3", "A")]
                .into_iter()
                .map(|(sid, cookie)| {
                    rulec::Rule::from_yaml(&format!(
                        "title: handwritten\nsource: snort_community\nmodel: SnortSignature\nsource_rule_id: '{sid}'\nlogsource: {{category: http}}\ndetection:\n  s:\n    cookie: '{cookie}'\n    {field}: 'B'\n  condition: s\n"
                    ))
                    .unwrap()
                })
                .collect();
            let bundle = RuleBundle::new(rulec::Source::SnortCommunity, rules)
                .unwrap()
                .to_bytes()
                .unwrap();
            fs::write(root.path().join("snort.bundle"), bundle).unwrap();
            let mut record = record();
            record.method = "POST".to_owned();
            record.body = b"%42".to_vec();
            record.user_agent = "%42".to_owned();
            record.cookie = "%41".to_owned();
            write(
                &root.path().join("snort-records.json"),
                &json!({"raw_cookie_rules": ["1", "2"], "file_data_rules": [], "probes": {"1": {
                    "record": record,
                    "variants": [
                        {"marks": ["percent_encoding"], "fields": {"cookie": b"A", field: b"B"}},
                        {"marks": ["percent_encoding", "uri_plus"], "fields": {"cookie": b"A", field: b"B", "__uri_plus": b"/a b"}}
                    ]
                }}}),
            )
            .unwrap();
            run(root.path()).unwrap();
            let result: serde_json::Value = read(&root.path().join("snort-rulec.json")).unwrap();
            assert_eq!(result["probes"]["1"]["hits"], json!([]));
            for variant in result["probes"]["1"]["variants"].as_array().unwrap() {
                let hits: BTreeSet<_> = variant["hits"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|hit| hit.as_str().unwrap())
                    .collect();
                // Rule 2 would falsely match if the raw cookie were decoded;
                // rule 3 uses a normalized cookie and must still be decoded.
                assert_eq!(hits, BTreeSet::from(["1", "3"]), "{field}");
            }
        }
    }

    #[test]
    fn file_data_keeps_percent_bytes_while_headers_and_client_body_align() {
        for (field, method, extra) in [
            ("body.request", "POST", None),
            ("body.response", "GET", None),
            ("body.request", "PUT", Some("missing_record_body")),
            ("body.response", "POST", Some("missing_record_body")),
            ("body.request", "POST", Some("multipart_file")),
        ] {
            let root = tempfile::tempdir().unwrap();
            let rules = [
                ("1", "%41", Some("A"), None),
                ("2", "A", Some("A"), None),
                ("3", "%41", None, None),
                ("4", "A", Some("A"), None),
                ("5", "%41", Some("A"), Some("%41")),
                ("6", "%41", Some("A"), Some("A")),
            ]
            .into_iter()
            .map(|(sid, body, header, cookie)| {
                let mut conditions = format!("    {field}: '{body}'\n");
                if let Some(header) = header {
                    conditions.push_str(&format!("    user_agent: '{header}'\n"));
                }
                if let Some(cookie) = cookie {
                    conditions.push_str(&format!("    cookie: '{cookie}'\n"));
                }
                rulec::Rule::from_yaml(&format!(
                    "title: handwritten\nsource: snort_community\nmodel: SnortSignature\nsource_rule_id: '{sid}'\nlogsource: {{category: http}}\ndetection:\n  s:\n{conditions}  condition: s\n"
                ))
                .unwrap()
            })
            .collect();
            let bundle = RuleBundle::new(rulec::Source::SnortCommunity, rules)
                .unwrap()
                .to_bytes()
                .unwrap();
            fs::write(root.path().join("snort.bundle"), bundle).unwrap();
            let mut record = record();
            record.method = method.to_owned();
            record.body = b"%41".to_vec();
            record.user_agent = "%41".to_owned();
            record.cookie = "%41".to_owned();
            let mut marks = vec!["percent_encoding"];
            if let Some(extra) = extra {
                marks.push(extra);
            }
            write(
                &root.path().join("snort-records.json"),
                &json!({
                    "raw_cookie_rules": ["5", "6"],
                    "file_data_rules": ["1", "2", "3", "5", "6"],
                    "probes": {"1": {
                        "record": record,
                        "variants": [{"marks": marks, "fields": {
                            field: record.body, "user_agent": b"A", "cookie": b"A"
                        }}]
                    }}
                }),
            )
            .unwrap();
            run(root.path()).unwrap();
            let result: serde_json::Value = read(&root.path().join("snort-rulec.json")).unwrap();
            let hits: BTreeSet<_> = result["probes"]["1"]["variants"][0]["hits"]
                .as_array()
                .unwrap()
                .iter()
                .map(|hit| hit.as_str().unwrap())
                .collect();
            // File-only rule 3 must not lose its hit and acquire a false percent
            // explanation. Rule 2 must not gain one through body decoding.
            assert_eq!(hits, BTreeSet::from(["1", "3", "4", "5"]));
        }
    }
}
