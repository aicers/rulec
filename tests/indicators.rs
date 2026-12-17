use std::{
    collections::{BTreeMap, BTreeSet},
    io::{Cursor, Write},
};

use flate2::{Compression as GzipCompression, write::GzEncoder};
use rulec::{
    VERSION,
    indicator::{
        Column, Compression, DEFINITION_SCHEMA_VERSION, Definition, DiscardReason, Extraction,
        Format, Header, IndicatorBundle, IndicatorError, IndicatorKind as Kind, KindSelection,
        Record, RowFilter, SampleDisposition, builtin_definition, extract, from_records,
    },
};
use sha2::{Digest, Sha256};

fn record(kind: Kind, value: &str, score: Option<i64>, reference: Option<&str>) -> Record {
    Record {
        kind,
        value: value.to_owned(),
        score,
        reference: reference.map(str::to_owned),
        framework: None,
        actor: None,
        source: None,
        source_url: None,
        review_by: None,
    }
}

fn records(values: &[(Kind, &str)]) -> Extraction {
    from_records(
        b"source",
        values
            .iter()
            .map(|(kind, value)| record(*kind, value, None, None)),
        None,
    )
    .unwrap()
}

fn values(result: &Extraction) -> Vec<&str> {
    result
        .bundle
        .indicators()
        .iter()
        .map(|indicator| indicator.value.as_str())
        .collect()
}

fn count(result: &Extraction, reason: DiscardReason) -> usize {
    result
        .summary
        .discarded
        .iter()
        .find(|(key, _)| *key == reason)
        .map_or(0, |(_, count)| *count)
}

fn plain(kind: Kind) -> Definition {
    Definition {
        schema_version: DEFINITION_SCHEMA_VERSION,
        compression: Compression::None,
        format: Format::Lines,
        kind: KindSelection::Fixed(kind),
        reference: None,
        filters: Vec::new(),
        metadata: None,
    }
}

fn gzip(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), GzipCompression::default());
    encoder.write_all(bytes).unwrap();
    encoder.finish().unwrap()
}

fn zip(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut archive = zip::ZipWriter::new(Cursor::new(Vec::new()));
    for (name, bytes) in files {
        archive
            .start_file(*name, zip::write::SimpleFileOptions::default())
            .unwrap();
        archive.write_all(bytes).unwrap();
    }
    archive.finish().unwrap().into_inner()
}

#[test]
fn equivalent_lines_csv_json_and_compression() {
    let inputs = [
        (
            Format::Lines,
            "# comment\n EXAMPLE.com.\nother.example.com # inline\n",
        ),
        (
            Format::Csv {
                delimiter: b';',
                header: Header::FirstRow,
                value: Column::Name("value".to_owned()),
                skip_initial_space: false,
            },
            "# comment\nid;value\n1;\" EXAMPLE.com.\"\n2;other.example.com\n",
        ),
        (
            Format::Csv {
                delimiter: b';',
                header: Header::None,
                value: Column::Number(2),
                skip_initial_space: false,
            },
            "1;EXAMPLE.com.\n2;other.example.com\n",
        ),
        (
            Format::JsonLines {
                value: "indicator".to_owned(),
            },
            "{\"indicator\":\"EXAMPLE.com.\"}\n{\"indicator\":\"other.example.com\"}",
        ),
    ];
    let expected = records(&[
        (Kind::Domain, "example.com"),
        (Kind::Domain, "other.example.com"),
    ])
    .bundle;
    for (format, input) in inputs {
        for compression in [Compression::None, Compression::Gzip, Compression::Zip] {
            let mut definition = plain(Kind::Domain);
            definition.format = format.clone();
            definition.compression = compression;
            definition.validate_registration().unwrap();
            let saved = Definition::from_json(&definition.to_json().unwrap()).unwrap();
            let bytes = match compression {
                Compression::None => input.as_bytes().to_vec(),
                Compression::Gzip => gzip(input.as_bytes()),
                Compression::Zip => zip(&[("data", input.as_bytes())]),
            };
            let result = extract(&bytes, &saved, None).unwrap();
            assert_eq!(result.bundle, expected);
            assert_eq!(result.summary.source_sha256, hash(&bytes));
        }
    }
}

#[test]
fn frozen_schema_one_definitions_preserve_all_builtin_behavior() {
    // This checked-in contract fixture is independent of VERSION and must remain
    // readable in future releases. Never regenerate it from builtin_definition.
    let saved: BTreeMap<String, serde_json::Value> =
        serde_json::from_str(include_str!("fixtures/indicators/definitions-v1.json")).unwrap();
    assert_eq!(saved.len(), 8);
    for (id, json) in saved {
        let definition = Definition::from_json(&json.to_string()).unwrap();
        let (source, expected) = match id.as_str() {
            "spamhaus_drop_v4" => (
                include_bytes!("fixtures/indicators/spamhaus-v4.jsonl").as_slice(),
                vec![(Kind::IpNetwork, "8.8.8.0/24", Some("SBL1"))],
            ),
            "spamhaus_drop_v6" => (
                include_bytes!("fixtures/indicators/spamhaus-v6.jsonl").as_slice(),
                vec![(Kind::IpNetwork, "2606:4700::/32", Some("SBL2"))],
            ),
            "cert_polska" => (
                include_bytes!("fixtures/indicators/cert-polska.txt").as_slice(),
                vec![(Kind::Domain, "evil.example.com", None)],
            ),
            "cins_army" | "abuseipdb" => (
                include_bytes!("fixtures/indicators/ips.txt").as_slice(),
                vec![(Kind::IpNetwork, "8.8.8.8/32", None)],
            ),
            "phishtank" => (
                include_bytes!("fixtures/indicators/phishtank.csv").as_slice(),
                vec![(Kind::Url, "evil.example.com/b?q=A", Some("123"))],
            ),
            "urlhaus" => (
                include_bytes!("fixtures/indicators/urlhaus.csv").as_slice(),
                vec![(Kind::Url, "evil.example.com/a,b", Some("321"))],
            ),
            "threatfox" => (
                include_bytes!("fixtures/indicators/threatfox.csv").as_slice(),
                vec![
                    (Kind::Domain, "evil.example.com", Some("2")),
                    (Kind::IpNetwork, "8.8.8.8/32", Some("1")),
                    (Kind::Url, "evil.example.com/p", Some("3")),
                ],
            ),
            _ => panic!("unknown frozen list id"),
        };
        let bytes = match definition.compression {
            Compression::None => source.to_vec(),
            Compression::Gzip => gzip(source),
            Compression::Zip => zip(&[("full.csv", source)]),
        };
        let result = extract(&bytes, &definition, None).unwrap();
        let actual: Vec<_> = result
            .bundle
            .indicators()
            .iter()
            .map(|indicator| {
                (
                    indicator.kind,
                    indicator.value.as_str(),
                    indicator.reference.as_deref(),
                )
            })
            .collect();
        assert_eq!(actual, expected, "{id}");
        let current = builtin_definition(&id).unwrap();
        for recipe in [definition, current] {
            let roundtrip = Definition::from_json(&recipe.to_json().unwrap()).unwrap();
            assert_eq!(
                extract(&bytes, &roundtrip, None).unwrap().bundle,
                result.bundle,
                "{id}"
            );
        }
        if id == "threatfox" {
            assert_eq!(
                count(
                    &result,
                    DiscardReason::UnsupportedKind("md5_hash".to_owned())
                ),
                2
            );
            assert_eq!(
                count(
                    &result,
                    DiscardReason::UnsupportedKind("sha256_hash".to_owned())
                ),
                1
            );
        }
    }
    assert!(builtin_definition("unknown").is_none());
}

#[test]
fn frozen_schema_one_generic_definitions_preserve_selectors_and_filters() {
    // Keep this fixture independent of current serializers so future releases
    // must still read saved numeric selectors and generic filter settings.
    let saved: BTreeMap<String, serde_json::Value> = serde_json::from_str(include_str!(
        "fixtures/indicators/generic-definitions-v1.json"
    ))
    .unwrap();
    assert_eq!(saved.len(), 4);
    for (id, json) in saved {
        let definition = Definition::from_json(&json.to_string()).unwrap();
        definition.validate_registration().unwrap();
        let (input, filtered, unsupported) = match id.as_str() {
            "lines" => ("# comment\n EVIL.COM. \nother.com", 0, 0),
            "csv_named" => (
                "type;value;status\ndomain; EVIL.COM. ;ok\ndomain;other.com;Skip\nunknown;ignored.com; skip \ndomain;ignored.com;drop\nunknown;ignored.com;ok\n",
                2,
                1,
            ),
            "csv_numbered" => (
                "domain; EVIL.COM. ;ok\ndomain;other.com;Skip\nunknown;ignored.com; skip \ndomain;ignored.com;drop\nunknown;ignored.com;ok\n",
                2,
                1,
            ),
            "json_lines" => (
                concat!(
                    "{\"type\":\"domain\",\"value\":\" EVIL.COM. \",\"status\":\"ok\"}\n",
                    "{\"type\":\"domain\",\"value\":\"other.com\",\"status\":\"Skip\"}\n",
                    "{\"type\":\"unknown\",\"value\":\"ignored.com\",\"status\":\" skip \"}\n",
                    "{\"type\":\"domain\",\"value\":\"ignored.com\",\"status\":\"drop\"}\n",
                    "{\"type\":\"unknown\",\"value\":\"ignored.com\",\"status\":\"ok\"}\n",
                ),
                2,
                1,
            ),
            _ => panic!("unknown frozen generic definition"),
        };
        let result = extract(input.as_bytes(), &definition, None).unwrap();
        assert_eq!(values(&result), ["evil.com", "other.com"], "{id}");
        assert_eq!(count(&result, DiscardReason::FilteredRow), filtered, "{id}");
        assert_eq!(
            count(
                &result,
                DiscardReason::UnsupportedKind("unknown".to_owned())
            ),
            unsupported,
            "{id}"
        );
        let roundtrip = Definition::from_json(&definition.to_json().unwrap()).unwrap();
        assert_eq!(roundtrip, definition, "{id}");
        assert_eq!(
            extract(input.as_bytes(), &roundtrip, None).unwrap(),
            result,
            "{id}"
        );
    }
}

#[test]
fn saved_custom_source_behavior_is_not_replaced_by_a_builtin() {
    let mut definition = builtin_definition("urlhaus").unwrap();
    definition.reference = Some(Column::Name("custom_ref".to_owned()));
    definition.kind = KindSelection::Mapping {
        column: Column::Name("custom_kind".to_owned()),
        values: [("host".to_owned(), Kind::Domain)].into(),
    };
    definition.filters.push(RowFilter {
        column: Column::Name("state".to_owned()),
        exclude: ["skip".to_owned()].into(),
    });
    let saved = Definition::from_json(&definition.to_json().unwrap()).unwrap();
    let result = extract(b"# notice\n# url,custom_ref,custom_kind,state\n\"EVIL.COM.\", \"custom\", \"host\", \"ok\"\n\"other.com\", \"drop\", \"host\", \"skip\"\n", &saved, None).unwrap();
    assert_eq!(values(&result), ["evil.com"]);
    assert_eq!(
        result
            .bundle
            .indicators()
            .first()
            .unwrap()
            .reference
            .as_deref(),
        Some("custom")
    );
    assert_eq!(count(&result, DiscardReason::FilteredRow), 1);
}

#[test]
fn generic_validation_rejects_user_agent_and_source_specific_settings() {
    let mut definition = plain(Kind::UserAgent);
    assert!(definition.validate_registration().is_err());
    definition.format = Format::JsonLines {
        value: "value".to_owned(),
    };
    definition.kind = KindSelection::Mapping {
        column: Column::Name("type".to_owned()),
        values: [
            ("ua".to_owned(), Kind::UserAgent),
            ("url".to_owned(), Kind::Url),
        ]
        .into(),
    };
    assert!(definition.validate_registration().is_err());
    for id in ["urlhaus", "threatfox", "spamhaus_drop_v4", "phishtank"] {
        assert!(
            builtin_definition(id)
                .unwrap()
                .validate_registration()
                .is_err()
        );
    }
    definition = plain(Kind::Domain);
    definition.schema_version += 1;
    assert!(Definition::from_json(&serde_json::to_string(&definition).unwrap()).is_err());
    assert!(Definition::from_json("{\"schema_version\":1,\"unknown\":true}").is_err());
    definition = plain(Kind::Domain);
    definition.format = Format::Csv {
        delimiter: b',',
        header: Header::None,
        value: Column::Number(0),
        skip_initial_space: false,
    };
    assert!(definition.validate().is_err());
    definition.format = Format::Csv {
        delimiter: b',',
        header: Header::None,
        value: Column::Name("url".to_owned()),
        skip_initial_space: false,
    };
    assert!(definition.validate().is_err());
}

#[test]
fn row_filter_is_trimmed_case_sensitive_exact_and_precedes_kind_selection() {
    for (format, input, column) in [
        (
            Format::Csv {
                delimiter: b',',
                header: Header::FirstRow,
                value: Column::Name("value".to_owned()),
                skip_initial_space: false,
            },
            "value,type,status\nevil.com,domain, skip \nother.com,unknown,drop\nthird.com,domain,Skip\nfourth.com,domain,skipper\n",
            Column::Name("status".to_owned()),
        ),
        (
            Format::JsonLines {
                value: "value".to_owned(),
            },
            "{\"value\":\"evil.com\",\"type\":\"domain\",\"status\":\" skip \"}\n{\"value\":\"other.com\",\"type\":\"unknown\",\"status\":\"drop\"}\n{\"value\":\"third.com\",\"type\":\"domain\",\"status\":\"Skip\"}\n{\"value\":\"fourth.com\",\"type\":\"domain\",\"status\":\"skipper\"}\n",
            Column::Name("status".to_owned()),
        ),
    ] {
        let mut definition = plain(Kind::Domain);
        definition.format = format;
        definition.kind = KindSelection::Mapping {
            column: Column::Name("type".to_owned()),
            values: [("domain".to_owned(), Kind::Domain)].into(),
        };
        definition.filters = vec![RowFilter {
            column,
            exclude: ["skip".to_owned(), "drop".to_owned()].into(),
        }];
        definition.validate_registration().unwrap();
        let result = extract(
            input.as_bytes(),
            &Definition::from_json(&definition.to_json().unwrap()).unwrap(),
            None,
        )
        .unwrap();
        assert_eq!(values(&result), ["fourth.com", "third.com"]);
        assert_eq!(count(&result, DiscardReason::FilteredRow), 2);
        assert_eq!(result.summary.discarded.len(), 1);
    }
}

#[test]
fn ip_normalization_width_boundaries_and_range_minimality() {
    let result = records(&[
        (Kind::IpNetwork, " 8.8.8.8 "),
        (Kind::IpNetwork, "8.8.8.9:443"),
        (Kind::IpNetwork, "11.123.4.5/8"),
        (Kind::IpNetwork, "2606:4700::/32"),
        (Kind::IpNetwork, "[2606:4700::ABCD]:443"),
        (Kind::IpNetwork, "8.8.8.1-8.8.8.6"),
        (Kind::IpNetwork, "2606:4700::1-2606:4700::6"),
        (Kind::IpNetwork, "8.0.0.0/7"),
        (Kind::IpNetwork, "2606:4700::/31"),
        (Kind::IpNetwork, "8.8.8.2-8.8.8.1"),
        (Kind::IpNetwork, "8.8.8.1-::1"),
        (Kind::IpNetwork, "8.8.8.8:99999"),
    ]);
    assert_eq!(
        values(&result),
        [
            "11.0.0.0/8",
            "2606:4700::/32",
            "2606:4700::1/128",
            "2606:4700::2/127",
            "2606:4700::4/127",
            "2606:4700::6/128",
            "2606:4700::abcd/128",
            "8.8.8.1/32",
            "8.8.8.2/31",
            "8.8.8.4/31",
            "8.8.8.6/32",
            "8.8.8.8/32",
            "8.8.8.9/32"
        ]
    );
    assert_eq!(count(&result, DiscardReason::TooBroad), 2);
    assert_eq!(count(&result, DiscardReason::KindMismatch), 3);
    let crossing = records(&[(Kind::IpNetwork, "9.255.255.255-10.0.0.1")]);
    assert_eq!(values(&crossing), ["9.255.255.255/32"]);
    assert_eq!(count(&crossing, DiscardReason::ForbiddenIndicator), 1);
    let extremes = records(&[
        (
            Kind::IpNetwork,
            "::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        ),
        (Kind::IpNetwork, "0.0.0.0-255.255.255.255"),
    ]);
    assert_eq!(count(&extremes, DiscardReason::TooBroad), 2);
}

#[test]
fn every_iana_block_and_multicast_is_forbidden_even_if_globally_reachable() {
    for text in [
        include_str!("../data/indicators/iana-ipv4-special-registry.csv"),
        include_str!("../data/indicators/iana-ipv6-special-registry.csv"),
    ] {
        for row in csv::Reader::from_reader(text.as_bytes()).records() {
            let row = row.unwrap();
            for block in row.get(0).unwrap().split(',') {
                let block = block.split_whitespace().next().unwrap();
                let network: rulec::Cidr = block.parse().unwrap();
                // A host inside even a too-broad registry entry must be forbidden.
                let result = records(&[(Kind::IpNetwork, &network.network().to_string())]);
                assert!(result.bundle.indicators().is_empty(), "{block}");
                assert_eq!(
                    count(&result, DiscardReason::ForbiddenIndicator),
                    1,
                    "{block}"
                );
            }
        }
    }
    let result = records(&[
        (Kind::IpNetwork, "224.1.2.3"),
        (Kind::IpNetwork, "ff00::1"),
        (Kind::IpNetwork, "192.0.0.0/8"),
        (Kind::IpNetwork, "2600::/32"),
    ]);
    assert_eq!(values(&result), ["2600::/32"]);
    assert_eq!(count(&result, DiscardReason::ForbiddenIndicator), 3);
}

#[test]
fn domain_idna_psl_wildcards_exceptions_and_boundaries() {
    let result = records(&[
        (Kind::Domain, " *.EVIL.COM. "),
        (Kind::Domain, "BÜCHER.de."),
        (Kind::Domain, "com"),
        (Kind::Domain, "co.uk"),
        (Kind::Domain, "github.io"),
        (Kind::Domain, "evil.github.io"),
        (Kind::Domain, "a.ck"),
        (Kind::Domain, "www.ck"),
        (Kind::Domain, "localhost"),
        (Kind::Domain, "1.2.3.4"),
        (Kind::Domain, "127.1"),
        (Kind::Domain, "0x7f000001"),
        (Kind::Domain, "[2001:db8::1]"),
        (Kind::Domain, "bad..com"),
        (Kind::Domain, "bad_name.com"),
    ]);
    assert_eq!(
        values(&result),
        ["evil.com", "evil.github.io", "www.ck", "xn--bcher-kva.de"]
    );
    let matcher = result.bundle.matcher();
    assert_eq!(
        matcher
            .match_domain(" A.B.EVIL.COM. ")
            .first()
            .unwrap()
            .value,
        "evil.com"
    );
    assert!(matcher.match_domain("notevil.com").is_empty());
    assert!(matcher.match_domain("evil.com.other").is_empty());
    assert_eq!(
        matcher.match_domain("BÜCHER.DE").first().unwrap().value,
        "xn--bcher-kva.de"
    );
    assert_eq!(matcher.match_http_domain(" EVIL.COM.:8443 ").len(), 1);
}

#[test]
fn observed_public_suffix_matches_stored_parent_without_relaxing_load_policy() {
    let result = from_records(
        b"source",
        [
            record(Kind::Domain, "amazonaws.com", Some(42), Some("parent")),
            record(Kind::Domain, "s3.amazonaws.com", None, None),
        ],
        None,
    )
    .unwrap();
    assert_eq!(values(&result), ["amazonaws.com"]);
    assert_eq!(count(&result, DiscardReason::ForbiddenDomain), 1);
    let restored = IndicatorBundle::from_bytes(&result.bundle.to_bytes().unwrap()).unwrap();
    for bundle in [&result.bundle, &restored] {
        let matcher = bundle.matcher();
        let expected = bundle.indicators().first().unwrap();
        assert_eq!(expected.score, Some(42));
        assert_eq!(expected.reference.as_deref(), Some("parent"));
        for observed in ["s3.amazonaws.com", " S3.AMAZONAWS.COM. "] {
            assert_eq!(matcher.match_domain(observed), [expected], "{observed}");
        }
        for host in ["s3.amazonaws.com", " S3.AMAZONAWS.COM.:8443 "] {
            assert_eq!(matcher.match_http_domain(host), [expected], "{host}");
        }
        for observed in [
            "1.2.3.4",
            "127.1",
            "0x7f000001",
            "[2001:db8::1]",
            "localhost",
        ] {
            assert!(matcher.match_domain(observed).is_empty(), "{observed}");
            assert!(matcher.match_http_domain(observed).is_empty(), "{observed}");
            let host = format!("{observed}:80");
            assert!(matcher.match_http_domain(&host).is_empty(), "{host}");
        }
    }
}

#[test]
fn idna_trailing_dot_is_normalized_for_loading_and_observations() {
    for suffix in ["。", "．", "｡"] {
        let domain = format!(" BÜCHER.de{suffix} ");
        let host = format!(" BÜCHER.de{suffix}:80 ");
        let url = format!("http://BÜCHER.de{suffix}/a");
        let result = records(&[(Kind::Domain, &domain), (Kind::Url, &url)]);
        assert_eq!(values(&result), ["xn--bcher-kva.de", "xn--bcher-kva.de/a"]);
        let restored = IndicatorBundle::from_bytes(&result.bundle.to_bytes().unwrap()).unwrap();
        for bundle in [&result.bundle, &restored] {
            let matcher = bundle.matcher();
            let domain_indicator = bundle.indicators().first().unwrap();
            let url_indicator = bundle.indicators().get(1).unwrap();
            assert_eq!(matcher.match_domain(&domain), [domain_indicator]);
            assert_eq!(matcher.match_http_domain(&host), [domain_indicator]);
            assert_eq!(matcher.match_http_url(&host, "/a"), Some(url_indicator));
            assert_eq!(matcher.match_http_url("unused", &url), Some(url_indicator));
            for invalid in [
                "a..b",
                "a。。b",
                "a..bücher.de",
                "a。。bücher.de",
                "bücher.de。。",
            ] {
                let invalid_url = format!("http://{invalid}/a");
                let rejected = records(&[(Kind::Domain, invalid), (Kind::Url, &invalid_url)]);
                assert!(rejected.bundle.indicators().is_empty(), "{invalid}");
                assert_eq!(count(&rejected, DiscardReason::KindMismatch), 2);
                assert!(matcher.match_domain(invalid).is_empty(), "{invalid}");
                assert!(matcher.match_http_domain(invalid).is_empty(), "{invalid}");
                assert!(matcher.match_http_url(invalid, "/a").is_none(), "{invalid}");
                assert!(
                    matcher.match_http_url("unused", &invalid_url).is_none(),
                    "{invalid}"
                );
            }
        }
    }
}

#[test]
fn empty_url_ports_are_equivalent_to_omitted_ports() {
    for (input, expected, host) in [
        ("http://example.com:/a", "example.com/a", "example.com:"),
        ("https://example.com:/a", "example.com/a", "example.com:"),
        ("http://8.8.8.8:/a", "8.8.8.8/a", "8.8.8.8:"),
        (
            "http://[2606:4700::1]:/a",
            "[2606:4700::1]/a",
            "[2606:4700::1]:",
        ),
        (
            "https://[2606:4700::1]:/a",
            "[2606:4700::1]/a",
            "[2606:4700::1]:",
        ),
    ] {
        let result = records(&[(Kind::Url, input)]);
        assert_eq!(values(&result), [expected], "{input}");
        let omitted = records(&[(Kind::Url, &input.replace(":/a", "/a"))]);
        assert_eq!(result.bundle.indicators(), omitted.bundle.indicators());
        let restored = IndicatorBundle::from_bytes(&result.bundle.to_bytes().unwrap()).unwrap();
        for bundle in [&result.bundle, &restored] {
            let matcher = bundle.matcher();
            let expected = bundle.indicators().first();
            assert_eq!(matcher.match_http_url("unused", input), expected, "{input}");
            assert_eq!(matcher.match_http_url(host, "/a"), expected, "{host}");
        }
    }
    for host in [
        "example.com:bad",
        "example.com:65536",
        "example.com::",
        "[2606:4700::1]:bad",
        "[2606:4700::1]:65536",
        "[2606:4700::1]::",
    ] {
        let url = format!("http://{host}/a");
        let result = records(&[(Kind::Url, &url)]);
        assert!(result.bundle.indicators().is_empty(), "{host}");
        assert_eq!(count(&result, DiscardReason::KindMismatch), 1);
    }
}

#[test]
fn url_normalization_and_observed_http_share_policy_and_uri_behavior() {
    let cases = [
        (
            "HTTP://Example.COM:80/a/../b#fragment",
            "example.com/b",
            "Example.COM:80",
            "/a/../b#ignored",
        ),
        ("https://Example.COM:443", "example.com/", "example.com", ""),
        (
            "http://example.com:443/a",
            "example.com:443/a",
            "example.com:443",
            "/a",
        ),
        (
            "https://example.com:80/a",
            "example.com:80/a",
            "unused",
            "https://EXAMPLE.COM:80/a",
        ),
        (
            "https://BÜCHER.DE.:8443//a/%2e%2e/b?q=%41+#f",
            "xn--bcher-kva.de:8443/b?q=A+",
            "BÜCHER.DE.:8443",
            "//a/%2e%2e/b?q=%41+#f",
        ),
        ("http://10.0.0.1/", "10.0.0.1/", "10.0.0.1:80", "/"),
        (
            "http://[2001:0DB8::1]:8080/",
            "[2001:db8::1]:8080/",
            "[2001:DB8::1]:8080",
            "/",
        ),
        (
            "http://localhost?x=%41#x",
            "localhost/?x=A",
            "localhost",
            "?x=%41#x",
        ),
        ("http://co.uk", "co.uk/", "co.uk", "/"),
        (
            "http://evil.github.io",
            "evil.github.io/",
            "evil.github.io:80",
            "/",
        ),
        (
            "http://example.com/%ff",
            "example.com/?",
            "example.com",
            "/%ff",
        ),
        (
            "http://example.com/%e9%80%80",
            "example.com/?",
            "example.com",
            "/%e9%80%80",
        ),
        (
            "http://example.com/%c3%a9",
            "example.com/é",
            "example.com",
            "/%c3%a9",
        ),
        (
            "http://example.com?q=%ff",
            "example.com/?q=ÿ",
            "example.com",
            "?q=%ff",
        ),
        (
            "http:// example.com. /a",
            "example.com/a",
            " example.com. :80 ",
            "/a",
        ),
    ];
    for (input, expected, host, uri) in cases {
        let result = records(&[(Kind::Url, input)]);
        assert_eq!(values(&result), [expected], "{input}");
        let matcher = result.bundle.matcher();
        assert_eq!(
            matcher.match_http_url(host, uri).unwrap().value,
            expected,
            "{host} {uri}"
        );
        assert_eq!(
            matcher
                .match_http_url("wrong.example:999", input)
                .unwrap()
                .value,
            expected
        );
        let restored = IndicatorBundle::from_bytes(&result.bundle.to_bytes().unwrap()).unwrap();
        assert_eq!(
            restored.matcher().match_http_url(host, uri),
            matcher.match_http_url(host, uri)
        );
    }
    let invalid = records(&[
        (Kind::Url, "example.com/a"),
        (Kind::Url, "ftp://example.com/a"),
        (Kind::Url, "http:///a"),
        (Kind::Url, "https://example.com:65536/"),
        (Kind::Url, "http://[bad]/"),
    ]);
    assert!(invalid.bundle.indicators().is_empty());
    assert_eq!(count(&invalid, DiscardReason::KindMismatch), 5);
    let result = records(&[(Kind::Url, "http://example.com/b")]);
    assert!(
        result
            .bundle
            .matcher()
            .match_http_url("example.com:8080", "/b")
            .is_none()
    );
    assert!(
        result
            .bundle
            .matcher()
            .match_http_url("example.com", "ftp://example.com/b")
            .is_none()
    );
}

#[test]
fn duplicate_metadata_selection_kind_separation_and_exact_matches() {
    let result = from_records(
        b"raw",
        [
            record(Kind::Domain, " EVIL.COM. ", None, Some("unscored")),
            record(Kind::Domain, "evil.com", Some(-1), Some("first-score")),
            record(Kind::Domain, "evil.com", Some(10), None),
            record(Kind::Domain, "evil.com", Some(10), Some("tie-loses")),
            record(Kind::Domain, "evil.com", None, Some("absent-loses")),
            record(Kind::Domain, "sub.evil.com", Some(2), Some("child")),
            record(Kind::UserAgent, " evil.com ", Some(4), Some("agent")),
            record(Kind::UserAgent, "evil.com", Some(3), Some("lower-loses")),
            record(Kind::UserAgent, " CaseSensitive ", None, Some("first")),
            record(Kind::UserAgent, "CaseSensitive", None, Some("second")),
            record(
                Kind::Ja3,
                " ABCDEF0123456789ABCDEF0123456789 ",
                Some(7),
                Some("ja3"),
            ),
            record(Kind::Ja3, "abcd", None, None),
            record(Kind::Ja3, "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz", None, None),
            record(Kind::IpNetwork, "8.8.0.0/16", Some(1), Some("parent")),
            record(Kind::IpNetwork, "8.8.8.0/24", Some(9), Some("network")),
        ],
        None,
    )
    .unwrap();
    let restored = IndicatorBundle::from_bytes(&result.bundle.to_bytes().unwrap()).unwrap();
    assert_eq!(restored, result.bundle);
    let matcher = restored.matcher();
    let domains = matcher.match_domain("x.sub.evil.com");
    assert_eq!(
        domains
            .iter()
            .map(|indicator| indicator.value.as_str())
            .collect::<Vec<_>>(),
        ["sub.evil.com", "evil.com"]
    );
    assert_eq!(domains.get(1).unwrap().score, Some(10));
    assert_eq!(domains.get(1).unwrap().reference, None);
    let ips = matcher.match_ip("8.8.8.42".parse().unwrap());
    assert_eq!(
        ips.iter()
            .map(|indicator| indicator.value.as_str())
            .collect::<Vec<_>>(),
        ["8.8.0.0/16", "8.8.8.0/24"]
    );
    assert_eq!(ips.get(1).unwrap().reference.as_deref(), Some("network"));
    assert!(matcher.match_ip("8.9.8.42".parse().unwrap()).is_empty());
    assert_eq!(
        matcher
            .match_ja3("ABCDEF0123456789ABCDEF0123456789")
            .unwrap()
            .reference
            .as_deref(),
        Some("ja3")
    );
    assert!(matcher.match_ja3("bad").is_none());
    assert_eq!(
        matcher
            .match_user_agent(" CaseSensitive ")
            .unwrap()
            .reference
            .as_deref(),
        Some("first")
    );
    assert!(matcher.match_user_agent("casesensitive").is_none());
    assert!(matcher.match_user_agent("CaseSensitive extra").is_none());
    assert_eq!(matcher.match_user_agent("evil.com").unwrap().score, Some(4));
    assert_eq!(count(&result, DiscardReason::KindMismatch), 2);
    assert_eq!(count(&result, DiscardReason::Duplicate), 6);
}

#[test]
fn record_context_follows_the_entire_winning_row() {
    let mut first = record(Kind::Domain, " EVIL.COM. ", Some(-10), Some("first"));
    first.framework = Some("framework".into());
    first.actor = Some("actor".into());
    first.source = Some("source".into());
    first.source_url = Some("https://example.com/report".into());
    first.review_by = Some("2026-12-07".into());
    let mut winner = first.clone();
    winner.value = "evil.com".into();
    winner.score = Some(-1);
    winner.framework = None;
    winner.actor = Some("winning actor".into());
    winner.source = None;
    winner.reference = None;
    let mut tie = first.clone();
    tie.score = winner.score;
    let result = from_records(b"records", [first, winner.clone(), tie], None).unwrap();
    assert_eq!(count(&result, DiscardReason::Duplicate), 2);
    let restored = IndicatorBundle::from_bytes(&result.bundle.to_bytes().unwrap()).unwrap();
    assert_eq!(result.bundle, restored);
    let matcher = restored.matcher();
    let matches = matcher.match_domain("sub.evil.com");
    let matched = matches.first().unwrap();
    assert_eq!(matched.score, winner.score);
    assert_eq!(matched.reference, winner.reference);
    assert_eq!(matched.framework, winner.framework);
    assert_eq!(matched.actor, winner.actor);
    assert_eq!(matched.source, winner.source);
    assert_eq!(matched.source_url, winner.source_url);
    assert_eq!(matched.review_by, winner.review_by);

    let generic = records(&[(Kind::Domain, "evil.com")]);
    let generic = generic.bundle.indicators().first().unwrap();
    assert_eq!(generic.framework, None);
    assert_eq!(generic.actor, None);
    assert_eq!(generic.source, None);
    assert_eq!(generic.source_url, None);
    assert_eq!(generic.review_by, None);
}

#[test]
fn summary_counts_differences_samples_and_provenance() {
    let first = from_records(
        b"first",
        (0..30).map(|i| record(Kind::Domain, &format!("d{i:02}.example.com"), None, None)),
        None,
    )
    .unwrap();
    assert_eq!(first.summary.accepted.get(&Kind::Domain), Some(&30));
    assert_eq!((first.summary.added, first.summary.removed), (30, 0));
    assert_eq!(first.summary.samples.len(), 20);
    assert!(
        first
            .summary
            .samples
            .iter()
            .all(|sample| sample.disposition == SampleDisposition::Accepted)
    );
    assert_eq!(
        first.summary.samples.first().unwrap().value,
        "d00.example.com"
    );
    assert_eq!(
        first.summary.samples.last().unwrap().value,
        "d19.example.com"
    );
    assert_eq!(first.summary.rulec_version, VERSION);
    assert_eq!(first.summary.source_sha256, hash(b"first"));
    let changed = (15..45)
        .map(|i| {
            record(
                Kind::Domain,
                &format!("d{i:02}.example.com"),
                Some(9),
                Some("changed metadata"),
            )
        })
        .collect::<Vec<_>>();
    let next = from_records(b"second", changed.clone(), Some(&first.bundle)).unwrap();
    assert_eq!((next.summary.added, next.summary.removed), (15, 15));
    let sample_values: BTreeSet<_> = next
        .summary
        .samples
        .iter()
        .map(|sample| sample.value.as_str())
        .collect();
    assert_eq!(sample_values.len(), 20);
    assert_eq!(
        next.summary.samples.get(14).unwrap().disposition,
        SampleDisposition::Removed
    );
    assert_eq!(
        next.summary.samples.get(15).unwrap().value,
        "d30.example.com"
    );
    assert_eq!(
        next.summary.samples.get(15).unwrap().disposition,
        SampleDisposition::Added
    );
    assert_eq!(
        next.summary,
        from_records(b"second", changed.into_iter().rev(), Some(&first.bundle))
            .unwrap()
            .summary
    );
    let same = from_records(
        b"third",
        next.bundle
            .indicators()
            .iter()
            .map(|indicator| record(indicator.kind, &indicator.value, None, None)),
        Some(&next.bundle),
    )
    .unwrap();
    assert_eq!((same.summary.added, same.summary.removed), (0, 0));
    assert!(same.summary.samples.is_empty());
    let mixed = records(&[
        (Kind::UserAgent, "a"),
        (Kind::Url, "http://a"),
        (Kind::Ja3, "00000000000000000000000000000000"),
        (Kind::IpNetwork, "8.8.8.8"),
        (Kind::Domain, "evil.com"),
    ]);
    assert_eq!(
        mixed
            .summary
            .samples
            .iter()
            .map(|sample| sample.kind.name())
            .collect::<Vec<_>>(),
        ["Domain", "IpNetwork", "Ja3", "Url", "UserAgent"]
    );
    let json = serde_json::to_string(&next.summary).unwrap();
    assert_eq!(
        serde_json::from_str::<rulec::indicator::Summary>(&json).unwrap(),
        next.summary
    );
}

#[test]
fn zip_with_duplicate_file_names_fails_without_partial_success() {
    // Python zipfile wrote two regular entries named "ips", containing
    // 8.8.8.8 and 1.1.1.1 respectively; ZipWriter rejects duplicate names.
    let raw = include_bytes!("fixtures/indicators/duplicate-names.zip");
    let archive = zip::ZipArchive::new(Cursor::new(raw)).unwrap();
    assert_eq!(archive.len(), 1);
    assert!(archive.has_duplicate_names());

    let mut definition = plain(Kind::IpNetwork);
    definition.compression = Compression::Zip;
    assert!(matches!(
        extract(raw, &definition, None),
        Err(IndicatorError::ZipFileCount)
    ));
}

#[test]
fn compressed_damage_file_count_and_metadata_fail_without_partial_success() {
    let mut definition = plain(Kind::IpNetwork);
    for compression in [Compression::Gzip, Compression::Zip] {
        definition.compression = compression;
        assert!(matches!(
            extract(b"not compressed", &definition, None),
            Err(IndicatorError::Compression { .. })
        ));
    }
    definition.compression = Compression::Zip;
    for files in [
        vec![],
        vec![
            ("one", b"8.8.8.8".as_slice()),
            ("two", b"1.1.1.1".as_slice()),
        ],
    ] {
        assert!(matches!(
            extract(&zip(&files), &definition, None),
            Err(IndicatorError::ZipFileCount)
        ));
    }
    let mut archive = zip::ZipWriter::new(Cursor::new(Vec::new()));
    archive
        .add_directory("directory/", zip::write::SimpleFileOptions::default())
        .unwrap();
    assert!(matches!(
        extract(&archive.finish().unwrap().into_inner(), &definition, None),
        Err(IndicatorError::ZipFileCount)
    ));
    definition.compression = Compression::Gzip;
    let mut damaged = gzip(b"8.8.8.8\n");
    let end = damaged.len() - 1;
    *damaged.get_mut(end).unwrap() ^= 1;
    assert!(matches!(
        extract(&damaged, &definition, None),
        Err(IndicatorError::Compression { .. })
    ));
    let mut multiple = gzip(b"8.8.8.8\n");
    multiple.extend(gzip(b"1.1.1.1\n"));
    assert_eq!(
        extract(&multiple, &definition, None)
            .unwrap()
            .bundle
            .indicators()
            .len(),
        2
    );
    let spamhaus = builtin_definition("spamhaus_drop_v4").unwrap();
    for input in [
        "{\"cidr\":\"8.8.8.8\"}\n{\"records\":2}",
        "{\"cidr\":\"8.8.8.8\"}",
        "",
        "{\"records\":-1}",
    ] {
        assert!(
            matches!(
                extract(input.as_bytes(), &spamhaus, None),
                Err(IndicatorError::Metadata(_))
            ),
            "{input}"
        );
    }
    // Source records are counted before normalization and duplicate elimination.
    let counted = extract(
        b"{\"cidr\":\"10.0.0.1\"}\n{\"cidr\":\"8.8.8.8\"}\n{\"cidr\":\"8.8.8.8\"}\n{\"records\":3}",
        &spamhaus,
        None,
    )
    .unwrap();
    assert_eq!(values(&counted), ["8.8.8.8/32"]);
    assert_eq!(count(&counted, DiscardReason::ForbiddenIndicator), 1);
    let json = Definition {
        format: Format::JsonLines {
            value: "v".to_owned(),
        },
        ..plain(Kind::Domain)
    };
    assert!(matches!(
        extract(b"not-json", &json, None),
        Err(IndicatorError::Input(_))
    ));
    assert!(matches!(
        extract(&[0xff], &plain(Kind::Domain), None),
        Err(IndicatorError::Input(_))
    ));
}

fn hash(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[test]
fn numeric_csv_mapping_filtering_multiline_quotes_and_ipv6_multi_match() {
    let mut definition = plain(Kind::Domain);
    definition.format = Format::Csv {
        delimiter: b'|',
        header: Header::None,
        value: Column::Number(2),
        skip_initial_space: false,
    };
    definition.kind = KindSelection::Mapping {
        column: Column::Number(1),
        values: [
            ("domain".to_owned(), Kind::Domain),
            ("url".to_owned(), Kind::Url),
        ]
        .into(),
    };
    definition.filters = vec![RowFilter {
        column: Column::Number(3),
        exclude: ["skip".to_owned()].into(),
    }];
    definition.validate_registration().unwrap();
    let result = extract(b"domain|EVIL.COM.|ok\nurl|\"http://example.com/a?x=\"\"quoted\"\"\"|ok\ndomain|other.com| skip \n", &definition, None).unwrap();
    assert_eq!(values(&result), ["evil.com", "example.com/a?x=\"quoted\""]);
    assert_eq!(count(&result, DiscardReason::FilteredRow), 1);

    // Complete source recipes can read multiline references without losing CSV
    // record boundaries; quoted separators and doubled quotes stay in the field.
    definition.reference = Some(Column::Number(4));
    let result = extract(
        b"domain|EVIL.COM.|ok|\"line one\nline \"\"two\"\"|end\"\n",
        &definition,
        None,
    )
    .unwrap();
    assert_eq!(
        result
            .bundle
            .indicators()
            .first()
            .unwrap()
            .reference
            .as_deref(),
        Some("line one\nline \"two\"|end")
    );

    let result = records(&[
        (Kind::IpNetwork, "2606:4700::/32"),
        (Kind::IpNetwork, "2606:4700:100::/48"),
        (Kind::UserAgent, " \t "),
    ]);
    let stored = IndicatorBundle::from_bytes(&result.bundle.to_bytes().unwrap()).unwrap();
    let matcher = stored.matcher();
    let matched = matcher.match_ip("2606:4700:100::42".parse().unwrap());
    assert_eq!(
        matched
            .iter()
            .map(|indicator| indicator.value.as_str())
            .collect::<Vec<_>>(),
        ["2606:4700::/32", "2606:4700:100::/48"]
    );
    assert_eq!(matcher.match_user_agent(" \t ").unwrap().value, "");
}

#[test]
fn source_quote_spacing_keeps_multiline_csv_and_comment_hashes() {
    let definition = builtin_definition("urlhaus").unwrap();
    let result = extract(b"# first notice\n# another notice\n# id,url\n\"line\n#still a reference\", \"http://EVIL.com/a,b?x=\"\"quoted\"\"#ignored\"\n", &definition, None).unwrap();
    let indicator = result.bundle.indicators().first().unwrap();
    assert_eq!(indicator.value, "evil.com/a,b?x=\"quoted\"");
    assert_eq!(
        indicator.reference.as_deref(),
        Some("line\n#still a reference")
    );
}

#[test]
fn truncated_archives_bad_zip_crc_and_trailing_gzip_damage_are_errors() {
    let mut definition = plain(Kind::IpNetwork);
    let compressed = gzip(b"8.8.8.8\n");
    definition.compression = Compression::Gzip;
    for end in [0, 1, compressed.len() - 1] {
        assert!(matches!(
            extract(compressed.get(..end).unwrap(), &definition, None),
            Err(IndicatorError::Compression { .. })
        ));
    }
    let mut trailing = compressed;
    trailing.extend_from_slice(b"not-another-gzip-member");
    assert!(matches!(
        extract(&trailing, &definition, None),
        Err(IndicatorError::Compression { .. })
    ));
    let mut archive_bytes = zip(&[("ips", b"8.8.8.8\n")]);
    let offset = {
        let mut archive = zip::ZipArchive::new(Cursor::new(archive_bytes.as_slice())).unwrap();
        usize::try_from(archive.by_index(0).unwrap().data_start().unwrap()).unwrap()
    };
    *archive_bytes.get_mut(offset).unwrap() ^= 1;
    definition.compression = Compression::Zip;
    assert!(matches!(
        extract(&archive_bytes, &definition, None),
        Err(IndicatorError::Compression { .. })
    ));
}

#[test]
fn relative_query_with_embedded_absolute_url_keeps_host() {
    let result = records(&[(
        Kind::Url,
        "http://example.com/?next=https://other.example/a#ignored",
    )]);
    let matcher = result.bundle.matcher();
    for uri in [
        "?next=https://other.example/a#ignored",
        "/?next=https://other.example/a#ignored",
    ] {
        assert_eq!(
            matcher.match_http_url("EXAMPLE.COM:80", uri).unwrap().value,
            "example.com/?next=https://other.example/a"
        );
    }
}

#[test]
fn feed_csv_comments_do_not_change_quote_spacing_state() {
    let definition = builtin_definition("urlhaus").unwrap();
    let result = extract(
        b"# id,url\n1, \"http://one.example.com/\"\n# notice, \"not a CSV field\n2, \"http://two.example.com/a,b\"\n",
        &definition,
        None,
    )
    .unwrap();
    assert_eq!(values(&result), ["one.example.com/", "two.example.com/a,b"]);
}

const SHA256_MIXED: &str = "0123456789aBcDeF0123456789aBcDeF0123456789aBcDeF0123456789aBcDeF";

#[test]
fn sha256_records_normalize_deduplicate_and_preserve_metadata() {
    assert_eq!(SHA256_MIXED.len(), 64);
    assert_eq!(Kind::Sha256.name(), "Sha256");
    assert_eq!(serde_json::to_string(&Kind::Sha256).unwrap(), "\"Sha256\"");
    // Adding a kind must preserve every existing variant's order and serde name.
    let kinds = [
        Kind::IpNetwork,
        Kind::Domain,
        Kind::Url,
        Kind::Ja3,
        Kind::UserAgent,
        Kind::Sha256,
    ];
    for pair in kinds.windows(2) {
        assert!(pair.first().unwrap() < pair.last().unwrap());
    }
    for kind in kinds {
        assert_eq!(
            serde_json::to_string(&kind).unwrap(),
            format!("\"{}\"", kind.name())
        );
    }
    let normalized = SHA256_MIXED.to_ascii_lowercase();
    let mut winner = record(
        Kind::Sha256,
        &format!(" \t{SHA256_MIXED}\n"),
        Some(90),
        Some("report"),
    );
    winner.actor = Some("actor".to_owned());
    let result = from_records(
        b"source",
        [
            record(Kind::Sha256, &normalized, Some(10), Some("old")),
            winner.clone(),
        ],
        None,
    )
    .unwrap();
    assert_eq!(values(&result), [normalized.as_str()]);
    assert_eq!(count(&result, DiscardReason::Duplicate), 1);
    let stored = result.bundle.indicators().first().unwrap();
    assert_eq!(stored.score, winner.score);
    assert_eq!(stored.reference, winner.reference);
    assert_eq!(stored.actor, winner.actor);
    assert_eq!(
        IndicatorBundle::from_bytes(&result.bundle.to_bytes().unwrap()).unwrap(),
        result.bundle
    );
    let matcher = result.bundle.matcher();
    assert_eq!(
        matcher.match_sha256(&format!(" \t{}\n", SHA256_MIXED.to_ascii_uppercase())),
        Some(stored)
    );
    assert_eq!(matcher.match_sha256(&"f".repeat(64)), None);
    for invalid in [
        "a".repeat(63),
        "a".repeat(65),
        format!("{}g", "a".repeat(63)),
        format!("0x{normalized}"),
        format!("SHA256={normalized}"),
        format!("{} {}", "a".repeat(31), "b".repeat(32)),
        "é".repeat(32),
    ] {
        let rejected = records(&[(Kind::Sha256, &invalid)]);
        assert!(rejected.bundle.indicators().is_empty(), "{invalid}");
        assert_eq!(
            count(&rejected, DiscardReason::KindMismatch),
            1,
            "{invalid}"
        );
        assert_eq!(matcher.match_sha256(&invalid), None);
        // Generic feed extraction must classify malformed hashes just like adapters.
        let input = format!("{invalid}\n{SHA256_MIXED}\n");
        let extracted = extract(input.as_bytes(), &plain(Kind::Sha256), None).unwrap();
        assert_eq!(values(&extracted), [normalized.as_str()]);
        assert_eq!(count(&extracted, DiscardReason::KindMismatch), 1);
    }
    let other = records(&[(Kind::UserAgent, &normalized)]);
    assert_eq!(other.bundle.matcher().match_sha256(&normalized), None);
    for value in ["0".repeat(64), "f".repeat(64)] {
        assert_eq!(values(&records(&[(Kind::Sha256, &value)])), [value]);
    }
}

#[test]
fn sha256_generic_lines_compression_and_mapping() {
    let normalized = SHA256_MIXED.to_ascii_lowercase();
    let input = format!("# hashes\n\n \t{SHA256_MIXED} \n{normalized}\n");
    for compression in [Compression::None, Compression::Gzip, Compression::Zip] {
        let mut definition = plain(Kind::Sha256);
        definition.compression = compression;
        definition.validate_registration().unwrap();
        let saved = Definition::from_json(&definition.to_json().unwrap()).unwrap();
        assert_eq!(saved, definition);
        assert_eq!(saved.schema_version, 1);
        let bytes = match compression {
            Compression::None => input.as_bytes().to_vec(),
            Compression::Gzip => gzip(input.as_bytes()),
            Compression::Zip => zip(&[("hashes.txt", input.as_bytes())]),
        };
        let result = extract(&bytes, &saved, None).unwrap();
        assert_eq!(values(&result), [normalized.as_str()]);
        assert_eq!(count(&result, DiscardReason::Duplicate), 1);
        assert_eq!(result.summary.accepted, [(Kind::Sha256, 1)].into());
    }
    let mut definition = plain(Kind::Sha256);
    definition.format = Format::Csv {
        delimiter: b',',
        header: Header::FirstRow,
        value: Column::Name("hash".to_owned()),
        skip_initial_space: false,
    };
    definition.kind = KindSelection::Mapping {
        column: Column::Name("type".to_owned()),
        values: [("sha256".to_owned(), Kind::Sha256)].into(),
    };
    definition.validate_registration().unwrap();
    let saved = Definition::from_json(&definition.to_json().unwrap()).unwrap();
    assert_eq!(saved, definition);
    assert_eq!(
        values(
            &extract(
                format!("type,hash\nsha256,{SHA256_MIXED}\n").as_bytes(),
                &saved,
                None
            )
            .unwrap()
        ),
        [normalized]
    );
}

#[test]
fn sha256_samples_follow_english_kind_order() {
    let result = records(&[
        (Kind::UserAgent, "a"),
        (Kind::Sha256, SHA256_MIXED),
        (Kind::Url, "http://a"),
        (Kind::Ja3, "00000000000000000000000000000000"),
        (Kind::IpNetwork, "8.8.8.8"),
        (Kind::Domain, "evil.com"),
    ]);
    assert_eq!(
        result
            .summary
            .samples
            .iter()
            .map(|sample| sample.kind.name())
            .collect::<Vec<_>>(),
        ["Domain", "IpNetwork", "Ja3", "Sha256", "Url", "UserAgent"]
    );
}

#[test]
fn sha256_product_limit_applies_to_records_and_lines() {
    use rulec::indicator::MAX_INDICATORS;

    let result = from_records(
        b"source",
        (0..=MAX_INDICATORS)
            .map(|index| record(Kind::Sha256, &format!("{index:064x}"), None, None)),
        None,
    );
    assert!(matches!(result, Err(IndicatorError::IndicatorLimit)));
    let mut input = String::new();
    for index in 0..=MAX_INDICATORS {
        use std::fmt::Write;
        writeln!(input, "{index:064x}").unwrap();
    }
    assert!(matches!(
        extract(input.as_bytes(), &plain(Kind::Sha256), None),
        Err(IndicatorError::IndicatorLimit)
    ));
}
