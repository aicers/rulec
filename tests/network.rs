//! Reading fields out of `giganto-client`'s network records, the field
//! catalog, and rules matched against those records.

mod common;

use std::{borrow::Cow, collections::BTreeSet};

use common::{
    network::{
        EPMAPPER, SVCCTL, conn, context, dce_rpc, dce_rpc_with, dns, dns_record, ftp, http,
        kerberos, ldap, ntlm, rdp, smb, ssh, tls, v4,
    },
    rule_text_with,
};
use giganto_client::{
    RawEventKind,
    ingest::network::{Conn, DceRpc, DnsRecordData},
};
use rulec::{
    Cidr, Event, FieldStatus, FieldValue, KindNotCataloged, ReadError, Rule,
    catalog_field_prefixes, catalog_fields, compile, decode_body, field_status, header_block,
    join_cert_name, join_header_names, normalize_host, normalize_uri, reason, split_ssh_banner,
    unknown_fields,
};

const KINDS: [RawEventKind; 12] = [
    RawEventKind::Conn,
    RawEventKind::Dns,
    RawEventKind::Http,
    RawEventKind::Tls,
    RawEventKind::Ssh,
    RawEventKind::Smb,
    RawEventKind::Rdp,
    RawEventKind::Ldap,
    RawEventKind::Kerberos,
    RawEventKind::Ntlm,
    RawEventKind::DceRpc,
    RawEventKind::Ftp,
];

fn b(value: &str) -> FieldValue<'static> {
    FieldValue::Bytes(Cow::Owned(value.as_bytes().to_vec()))
}

fn i(value: i64) -> FieldValue<'static> {
    FieldValue::Int(value)
}

fn owned(values: Vec<FieldValue<'_>>) -> Vec<FieldValue<'static>> {
    values
        .into_iter()
        .map(|v| match v {
            FieldValue::Bytes(bytes) => FieldValue::Bytes(Cow::Owned(bytes.into_owned())),
            FieldValue::Addr(a) => FieldValue::Addr(a),
            FieldValue::Int(n) => FieldValue::Int(n),
        })
        .collect()
}

/// Returns the column names of a record, as serde writes them.
fn columns<T: serde::Serialize>(record: &T) -> Vec<String> {
    // Through text, since `to_value` rejects a `u128` past `u64::MAX`.
    let text = serde_json::to_string(record).unwrap();
    let serde_json::Value::Object(map) = serde_json::from_str(&text).unwrap() else {
        panic!("a record is not a JSON object");
    };
    map.keys().cloned().collect()
}

/// Returns the columns of a kind's record that are not rule fields.
///
/// A column `giganto-client` adds fails `catalog_covers_every_column` until
/// it is either in the catalog or named here.
fn columns_not_exposed(kind: RawEventKind) -> &'static [&'static str] {
    match kind {
        RawEventKind::Conn => &[
            "continued",
            "orig_missed_bytes",
            "resp_missed_bytes",
            "origin",
        ],
        RawEventKind::Dns => &[
            "ad_flag",
            "cd_flag",
            "answers",
            "authorities",
            "additionals",
            "edns",
            "origin",
        ],
        RawEventKind::Http => &["file_sha256", "omitted_files", "origin"],
        RawEventKind::Tls | RawEventKind::Ssh | RawEventKind::Rdp => &["origin"],
        RawEventKind::Smb => &[
            "resource_type",
            "fid",
            "create_time",
            "access_time",
            "write_time",
            "change_time",
            "dialect",
            "status",
            "session_id",
            "tree_id",
            "user",
            "domain",
            "desired_access",
            "create_disposition",
            "create_action",
            "read_bytes",
            "write_bytes",
            "new_file_name",
            "deleted",
            "encrypted",
            "continued",
            "previous_session_id",
            "server_guid",
            "min_write_offset",
            "set_file_size",
            "rename_replaces",
            "create_options",
            "file_attributes",
            "server_flags",
            "origin",
        ],
        RawEventKind::Ldap => &[
            "message_id",
            "opcode",
            "argument",
            "times",
            "omitted_operations",
            "origin",
        ],
        RawEventKind::Kerberos => &[
            "client_time",
            "server_time",
            "cname_type",
            "sname_type",
            "preauth",
            "req_etypes",
            "enc_part_etype",
            "origin",
        ],
        RawEventKind::Ntlm => &["protocol", "origin"],
        RawEventKind::DceRpc => &[
            "context",
            "request",
            "omitted_contexts",
            "omitted_requests",
            "pipe",
            "session_id",
            "fid",
            "server_guid",
            "origin",
        ],
        RawEventKind::Ftp => &[
            "password",
            "commands",
            "part",
            "logins",
            "omitted_logins",
            "origin",
        ],
        _ => panic!("{kind:?} has no network record in the catalog"),
    }
}

/// Checks that the catalog holds exactly the record's columns, less those
/// [`columns_not_exposed`] names, and the given derived fields, and that
/// every name in the catalog but those in `no_value` gives a value for the
/// filled record.
fn check_catalog<E: Event + serde::Serialize>(record: &E, derived: &[&str], no_value: &[&str]) {
    let kind = record.kind();
    let fields = catalog_fields(kind).unwrap();
    let mut expected: BTreeSet<String> = columns(record).into_iter().collect();
    for hidden in columns_not_exposed(kind) {
        assert!(expected.remove(*hidden), "{kind:?} has no column {hidden}");
    }
    expected.extend(derived.iter().map(ToString::to_string));
    let catalog: BTreeSet<String> = fields.iter().map(ToString::to_string).collect();
    assert_eq!(catalog, expected, "{kind:?}");
    for name in fields {
        assert_eq!(
            record.field(name).is_empty(),
            no_value.contains(name),
            "{kind:?} {name}"
        );
        assert_eq!(field_status(kind, name), FieldStatus::Known);
    }
    for name in ["no_such_field", "", "URI", "uri.raw", "endpoint"] {
        assert!(record.field(name).is_empty(), "{kind:?} {name}");
        assert_eq!(field_status(kind, name), FieldStatus::NotInKind);
    }
    assert_eq!(record.os_family(), None);
}

#[test]
fn catalog_covers_every_column() {
    check_catalog(&conn(), &[], &[]);
    check_catalog(&dns(), &["answer", "ttl"], &[]);
    // This record is a POST, so `body.response` has no value.
    check_catalog(
        &http(),
        &[
            "uri.normalized",
            "uri.path",
            "uri.query",
            "host.normalized",
            "body.request",
            "body.response",
            "header_names.joined",
            "header_block",
        ],
        &["body.response"],
    );
    let mut get = http();
    get.method = "GET".to_string();
    assert!(!get.field("body.response").is_empty());
    check_catalog(&tls(), &["subject.joined", "issuer.joined"], &[]);
    check_catalog(
        &ssh(),
        &[
            "client.proto",
            "client.software",
            "server.proto",
            "server.software",
        ],
        &[],
    );
    check_catalog(&smb(), &[], &[]);
    check_catalog(&rdp(), &[], &[]);
    check_catalog(&ldap(), &[], &[]);
    check_catalog(&kerberos(), &[], &[]);
    check_catalog(&ntlm(), &[], &[]);
    check_catalog(&dce_rpc(), &["operation"], &[]);
    check_catalog(
        &ftp(),
        &[
            "commands.command",
            "commands.reply_code",
            "commands.file",
            "commands.file_size",
        ],
        &[],
    );
}

/// Checks that no column [`columns_not_exposed`] names, and no name of a
/// column inside `origin`, is a field of the record.
fn check_not_exposed<E: Event>(record: &E) {
    let kind = record.kind();
    for name in columns_not_exposed(kind).iter().chain(&[
        "input_port",
        "channel_vlan",
        "vlan",
        "origin.input_port",
        "origin.channel_vlan",
        "origin.vlan",
    ]) {
        assert!(record.field(name).is_empty(), "{kind:?} {name}");
        assert_eq!(
            field_status(kind, name),
            FieldStatus::NotInKind,
            "{kind:?} {name}"
        );
    }
}

#[test]
fn columns_not_exposed_are_not_fields() {
    check_not_exposed(&conn());
    check_not_exposed(&dns());
    check_not_exposed(&http());
    check_not_exposed(&tls());
    check_not_exposed(&ssh());
    check_not_exposed(&smb());
    check_not_exposed(&rdp());
    check_not_exposed(&ldap());
    check_not_exposed(&kerberos());
    check_not_exposed(&ntlm());
    check_not_exposed(&dce_rpc());
    check_not_exposed(&ftp());
}

#[test]
fn readme_conn_jsonl_line_is_a_conn_record() {
    let line = include_str!("../README.md")
        .lines()
        .map(str::trim)
        .find(|line| line.starts_with(r#"{"orig_addr""#))
        .unwrap();
    let record: Conn = serde_json::from_str(line).unwrap();
    assert_eq!(record.field("service"), vec![b("http")]);
    // The line shows every column, so it is what `serde_json` writes.
    assert_eq!(serde_json::to_string(&record).unwrap(), line);
}

#[test]
fn kinds_and_catalog_answers() {
    assert_eq!(conn().kind(), RawEventKind::Conn);
    assert_eq!(dns().kind(), RawEventKind::Dns);
    assert_eq!(http().kind(), RawEventKind::Http);
    assert_eq!(tls().kind(), RawEventKind::Tls);
    assert_eq!(ssh().kind(), RawEventKind::Ssh);
    assert_eq!(smb().kind(), RawEventKind::Smb);
    assert_eq!(rdp().kind(), RawEventKind::Rdp);
    assert_eq!(ldap().kind(), RawEventKind::Ldap);
    assert_eq!(kerberos().kind(), RawEventKind::Kerberos);
    assert_eq!(ntlm().kind(), RawEventKind::Ntlm);
    assert_eq!(dce_rpc().kind(), RawEventKind::DceRpc);
    assert_eq!(ftp().kind(), RawEventKind::Ftp);
    for kind in KINDS {
        assert!(catalog_fields(kind).is_some());
        assert_eq!(field_status(kind, "orig_addr"), FieldStatus::Known);
    }
    assert_eq!(
        field_status(RawEventKind::Http, "query"),
        FieldStatus::NotInKind
    );
    assert_eq!(
        field_status(RawEventKind::Conn, "uri.normalized"),
        FieldStatus::NotInKind
    );
    for kind in [
        RawEventKind::Smtp,
        RawEventKind::Log,
        RawEventKind::TcpSyn,
        RawEventKind::Mdns,
        RawEventKind::Llmnr,
        RawEventKind::Nbns,
        RawEventKind::Ssdp,
        RawEventKind::Dhcpv6,
        RawEventKind::Ndp,
    ] {
        assert_eq!(catalog_fields(kind), None);
        assert!(catalog_field_prefixes(kind).is_empty());
        assert_eq!(
            field_status(kind, "orig_addr"),
            FieldStatus::KindNotCataloged
        );
    }
    // Columns of kinds without a catalog are not rule fields either.
    for (kind, column) in [
        (RawEventKind::Nfs, "part"),
        (RawEventKind::Mqtt, "omitted_subscriptions"),
    ] {
        assert_eq!(catalog_fields(kind), None);
        assert_eq!(
            field_status(kind, column),
            FieldStatus::KindNotCataloged,
            "{kind:?} {column}"
        );
    }
}

#[test]
fn value_shapes() {
    let c = conn();
    assert_eq!(
        c.field("orig_addr"),
        vec![FieldValue::Addr(v4(10, 1, 2, 3))]
    );
    assert_eq!(
        c.field("resp_addr"),
        vec![FieldValue::Addr("2001:db8::1".parse().unwrap())]
    );
    assert_eq!(c.field("orig_port"), vec![i(49152)]);
    assert_eq!(c.field("resp_port"), vec![i(443)]);
    assert_eq!(c.field("proto"), vec![i(6)]);
    assert_eq!(c.field("conn_state"), vec![b("SF")]);
    assert_eq!(c.field("service"), vec![b("http")]);
    assert_eq!(c.field("orig_bytes"), vec![i(1200)]);
    assert_eq!(c.field("start_time"), vec![i(1_700_000_000_000_000_000)]);
    // A `u64` past `i64::MAX` is its decimal text.
    assert_eq!(c.field("resp_bytes"), vec![b("18446744073709551615")]);
    let mut c = conn();
    c.resp_bytes = u64::try_from(i64::MAX).unwrap();
    assert_eq!(c.field("resp_bytes"), vec![i(i64::MAX)]);

    let d = dns();
    assert_eq!(d.field("query"), vec![b("evil.example.com")]);
    assert_eq!(d.field("answer"), vec![b("192.0.2.1"), b("192.0.2.2")]);
    assert_eq!(d.field("ttl"), vec![i(300), i(i64::from(u32::MAX))]);
    assert_eq!(d.field("qtype"), vec![i(1)]);
    assert_eq!(d.field("aa_flag"), vec![b("true")]);
    assert_eq!(d.field("tc_flag"), vec![b("false")]);
    let mut d = dns();
    d.answers.clear();
    d.query.clear();
    assert!(d.field("answer").is_empty());
    assert!(d.field("ttl").is_empty());
    assert_eq!(d.field("query"), vec![b("")]);

    let h = http();
    assert_eq!(h.field("status_code"), vec![i(200)]);
    assert_eq!(h.field("status_code")[0].as_bytes().as_ref(), b"200");
    assert_eq!(h.field("request_len"), vec![i(512)]);
    assert_eq!(h.field("response_len"), vec![b(&usize::MAX.to_string())]);
    assert_eq!(h.field("filenames"), vec![b("a.txt"), b("b.exe")]);
    assert_eq!(
        h.field("body"),
        vec![FieldValue::Bytes(Cow::Owned(h.body.clone()))]
    );
    assert_eq!(h.field("accept"), vec![b("*/*")]);
    assert_eq!(h.field("pragma"), vec![b("no-cache")]);
    assert_eq!(h.field("request_header_names").len(), 14);
    let mut h = http();
    h.body.clear();
    h.filenames.clear();
    h.request_header_names.clear();
    h.accept.clear();
    assert_eq!(h.field("body"), vec![b("")]);
    assert!(h.field("filenames").is_empty());
    assert!(h.field("request_header_names").is_empty());
    assert_eq!(h.field("accept"), vec![b("")]);

    let t = tls();
    assert_eq!(t.field("client_cipher_suites"), vec![i(4865), i(4866)]);
    assert_eq!(t.field("cipher"), vec![i(4865)]);
    assert_eq!(t.field("last_alert"), vec![i(0)]);
    assert_eq!(t.field("validity_not_after"), vec![i(1_900_000_000)]);
}

#[test]
fn http_derived_fields() {
    let h = http();
    assert_eq!(h.field("uri.normalized"), vec![b("/a/c/Admin.php?x=..")]);
    assert_eq!(h.field("uri.path"), vec![b("/a/./b/../c//%41dmin.php")]);
    assert_eq!(h.field("uri.query"), vec![b("x=%2e%2e")]);
    assert_eq!(h.field("host.normalized"), vec![b("example.com")]);
    assert_eq!(h.field("body.request"), vec![b("cmd=whoami&token=abc")]);
    assert!(h.field("body.response").is_empty());
    let names = owned(h.field("header_names.joined"));
    assert_eq!(names.len(), 1);
    assert!(
        names[0]
            .as_bytes()
            .starts_with(b"\r\nHost\r\nuser-agent\r\nCookie\r\n")
    );
    assert!(names[0].as_bytes().ends_with(b"\r\nHOST\r\n\r\n"));
    assert_eq!(
        h.field("header_block"),
        vec![b("Host: Example.COM:8080\r\n\
             user-agent: Mozilla/5.0 (rulec)\r\n\
             X-Custom: \r\n\
             Accept: */*\r\n\
             Connection: keep-alive\r\n\
             Accept-Encoding: gzip, deflate\r\n\
             Accept-Language: en-US\r\n\
             Pragma: no-cache\r\n\
             Referer: http://ref.example/\r\n\
             Content-Type: application/x-www-form-urlencoded\r\n\
             Content-Encoding: gzip\r\n\
             Cache-Control: no-cache\r\n\
             HOST: Example.COM:8080\r\n")]
    );

    let mut get = http();
    get.method = "GET".to_string();
    assert!(get.field("body.request").is_empty());
    assert_eq!(get.field("body.response"), vec![b("cmd=whoami&token=abc")]);
    for method in ["post", "HEAD", "get", "PUT", ""] {
        let mut other = http();
        other.method = method.to_string();
        assert!(other.field("body.request").is_empty(), "{method}");
        assert!(other.field("body.response").is_empty(), "{method}");
    }
    let mut empty = http();
    empty.body.clear();
    empty.uri.clear();
    empty.host.clear();
    empty.request_header_names.clear();
    for name in [
        "body.request",
        "uri.normalized",
        "uri.path",
        "uri.query",
        "host.normalized",
        "header_names.joined",
        "header_block",
    ] {
        assert!(empty.field(name).is_empty(), "{name}");
    }
    // No `?` is no query, and nothing after it an empty one.
    let mut target = http();
    target.uri = "http://example.com".to_string();
    assert_eq!(target.field("uri.path"), vec![b("")]);
    assert!(target.field("uri.query").is_empty());
    target.uri = "/가?".to_string();
    assert_eq!(target.field("uri.path"), vec![b("/가")]);
    assert_eq!(target.field("uri.query"), vec![b("")]);
    // A plain body is returned as it is.
    let mut plain = http();
    plain.body = b"{\"a\": [1, 2]}".to_vec();
    assert_eq!(plain.field("body.request"), vec![b("{\"a\": [1, 2]}")]);
}

#[test]
fn tls_and_ssh_derived_fields() {
    let t = tls();
    assert_eq!(
        t.field("subject.joined"),
        vec![b("C=US, O=Example Org, CN=www.example.com")]
    );
    assert_eq!(
        t.field("issuer.joined"),
        vec![b("C=US, O=Example CA, OU=Issuing, CN=Example CA R1")]
    );
    let mut t = tls();
    t.subject_country.clear();
    t.subject_org_name.clear();
    t.issuer_org_unit_name.clear();
    t.issuer_country.clear();
    assert_eq!(t.field("subject.joined"), vec![b("CN=www.example.com")]);
    assert_eq!(
        t.field("issuer.joined"),
        vec![b("O=Example CA, CN=Example CA R1")]
    );
    t.subject_common_name.clear();
    t.issuer_org_name.clear();
    t.issuer_common_name.clear();
    assert!(t.field("subject.joined").is_empty());
    assert!(t.field("issuer.joined").is_empty());

    let s = ssh();
    assert_eq!(s.field("client.proto"), vec![b("2.0")]);
    assert_eq!(s.field("client.software"), vec![b("OpenSSH_8.9p1")]);
    assert_eq!(s.field("server.proto"), vec![b("1.99")]);
    assert_eq!(s.field("server.software"), vec![b("Cisco-1.25")]);
    let mut s = ssh();
    s.client = "OpenSSH_8.9".to_string();
    s.server = "SSH-2.0-".to_string();
    assert!(s.field("client.proto").is_empty());
    assert!(s.field("client.software").is_empty());
    assert_eq!(s.field("server.proto"), vec![b("2.0")]);
    assert!(s.field("server.software").is_empty());
}

/// The derived values of a record are what the public functions give for
/// the record's columns.
#[test]
fn derived_fields_use_the_public_functions() {
    fn one(values: Vec<FieldValue<'_>>) -> Vec<u8> {
        assert_eq!(values.len(), 1);
        values[0].as_bytes().into_owned()
    }

    let mut h = http();
    h.uri = "/x/%u002e%u002e/y\\z%c0%af?q=%41+#f%u0041".to_string();
    h.host = "[2001:DB8::1]:443".to_string();
    assert_eq!(
        one(h.field("uri.normalized")),
        normalize_uri(h.uri.as_bytes())
    );
    assert_eq!(
        one(h.field("host.normalized")),
        normalize_host(h.host.as_bytes())
    );
    assert_eq!(one(h.field("body.request")), &*decode_body(&h.body));
    assert_eq!(
        one(h.field("header_names.joined")),
        join_header_names(&h.request_header_names).unwrap()
    );
    let values: [(&str, &[u8]); 11] = [
        ("Host", h.host.as_bytes()),
        ("User-Agent", h.user_agent.as_bytes()),
        ("Referer", h.referer.as_bytes()),
        ("Content-Type", h.content_type.as_bytes()),
        ("Content-Encoding", h.content_encoding.as_bytes()),
        ("Cache-Control", h.cache_control.as_bytes()),
        ("Accept", h.accept.as_bytes()),
        ("Connection", h.connection.as_bytes()),
        ("Accept-Encoding", h.accept_encoding.as_bytes()),
        ("Accept-Language", h.accept_language.as_bytes()),
        ("Pragma", h.pragma.as_bytes()),
    ];
    assert_eq!(
        values.map(|(name, _)| name),
        rulec::HEADER_BLOCK_HEADERS,
        "the header list"
    );
    assert_eq!(
        one(h.field("header_block")),
        header_block(&h.request_header_names, &values).unwrap()
    );
    h.method = "GET".to_string();
    assert_eq!(one(h.field("body.response")), &*decode_body(&h.body));

    let t = tls();
    assert_eq!(
        one(t.field("subject.joined")),
        join_cert_name(
            t.subject_country.as_bytes(),
            t.subject_org_name.as_bytes(),
            b"",
            t.subject_common_name.as_bytes()
        )
        .unwrap()
    );
    assert_eq!(
        one(t.field("issuer.joined")),
        join_cert_name(
            t.issuer_country.as_bytes(),
            t.issuer_org_name.as_bytes(),
            t.issuer_org_unit_name.as_bytes(),
            t.issuer_common_name.as_bytes()
        )
        .unwrap()
    );

    let s = ssh();
    let client = split_ssh_banner(s.client.as_bytes()).unwrap();
    let server = split_ssh_banner(s.server.as_bytes()).unwrap();
    assert_eq!(one(s.field("client.proto")), client.proto());
    assert_eq!(one(s.field("client.software")), client.software().unwrap());
    assert_eq!(one(s.field("server.proto")), server.proto());
    assert_eq!(one(s.field("server.software")), server.software().unwrap());
}

fn rule(id: &str, kind: &str, detection: &str) -> Rule {
    Rule::from_yaml(&rule_text_with(id, kind, "", detection))
        .unwrap_or_else(|e| panic!("rule {id} does not read: {e}"))
}

#[test]
fn rules_naming_unknown_fields() {
    let r = rule(
        "r",
        "http",
        "    sel:\n        uri.normalized|contains: '/admin'\n        zeta: x\n        alpha|fieldref: host\n    other:\n        zeta|neq: y\n        status_code|gte: 200\n        cookie|fieldref|neq: missing_ref\n    condition: sel or not other\n",
    );
    assert_eq!(
        unknown_fields(&r).unwrap(),
        vec!["alpha", "missing_ref", "zeta"]
    );
    let ok = rule(
        "ok",
        "conn",
        "    sel:\n        orig_addr|cidr: 10.0.0.0/8\n        service|fieldref: conn_state\n    condition: sel\n",
    );
    assert!(unknown_fields(&ok).unwrap().is_empty());
    // A search identifier the condition does not use still counts.
    let unused = rule(
        "unused",
        "http",
        "    sel:\n        uri: /a\n    unused:\n        missing|fieldref: missing_ref\n    condition: sel\n",
    );
    assert_eq!(
        unknown_fields(&unused).unwrap(),
        vec!["missing", "missing_ref"]
    );
    let uncataloged = rule(
        "uncataloged",
        "smtp",
        "    sel:\n        Image|endswith: '\\cmd.exe'\n    condition: sel\n",
    );
    assert_eq!(
        unknown_fields(&uncataloged),
        Err(KindNotCataloged(RawEventKind::Smtp))
    );
}

#[test]
fn timeseries_is_not_a_kind() {
    let detection = "    sel:\n        x: 1\n    condition: sel\n";
    let err = Rule::from_yaml(&rule_text_with("t", "timeseries", "", detection)).unwrap_err();
    assert!(matches!(err, ReadError::Format(_)), "{err:?}");
    assert_eq!(err.reason(), reason::FORMAT_ERROR);
    let read =
        Rule::from_yaml(&rule_text_with("p", "periodic_time_series", "", detection)).unwrap();
    assert_eq!(read.kind(), RawEventKind::PeriodicTimeSeries);
}

fn sel(selection: &str) -> String {
    format!("    sel:\n{selection}    condition: sel\n")
}

/// Compiles the rules and returns the ids `event` matches.
fn ids<E: Event>(rules: &[Rule], event: &E, home_net: &[Cidr]) -> Vec<String> {
    let compiled = compile(rules.to_vec()).unwrap();
    assert!(compiled.stats().excluded().is_empty());
    compiled
        .matcher()
        .matches(event, home_net)
        .unwrap()
        .iter()
        .map(|m| m.rule().source_rule_id().to_string())
        .collect()
}

#[test]
fn new_kinds_have_only_the_documented_fields() {
    const CONNECTION: [&str; 11] = [
        "orig_addr",
        "orig_port",
        "resp_addr",
        "resp_port",
        "proto",
        "start_time",
        "duration",
        "orig_pkts",
        "resp_pkts",
        "orig_l2_bytes",
        "resp_l2_bytes",
    ];
    fn check<E: Event>(record: &E, expected: &[(&str, Vec<FieldValue<'_>>)]) {
        let kind = record.kind();
        let names: Vec<_> = CONNECTION
            .into_iter()
            .chain(expected.iter().map(|(name, _)| *name))
            .collect();
        assert_eq!(catalog_fields(kind).unwrap(), names, "{kind:?}");
        assert!(catalog_field_prefixes(kind).is_empty());
        for (name, values) in expected {
            assert_eq!(&record.field(name), values, "{kind:?} {name}");
        }
        for (name, value) in [
            ("orig_addr", FieldValue::Addr(v4(10, 0, 0, 7))),
            (
                "resp_addr",
                FieldValue::Addr("2001:db8::7".parse().unwrap()),
            ),
            ("orig_port", i(50_100)),
            ("resp_port", i(4_000)),
            ("proto", i(6)),
            ("start_time", i(21)),
            ("duration", i(22)),
            ("orig_pkts", i(23)),
            ("resp_pkts", i(24)),
            ("orig_l2_bytes", i(25)),
            ("resp_l2_bytes", b("18446744073709551615")),
        ] {
            assert_eq!(record.field(name), vec![value], "{kind:?} {name}");
        }
    }
    check(
        &smb(),
        &[
            ("command", vec![i(5)]),
            ("path", vec![b(r"\\files\share")]),
            ("service", vec![b("A:")]),
            ("file_name", vec![b("report.docx")]),
            ("file_size", vec![i(4096)]),
        ],
    );
    check(&rdp(), &[("cookie", vec![b("mstshash=admin")])]);
    check(
        &ldap(),
        &[
            ("version", vec![i(3)]),
            ("result", vec![b("invalidCredentials"), b("success")]),
            ("diagnostic_message", vec![b("80090308"), b("")]),
            ("object", vec![b("cn=admin,dc=corp"), b("dc=corp")]),
        ],
    );
    check(
        &kerberos(),
        &[
            ("msg_type", vec![i(13)]),
            ("error_code", vec![i(25)]),
            ("client_realm", vec![b("CLIENT.CORP")]),
            ("cname", vec![b("alice"), b("admin")]),
            ("realm", vec![b("CORP")]),
            ("sname", vec![b("krbtgt"), b("CORP")]),
            ("ticket_etype", vec![i(23)]),
        ],
    );
    check(
        &ntlm(),
        &[
            ("username", vec![b("bob")]),
            ("hostname", vec![b("WS01")]),
            ("domainname", vec![b("CORP")]),
            ("success", vec![b("GSS API/SPNEGO Reject")]),
        ],
    );
    check(
        &dce_rpc(),
        &[(
            "operation",
            vec![b("e1af8308-5d1f-11c9-91a4-08002b14a0fa:3")],
        )],
    );
    // The user is the record's, not the one a command names.
    check(
        &ftp(),
        &[
            ("user", vec![b("carol")]),
            ("commands.command", vec![b("RETR"), b("STOR")]),
            ("commands.reply_code", vec![b("226"), b("550")]),
            ("commands.file", vec![b("a.txt"), b("")]),
            ("commands.file_size", vec![i(10), b("18446744073709551615")]),
        ],
    );
}

#[test]
fn new_kinds_tell_empty_values_from_no_value() {
    let empty = || vec![b("")];

    let mut s = smb();
    s.path.clear();
    s.service.clear();
    s.file_name.clear();
    s.file_size = u64::MAX;
    for name in ["path", "service", "file_name"] {
        assert_eq!(s.field(name), empty(), "{name}");
    }
    assert_eq!(s.field("file_size"), vec![b("18446744073709551615")]);

    let mut r = rdp();
    r.cookie.clear();
    assert_eq!(r.field("cookie"), empty());

    let mut l = ldap();
    l.result.clear();
    l.diagnostic_message.clear();
    l.object.clear();
    for name in ["result", "diagnostic_message", "object"] {
        assert!(l.field(name).is_empty(), "{name}");
    }

    let mut k = kerberos();
    k.client_realm.clear();
    k.realm.clear();
    k.cname.clear();
    k.sname.clear();
    k.ticket_etype = None;
    assert_eq!(k.field("client_realm"), empty());
    assert_eq!(k.field("realm"), empty());
    for name in ["cname", "sname", "ticket_etype"] {
        assert!(k.field(name).is_empty(), "{name}");
    }
    k.ticket_etype = Some(-135);
    assert_eq!(k.field("ticket_etype"), vec![i(-135)]);
    k.error_code = u32::MAX;
    assert_eq!(k.field("error_code"), vec![i(i64::from(u32::MAX))]);

    let mut n = ntlm();
    n.username.clear();
    n.hostname.clear();
    n.domainname.clear();
    n.success.clear();
    for name in ["username", "hostname", "domainname", "success"] {
        assert_eq!(n.field(name), empty(), "{name}");
    }

    let mut f = ftp();
    f.user.clear();
    f.commands.clear();
    assert_eq!(f.field("user"), empty());
    for name in [
        "commands.command",
        "commands.reply_code",
        "commands.file",
        "commands.file_size",
    ] {
        assert!(f.field(name).is_empty(), "{name}");
    }

    let mut t = tls();
    assert_eq!(
        t.field("ja4"),
        vec![b("t13d1516h2_8daaf6152771_e5627efa2ab1")]
    );
    t.ja4.clear();
    assert_eq!(t.field("ja4"), empty());
}

/// The columns that hold passwords are out of reach under every name that
/// could lead to them, and no field of the record gives their text.
#[test]
fn passwords_are_not_fields() {
    fn check<E: Event>(record: &E, secret: &str, names: &[&str]) {
        let kind = record.kind();
        for name in names {
            assert!(record.field(name).is_empty(), "{kind:?} {name}");
            assert_eq!(field_status(kind, name), FieldStatus::NotInKind);
        }
        for name in catalog_fields(kind).unwrap() {
            for value in record.field(name) {
                let text = String::from_utf8(value.as_bytes().into_owned()).unwrap();
                assert!(!text.contains(secret), "{kind:?} {name}");
            }
        }
    }
    check(&ftp(), "hunter2", &["password", "commands.password"]);
    check(&ldap(), "secret", &["argument", "arguments", "password"]);
    // Neither are the other columns of an FTP command.
    check(
        &ftp(),
        "command-user",
        &[
            "commands",
            "commands.",
            "commands.reply_msg",
            "commands.data_passive",
            "commands.data_orig_addr",
            "commands.data_resp_addr",
            "commands.data_resp_port",
            "commands.file_id",
            "commands.time",
            "commands.file_sha256",
            "commands.user",
        ],
    );
    // Nor is anything of its login attempts.
    check(
        &ftp(),
        "login-user",
        &[
            "logins",
            "logins.",
            "logins.time",
            "logins.user",
            "logins.reply_code",
            "omitted_logins",
        ],
    );
}

const EPMAPPER_UUID: &str = "e1af8308-5d1f-11c9-91a4-08002b14a0fa";
const SVCCTL_UUID: &str = "367abb81-9844-35f1-ad32-98f038001003";

/// Checks the values of `operation`, given as interface and number.
fn check_operations(record: &DceRpc, expected: &[(&str, u16)]) {
    let expected: Vec<_> = expected
        .iter()
        .map(|(uuid, number)| b(&format!("{uuid}:{number}")))
        .collect();
    assert_eq!(record.field("operation"), expected, "{:?}", record.request);
}

#[test]
fn dce_rpc_pipe_text_is_not_in_any_rule_field() {
    let record = dce_rpc();
    assert!(!record.pipe.is_empty());
    let mut unnamed = record.clone();
    unnamed.pipe.clear();
    for name in catalog_fields(record.kind()).unwrap() {
        assert_eq!(record.field(name), unnamed.field(name), "{name}");
        for value in record.field(name) {
            let bytes = value.as_bytes();
            let text = String::from_utf8_lossy(&bytes);
            assert!(!text.contains(&record.pipe), "{name}");
        }
    }
}

#[test]
fn dce_rpc_operations_are_the_same_in_tcp_and_named_pipes() {
    let mut record = dce_rpc_with(
        vec![context(4, EPMAPPER), context(5, SVCCTL)],
        &["4:3", "5:12", "4:3"],
    );
    let expected = [(EPMAPPER_UUID, 3), (SVCCTL_UUID, 12), (EPMAPPER_UUID, 3)];
    assert!(!record.pipe.is_empty());
    assert_ne!(record.fid, [0; 16]);
    check_operations(&record, &expected);

    // An unseen open leaves the pipe name empty, while the file ID marks it.
    record.pipe.clear();
    record.session_id = 0;
    record.server_guid = [0; 16];
    check_operations(&record, &expected);
    check_not_exposed(&record);

    // The same contexts and requests directly over TCP give the same values.
    record.fid = [0; 16];
    check_operations(&record, &expected);
}

#[test]
fn dce_rpc_operations_name_the_interface() {
    // The same operation has the same value whatever context id is used.
    check_operations(
        &dce_rpc_with(vec![context(0, EPMAPPER)], &["0:3"]),
        &[(EPMAPPER_UUID, 3)],
    );
    check_operations(
        &dce_rpc_with(vec![context(7, EPMAPPER)], &["7:3"]),
        &[(EPMAPPER_UUID, 3)],
    );
    // Two interfaces in one record, in request order, with repeats.
    check_operations(
        &dce_rpc_with(
            vec![context(0, EPMAPPER), context(1, SVCCTL)],
            &["1:12", "0:3", "1:12", "1:65535"],
        ),
        &[
            (SVCCTL_UUID, 12),
            (EPMAPPER_UUID, 3),
            (SVCCTL_UUID, 12),
            (SVCCTL_UUID, 65535),
        ],
    );
    // Leading zeros of a part are kept.
    check_operations(
        &dce_rpc_with(vec![context(0, 1)], &["0:0"]),
        &[("00000000-0000-0000-0000-000000000001", 0)],
    );
}

#[test]
fn dce_rpc_operations_choose_the_first_known_context() {
    check_operations(
        &dce_rpc_with(
            vec![context(0, 0), context(0, SVCCTL), context(0, EPMAPPER)],
            &["0:1"],
        ),
        &[(SVCCTL_UUID, 1)],
    );
    // An unknown interface gives no value, and neither does a missing context.
    check_operations(&dce_rpc_with(vec![context(0, 0)], &["0:1"]), &[]);
    check_operations(
        &dce_rpc_with(vec![context(0, SVCCTL)], &["1:1", "0:2"]),
        &[(SVCCTL_UUID, 2)],
    );
    check_operations(&dce_rpc_with(Vec::new(), &["0:1"]), &[]);
    check_operations(&dce_rpc_with(vec![context(0, SVCCTL)], &[]), &[]);
    // Whether the server accepted the context does not matter.
    let mut rejected = context(0, SVCCTL);
    rejected.acceptance = 2;
    rejected.reason = 1;
    check_operations(
        &dce_rpc_with(vec![rejected, context(0, EPMAPPER)], &["0:4"]),
        &[(SVCCTL_UUID, 4)],
    );
}

#[test]
fn dce_rpc_operations_skip_malformed_requests() {
    let malformed = [
        "",
        ":",
        "0",
        "0:",
        ":3",
        "0:3:4",
        "+0:3",
        "0:+3",
        "0:-3",
        " 0:3",
        "0:3 ",
        "0:0x3",
        "0:a",
        "a:3",
        "0;3",
        "65536:3",
        "0:65536",
        "0:\u{663}",
    ];
    for request in malformed {
        check_operations(
            &dce_rpc_with(vec![context(0, SVCCTL)], &["0:1", request, "0:2"]),
            &[(SVCCTL_UUID, 1), (SVCCTL_UUID, 2)],
        );
    }
}

#[test]
fn rules_match_the_new_kinds_and_ja4() {
    fn check<E: Event>(record: &E, kind: &str, hits: &[&str], misses: &[&str]) {
        let rules: Vec<_> = hits
            .iter()
            .map(|condition| ("hit", condition))
            .chain(misses.iter().map(|condition| ("miss", condition)))
            .map(|(id, condition)| rule(id, kind, &sel(&format!("        {condition}\n"))))
            .collect();
        for rule in &rules {
            assert!(unknown_fields(rule).unwrap().is_empty(), "{kind}");
        }
        assert_eq!(ids(&rules, record, &[]), vec!["hit"; hits.len()], "{kind}");
    }
    // One value of several is enough for a condition to hold.
    check(
        &smb(),
        "smb",
        &["file_name|endswith: '.docx'", "command: 5"],
        &["file_size|gt: 4096"],
    );
    check(
        &rdp(),
        "rdp",
        &["cookie|contains: admin", "resp_addr|cidr: '2001:db8::/32'"],
        &["cookie: ''"],
    );
    check(
        &ldap(),
        "ldap",
        &["result: success", "object: 'dc=corp'", "version: 3"],
        &["result: busy"],
    );
    check(
        &kerberos(),
        "kerberos",
        &["cname: admin", "ticket_etype: 23", "sname: krbtgt"],
        &["ticket_etype|lt: 0", "ticket_etype: null"],
    );
    check(
        &ntlm(),
        "ntlm",
        &["success|endswith: Reject", "username: BOB"],
        &["domainname: OTHER"],
    );
    check(
        &dce_rpc_with(
            vec![context(4, EPMAPPER), context(5, SVCCTL)],
            &["4:3", "5:12"],
        ),
        "dce_rpc",
        &[
            "operation: '367abb81-9844-35f1-ad32-98f038001003:12'",
            "operation|startswith: 'e1af8308-5d1f-11c9-91a4-08002b14a0fa:'",
        ],
        &["operation: '367abb81-9844-35f1-ad32-98f038001003:3'"],
    );
    check(
        &ftp(),
        "ftp",
        &["commands.command: STOR", "commands.file_size|lte: 10"],
        &["commands.command: DELE", "user: command-user"],
    );
    check(
        &tls(),
        "tls",
        &["ja4: t13d1516h2_8daaf6152771_e5627efa2ab1"],
        &["ja4: ''"],
    );
}

#[test]
fn rules_match_conn_records() {
    let rules = vec![
        rule("cidr", "conn", &sel("        orig_addr|cidr: 10.0.0.0/8\n")),
        rule(
            "cidr6",
            "conn",
            &sel("        resp_addr|cidr: 2001:db8::/32\n"),
        ),
        rule(
            "fields",
            "conn",
            &sel(
                "        proto: 6\n        service: http\n        conn_state: SF\n        resp_port: 443\n",
            ),
        ),
        rule("big", "conn", &sel("        resp_bytes|gte: 1\n")),
        rule(
            "home",
            "conn",
            &sel("        orig_addr|expand|cidr: '%home_net%'\n"),
        ),
        rule(
            "miss_cidr",
            "conn",
            &sel("        orig_addr|cidr: 192.168.0.0/16\n"),
        ),
        rule("miss_port", "conn", &sel("        orig_port|lt: 1024\n")),
        rule("miss_service", "conn", &sel("        service: dns\n")),
    ];
    let home = ["10.1.0.0/16".parse::<Cidr>().unwrap()];
    // `resp_bytes` is past `i64::MAX`, so the numeric comparison is false.
    assert_eq!(
        ids(&rules, &conn(), &home),
        vec!["cidr", "cidr6", "fields", "home"]
    );
}

#[test]
fn rules_match_dns_records() {
    let rules = vec![
        rule(
            "query",
            "dns",
            &sel("        query|endswith: '.example.com'\n"),
        ),
        rule("answer", "dns", &sel("        answer|cidr: 192.0.2.0/24\n")),
        rule("ttl", "dns", &sel("        ttl|gt: 2147483647\n")),
        rule(
            "flag",
            "dns",
            &sel("        aa_flag: 'true'\n        qtype: 1\n"),
        ),
        rule("negative_ttl", "dns", &sel("        ttl|lt: 0\n")),
        rule("miss_flag", "dns", &sel("        tc_flag: 'true'\n")),
        rule(
            "miss_query",
            "dns",
            &sel("        query|startswith: good\n"),
        ),
    ];
    assert_eq!(
        ids(&rules, &dns(), &[]),
        vec!["query", "answer", "ttl", "flag"]
    );
}

#[test]
fn dns_fields_project_only_answers_and_keep_catalog_order() {
    let mut event = dns();
    event.authorities = vec![dns_record(DnsRecordData::Name("ns.example".into()), 700)];
    event.additionals = vec![dns_record(DnsRecordData::Address(v4(203, 0, 113, 1)), 900)];
    event.ad_flag = true;
    event.cd_flag = true;
    event.edns = Some(giganto_client::ingest::network::DnsEdns {
        udp_payload_size: 1232,
        extended_rcode: 0,
        version: 0,
        dnssec_ok: true,
        options: Vec::new(),
    });
    let texts = event.answer_texts();
    assert_eq!(
        event.field("answer"),
        texts.iter().map(|text| b(text)).collect::<Vec<_>>()
    );
    assert_eq!(
        event.field("ttl"),
        event
            .answer_ttls()
            .into_iter()
            .map(|ttl| i(i64::from(ttl)))
            .collect::<Vec<_>>()
    );
    assert_eq!(
        catalog_fields(RawEventKind::Dns).unwrap(),
        &[
            "orig_addr",
            "orig_port",
            "resp_addr",
            "resp_port",
            "proto",
            "start_time",
            "duration",
            "orig_pkts",
            "resp_pkts",
            "orig_l2_bytes",
            "resp_l2_bytes",
            "query",
            "answer",
            "trans_id",
            "rtt",
            "qclass",
            "qtype",
            "rcode",
            "aa_flag",
            "tc_flag",
            "rd_flag",
            "ra_flag",
            "ttl",
        ]
    );
    for hidden in [
        "ad_flag",
        "cd_flag",
        "answers",
        "authorities",
        "additionals",
        "edns",
    ] {
        assert!(event.field(hidden).is_empty(), "{hidden}");
        assert_eq!(
            field_status(RawEventKind::Dns, hidden),
            FieldStatus::NotInKind
        );
    }
    let rules = vec![
        rule("answer", "dns", &sel("        answer|cidr: 192.0.2.0/24\n")),
        rule(
            "additional",
            "dns",
            &sel("        answer|cidr: 203.0.113.0/24\n"),
        ),
        rule("ttl", "dns", &sel("        ttl|gt: 2147483647\n")),
        rule("authority_ttl", "dns", &sel("        ttl: 700\n")),
        rule("additional_ttl", "dns", &sel("        ttl: 900\n")),
    ];
    assert_eq!(ids(&rules, &event, &[]), vec!["answer", "ttl"]);
    event.answers.clear();
    assert!(event.field("answer").is_empty());
    assert!(event.field("ttl").is_empty());
    assert!(ids(&rules, &event, &[]).is_empty());
}

#[test]
fn dns_answer_bytes_follow_display_for_every_record_data_variant() {
    let data = vec![
        DnsRecordData::Address(v4(192, 0, 2, 1)),
        DnsRecordData::Address("2001:db8::1".parse().unwrap()),
        DnsRecordData::Name("MiXeD.example".into()),
        DnsRecordData::Mx {
            preference: 10,
            exchange: "mail.example".into(),
        },
        DnsRecordData::Srv {
            priority: 1,
            weight: 2,
            port: 443,
            target: "srv.example".into(),
        },
        DnsRecordData::Txt(vec![
            b"first".to_vec(),
            vec![0xff, 0],
            "한글".as_bytes().to_vec(),
        ]),
        DnsRecordData::Soa {
            mname: "ns.example".into(),
            rname: "hostmaster.example".into(),
            serial: 1,
            refresh: 2,
            retry: 3,
            expire: 4,
            minimum: 5,
        },
        DnsRecordData::Raw(vec![0, 0xff, 0x42]),
        DnsRecordData::Text(" imported 한글 ".into()),
        DnsRecordData::Text(String::new()),
    ];
    let expected: Vec<_> = data.iter().map(ToString::to_string).collect();
    let mut event = dns();
    event.answers = data.into_iter().map(|data| dns_record(data, 0)).collect();
    assert_eq!(event.answer_texts(), expected);
    assert_eq!(
        event.field("answer"),
        expected.iter().map(|text| b(text)).collect::<Vec<_>>()
    );
    assert_eq!(event.field("ttl"), vec![i(0); expected.len()]);
}

#[test]
fn rules_match_http_records() {
    let rules = vec![
        rule("status_gte", "http", &sel("        status_code|gte: 200\n")),
        rule("status_text", "http", &sel("        status_code: '200'\n")),
        rule(
            "uri_norm",
            "http",
            &sel("        uri.normalized|contains: '/c/admin.php'\n"),
        ),
        rule(
            "uri_raw_miss",
            "http",
            &sel("        uri|contains: '/c/admin.php'\n"),
        ),
        rule(
            "host_norm",
            "http",
            &sel("        host.normalized|cased: example.com\n"),
        ),
        rule(
            "body_req",
            "http",
            &sel("        body.request|contains: 'cmd=whoami'\n"),
        ),
        rule(
            "body_resp_miss",
            "http",
            &sel("        body.response|contains: 'cmd='\n"),
        ),
        rule(
            "names",
            "http",
            &sel("        header_names.joined|contains: \"\\r\\nX-Custom\\r\\n\"\n"),
        ),
        rule(
            "block",
            "http",
            &sel("        header_block|contains: \"\\r\\nAccept: */*\\r\\n\"\n"),
        ),
        rule(
            "block_cookie_miss",
            "http",
            &sel("        header_block|contains: 'Cookie:'\n"),
        ),
        rule(
            "resp_addr",
            "http",
            &sel("        resp_addr|cidr: 203.0.113.0/24\n        resp_port: 8080\n"),
        ),
        rule(
            "status_miss",
            "http",
            &sel("        status_code|gte: 400\n"),
        ),
        rule(
            "filename",
            "http",
            &sel("        filenames|endswith: '.exe'\n"),
        ),
    ];
    assert_eq!(
        ids(&rules, &http(), &[]),
        vec![
            "status_gte",
            "status_text",
            "uri_norm",
            "host_norm",
            "body_req",
            "names",
            "block",
            "resp_addr",
            "filename"
        ]
    );
}

#[test]
fn rules_match_tls_and_ssh_records() {
    let tls_rules = vec![
        rule(
            "subject",
            "tls",
            &sel("        subject.joined: 'C=US, O=Example Org, CN=www.example.com'\n"),
        ),
        rule(
            "issuer",
            "tls",
            &sel("        issuer.joined|contains: 'OU=Issuing'\n"),
        ),
        rule(
            "sni",
            "tls",
            &sel("        server_name|endswith: example.com\n        cipher: 4865\n"),
        ),
        rule(
            "miss_issuer",
            "tls",
            &sel("        issuer.joined|contains: 'OU=Other'\n"),
        ),
    ];
    assert_eq!(
        ids(&tls_rules, &tls(), &[]),
        vec!["subject", "issuer", "sni"]
    );
    let ssh_rules = vec![
        rule(
            "software",
            "ssh",
            &sel("        client.software|startswith: OpenSSH_8\n"),
        ),
        rule("proto", "ssh", &sel("        server.proto: '1.99'\n")),
        rule(
            "hassh",
            "ssh",
            &sel("        hassh: ec7378c1a92f5a8dde7e8b7a1ddf33d1\n"),
        ),
        rule("miss_proto", "ssh", &sel("        client.proto: '1.99'\n")),
        // A rule of another kind is not checked against the record.
        rule("other_kind", "tls", &sel("        resp_port: 22\n")),
    ];
    assert_eq!(
        ids(&ssh_rules, &ssh(), &[]),
        vec!["software", "proto", "hassh"]
    );
}
