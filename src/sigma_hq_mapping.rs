//! The data-driven logsource and field mapping shipped with the converter.

use std::{borrow::Cow, sync::LazyLock};

use giganto_client::RawEventKind;

use crate::{
    FieldStatus,
    catalog::sysmon_event_id,
    catalog_fields, field_status, reason,
    yaml::{self, Node},
};

const DATA: &str = include_str!("../data/sigma_hq_mapping.yaml");

pub(super) static MAPPINGS: LazyLock<Vec<Mapping>> = LazyLock::new(|| {
    // This is immutable crate data, checked in the mapping tests. A broken
    // build cannot safely convert rules with a guessed replacement table.
    load().unwrap_or_else(|error| panic!("invalid embedded SigmaHQ mapping: {error}"))
});

pub(super) fn get<'a>(node: &'a Node, key: &str) -> Option<&'a Node> {
    let Node::Map(entries) = node else {
        return None;
    };
    entries.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

pub(super) fn text(node: &Node) -> Option<&str> {
    if let Node::Str(s) = node {
        Some(s)
    } else {
        None
    }
}

#[derive(Clone)]
pub(super) struct Mapping {
    pub(super) logsource: Node,
    pub(super) kind: RawEventKind,
    pub(super) kind_name: String,
    pub(super) os: Option<String>,
    fields: Vec<(String, String)>,
    /// For each of these source fields, the names mapped otherwise than in
    /// `fields` in a rule whose detection uses it.
    fields_with: Vec<(String, Vec<(String, String)>)>,
    unmapped: Vec<String>,
    other: Other,
    pub(super) add: Option<Node>,
    pub(super) keywords: Option<String>,
    /// The source field whose compared values select this entry by the
    /// kind's Sysmon event ID, if the entry is selected that way.
    select_by: Option<String>,
}

#[derive(Clone)]
enum Other {
    None,
    SnakeCaseColumn,
    Prefix(String),
}

impl Mapping {
    pub(super) fn matches(&self, logsource: &Node) -> bool {
        ["product", "category", "service"]
            .iter()
            .all(|key| get(&self.logsource, key) == get(logsource, key))
    }

    /// Returns whether the entry produces a rule for `detection`: always,
    /// unless the entry has `select_by`, in which case only if a map of
    /// conditions, in any search identifier, has conditions on that source
    /// field and all of them match the kind's Sysmon event ID. A plain value
    /// or list matches by equality (an integer or its decimal text), and
    /// `gt`, `gte`, `lt` or `lte` compares numerically; a list matches if
    /// any of its values does.
    ///
    /// # Errors
    ///
    /// Returns the drop reason
    /// `unsupported_event_id_modifier:<name>` if a condition on that field
    /// uses any other modifier, naming the first such modifier in source
    /// order. The reason depends on the detection alone, so every entry
    /// with the same `select_by` returns the same one.
    pub(super) fn selects(&self, detection: &Node) -> Result<bool, String> {
        let Some(source) = &self.select_by else {
            return Ok(true);
        };
        let Some(event_id) = sysmon_event_id(self.kind).map(i64::from) else {
            return Ok(false);
        };
        let mut selected = false;
        for conditions in condition_maps(detection) {
            // The conditions of one map are an AND, so the map selects the
            // ID only if each of its conditions on the field matches it.
            let mut constrained = false;
            let mut matched = true;
            for (key, value) in conditions {
                let mut parts = key.split('|');
                if parts.next() != Some(source.as_str()) {
                    continue;
                }
                let cmp = select_cmp(parts)?;
                let values = match value {
                    Node::Seq(values) => values.as_slice(),
                    other => std::slice::from_ref(other),
                };
                constrained = true;
                matched &= values.iter().any(|value| {
                    let operand = match value {
                        Node::Int(i) => Some(*i),
                        Node::Str(s) if cmp == SelectCmp::Eq => s.parse::<i64>().ok(),
                        _ => None,
                    };
                    operand.is_some_and(|operand| cmp.holds(event_id, operand))
                });
            }
            selected |= constrained && matched;
        }
        Ok(selected)
    }

    /// Returns the entry as it applies to `detection`: with the targets of
    /// each `fields_with` source field that `detection` uses in any search
    /// identifier, by a condition's field or a `fieldref` value, in `fields`.
    pub(super) fn for_detection(&self, detection: &Node) -> Cow<'_, Self> {
        let mut mapping = Cow::Borrowed(self);
        for (used, targets) in &self.fields_with {
            if !uses_field(detection, used) {
                continue;
            }
            let fields = &mut mapping.to_mut().fields;
            for (name, target) in targets {
                if let Some((_, current)) = fields.iter_mut().find(|(n, _)| n == name) {
                    current.clone_from(target);
                }
            }
        }
        mapping
    }

    pub(super) fn field(&self, name: &str) -> Option<String> {
        if self.unmapped.iter().any(|n| n == name) {
            return None;
        }
        if let Some((_, target)) = self.fields.iter().find(|(n, _)| n == name) {
            return Some(target.clone());
        }
        match &self.other {
            Other::None => None,
            Other::Prefix(prefix) => Some(format!("{prefix}{name}")),
            Other::SnakeCaseColumn => {
                let target = snake_case(name);
                // Exclusions also cover aliases that normalize to the same
                // column, so alternate capitalization cannot bypass the table.
                if self.unmapped.iter().any(|name| snake_case(name) == target) {
                    return None;
                }
                catalog_fields(self.kind)
                    .filter(|fields| fields.contains(&target.as_str()))
                    .map(|_| target)
            }
        }
    }
}

/// Returns the maps of conditions of every search identifier of `detection`.
fn condition_maps(detection: &Node) -> impl Iterator<Item = &[(String, Node)]> {
    let entries = match detection {
        Node::Map(entries) => entries.as_slice(),
        _ => &[],
    };
    entries
        .iter()
        .filter(|(name, _)| name != "condition")
        .flat_map(|(_, body)| match body {
            Node::Seq(items) => items.as_slice(),
            other => std::slice::from_ref(other),
        })
        .filter_map(|map| match map {
            Node::Map(conditions) => Some(conditions.as_slice()),
            _ => None,
        })
}

/// Returns whether a condition of `detection`, in any search identifier, is
/// on the source field `name` or compares a field with it by `fieldref`.
fn uses_field(detection: &Node, name: &str) -> bool {
    condition_maps(detection).flatten().any(|(key, value)| {
        let mut parts = key.split('|');
        if parts.next() == Some(name) {
            return true;
        }
        let references = match value {
            Node::Seq(values) => values.as_slice(),
            other => std::slice::from_ref(other),
        };
        parts.any(|modifier| modifier == "fieldref")
            && references.iter().any(|value| text(value) == Some(name))
    })
}

fn snake_case(name: &str) -> String {
    let mut previous = None;
    let mut target = String::new();
    for c in name.chars() {
        if c.is_ascii_uppercase()
            && previous.is_some_and(|p: char| p.is_ascii_lowercase() || p.is_ascii_digit())
        {
            target.push('_');
        }
        target.push(c.to_ascii_lowercase());
        previous = Some(c);
    }
    target
}

fn string(node: Option<&Node>, key: &str) -> Result<String, String> {
    node.and_then(text)
        .map(str::to_string)
        .ok_or_else(|| format!("missing string {key}"))
}

/// How a `select_by` condition compares the kind's Sysmon event ID with
/// a value of the condition.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SelectCmp {
    Eq,
    Gt,
    Gte,
    Lt,
    Lte,
}

impl SelectCmp {
    fn holds(self, event_id: i64, value: i64) -> bool {
        match self {
            Self::Eq => event_id == value,
            Self::Gt => event_id > value,
            Self::Gte => event_id >= value,
            Self::Lt => event_id < value,
            Self::Lte => event_id <= value,
        }
    }
}

/// Reads the modifiers of a `select_by` condition: none, or exactly one
/// numeric comparison. Any other modifier, or one following a comparison,
/// is the first unsupported one and becomes the drop reason.
fn select_cmp<'a>(mut modifiers: impl Iterator<Item = &'a str>) -> Result<SelectCmp, String> {
    let unsupported = |name: &str| format!("{}:{name}", reason::UNSUPPORTED_EVENT_ID_MODIFIER);
    let cmp = match modifiers.next() {
        None => return Ok(SelectCmp::Eq),
        Some("gt") => SelectCmp::Gt,
        Some("gte") => SelectCmp::Gte,
        Some("lt") => SelectCmp::Lt,
        Some("lte") => SelectCmp::Lte,
        Some(other) => return Err(unsupported(other)),
    };
    match modifiers.next() {
        None => Ok(cmp),
        Some(other) => Err(unsupported(other)),
    }
}

/// Reads a map from source fields to fields of `kind`.
fn targets(kind: RawEventKind, names: Option<&Node>) -> Result<Vec<(String, String)>, String> {
    let names = match names {
        Some(Node::Map(names)) => names.as_slice(),
        None => &[],
        Some(_) => return Err("field names must be a map".into()),
    };
    names
        .iter()
        .map(|(name, target)| {
            let target = string(Some(target), name)?;
            if field_status(kind, &target) != FieldStatus::Known {
                return Err(format!("{kind:?} has no {target}"));
            }
            Ok((name.clone(), target))
        })
        .collect()
}

fn load() -> Result<Vec<Mapping>, String> {
    let Node::Seq(entries) = yaml::load(DATA)? else {
        return Err("expected a list".into());
    };
    let mut mappings = Vec::new();
    for entry in entries {
        let logsource = get(&entry, "logsource")
            .cloned()
            .ok_or("missing logsource")?;
        let Node::Map(keys) = &logsource else {
            return Err("logsource must be a map".into());
        };
        if keys.is_empty()
            || keys.iter().any(|(key, value)| {
                !["product", "category", "service"].contains(&key.as_str()) || text(value).is_none()
            })
        {
            return Err("invalid logsource triple".into());
        }
        let kind_name = string(get(&entry, "kind"), "kind")?;
        let kind = kind_name
            .parse::<RawEventKind>()
            .map_err(|e| e.to_string())?;
        if catalog_fields(kind).is_none() {
            return Err(format!("uncataloged kind {kind:?}"));
        }
        let fields = targets(kind, get(&entry, "fields"))?;
        let mut fields_with = Vec::new();
        if let Some(node) = get(&entry, "fields_with") {
            let Node::Map(names) = node else {
                return Err("fields_with must be a map".into());
            };
            for (used, replaced) in names {
                let replaced = targets(kind, Some(replaced))?;
                if let Some(name) = std::iter::once(used)
                    .chain(replaced.iter().map(|(name, _)| name))
                    .find(|name| !fields.iter().any(|(n, _)| n == *name))
                {
                    return Err(format!("fields_with names {name}, which is not in fields"));
                }
                fields_with.push((used.clone(), replaced));
            }
        }
        let unmapped = match get(&entry, "unmapped") {
            Some(Node::Seq(names)) => names
                .iter()
                .map(|n| string(Some(n), "unmapped"))
                .collect::<Result<_, _>>()?,
            None => Vec::new(),
            _ => return Err("unmapped must be a list".into()),
        };
        let other = match get(&entry, "other") {
            Some(Node::Str(s)) if s == "none" => Other::None,
            Some(Node::Str(s)) if s == "snake_case_column" => Other::SnakeCaseColumn,
            Some(node @ Node::Map(_)) => Other::Prefix(string(get(node, "prefix"), "prefix")?),
            _ => return Err("invalid other mapping".into()),
        };
        let add = get(&entry, "add").cloned();
        if let Some(node) = &add {
            let Node::Map(conditions) = node else {
                return Err("add must be a map".into());
            };
            for (key, _) in conditions {
                if field_status(kind, key.split('|').next().unwrap_or_default())
                    != FieldStatus::Known
                {
                    return Err(format!("invalid added field {key}"));
                }
            }
            crate::detection::parse(&Node::Map(vec![
                ("selection".into(), node.clone()),
                ("condition".into(), Node::Str("selection".into())),
            ]))
            .map_err(|e| e.to_string())?;
        }
        let keywords = get(&entry, "keywords")
            .map(|n| string(Some(n), "keywords"))
            .transpose()?;
        if keywords
            .as_ref()
            .is_some_and(|name| field_status(kind, name) != FieldStatus::Known)
        {
            return Err("invalid keyword field".into());
        }
        let select_by = get(&entry, "select_by")
            .map(|n| string(Some(n), "select_by"))
            .transpose()?;
        if select_by.is_some() && sysmon_event_id(kind).is_none() {
            return Err(format!("{kind:?} has no Sysmon event ID to select by"));
        }
        mappings.push(Mapping {
            logsource,
            kind,
            kind_name,
            os: get(&entry, "os")
                .map(|n| string(Some(n), "os"))
                .transpose()?,
            fields,
            fields_with,
            unmapped,
            other,
            add,
            keywords,
            select_by,
        });
    }
    Ok(mappings)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_loads_and_has_unique_logsource_kind_pairs() {
        let mappings = load().unwrap();
        assert_eq!(mappings.len(), 91);
        for (i, mapping) in mappings.iter().enumerate() {
            assert_eq!(crate::attrs::kind_name(mapping.kind), mapping.kind_name);
            assert!(
                !mappings
                    .iter()
                    .skip(i + 1)
                    .any(|other| other.matches(&mapping.logsource) && other.kind == mapping.kind)
            );
            if let Other::Prefix(prefix) = &mapping.other {
                assert!(crate::catalog_field_prefixes(mapping.kind).contains(&prefix.as_str()));
            }
        }
    }

    #[test]
    fn snake_case_exclusions_come_from_the_table_and_cover_aliases() {
        for mapping in MAPPINGS
            .iter()
            .filter(|m| matches!(m.other, Other::SnakeCaseColumn))
        {
            for name in ["AgentName", "AgentId", "LogonIdFull"] {
                assert!(mapping.unmapped.iter().any(|excluded| excluded == name));
                assert_eq!(mapping.field(name), None);
                assert_eq!(mapping.field(&snake_case(name)), None);
            }
            for name in ["AgentID", "Agent_Name", "Logon_IdFull", "logon_id"] {
                assert_eq!(mapping.field(name), None);
            }
        }
        // The generic snake-case rule itself does not exclude these columns.
        let mut mappings = load().unwrap();
        let mapping = mappings
            .iter_mut()
            .find(|m| m.kind_name == "process_create")
            .unwrap();
        mapping.unmapped.clear();
        assert_eq!(mapping.field("AgentName").as_deref(), Some("agent_name"));
    }
}

#[cfg(test)]
mod contract_tests {
    use std::collections::BTreeSet;

    use super::*;

    fn entry(
        product: Option<&str>,
        category: Option<&str>,
        service: Option<&str>,
        kind: &str,
    ) -> &'static Mapping {
        let keys = [
            ("product", product),
            ("category", category),
            ("service", service),
        ]
        .into_iter()
        .filter_map(|(k, v)| v.map(|v| (k.to_string(), Node::Str(v.to_string()))))
        .collect();
        let source = Node::Map(keys);
        let mapping = MAPPINGS
            .iter()
            .find(|m| m.matches(&source))
            .unwrap_or_else(|| panic!("missing {source:?}"));
        assert_eq!(mapping.kind_name, kind);
        assert_eq!(
            mapping.os.as_deref(),
            product.filter(|p| matches!(*p, "windows" | "linux" | "macos"))
        );
        mapping
    }

    fn fields(mapping: &Mapping, expected: &[(&str, &str)]) {
        let actual: BTreeSet<_> = mapping
            .fields
            .iter()
            .map(|(a, b)| (a.as_str(), b.as_str()))
            .collect();
        assert_eq!(actual, expected.iter().copied().collect());
        for (source, target) in expected {
            assert_eq!(mapping.field(source).as_deref(), Some(*target));
        }
    }

    fn add(mapping: &Mapping, expected: Option<&str>) {
        assert_eq!(mapping.add, expected.map(|s| yaml::load(s).unwrap()));
    }

    #[test]
    fn only_a_detection_using_the_stem_maps_the_query_to_what_follows_the_mark() {
        for category in ["proxy", "webserver"] {
            let mapping = entry(None, Some(category), None, "http");
            for (detection, query) in [
                ("{s: {cs-uri-query: x}, condition: s}", "uri"),
                ("{s: {cs-uri-stem: x}, condition: s}", "uri.query"),
                (
                    "{s: {cs-uri-query: x, cs-uri-stem|contains: y}, condition: s}",
                    "uri.query",
                ),
                (
                    "{s: {cs-uri-query: x}, t: [{c-uri: x}, {cs-uri-stem: null}], condition: s}",
                    "uri.query",
                ),
                (
                    "{s: {c-uri|fieldref: cs-uri-stem}, condition: s}",
                    "uri.query",
                ),
                // The name as a value, keyword or identifier uses no field.
                ("{s: {cs-uri-query: cs-uri-stem}, condition: s}", "uri"),
                ("{s: [cs-uri-stem], condition: s}", "uri"),
                (
                    "{cs-uri-stem: {cs-uri-query: x}, condition: cs-uri-stem}",
                    "uri",
                ),
            ] {
                let detection = yaml::load(detection).unwrap();
                let mapping = mapping.for_detection(&detection);
                assert_eq!(mapping.field("cs-uri-query").as_deref(), Some(query));
                assert_eq!(mapping.field("cs-uri-stem").as_deref(), Some("uri.path"));
                assert_eq!(mapping.field("cs-uri").as_deref(), Some("uri"));
            }
        }
    }

    #[test]
    fn network_mappings_cover_exact_fields_and_aliases() {
        let addresses = [
            ("src_ip", "orig_addr"),
            ("c-ip", "orig_addr"),
            ("dst_ip", "resp_addr"),
            ("s-ip", "resp_addr"),
            ("src_port", "orig_port"),
            ("dst_port", "resp_port"),
            ("s-port", "resp_port"),
        ];
        let zeek = [
            ("id.orig_h", "orig_addr"),
            ("id.resp_h", "resp_addr"),
            ("id.orig_p", "orig_port"),
            ("id.resp_p", "resp_port"),
        ];
        for category in ["proxy", "webserver"] {
            let mapping = entry(None, Some(category), None, "http");
            let mut expected = addresses.to_vec();
            expected.extend([
                ("c-uri", "uri"),
                ("cs-uri", "uri"),
                ("cs-uri-stem", "uri.path"),
                ("cs-uri-query", "uri"),
                ("cs-host", "host"),
                ("c-useragent", "user_agent"),
                ("cs-user-agent", "user_agent"),
                ("cs-method", "method"),
                ("cs-referrer", "referer"),
                ("cs-referer", "referer"),
                ("cs-cookie", "cookie"),
                ("sc-status", "status_code"),
            ]);
            fields(mapping, &expected);
            add(mapping, None);
            assert_eq!(
                mapping.fields_with,
                [(
                    "cs-uri-stem".to_string(),
                    vec![("cs-uri-query".to_string(), "uri.query".to_string())]
                )]
            );
        }
        for (service, kind, same, renamed) in [
            (
                "http",
                "http",
                vec![
                    "method",
                    "host",
                    "uri",
                    "user_agent",
                    "status_code",
                    "status_msg",
                    "username",
                    "password",
                ],
                Some(("referrer", "referer")),
            ),
            (
                "dns",
                "dns",
                vec!["query", "qtype", "qclass", "rcode", "trans_id"],
                Some(("answers", "answer")),
            ),
            ("ssl", "tls", vec!["server_name"], None),
            (
                "conn",
                "conn",
                vec![
                    "service",
                    "conn_state",
                    "orig_bytes",
                    "resp_bytes",
                    "orig_pkts",
                    "resp_pkts",
                ],
                None,
            ),
        ] {
            let mapping = entry(Some("zeek"), None, Some(service), kind);
            let mut expected = zeek.to_vec();
            expected.extend(same.iter().map(|s| (*s, *s)));
            expected.extend(renamed);
            if service == "http" {
                expected.extend([
                    ("client_header_names", "request_header_names"),
                    ("request_body_len", "request_len"),
                ]);
            }
            fields(mapping, &expected);
            add(mapping, None);
        }
        let mapping = entry(None, Some("dns"), None, "dns");
        let mut expected = addresses.to_vec();
        expected.extend([("query", "query"), ("answer", "answer")]);
        fields(mapping, &expected);
        fields(entry(None, Some("firewall"), None, "conn"), &addresses);
    }

    #[test]
    fn sysmon_triples_snake_case_exceptions_and_unsupported_log_sources() {
        let expected = [
            ("process_creation", "process_create"),
            ("file_change", "file_create_time"),
            ("network_connection", "network_connect"),
            ("process_termination", "process_terminate"),
            ("driver_load", "driver_load"),
            ("image_load", "image_load"),
            ("create_remote_thread", "create_remote_thread"),
            ("raw_access_thread", "raw_access_read"),
            ("process_access", "process_access"),
            ("file_event", "file_create"),
            ("registry_add", "registry_object_add_del"),
            ("registry_delete", "registry_object_add_del"),
            ("registry_set", "registry_value_set"),
            ("registry_rename", "registry_key_rename"),
            ("create_stream_hash", "file_create_stream_hash"),
            ("pipe_created", "pipe_event"),
            ("dns_query", "dns_query"),
            ("file_delete", "file_delete"),
            ("file_delete_detected", "file_delete_detected"),
            ("process_tampering", "process_tamper"),
        ];
        for (category, kind) in expected {
            let mapping = entry(Some("windows"), Some(category), None, kind);
            assert!(matches!(mapping.other, Other::SnakeCaseColumn));
            for name in [
                "LogonId",
                "GrantedAccess",
                "CreationUtcTime",
                "PreviousCreationUtcTime",
                "AgentName",
                "AgentId",
                "LogonIdFull",
            ] {
                assert_eq!(mapping.field(name), None);
            }
            for name in ["RulecUnknownField", "Endpoint"] {
                assert_eq!(mapping.field(name), None);
            }
            if catalog_fields(mapping.kind).unwrap().contains(&"image") {
                assert_eq!(mapping.field("Image").as_deref(), Some("image"));
            }
            if catalog_fields(mapping.kind)
                .unwrap()
                .contains(&"target_filename")
            {
                assert_eq!(
                    mapping.field("TargetFilename").as_deref(),
                    Some("target_filename")
                );
            }
            add(
                mapping,
                match category {
                    "registry_add" => Some("event_type: CreateKey"),
                    "registry_delete" => Some("event_type: [DeleteKey, DeleteValue]"),
                    _ => None,
                },
            );
        }
        for (category, kind) in expected.into_iter().filter(|(c, _)| {
            [
                "process_creation",
                "process_termination",
                "network_connection",
                "file_event",
                "file_delete",
                "raw_access_thread",
            ]
            .contains(c)
        }) {
            let mapping = entry(Some("linux"), Some(category), None, kind);
            assert!(matches!(mapping.other, Other::SnakeCaseColumn));
            add(mapping, None);
        }
        assert_eq!(
            entry(
                Some("windows"),
                Some("process_tampering"),
                None,
                "process_tamper"
            )
            .field("Type")
            .as_deref(),
            Some("tamper_type")
        );
        assert_eq!(
            entry(
                Some("windows"),
                Some("process_creation"),
                None,
                "process_create"
            )
            .field("CommandLine")
            .as_deref(),
            Some("command_line")
        );
        assert_eq!(
            entry(
                Some("windows"),
                Some("network_connection"),
                None,
                "network_connect"
            )
            .field("SourceIp")
            .as_deref(),
            Some("source_ip")
        );
        for logsource in [
            "product: windows\ncategory: registry_event",
            "product: windows\ncategory: wmi_event",
            "product: windows\ncategory: clipboard_capture",
            "product: windows\ncategory: file_executable_detected",
            "product: linux\ncategory: image_load",
            "product: windows\ncategory: process_creation\nservice: sysmon",
        ] {
            let node = yaml::load(logsource).unwrap();
            assert!(!MAPPINGS.iter().any(|m| m.matches(&node)), "{logsource}");
        }
        for (category, kinds) in [
            (
                "sysmon_status",
                &["sysmon_service_state_change", "sysmon_config_change"][..],
            ),
            ("sysmon_error", &["sysmon_error"][..]),
        ] {
            let node = yaml::load(&format!("product: windows\ncategory: {category}")).unwrap();
            let mappings: Vec<_> = MAPPINGS.iter().filter(|m| m.matches(&node)).collect();
            assert_eq!(
                mappings
                    .iter()
                    .map(|m| m.kind_name.as_str())
                    .collect::<Vec<_>>(),
                kinds
            );
            entry(Some("windows"), Some(category), None, kinds[0]);
            for mapping in mappings {
                assert_eq!(mapping.os.as_deref(), Some("windows"));
                assert!(matches!(mapping.other, Other::SnakeCaseColumn));
                assert_eq!(mapping.keywords.as_deref(), Some("event_title"));
                assert!(mapping.select_by.is_none());
                assert!(mapping.fields.is_empty());
                add(mapping, None);
                assert_eq!(mapping.field("EventID").as_deref(), Some("event_id"));
                for name in [
                    "LogonId",
                    "GrantedAccess",
                    "CreationUtcTime",
                    "PreviousCreationUtcTime",
                    "AgentName",
                    "AgentId",
                    "LogonIdFull",
                ] {
                    assert_eq!(mapping.field(name), None);
                }
                let columns: &[(&str, &str)] = match mapping.kind {
                    RawEventKind::SysmonServiceStateChange => &[
                        ("State", "state"),
                        ("Version", "version"),
                        ("SchemaVersion", "schema_version"),
                    ],
                    RawEventKind::SysmonConfigChange => &[
                        ("Configuration", "configuration"),
                        ("ConfigurationFileHash", "configuration_file_hash"),
                    ],
                    _ => &[("ID", "id"), ("Description", "description")],
                };
                for (source, target) in columns {
                    assert_eq!(mapping.field(source).as_deref(), Some(*target));
                }
                for name in ["State", "Configuration", "Description", "Image"] {
                    if !columns.iter().any(|(source, _)| *source == name) {
                        assert_eq!(mapping.field(name), None, "{name}");
                    }
                }
            }
        }
        // definition and other descriptive keys do not participate in matching.
        let node = yaml::load("product: windows\ncategory: process_creation\ndefinition: ignored")
            .unwrap();
        assert!(MAPPINGS.iter().any(|m| m.matches(&node)));
    }

    #[test]
    fn sysmon_service_selects_one_kind_per_event_id() {
        let logsource = yaml::load("product: windows\nservice: sysmon").unwrap();
        let mappings: Vec<_> = MAPPINGS.iter().filter(|m| m.matches(&logsource)).collect();
        assert_eq!(mappings.len(), 22);
        let mut ids = BTreeSet::new();
        for mapping in &mappings {
            let id = sysmon_event_id(mapping.kind).unwrap();
            assert!(ids.insert(id));
            assert_eq!(mapping.os.as_deref(), Some("windows"));
            assert!(matches!(mapping.other, Other::SnakeCaseColumn));
            assert_eq!(mapping.select_by.as_deref(), Some("EventID"));
            assert!(mapping.keywords.is_none());
            add(mapping, None);
            assert_eq!(mapping.field("EventID").as_deref(), Some("event_id"));
            assert_eq!(
                mapping.unmapped,
                [
                    "LogonId",
                    "GrantedAccess",
                    "CreationUtcTime",
                    "PreviousCreationUtcTime",
                    "AgentName",
                    "AgentId",
                    "LogonIdFull"
                ]
            );
            // The same names map as in the kind's category entry, if any.
            if let Some(category) = MAPPINGS.iter().find(|m| {
                m.kind == mapping.kind
                    && m.select_by.is_none()
                    && get(&m.logsource, "product").and_then(text) == Some("windows")
            }) {
                assert_eq!(category.fields, mapping.fields);
                for name in ["Image", "CommandLine", "Type", "TargetFilename", "State"] {
                    assert_eq!(category.field(name), mapping.field(name), "{name}");
                }
            }
        }
        let selected = |detection: &str| -> Vec<&str> {
            let node = yaml::load(detection).unwrap();
            mappings
                .iter()
                .filter(|m| m.selects(&node).unwrap())
                .map(|m| m.kind_name.as_str())
                .collect()
        };
        // An unsupported modifier is the same reason for every entry.
        let rejected = |detection: &str| -> String {
            let node = yaml::load(detection).unwrap();
            let reasons: BTreeSet<_> = mappings
                .iter()
                .map(|m| m.selects(&node).unwrap_err())
                .collect();
            assert_eq!(reasons.len(), 1, "{detection}");
            reasons.into_iter().next().unwrap()
        };
        for (id, kind) in [
            (4, "sysmon_service_state_change"),
            (16, "sysmon_config_change"),
            (25, "process_tamper"),
            (255, "sysmon_error"),
            (1, "process_create"),
            (22, "dns_query"),
        ] {
            assert_eq!(
                selected(&format!(
                    "selection: {{EventID: {id}}}\ncondition: selection"
                )),
                [kind]
            );
            assert_eq!(
                selected(&format!(
                    "selection: {{EventID: '{id}'}}\ncondition: selection"
                )),
                [kind]
            );
        }
        assert_eq!(
            selected("selection: {EventID: [4, 16]}\ncondition: selection"),
            ["sysmon_service_state_change", "sysmon_config_change"]
        );
        // Every search identifier counts, including a list of maps and one
        // the condition does not use.
        assert_eq!(
            selected("a: [{EventID: 25}, {Image: x}]\nb: {EventID|gte: 255}\nc: [x]\ncondition: a"),
            ["process_tamper", "sysmon_error"]
        );
        // Comparisons select every known ID on their side, and a list of
        // comparison values selects the IDs any of them does.
        assert_eq!(
            selected("selection: {EventID|gte: 22}\ncondition: selection"),
            [
                "dns_query",
                "file_delete",
                "process_tamper",
                "file_delete_detected",
                "sysmon_error"
            ]
        );
        assert_eq!(
            selected("selection: {EventID|gt: 23}\ncondition: selection"),
            ["process_tamper", "file_delete_detected", "sysmon_error"]
        );
        assert_eq!(
            selected("selection: {EventID|lt: 3}\ncondition: selection"),
            ["process_create", "file_create_time"]
        );
        assert_eq!(
            selected("selection: {EventID|lte: 2}\ncondition: selection"),
            ["process_create", "file_create_time"]
        );
        assert_eq!(
            selected("selection: {EventID|gte: [255, 26]}\ncondition: selection"),
            ["file_delete_detected", "sysmon_error"]
        );
        assert_eq!(
            selected("a: {EventID|lte: 1}\nb: {EventID: 16}\ncondition: a or b"),
            ["process_create", "sysmon_config_change"]
        );
        // Conditions in one map are an AND; separate maps are an OR.
        assert_eq!(
            selected("selection: {EventID|gt: 3, EventID|lt: 6}\ncondition: selection"),
            ["sysmon_service_state_change", "process_terminate"]
        );
        assert_eq!(
            selected(
                "selection: [{EventID|gte: 25, EventID: [1, 26]}, {EventID|lte: 1, Image: x}]\ncondition: selection"
            ),
            ["process_create", "file_delete_detected"]
        );
        for (detection, why) in [
            (
                "selection: {EventID|contains: '1'}\ncondition: selection",
                "unsupported_event_id_modifier:contains",
            ),
            (
                "selection: {EventID|gte|all: [1, 2]}\ncondition: selection",
                "unsupported_event_id_modifier:all",
            ),
            (
                "selection: {EventID|cased|gte: 1}\ncondition: selection",
                "unsupported_event_id_modifier:cased",
            ),
            (
                "a: {EventID: 4}\nb: {EventID|re: '^1$', EventID|neq: 2}\ncondition: a",
                "unsupported_event_id_modifier:re",
            ),
            (
                "selection: {EventID|exists: true}\ncondition: selection",
                "unsupported_event_id_modifier:exists",
            ),
        ] {
            assert_eq!(rejected(detection), why);
        }
        for detection in [
            "selection: {EventID|gt: 255}\ncondition: selection",
            "selection: {EventID|lt: 1}\ncondition: selection",
            "selection: {EventID|gte: '1'}\ncondition: selection",
            "selection: {EventID|gt: 17, EventID|lt: 22}\ncondition: selection",
            "selection: {EventID: 27}\ncondition: selection",
            "selection: {EventID: [18, 19, 24, 27, 28, 29]}\ncondition: selection",
            "selection: {Image: x}\ncondition: selection",
            "selection: {EventIDs: 4, Event_ID: 16}\ncondition: selection",
            "selection: ['Sysmon config state changed']\ncondition: selection",
        ] {
            assert!(selected(detection).is_empty(), "{detection}");
        }
        // Entries without select_by select every detection.
        let node = yaml::load("selection: {Image: x}\ncondition: selection").unwrap();
        assert!(
            MAPPINGS
                .iter()
                .filter(|m| m.select_by.is_none())
                .all(|m| m.selects(&node) == Ok(true))
        );
    }

    #[test]
    fn windows_event_log_channels_categories_and_dynamic_fields() {
        let services = [
            ("security", "Security"),
            ("system", "System"),
            ("application", "Application"),
            ("powershell", "Microsoft-Windows-PowerShell/Operational"),
            ("powershell-classic", "Windows PowerShell"),
            (
                "windefend",
                "Microsoft-Windows-Windows Defender/Operational",
            ),
            (
                "taskscheduler",
                "Microsoft-Windows-TaskScheduler/Operational",
            ),
            ("wmi", "Microsoft-Windows-WMI-Activity/Operational"),
            ("dns-server", "DNS Server"),
            (
                "driver-framework",
                "Microsoft-Windows-DriverFrameworks-UserMode/Operational",
            ),
            ("bits-client", "Microsoft-Windows-Bits-Client/Operational"),
            (
                "codeintegrity-operational",
                "Microsoft-Windows-CodeIntegrity/Operational",
            ),
            (
                "firewall-as",
                "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall",
            ),
            ("ntlm", "Microsoft-Windows-NTLM/Operational"),
            (
                "terminalservices-localsessionmanager",
                "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
            ),
        ];
        let expected = [
            ("EventID", "event_id"),
            ("Channel", "channel"),
            ("Provider_Name", "provider"),
            ("Computer", "computer"),
            ("Level", "level"),
            ("Task", "task"),
            ("Opcode", "opcode"),
            ("Version", "version"),
            ("EventRecordID", "record_id"),
        ];
        for (service, channel) in services {
            let mapping = entry(
                Some("windows"),
                None,
                Some(service),
                "endpoint_windows_event_log",
            );
            add(mapping, Some(&format!("channel: '{channel}'")));
            fields(mapping, &expected);
            assert_eq!(mapping.field("Keywords"), None);
            assert_eq!(
                mapping.field("CommandLine").as_deref(),
                Some("event_data.CommandLine")
            );
        }
        // Sysmon's channel arrives only as Sysmon kinds.
        let sysmon = yaml::load("product: windows\nservice: sysmon").unwrap();
        assert!(
            !MAPPINGS
                .iter()
                .any(|m| m.matches(&sysmon) && m.kind == RawEventKind::WindowsEventLog)
        );
        for (category, event_id) in [
            ("ps_module", 4103),
            ("ps_script", 4104),
            ("ps_classic_start", 400),
            ("ps_classic_provider_start", 600),
            ("ps_classic_script", 800),
        ] {
            let mapping = entry(
                Some("windows"),
                Some(category),
                None,
                "endpoint_windows_event_log",
            );
            let channels = if category.starts_with("ps_classic_") {
                "'Windows PowerShell'"
            } else {
                "['Microsoft-Windows-PowerShell/Operational', 'PowerShellCore/Operational']"
            };
            add(
                mapping,
                Some(&format!("channel: {channels}\nevent_id: {event_id}")),
            );
            fields(mapping, &expected);
            assert_eq!(
                mapping.field("Data").as_deref(),
                if category.starts_with("ps_classic_") {
                    None
                } else {
                    Some("event_data.Data")
                }
            );
            assert_eq!(mapping.field("Keywords"), None);
        }
    }

    #[test]
    fn amsi_ps_script_mapping_has_exact_contract() {
        let mapping = MAPPINGS
            .iter()
            .find(|m| m.kind_name == "endpoint_amsi")
            .unwrap();
        assert_eq!(
            mapping.logsource,
            yaml::load("product: windows\ncategory: ps_script").unwrap()
        );
        assert_eq!(mapping.os.as_deref(), Some("windows"));
        fields(mapping, &[("ScriptBlockText", "content_text")]);
        add(mapping, Some("app_family: powershell"));
        assert!(mapping.keywords.is_none());
        assert!(matches!(mapping.other, Other::None));
        assert_eq!(
            mapping.unmapped,
            [
                "EventID",
                "Channel",
                "Provider_Name",
                "Path",
                "ScriptBlockId",
                "MessageNumber",
                "MessageTotal"
            ]
        );
        for name in &mapping.unmapped {
            assert_eq!(mapping.field(name), None);
        }
    }

    #[test]
    fn journald_and_auditd_have_only_the_specified_mappings() {
        for (service, condition) in [
            (None, None),
            (Some("syslog"), None),
            (Some("auth"), Some("fields.SYSLOG_FACILITY: ['4', '10']")),
            (Some("cron"), Some("fields.SYSLOG_FACILITY: '9'")),
            (
                Some("sshd"),
                Some("fields.SYSLOG_IDENTIFIER: [sshd, sshd-session]"),
            ),
            (Some("sudo"), Some("fields.SYSLOG_IDENTIFIER: sudo")),
            (Some("vsftpd"), Some("fields.SYSLOG_IDENTIFIER: vsftpd")),
            (
                Some("clamav"),
                Some("fields.SYSLOG_IDENTIFIER: [clamd, freshclam]"),
            ),
        ] {
            let mapping = entry(Some("linux"), None, service, "endpoint_journald");
            assert_eq!(mapping.keywords.as_deref(), Some("fields.MESSAGE"));
            assert!(matches!(mapping.other, Other::None));
            assert!(mapping.fields.is_empty());
            assert_eq!(mapping.field("MESSAGE"), None);
            add(mapping, condition);
        }
        let mapping = entry(Some("linux"), None, Some("auditd"), "endpoint_auditd");
        fields(mapping, &[("type", "record_type")]);
        assert_eq!(mapping.field("a0").as_deref(), Some("fields.a0"));
        assert!(mapping.keywords.is_none());
        add(mapping, None);
        // Network, Windows Sysmon categories, Sysmon status and error,
        // Sysmon service, Linux Sysmon categories, Windows event logs and
        // AMSI, journald, auditd, macOS.
        assert_eq!(MAPPINGS.len(), 8 + 20 + 3 + 22 + 6 + 21 + 8 + 1 + 2);
    }

    #[test]
    fn macos_mappings_have_exact_contracts() {
        for (category, kind, expected, condition) in [
            (
                "process_creation",
                "endpoint_macos_process_exec",
                &[
                    ("Image", "image"),
                    ("CommandLine", "command_line"),
                    ("ParentImage", "parent_image"),
                    ("ParentCommandLine", "parent_command_line"),
                    ("CurrentDirectory", "current_directory"),
                    ("User", "user"),
                ][..],
                "action: exec",
            ),
            (
                "file_event",
                "endpoint_macos_file",
                &[
                    ("Image", "image"),
                    ("TargetFilename", "target_filename"),
                    ("User", "user"),
                ][..],
                "action: [create, rename]",
            ),
        ] {
            let mapping = entry(Some("macos"), Some(category), None, kind);
            fields(mapping, expected);
            add(mapping, Some(condition));
            assert!(matches!(mapping.other, Other::None));
            assert!(mapping.unmapped.is_empty());
            assert!(mapping.keywords.is_none());
            for name in ["OriginalFileName", "Hashes", "action", "image"] {
                assert_eq!(mapping.field(name), None);
            }
        }
        let macos = MAPPINGS
            .iter()
            .filter(|m| get(&m.logsource, "product").and_then(text) == Some("macos"));
        assert_eq!(macos.count(), 2);
    }
}
