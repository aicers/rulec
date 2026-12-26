//! The field catalog: names supplied by the network and host
//! [`Event`](crate::Event) implementations.

use giganto_client::RawEventKind;

use crate::rule::Rule;

/// The connection fields every network record has.
macro_rules! connection_fields {
    ($($rest:literal),* $(,)?) => {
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
            $($rest),*
        ]
    };
}

/// The fields of a macOS record: its own leading fields, then the process
/// fields every macOS record has, then the rest of its own.
macro_rules! macos_fields {
    ([$($first:literal),*], [$($rest:literal),* $(,)?]) => {
        &[
            $($first,)*
            "process_id",
            "image",
            "signing_id",
            "team_id",
            "platform_binary",
            "user_id",
            "user",
            $($rest),*
        ]
    };
}

/// The fields of a `Conn` record.
const CONN: &[&str] = connection_fields!["conn_state", "service", "orig_bytes", "resp_bytes",];

/// The DNS rule fields, including answer-section-only `answer` and `ttl`.
///
/// These two fields come from `Dns::answer_texts()` and `Dns::answer_ttls()`;
/// the new DNS structural columns are not rule fields.
const DNS: &[&str] = connection_fields![
    "query", "answer", "trans_id", "rtt", "qclass", "qtype", "rcode", "aa_flag", "tc_flag",
    "rd_flag", "ra_flag", "ttl",
];

/// The fields of an `Http` record, then its derived fields.
const HTTP: &[&str] = connection_fields![
    "method",
    "host",
    "uri",
    "referer",
    "version",
    "user_agent",
    "request_len",
    "response_len",
    "status_code",
    "status_msg",
    "username",
    "password",
    "cookie",
    "content_encoding",
    "content_type",
    "cache_control",
    "filenames",
    "mime_types",
    "body",
    "state",
    "request_header_names",
    "accept",
    "connection",
    "accept_encoding",
    "accept_language",
    "pragma",
    "uri.normalized",
    "uri.path",
    "uri.query",
    "host.normalized",
    "body.request",
    "body.response",
    "header_names.joined",
    "header_block",
];

/// The fields of a `Tls` record, then its derived fields.
const TLS: &[&str] = connection_fields![
    "server_name",
    "alpn_protocol",
    "ja3",
    "version",
    "client_cipher_suites",
    "client_extensions",
    "cipher",
    "extensions",
    "ja3s",
    "serial",
    "subject_country",
    "subject_org_name",
    "subject_common_name",
    "validity_not_before",
    "validity_not_after",
    "subject_alt_name",
    "issuer_country",
    "issuer_org_name",
    "issuer_org_unit_name",
    "issuer_common_name",
    "last_alert",
    "ja4",
    "subject.joined",
    "issuer.joined",
];

/// The fields of an `Ssh` record, then its derived fields.
const SSH: &[&str] = connection_fields![
    "client",
    "server",
    "cipher_alg",
    "mac_alg",
    "compression_alg",
    "kex_alg",
    "host_key_alg",
    "hassh_algorithms",
    "hassh",
    "hassh_server_algorithms",
    "hassh_server",
    "client_shka",
    "server_shka",
    "client.proto",
    "client.software",
    "server.proto",
    "server.software",
];

/// The rule fields of an `Smb` record.
const SMB: &[&str] = connection_fields!["command", "path", "service", "file_name", "file_size"];

/// The rule fields of an `Rdp` record.
const RDP: &[&str] = connection_fields!["cookie"];

/// The rule fields of an `Ldap` record. `argument` can hold a password, so
/// it must stay out.
const LDAP: &[&str] = connection_fields!["version", "result", "diagnostic_message", "object"];

/// The rule fields of a `Kerberos` record.
const KERBEROS: &[&str] = connection_fields![
    "msg_type",
    "error_code",
    "client_realm",
    "cname",
    "realm",
    "sname",
    "ticket_etype",
];

/// The rule fields of an `Ntlm` record.
const NTLM: &[&str] = connection_fields!["username", "hostname", "domainname", "success"];

/// The rule fields of a `DceRpc` record: `operation`, made from `context`
/// and `request`.
const DCE_RPC: &[&str] = connection_fields!["operation"];

/// The rule fields of an `Ftp` record. `password` must stay out.
const FTP: &[&str] = connection_fields![
    "user",
    "commands.command",
    "commands.reply_code",
    "commands.file",
    "commands.file_size",
];

const PROCESS_CREATE: &[&str] = &[
    "agent_name",
    "agent_id",
    "process_guid",
    "process_id",
    "image",
    "file_version",
    "description",
    "product",
    "company",
    "original_file_name",
    "command_line",
    "current_directory",
    "user",
    "logon_guid",
    "logon_id",
    "terminal_session_id",
    "integrity_level",
    "hashes",
    "parent_process_guid",
    "parent_process_id",
    "parent_image",
    "parent_command_line",
    "parent_user",
    "logon_id_full",
    "event_id",
];

const FILE_CREATION_TIME_CHANGED: &[&str] = &[
    "agent_name",
    "agent_id",
    "process_guid",
    "process_id",
    "image",
    "target_filename",
    "creation_utc_time",
    "previous_creation_utc_time",
    "user",
    "event_id",
];

const NETWORK_CONNECTION: &[&str] = &[
    "agent_name",
    "agent_id",
    "process_guid",
    "process_id",
    "image",
    "user",
    "protocol",
    "initiated",
    "source_is_ipv6",
    "source_ip",
    "source_hostname",
    "source_port",
    "source_port_name",
    "destination_is_ipv6",
    "destination_ip",
    "destination_hostname",
    "destination_port",
    "destination_port_name",
    "event_id",
];

const PROCESS_TERMINATED: &[&str] = &[
    "agent_name",
    "agent_id",
    "process_guid",
    "process_id",
    "image",
    "user",
    "event_id",
];

const IMAGE_LOADED: &[&str] = &[
    "agent_name",
    "agent_id",
    "process_guid",
    "process_id",
    "image",
    "image_loaded",
    "file_version",
    "description",
    "product",
    "company",
    "original_file_name",
    "hashes",
    "signed",
    "signature",
    "signature_status",
    "user",
    "event_id",
];

const FILE_CREATE: &[&str] = &[
    "agent_name",
    "agent_id",
    "process_guid",
    "process_id",
    "image",
    "target_filename",
    "creation_utc_time",
    "user",
    "event_id",
];

const REGISTRY_VALUE_SET: &[&str] = &[
    "agent_name",
    "agent_id",
    "event_type",
    "process_guid",
    "process_id",
    "image",
    "target_object",
    "details",
    "user",
    "event_id",
];

const REGISTRY_KEY_VALUE_RENAME: &[&str] = &[
    "agent_name",
    "agent_id",
    "event_type",
    "process_guid",
    "process_id",
    "image",
    "target_object",
    "new_name",
    "user",
    "event_id",
];

const FILE_CREATE_STREAM_HASH: &[&str] = &[
    "agent_name",
    "agent_id",
    "process_guid",
    "process_id",
    "image",
    "target_filename",
    "creation_utc_time",
    "hash",
    "contents",
    "user",
    "event_id",
];

const PIPE_EVENT: &[&str] = &[
    "agent_name",
    "agent_id",
    "event_type",
    "process_guid",
    "process_id",
    "pipe_name",
    "image",
    "user",
    "event_id",
];

const DNS_EVENT: &[&str] = &[
    "agent_name",
    "agent_id",
    "process_guid",
    "process_id",
    "query_name",
    "query_status",
    "query_results",
    "image",
    "user",
    "event_id",
];

const FILE_DELETE: &[&str] = &[
    "agent_name",
    "agent_id",
    "process_guid",
    "process_id",
    "user",
    "image",
    "target_filename",
    "hashes",
    "is_executable",
    "archived",
    "event_id",
];

const PROCESS_TAMPERING: &[&str] = &[
    "agent_name",
    "agent_id",
    "process_guid",
    "process_id",
    "image",
    "tamper_type",
    "user",
    "event_id",
];

const FILE_DELETE_DETECTED: &[&str] = &[
    "agent_name",
    "agent_id",
    "process_guid",
    "process_id",
    "user",
    "image",
    "target_filename",
    "hashes",
    "is_executable",
    "event_id",
];

const DRIVER_LOAD: &[&str] = &[
    "agent_name",
    "agent_id",
    "image_loaded",
    "hashes",
    "signed",
    "signature",
    "signature_status",
    "event_id",
];

const CREATE_REMOTE_THREAD: &[&str] = &[
    "agent_name",
    "agent_id",
    "source_process_guid",
    "source_process_id",
    "source_image",
    "target_process_guid",
    "target_process_id",
    "target_image",
    "new_thread_id",
    "start_address",
    "start_module",
    "start_function",
    "source_user",
    "target_user",
    "event_id",
];

const RAW_ACCESS_READ: &[&str] = &[
    "agent_name",
    "agent_id",
    "process_guid",
    "process_id",
    "image",
    "device",
    "user",
    "event_id",
];

const PROCESS_ACCESS: &[&str] = &[
    "agent_name",
    "agent_id",
    "source_process_guid",
    "source_process_id",
    "source_thread_id",
    "source_image",
    "target_process_guid",
    "target_process_id",
    "target_image",
    "granted_access",
    "call_trace",
    "source_user",
    "target_user",
    "event_id",
];

const REGISTRY_OBJECT_ADD_DEL: &[&str] = &[
    "agent_name",
    "agent_id",
    "event_type",
    "process_guid",
    "process_id",
    "image",
    "target_object",
    "user",
    "event_id",
];

const WINDOWS_EVENT_LOG: &[&str] = &[
    "channel",
    "provider",
    "event_id",
    "version",
    "level",
    "task",
    "opcode",
    "keywords",
    "record_id",
    "computer",
    "user_sid",
    "user_data_xml",
];

const AMSI: &[&str] = &[
    "app_name",
    "app_family",
    "content_name",
    "session",
    "process_id",
    "process_start_time",
    "process_image",
    "user_sid",
    "content_state",
    "content_text",
    "content_bytes",
    "original_size",
    "truncated",
    "content_sha256",
    "stored_sha256",
    "suppressed_count",
    "provider_dropped",
];

const ETW: &[&str] = &[
    "provider",
    "provider_guid",
    "event_id",
    "version",
    "level",
    "opcode",
    "task",
    "keywords",
    "process_id",
    "thread_id",
    "process_start_time",
    "process_image",
];

const SYSMON_SERVICE_STATE_CHANGE: &[&str] = &[
    "agent_name",
    "agent_id",
    "state",
    "version",
    "schema_version",
    "event_id",
    "event_title",
];

const SYSMON_CONFIG_CHANGE: &[&str] = &[
    "agent_name",
    "agent_id",
    "configuration",
    "configuration_file_hash",
    "event_id",
    "event_title",
];

const SYSMON_ERROR: &[&str] = &[
    "agent_name",
    "agent_id",
    "id",
    "description",
    "event_id",
    "event_title",
];

const MACOS_PROCESS_EXEC: &[&str] = macos_fields!(
    ["action"],
    [
        "command_line",
        "args",
        "args_truncated",
        "current_directory",
        "script_path",
        "tty",
        "cdhash",
        "sha256",
        "quarantined",
        "previous_process_key",
        "parent_process_key",
        "parent_process_id",
        "parent_image",
        "parent_command_line",
        "responsible_process_key",
        "responsible_image",
    ]
);

const MACOS_PROCESS_EXIT: &[&str] = macos_fields!(["action"], ["exit_code", "signal"]);

const MACOS_FILE: &[&str] = macos_fields!(["action"], ["target_filename", "previous_filename"]);

const MACOS_NETWORK: &[&str] = macos_fields!(
    ["action", "flow_id"],
    [
        "via_process_id",
        "via_image",
        "protocol",
        "initiated",
        "local_ip",
        "local_port",
        "remote_ip",
        "remote_port",
        "remote_hostname",
        "dns_query",
        "dns_count",
        "ended_at",
        "bytes_in",
        "bytes_out",
    ]
);

/// The fixed fields of a `MacosEvent` record; its own `fields` are read by
/// the `fields.` prefix.
const MACOS_EVENT: &[&str] = macos_fields!(["senta_kind", "event"], ["submitter_image"]);

/// Returns the Sysmon event ID of a Sysmon `kind`, or `None` if the kind is
/// not one of the 22 Sysmon kinds.
///
/// The ID is the kind's number less 30, except `SysmonError` (285), whose
/// Sysmon event ID is 255.
pub(crate) fn sysmon_event_id(kind: RawEventKind) -> Option<u8> {
    const SYSMON_ERROR_EVENT_ID: u8 = 255;
    const SYSMON_KIND_OFFSET: u32 = 30;

    match kind {
        RawEventKind::SysmonError => Some(SYSMON_ERROR_EVENT_ID),
        RawEventKind::ProcessCreate
        | RawEventKind::FileCreateTime
        | RawEventKind::NetworkConnect
        | RawEventKind::SysmonServiceStateChange
        | RawEventKind::ProcessTerminate
        | RawEventKind::DriverLoad
        | RawEventKind::ImageLoad
        | RawEventKind::CreateRemoteThread
        | RawEventKind::RawAccessRead
        | RawEventKind::ProcessAccess
        | RawEventKind::FileCreate
        | RawEventKind::RegistryObjectAddDel
        | RawEventKind::RegistryValueSet
        | RawEventKind::RegistryKeyRename
        | RawEventKind::FileCreateStreamHash
        | RawEventKind::SysmonConfigChange
        | RawEventKind::PipeEvent
        | RawEventKind::DnsQuery
        | RawEventKind::FileDelete
        | RawEventKind::ProcessTamper
        | RawEventKind::FileDeleteDetected => u32::from(kind)
            .checked_sub(SYSMON_KIND_OFFSET)
            .and_then(|id| u8::try_from(id).ok()),
        _ => None,
    }
}

/// Returns the Sysmon event title of a Sysmon `kind` that has the derived
/// `event_title` field, or `None` for any other kind.
pub(crate) fn sysmon_event_title(kind: RawEventKind) -> Option<&'static str> {
    match kind {
        RawEventKind::SysmonServiceStateChange => Some("Sysmon service state changed"),
        RawEventKind::SysmonConfigChange => Some("Sysmon config state changed"),
        RawEventKind::SysmonError => Some("Error report"),
        _ => None,
    }
}

/// Returns the field names of `kind` in the catalog, or `None` if the
/// catalog has no entry for the kind.
///
/// The names are the record's column names, then its derived fields, in
/// that order, except DNS retains `answer` and `ttl` in their catalog positions.
/// These come only from `Dns::answer_texts()` and `Dns::answer_ttls()`;
/// `ad_flag`, `cd_flag`, `answers`, `authorities`, `additionals` and `edns`
/// are not rule fields. Neither are `continued`, `orig_missed_bytes` and
/// `resp_missed_bytes` of `Conn`, `file_sha256` and `omitted_files` of
/// `Http`, and `origin`, with the columns inside it, of every network kind.
/// `smb`, `rdp`, `ldap`, `kerberos`, `ntlm`, `dce_rpc` and `ftp` have only
/// the connection fields and the fields the [crate documentation](crate#fields)
/// lists; their other columns, `password` of `Ftp` and `argument` of `Ldap`
/// among them, are not rule fields.
/// Every Sysmon kind's derived field is `event_id`; the service state,
/// config change and error kinds also have `event_title`.
/// The catalog covers the twelve network kinds `conn`, `dns`, `http`, `tls`,
/// `ssh`, `smb`, `rdp`, `ldap`, `kerberos`, `ntlm`, `dce_rpc` and `ftp`, every
/// Sysmon kind, Windows event logs, journald, auditd, AMSI, ETW and the five
/// macOS kinds. Dynamic names are described by [`catalog_field_prefixes`].
/// Host columns exclude `endpoint`; ETW also excludes its `properties`
/// container from the fixed columns, and `MacosEvent` its `fields` container.
#[must_use]
pub fn catalog_fields(kind: RawEventKind) -> Option<&'static [&'static str]> {
    match kind {
        RawEventKind::Conn => Some(CONN),
        RawEventKind::Dns => Some(DNS),
        RawEventKind::Http => Some(HTTP),
        RawEventKind::Tls => Some(TLS),
        RawEventKind::Ssh => Some(SSH),
        RawEventKind::Smb => Some(SMB),
        RawEventKind::Rdp => Some(RDP),
        RawEventKind::Ldap => Some(LDAP),
        RawEventKind::Kerberos => Some(KERBEROS),
        RawEventKind::Ntlm => Some(NTLM),
        RawEventKind::DceRpc => Some(DCE_RPC),
        RawEventKind::Ftp => Some(FTP),
        RawEventKind::ProcessCreate => Some(PROCESS_CREATE),
        RawEventKind::FileCreateTime => Some(FILE_CREATION_TIME_CHANGED),
        RawEventKind::NetworkConnect => Some(NETWORK_CONNECTION),
        RawEventKind::ProcessTerminate => Some(PROCESS_TERMINATED),
        RawEventKind::ImageLoad => Some(IMAGE_LOADED),
        RawEventKind::FileCreate => Some(FILE_CREATE),
        RawEventKind::RegistryValueSet => Some(REGISTRY_VALUE_SET),
        RawEventKind::RegistryKeyRename => Some(REGISTRY_KEY_VALUE_RENAME),
        RawEventKind::FileCreateStreamHash => Some(FILE_CREATE_STREAM_HASH),
        RawEventKind::PipeEvent => Some(PIPE_EVENT),
        RawEventKind::DnsQuery => Some(DNS_EVENT),
        RawEventKind::FileDelete => Some(FILE_DELETE),
        RawEventKind::ProcessTamper => Some(PROCESS_TAMPERING),
        RawEventKind::FileDeleteDetected => Some(FILE_DELETE_DETECTED),
        RawEventKind::DriverLoad => Some(DRIVER_LOAD),
        RawEventKind::CreateRemoteThread => Some(CREATE_REMOTE_THREAD),
        RawEventKind::RawAccessRead => Some(RAW_ACCESS_READ),
        RawEventKind::ProcessAccess => Some(PROCESS_ACCESS),
        RawEventKind::RegistryObjectAddDel => Some(REGISTRY_OBJECT_ADD_DEL),
        RawEventKind::Amsi => Some(AMSI),
        RawEventKind::Etw => Some(ETW),
        RawEventKind::SysmonServiceStateChange => Some(SYSMON_SERVICE_STATE_CHANGE),
        RawEventKind::SysmonConfigChange => Some(SYSMON_CONFIG_CHANGE),
        RawEventKind::SysmonError => Some(SYSMON_ERROR),
        RawEventKind::WindowsEventLog => Some(WINDOWS_EVENT_LOG),
        RawEventKind::Journald => Some(&[]),
        RawEventKind::Auditd => Some(&["serial", "record_type"]),
        RawEventKind::MacosProcessExec => Some(MACOS_PROCESS_EXEC),
        RawEventKind::MacosProcessExit => Some(MACOS_PROCESS_EXIT),
        RawEventKind::MacosFile => Some(MACOS_FILE),
        RawEventKind::MacosNetwork => Some(MACOS_NETWORK),
        RawEventKind::MacosEvent => Some(MACOS_EVENT),
        _ => None,
    }
}

/// Returns the prefixes of dynamic field names for `kind`.
///
/// Windows event logs use `event_data.`, journald, auditd and `MacosEvent`
/// use `fields.`, and ETW uses `properties.` for the value of the named
/// property. A prefix must be followed by a nonempty, case-preserved source name.
#[must_use]
pub fn catalog_field_prefixes(kind: RawEventKind) -> &'static [&'static str] {
    match kind {
        RawEventKind::WindowsEventLog => &["event_data."],
        RawEventKind::Etw => &["properties."],
        RawEventKind::Journald | RawEventKind::Auditd | RawEventKind::MacosEvent => &["fields."],
        _ => &[],
    }
}

/// What the catalog says about a field name of a kind of raw event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum FieldStatus {
    /// The kind has the field.
    Known,
    /// The kind is in the catalog and does not have the field.
    NotInKind,
    /// The catalog has no entry for the kind.
    KindNotCataloged,
}

/// Returns whether events of `kind` have the field `name`.
#[must_use]
pub fn field_status(kind: RawEventKind, name: &str) -> FieldStatus {
    match catalog_fields(kind) {
        Some(fields)
            if fields.contains(&name)
                || catalog_field_prefixes(kind).iter().any(|prefix| {
                    name.strip_prefix(prefix)
                        .is_some_and(|suffix| !suffix.is_empty())
                }) =>
        {
            FieldStatus::Known
        }
        Some(_) => FieldStatus::NotInKind,
        None => FieldStatus::KindNotCataloged,
    }
}

/// The error of [`unknown_fields`]: the catalog has no entry for the kind
/// of the rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("the field catalog has no entry for {0:?}")]
pub struct KindNotCataloged(pub RawEventKind);

/// Returns the field names a rule uses that its kind of raw event does
/// not have, sorted and without repeats; empty if the kind has them all.
///
/// The names a rule uses are the fields of all its field conditions and
/// the fields `fieldref` refers to, in every search identifier of its
/// `detection`, including one its `condition` does not use. Whether to drop the rule, and under
/// which reason, is the caller's decision.
///
/// # Errors
///
/// Returns [`KindNotCataloged`] if the catalog has no entry for the
/// rule's kind ([`Rule::kind`]).
pub fn unknown_fields(rule: &Rule) -> Result<Vec<&str>, KindNotCataloged> {
    let kind = rule.kind();
    catalog_fields(kind).ok_or(KindNotCataloged(kind))?;
    Ok(rule
        .fields
        .iter()
        .map(String::as_str)
        .filter(|name| field_status(kind, name) != FieldStatus::Known)
        .collect())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn endpoint_verdict_is_not_cataloged() {
        let kind = RawEventKind::EndpointVerdict;
        assert_eq!(catalog_fields(kind), None);
        assert!(catalog_field_prefixes(kind).is_empty());
        assert_eq!(sysmon_event_id(kind), None);
        assert_eq!(sysmon_event_title(kind), None);
    }

    #[test]
    fn names_are_unique() {
        for kind in [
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
        ] {
            let fields = catalog_fields(kind).unwrap();
            let unique: BTreeSet<_> = fields.iter().collect();
            assert_eq!(unique.len(), fields.len(), "{kind:?}");
        }
    }
}
