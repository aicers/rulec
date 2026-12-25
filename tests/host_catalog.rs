//! Compares host catalog columns with the pinned giganto-client records.

use giganto_client::{
    RawEventKind,
    ingest::{
        endpoint::{CollectionMode, EndpointHeader, NetStateSource, OsFamily},
        sysmon,
    },
};
use rulec::{FieldStatus, catalog_fields, field_status};

/// The derived field every Sysmon kind has.
const SYSMON_DERIVED: &[&str] = &["event_id"];

/// The derived fields of the Sysmon kinds that carry an event title.
const SYSMON_TITLED_DERIVED: &[&str] = &["event_id", "event_title"];

fn header(os_family: OsFamily) -> EndpointHeader {
    EndpointHeader {
        endpoint_id: Default::default(),
        stream: Default::default(),
        seq: 0,
        event_time: 0,
        collected_at: 0,
        clock_offset: None,
        hostname: String::new(),
        ips: Vec::new(),
        default_route_ip: None,
        net_state_source: NetStateSource::Unknown,
        os_family,
        os_version: String::new(),
        collection_mode: CollectionMode::Essential,
        process_key: None,
        schema: 1,
    }
}

/// Checks that the catalog of `kind` is exactly the columns of `record`
/// other than `endpoint` and the container its dynamic names read, then
/// `derived`, in that order.
fn check(kind: RawEventKind, record: impl serde::Serialize, derived: &[&str]) {
    let container = match kind {
        RawEventKind::Etw => Some("properties"),
        RawEventKind::MacosEvent => Some("fields"),
        _ => None,
    };
    let value = serde_json::to_value(record).unwrap();
    let object = value.as_object().unwrap();
    let mut expected: Vec<_> = object
        .keys()
        .map(String::as_str)
        .filter(|name| *name != "endpoint" && Some(*name) != container)
        .chain(derived.iter().copied())
        .collect();
    let catalog = catalog_fields(kind).unwrap();
    assert!(catalog.ends_with(derived), "{kind:?}");
    let mut actual = catalog.to_vec();
    expected.sort_unstable();
    actual.sort_unstable();
    assert_eq!(actual, expected, "{kind:?}");
    for name in actual {
        assert_eq!(field_status(kind, name), FieldStatus::Known);
    }
    assert_eq!(field_status(kind, "endpoint"), FieldStatus::NotInKind);
    assert_eq!(
        field_status(kind, "nonexistent_column"),
        FieldStatus::NotInKind
    );
}

#[test]
fn sysmon_catalog_columns_are_exactly_the_record_columns_except_endpoint() {
    check(
        RawEventKind::ProcessCreate,
        sysmon::ProcessCreate {
            agent_name: Default::default(),
            agent_id: Default::default(),
            process_guid: Default::default(),
            process_id: Default::default(),
            image: Default::default(),
            file_version: Default::default(),
            description: Default::default(),
            product: Default::default(),
            company: Default::default(),
            original_file_name: Default::default(),
            command_line: Default::default(),
            current_directory: Default::default(),
            user: Default::default(),
            logon_guid: Default::default(),
            logon_id: Default::default(),
            terminal_session_id: Default::default(),
            integrity_level: Default::default(),
            hashes: Default::default(),
            parent_process_guid: Default::default(),
            parent_process_id: Default::default(),
            parent_image: Default::default(),
            parent_command_line: Default::default(),
            parent_user: Default::default(),
            endpoint: Default::default(),
            logon_id_full: Default::default(),
        },
        SYSMON_DERIVED,
    );
    check(
        RawEventKind::FileCreateTime,
        sysmon::FileCreationTimeChanged {
            agent_name: Default::default(),
            agent_id: Default::default(),
            process_guid: Default::default(),
            process_id: Default::default(),
            image: Default::default(),
            target_filename: Default::default(),
            creation_utc_time: Default::default(),
            previous_creation_utc_time: Default::default(),
            user: Default::default(),
            endpoint: Default::default(),
        },
        SYSMON_DERIVED,
    );
    check(
        RawEventKind::NetworkConnect,
        sysmon::NetworkConnection {
            agent_name: Default::default(),
            agent_id: Default::default(),
            process_guid: Default::default(),
            process_id: Default::default(),
            image: Default::default(),
            user: Default::default(),
            protocol: Default::default(),
            initiated: Default::default(),
            source_is_ipv6: Default::default(),
            source_ip: "192.0.2.1".parse().unwrap(),
            source_hostname: Default::default(),
            source_port: Default::default(),
            source_port_name: Default::default(),
            destination_is_ipv6: Default::default(),
            destination_ip: "192.0.2.1".parse().unwrap(),
            destination_hostname: Default::default(),
            destination_port: Default::default(),
            destination_port_name: Default::default(),
            endpoint: Default::default(),
        },
        SYSMON_DERIVED,
    );
    check(
        RawEventKind::ProcessTerminate,
        sysmon::ProcessTerminated {
            agent_name: Default::default(),
            agent_id: Default::default(),
            process_guid: Default::default(),
            process_id: Default::default(),
            image: Default::default(),
            user: Default::default(),
            endpoint: Default::default(),
        },
        SYSMON_DERIVED,
    );
    check(
        RawEventKind::ImageLoad,
        sysmon::ImageLoaded {
            agent_name: Default::default(),
            agent_id: Default::default(),
            process_guid: Default::default(),
            process_id: Default::default(),
            image: Default::default(),
            image_loaded: Default::default(),
            file_version: Default::default(),
            description: Default::default(),
            product: Default::default(),
            company: Default::default(),
            original_file_name: Default::default(),
            hashes: Default::default(),
            signed: Default::default(),
            signature: Default::default(),
            signature_status: Default::default(),
            user: Default::default(),
            endpoint: Default::default(),
        },
        SYSMON_DERIVED,
    );
    check(
        RawEventKind::FileCreate,
        sysmon::FileCreate {
            agent_name: Default::default(),
            agent_id: Default::default(),
            process_guid: Default::default(),
            process_id: Default::default(),
            image: Default::default(),
            target_filename: Default::default(),
            creation_utc_time: Default::default(),
            user: Default::default(),
            endpoint: Default::default(),
        },
        SYSMON_DERIVED,
    );
    check(
        RawEventKind::RegistryValueSet,
        sysmon::RegistryValueSet {
            agent_name: Default::default(),
            agent_id: Default::default(),
            event_type: Default::default(),
            process_guid: Default::default(),
            process_id: Default::default(),
            image: Default::default(),
            target_object: Default::default(),
            details: Default::default(),
            user: Default::default(),
            endpoint: Default::default(),
        },
        SYSMON_DERIVED,
    );
    check(
        RawEventKind::RegistryKeyRename,
        sysmon::RegistryKeyValueRename {
            agent_name: Default::default(),
            agent_id: Default::default(),
            event_type: Default::default(),
            process_guid: Default::default(),
            process_id: Default::default(),
            image: Default::default(),
            target_object: Default::default(),
            new_name: Default::default(),
            user: Default::default(),
            endpoint: Default::default(),
        },
        SYSMON_DERIVED,
    );
    check(
        RawEventKind::FileCreateStreamHash,
        sysmon::FileCreateStreamHash {
            agent_name: Default::default(),
            agent_id: Default::default(),
            process_guid: Default::default(),
            process_id: Default::default(),
            image: Default::default(),
            target_filename: Default::default(),
            creation_utc_time: Default::default(),
            hash: Default::default(),
            contents: Default::default(),
            user: Default::default(),
            endpoint: Default::default(),
        },
        SYSMON_DERIVED,
    );
    check(
        RawEventKind::PipeEvent,
        sysmon::PipeEvent {
            agent_name: Default::default(),
            agent_id: Default::default(),
            event_type: Default::default(),
            process_guid: Default::default(),
            process_id: Default::default(),
            pipe_name: Default::default(),
            image: Default::default(),
            user: Default::default(),
            endpoint: Default::default(),
        },
        SYSMON_DERIVED,
    );
    check(
        RawEventKind::DnsQuery,
        sysmon::DnsEvent {
            agent_name: Default::default(),
            agent_id: Default::default(),
            process_guid: Default::default(),
            process_id: Default::default(),
            query_name: Default::default(),
            query_status: Default::default(),
            query_results: Default::default(),
            image: Default::default(),
            user: Default::default(),
            endpoint: Default::default(),
        },
        SYSMON_DERIVED,
    );
    check(
        RawEventKind::FileDelete,
        sysmon::FileDelete {
            agent_name: Default::default(),
            agent_id: Default::default(),
            process_guid: Default::default(),
            process_id: Default::default(),
            user: Default::default(),
            image: Default::default(),
            target_filename: Default::default(),
            hashes: Default::default(),
            is_executable: Default::default(),
            archived: Default::default(),
            endpoint: Default::default(),
        },
        SYSMON_DERIVED,
    );
    check(
        RawEventKind::ProcessTamper,
        sysmon::ProcessTampering {
            agent_name: Default::default(),
            agent_id: Default::default(),
            process_guid: Default::default(),
            process_id: Default::default(),
            image: Default::default(),
            tamper_type: Default::default(),
            user: Default::default(),
            endpoint: Default::default(),
        },
        SYSMON_DERIVED,
    );
    check(
        RawEventKind::FileDeleteDetected,
        sysmon::FileDeleteDetected {
            agent_name: Default::default(),
            agent_id: Default::default(),
            process_guid: Default::default(),
            process_id: Default::default(),
            user: Default::default(),
            image: Default::default(),
            target_filename: Default::default(),
            hashes: Default::default(),
            is_executable: Default::default(),
            endpoint: Default::default(),
        },
        SYSMON_DERIVED,
    );
    check(
        RawEventKind::DriverLoad,
        sysmon::DriverLoad {
            agent_name: Default::default(),
            agent_id: Default::default(),
            image_loaded: Default::default(),
            hashes: Default::default(),
            signed: Default::default(),
            signature: Default::default(),
            signature_status: Default::default(),
            endpoint: Default::default(),
        },
        SYSMON_DERIVED,
    );
    check(
        RawEventKind::CreateRemoteThread,
        sysmon::CreateRemoteThread {
            agent_name: Default::default(),
            agent_id: Default::default(),
            source_process_guid: Default::default(),
            source_process_id: Default::default(),
            source_image: Default::default(),
            target_process_guid: Default::default(),
            target_process_id: Default::default(),
            target_image: Default::default(),
            new_thread_id: Default::default(),
            start_address: Default::default(),
            start_module: Default::default(),
            start_function: Default::default(),
            source_user: Default::default(),
            target_user: Default::default(),
            endpoint: Default::default(),
        },
        SYSMON_DERIVED,
    );
    check(
        RawEventKind::RawAccessRead,
        sysmon::RawAccessRead {
            agent_name: Default::default(),
            agent_id: Default::default(),
            process_guid: Default::default(),
            process_id: Default::default(),
            image: Default::default(),
            device: Default::default(),
            user: Default::default(),
            endpoint: Default::default(),
        },
        SYSMON_DERIVED,
    );
    check(
        RawEventKind::ProcessAccess,
        sysmon::ProcessAccess {
            agent_name: Default::default(),
            agent_id: Default::default(),
            source_process_guid: Default::default(),
            source_process_id: Default::default(),
            source_thread_id: Default::default(),
            source_image: Default::default(),
            target_process_guid: Default::default(),
            target_process_id: Default::default(),
            target_image: Default::default(),
            granted_access: Default::default(),
            call_trace: Default::default(),
            source_user: Default::default(),
            target_user: Default::default(),
            endpoint: Default::default(),
        },
        SYSMON_DERIVED,
    );
    check(
        RawEventKind::RegistryObjectAddDel,
        sysmon::RegistryObjectAddDel {
            agent_name: Default::default(),
            agent_id: Default::default(),
            event_type: Default::default(),
            process_guid: Default::default(),
            process_id: Default::default(),
            image: Default::default(),
            target_object: Default::default(),
            user: Default::default(),
            endpoint: Default::default(),
        },
        SYSMON_DERIVED,
    );
}

#[test]
fn new_host_catalogs_match_pinned_record_columns() {
    use giganto_client::ingest::log::{Amsi, Etw};

    check(
        RawEventKind::Amsi,
        Amsi {
            app_name: Default::default(),
            app_family: Default::default(),
            content_name: Default::default(),
            session: Default::default(),
            process_id: Default::default(),
            process_start_time: Default::default(),
            process_image: Default::default(),
            user_sid: Default::default(),
            content_state: Default::default(),
            content_text: Default::default(),
            content_bytes: Default::default(),
            original_size: Default::default(),
            truncated: Default::default(),
            content_sha256: Default::default(),
            stored_sha256: Default::default(),
            suppressed_count: Default::default(),
            provider_dropped: Default::default(),
            endpoint: header(OsFamily::Windows),
        },
        &[],
    );
    check(
        RawEventKind::Etw,
        Etw {
            provider: Default::default(),
            provider_guid: Default::default(),
            event_id: Default::default(),
            version: Default::default(),
            level: Default::default(),
            opcode: Default::default(),
            task: Default::default(),
            keywords: Default::default(),
            process_id: Default::default(),
            thread_id: Default::default(),
            process_start_time: Default::default(),
            process_image: Default::default(),
            properties: Default::default(),
            endpoint: header(OsFamily::Windows),
        },
        &[],
    );
    check(
        RawEventKind::SysmonServiceStateChange,
        sysmon::SysmonServiceStateChange {
            agent_name: Default::default(),
            agent_id: Default::default(),
            state: Default::default(),
            version: Default::default(),
            schema_version: Default::default(),
            endpoint: Default::default(),
        },
        SYSMON_TITLED_DERIVED,
    );
    check(
        RawEventKind::SysmonConfigChange,
        sysmon::SysmonConfigChange {
            agent_name: Default::default(),
            agent_id: Default::default(),
            configuration: Default::default(),
            configuration_file_hash: Default::default(),
            endpoint: Default::default(),
        },
        SYSMON_TITLED_DERIVED,
    );
    check(
        RawEventKind::SysmonError,
        sysmon::SysmonError {
            agent_name: Default::default(),
            agent_id: Default::default(),
            id: Default::default(),
            description: Default::default(),
            endpoint: Default::default(),
        },
        SYSMON_TITLED_DERIVED,
    );
    assert_eq!(
        rulec::catalog_field_prefixes(RawEventKind::Etw),
        &["properties."]
    );
    assert_eq!(
        field_status(RawEventKind::Etw, "properties.CommandLine"),
        FieldStatus::Known
    );
    for name in ["properties.", "properties", "endpoint"] {
        assert_eq!(
            field_status(RawEventKind::Etw, name),
            FieldStatus::NotInKind
        );
    }
    assert!(rulec::catalog_field_prefixes(RawEventKind::Amsi).is_empty());
    for kind in [RawEventKind::HostState, RawEventKind::Arp] {
        assert!(catalog_fields(kind).is_none());
    }
}

#[test]
fn macos_catalogs_match_pinned_record_columns() {
    use giganto_client::ingest::macos;

    check(
        RawEventKind::MacosProcessExec,
        macos::MacosProcessExec {
            action: Default::default(),
            process_id: Default::default(),
            image: Default::default(),
            signing_id: Default::default(),
            team_id: Default::default(),
            platform_binary: Default::default(),
            user_id: Default::default(),
            user: Default::default(),
            command_line: Default::default(),
            args: Default::default(),
            args_truncated: Default::default(),
            current_directory: Default::default(),
            script_path: Default::default(),
            tty: Default::default(),
            cdhash: Default::default(),
            sha256: Default::default(),
            quarantined: Default::default(),
            previous_process_key: Default::default(),
            parent_process_key: Default::default(),
            parent_process_id: Default::default(),
            parent_image: Default::default(),
            parent_command_line: Default::default(),
            responsible_process_key: Default::default(),
            responsible_image: Default::default(),
            endpoint: header(OsFamily::Macos),
        },
        &[],
    );
    check(
        RawEventKind::MacosProcessExit,
        macos::MacosProcessExit {
            action: Default::default(),
            process_id: Default::default(),
            image: Default::default(),
            signing_id: Default::default(),
            team_id: Default::default(),
            platform_binary: Default::default(),
            user_id: Default::default(),
            user: Default::default(),
            exit_code: Default::default(),
            signal: Default::default(),
            endpoint: header(OsFamily::Macos),
        },
        &[],
    );
    check(
        RawEventKind::MacosFile,
        macos::MacosFile {
            action: Default::default(),
            process_id: Default::default(),
            image: Default::default(),
            signing_id: Default::default(),
            team_id: Default::default(),
            platform_binary: Default::default(),
            user_id: Default::default(),
            user: Default::default(),
            target_filename: Default::default(),
            previous_filename: Default::default(),
            endpoint: header(OsFamily::Macos),
        },
        &[],
    );
    check(
        RawEventKind::MacosNetwork,
        macos::MacosNetwork {
            action: Default::default(),
            flow_id: Default::default(),
            process_id: Default::default(),
            image: Default::default(),
            signing_id: Default::default(),
            team_id: Default::default(),
            platform_binary: Default::default(),
            user_id: Default::default(),
            user: Default::default(),
            via_process_id: Default::default(),
            via_image: Default::default(),
            protocol: Default::default(),
            initiated: Default::default(),
            local_ip: Default::default(),
            local_port: Default::default(),
            remote_ip: Default::default(),
            remote_port: Default::default(),
            remote_hostname: Default::default(),
            dns_query: Default::default(),
            dns_count: Default::default(),
            ended_at: Default::default(),
            bytes_in: Default::default(),
            bytes_out: Default::default(),
            endpoint: header(OsFamily::Macos),
        },
        &[],
    );
    check(
        RawEventKind::MacosEvent,
        macos::MacosEvent {
            senta_kind: Default::default(),
            event: Default::default(),
            process_id: Default::default(),
            image: Default::default(),
            signing_id: Default::default(),
            team_id: Default::default(),
            platform_binary: Default::default(),
            user_id: Default::default(),
            user: Default::default(),
            submitter_image: Default::default(),
            fields: Default::default(),
            endpoint: header(OsFamily::Macos),
        },
        &[],
    );
}
