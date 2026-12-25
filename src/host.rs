//! The [`Event`] trait for `giganto-client`'s host records: the 22 Sysmon
//! records, `WindowsEventLog`, `Journald`, `Auditd`, `Amsi` and the five
//! macOS records.

use std::borrow::Cow;

use giganto_client::{
    RawEventKind,
    ingest::{
        endpoint::{EndpointHeader, OsFamily},
        log::{Amsi, Auditd, Journald, LogField, LogValue, WindowsEventLog},
        macos::{MacosEvent, MacosFile, MacosNetwork, MacosProcessExec, MacosProcessExit},
        sysmon::{
            CreateRemoteThread, DnsEvent, DriverLoad, FileCreate, FileCreateStreamHash,
            FileCreationTimeChanged, FileDelete, FileDeleteDetected, ImageLoaded,
            NetworkConnection, PipeEvent, ProcessAccess, ProcessCreate, ProcessTampering,
            ProcessTerminated, RawAccessRead, RegistryKeyValueRename, RegistryObjectAddDel,
            RegistryValueSet, SysmonConfigChange, SysmonError, SysmonServiceStateChange,
        },
    },
};

use crate::{
    catalog::{sysmon_event_id, sysmon_event_title},
    event::{Event, FieldValue},
    values::{addr, bytes, flag, int, text, texts, wide},
};

/// The prefix of a Windows event log's `EventData` names.
const EVENT_DATA_PREFIX: &str = "event_data.";

/// The prefix of a journald, auditd or `MacosEvent` field name.
const FIELDS_PREFIX: &str = "fields.";

/// The values of an optional column: none for `None`, else what `values`
/// makes of it.
fn opt<'a, T>(
    value: Option<T>,
    values: impl FnOnce(T) -> Vec<FieldValue<'a>>,
) -> Vec<FieldValue<'a>> {
    value.map(values).unwrap_or_default()
}

/// Returns the values of the derived Sysmon field `name` of `kind`:
/// `event_id` for every Sysmon kind, `event_title` for the three with a
/// title. No value for any other name.
fn sysmon_derived<'a>(kind: RawEventKind, name: &str) -> Vec<FieldValue<'a>> {
    match name {
        "event_id" => opt(sysmon_event_id(kind), int),
        "event_title" => opt(sysmon_event_title(kind), text),
        _ => Vec::new(),
    }
}

/// Returns the OS family of an optional host header.
fn header_os(endpoint: Option<&EndpointHeader>) -> Option<&OsFamily> {
    endpoint.map(|header| &header.os_family)
}

/// Implements [`Event`] for a Sysmon record: its kind, the columns listed
/// (each an expression of the record bound to `$record`), then the derived
/// Sysmon fields.
macro_rules! sysmon_event {
    ($ty:ty, $kind:ident, |$record:ident| { $($name:literal => $value:expr),* $(,)? }) => {
        impl Event for $ty {
            fn kind(&self) -> RawEventKind {
                RawEventKind::$kind
            }

            fn field(&self, name: &str) -> Vec<FieldValue<'_>> {
                let $record = self;
                match name {
                    $($name => $value,)*
                    _ => sysmon_derived(RawEventKind::$kind, name),
                }
            }

            fn os_family(&self) -> Option<&OsFamily> {
                header_os(self.endpoint.as_ref())
            }
        }
    };
}

sysmon_event!(ProcessCreate, ProcessCreate, |r| {
    "agent_name" => text(&r.agent_name),
    "agent_id" => text(&r.agent_id),
    "process_guid" => text(&r.process_guid),
    "process_id" => int(r.process_id),
    "image" => text(&r.image),
    "file_version" => text(&r.file_version),
    "description" => text(&r.description),
    "product" => text(&r.product),
    "company" => text(&r.company),
    "original_file_name" => text(&r.original_file_name),
    "command_line" => text(&r.command_line),
    "current_directory" => text(&r.current_directory),
    "user" => text(&r.user),
    "logon_guid" => text(&r.logon_guid),
    "logon_id" => int(r.logon_id),
    "terminal_session_id" => int(r.terminal_session_id),
    "integrity_level" => text(&r.integrity_level),
    "hashes" => texts(&r.hashes),
    "parent_process_guid" => text(&r.parent_process_guid),
    "parent_process_id" => int(r.parent_process_id),
    "parent_image" => text(&r.parent_image),
    "parent_command_line" => text(&r.parent_command_line),
    "parent_user" => text(&r.parent_user),
    "logon_id_full" => opt(r.logon_id_full, wide),
});

sysmon_event!(FileCreationTimeChanged, FileCreateTime, |r| {
    "agent_name" => text(&r.agent_name),
    "agent_id" => text(&r.agent_id),
    "process_guid" => text(&r.process_guid),
    "process_id" => int(r.process_id),
    "image" => text(&r.image),
    "target_filename" => text(&r.target_filename),
    "creation_utc_time" => int(r.creation_utc_time),
    "previous_creation_utc_time" => int(r.previous_creation_utc_time),
    "user" => text(&r.user),
});

sysmon_event!(NetworkConnection, NetworkConnect, |r| {
    "agent_name" => text(&r.agent_name),
    "agent_id" => text(&r.agent_id),
    "process_guid" => text(&r.process_guid),
    "process_id" => int(r.process_id),
    "image" => text(&r.image),
    "user" => text(&r.user),
    "protocol" => text(&r.protocol),
    "initiated" => flag(r.initiated),
    "source_is_ipv6" => flag(r.source_is_ipv6),
    "source_ip" => addr(r.source_ip),
    "source_hostname" => text(&r.source_hostname),
    "source_port" => int(r.source_port),
    "source_port_name" => text(&r.source_port_name),
    "destination_is_ipv6" => flag(r.destination_is_ipv6),
    "destination_ip" => addr(r.destination_ip),
    "destination_hostname" => text(&r.destination_hostname),
    "destination_port" => int(r.destination_port),
    "destination_port_name" => text(&r.destination_port_name),
});

sysmon_event!(ProcessTerminated, ProcessTerminate, |r| {
    "agent_name" => text(&r.agent_name),
    "agent_id" => text(&r.agent_id),
    "process_guid" => text(&r.process_guid),
    "process_id" => int(r.process_id),
    "image" => text(&r.image),
    "user" => text(&r.user),
});

sysmon_event!(ImageLoaded, ImageLoad, |r| {
    "agent_name" => text(&r.agent_name),
    "agent_id" => text(&r.agent_id),
    "process_guid" => text(&r.process_guid),
    "process_id" => int(r.process_id),
    "image" => text(&r.image),
    "image_loaded" => text(&r.image_loaded),
    "file_version" => text(&r.file_version),
    "description" => text(&r.description),
    "product" => text(&r.product),
    "company" => text(&r.company),
    "original_file_name" => text(&r.original_file_name),
    "hashes" => texts(&r.hashes),
    "signed" => flag(r.signed),
    "signature" => text(&r.signature),
    "signature_status" => text(&r.signature_status),
    "user" => text(&r.user),
});

sysmon_event!(FileCreate, FileCreate, |r| {
    "agent_name" => text(&r.agent_name),
    "agent_id" => text(&r.agent_id),
    "process_guid" => text(&r.process_guid),
    "process_id" => int(r.process_id),
    "image" => text(&r.image),
    "target_filename" => text(&r.target_filename),
    "creation_utc_time" => int(r.creation_utc_time),
    "user" => text(&r.user),
});

sysmon_event!(RegistryValueSet, RegistryValueSet, |r| {
    "agent_name" => text(&r.agent_name),
    "agent_id" => text(&r.agent_id),
    "event_type" => text(&r.event_type),
    "process_guid" => text(&r.process_guid),
    "process_id" => int(r.process_id),
    "image" => text(&r.image),
    "target_object" => text(&r.target_object),
    "details" => text(&r.details),
    "user" => text(&r.user),
});

sysmon_event!(RegistryKeyValueRename, RegistryKeyRename, |r| {
    "agent_name" => text(&r.agent_name),
    "agent_id" => text(&r.agent_id),
    "event_type" => text(&r.event_type),
    "process_guid" => text(&r.process_guid),
    "process_id" => int(r.process_id),
    "image" => text(&r.image),
    "target_object" => text(&r.target_object),
    "new_name" => text(&r.new_name),
    "user" => text(&r.user),
});

sysmon_event!(FileCreateStreamHash, FileCreateStreamHash, |r| {
    "agent_name" => text(&r.agent_name),
    "agent_id" => text(&r.agent_id),
    "process_guid" => text(&r.process_guid),
    "process_id" => int(r.process_id),
    "image" => text(&r.image),
    "target_filename" => text(&r.target_filename),
    "creation_utc_time" => int(r.creation_utc_time),
    "hash" => texts(&r.hash),
    "contents" => text(&r.contents),
    "user" => text(&r.user),
});

sysmon_event!(PipeEvent, PipeEvent, |r| {
    "agent_name" => text(&r.agent_name),
    "agent_id" => text(&r.agent_id),
    "event_type" => text(&r.event_type),
    "process_guid" => text(&r.process_guid),
    "process_id" => int(r.process_id),
    "pipe_name" => text(&r.pipe_name),
    "image" => text(&r.image),
    "user" => text(&r.user),
});

sysmon_event!(DnsEvent, DnsQuery, |r| {
    "agent_name" => text(&r.agent_name),
    "agent_id" => text(&r.agent_id),
    "process_guid" => text(&r.process_guid),
    "process_id" => int(r.process_id),
    "query_name" => text(&r.query_name),
    "query_status" => int(r.query_status),
    "query_results" => texts(&r.query_results),
    "image" => text(&r.image),
    "user" => text(&r.user),
});

sysmon_event!(FileDelete, FileDelete, |r| {
    "agent_name" => text(&r.agent_name),
    "agent_id" => text(&r.agent_id),
    "process_guid" => text(&r.process_guid),
    "process_id" => int(r.process_id),
    "user" => text(&r.user),
    "image" => text(&r.image),
    "target_filename" => text(&r.target_filename),
    "hashes" => texts(&r.hashes),
    "is_executable" => flag(r.is_executable),
    "archived" => flag(r.archived),
});

sysmon_event!(ProcessTampering, ProcessTamper, |r| {
    "agent_name" => text(&r.agent_name),
    "agent_id" => text(&r.agent_id),
    "process_guid" => text(&r.process_guid),
    "process_id" => int(r.process_id),
    "image" => text(&r.image),
    "tamper_type" => text(&r.tamper_type),
    "user" => text(&r.user),
});

sysmon_event!(FileDeleteDetected, FileDeleteDetected, |r| {
    "agent_name" => text(&r.agent_name),
    "agent_id" => text(&r.agent_id),
    "process_guid" => text(&r.process_guid),
    "process_id" => int(r.process_id),
    "user" => text(&r.user),
    "image" => text(&r.image),
    "target_filename" => text(&r.target_filename),
    "hashes" => texts(&r.hashes),
    "is_executable" => flag(r.is_executable),
});

sysmon_event!(DriverLoad, DriverLoad, |r| {
    "agent_name" => text(&r.agent_name),
    "agent_id" => text(&r.agent_id),
    "image_loaded" => text(&r.image_loaded),
    "hashes" => texts(&r.hashes),
    "signed" => flag(r.signed),
    "signature" => text(&r.signature),
    "signature_status" => text(&r.signature_status),
});

sysmon_event!(CreateRemoteThread, CreateRemoteThread, |r| {
    "agent_name" => text(&r.agent_name),
    "agent_id" => text(&r.agent_id),
    "source_process_guid" => text(&r.source_process_guid),
    "source_process_id" => int(r.source_process_id),
    "source_image" => text(&r.source_image),
    "target_process_guid" => text(&r.target_process_guid),
    "target_process_id" => int(r.target_process_id),
    "target_image" => text(&r.target_image),
    "new_thread_id" => int(r.new_thread_id),
    "start_address" => text(&r.start_address),
    "start_module" => text(&r.start_module),
    "start_function" => text(&r.start_function),
    "source_user" => text(&r.source_user),
    "target_user" => text(&r.target_user),
});

sysmon_event!(RawAccessRead, RawAccessRead, |r| {
    "agent_name" => text(&r.agent_name),
    "agent_id" => text(&r.agent_id),
    "process_guid" => text(&r.process_guid),
    "process_id" => int(r.process_id),
    "image" => text(&r.image),
    "device" => text(&r.device),
    "user" => text(&r.user),
});

sysmon_event!(ProcessAccess, ProcessAccess, |r| {
    "agent_name" => text(&r.agent_name),
    "agent_id" => text(&r.agent_id),
    "source_process_guid" => text(&r.source_process_guid),
    "source_process_id" => int(r.source_process_id),
    "source_thread_id" => int(r.source_thread_id),
    "source_image" => text(&r.source_image),
    "target_process_guid" => text(&r.target_process_guid),
    "target_process_id" => int(r.target_process_id),
    "target_image" => text(&r.target_image),
    "granted_access" => wide(r.granted_access),
    "call_trace" => text(&r.call_trace),
    "source_user" => text(&r.source_user),
    "target_user" => text(&r.target_user),
});

sysmon_event!(RegistryObjectAddDel, RegistryObjectAddDel, |r| {
    "agent_name" => text(&r.agent_name),
    "agent_id" => text(&r.agent_id),
    "event_type" => text(&r.event_type),
    "process_guid" => text(&r.process_guid),
    "process_id" => int(r.process_id),
    "image" => text(&r.image),
    "target_object" => text(&r.target_object),
    "user" => text(&r.user),
});

sysmon_event!(SysmonServiceStateChange, SysmonServiceStateChange, |r| {
    "agent_name" => text(&r.agent_name),
    "agent_id" => text(&r.agent_id),
    "state" => text(&r.state),
    "version" => text(&r.version),
    "schema_version" => text(&r.schema_version),
});

sysmon_event!(SysmonConfigChange, SysmonConfigChange, |r| {
    "agent_name" => text(&r.agent_name),
    "agent_id" => text(&r.agent_id),
    "configuration" => text(&r.configuration),
    "configuration_file_hash" => text(&r.configuration_file_hash),
});

sysmon_event!(SysmonError, SysmonError, |r| {
    "agent_name" => text(&r.agent_name),
    "agent_id" => text(&r.agent_id),
    "id" => text(&r.id),
    "description" => text(&r.description),
});

/// One value of a journald, auditd or `MacosEvent` field: text as its UTF-8
/// bytes, bytes as they are.
fn log_value(value: &LogValue) -> FieldValue<'_> {
    match value {
        LogValue::Text(text) => FieldValue::Bytes(Cow::Borrowed(text.as_bytes())),
        LogValue::Bytes(bytes) => FieldValue::Bytes(Cow::Borrowed(bytes)),
    }
}

/// Returns the values of the fields named exactly `name`, in stored order.
fn log_fields<'a>(fields: &'a [LogField], name: &str) -> impl Iterator<Item = FieldValue<'a>> {
    fields
        .iter()
        .filter(move |field| field.name == name)
        .map(|field| log_value(&field.value))
}

/// Returns the source name a dynamic field name carries after `prefix`, or
/// `None` if `name` does not start with `prefix` or carries nothing after
/// it.
fn dynamic_name<'n>(name: &'n str, prefix: &str) -> Option<&'n str> {
    name.strip_prefix(prefix).filter(|rest| !rest.is_empty())
}

impl Event for WindowsEventLog {
    fn kind(&self) -> RawEventKind {
        RawEventKind::WindowsEventLog
    }

    /// Returns the values of a column or an `event_data.` name.
    ///
    /// `user_data_xml` is a cataloged column, but has no value: the XML is
    /// not read as a rule field, and no `event_data.` name reads into it.
    fn field(&self, name: &str) -> Vec<FieldValue<'_>> {
        if let Some(data_name) = dynamic_name(name, EVENT_DATA_PREFIX) {
            return self
                .event_data
                .iter()
                .flatten()
                .filter(|data| data.name.as_deref() == Some(data_name))
                .map(|data| FieldValue::Bytes(Cow::Borrowed(data.value.as_bytes())))
                .collect();
        }
        match name {
            "channel" => opt(self.channel.as_deref(), text),
            "provider" => opt(self.provider.as_deref(), text),
            "event_id" => opt(self.event_id, int),
            "version" => opt(self.version, int),
            "level" => opt(self.level, int),
            "task" => opt(self.task, int),
            "opcode" => opt(self.opcode, int),
            "keywords" => opt(self.keywords, wide),
            "record_id" => opt(self.record_id, wide),
            "computer" => opt(self.computer.as_deref(), text),
            "user_sid" => opt(self.user_sid.as_deref(), text),
            _ => Vec::new(),
        }
    }

    fn os_family(&self) -> Option<&OsFamily> {
        Some(&self.endpoint.os_family)
    }
}

impl Event for Journald {
    fn kind(&self) -> RawEventKind {
        RawEventKind::Journald
    }

    fn field(&self, name: &str) -> Vec<FieldValue<'_>> {
        match (dynamic_name(name, FIELDS_PREFIX), &self.fields) {
            (Some(field_name), Some(fields)) => log_fields(fields, field_name).collect(),
            _ => Vec::new(),
        }
    }

    fn os_family(&self) -> Option<&OsFamily> {
        Some(&self.endpoint.os_family)
    }
}

impl Event for Auditd {
    fn kind(&self) -> RawEventKind {
        RawEventKind::Auditd
    }

    fn field(&self, name: &str) -> Vec<FieldValue<'_>> {
        let records = self.records.iter().flatten();
        if let Some(field_name) = dynamic_name(name, FIELDS_PREFIX) {
            return records
                .flat_map(|record| log_fields(&record.fields, field_name))
                .collect();
        }
        match name {
            "serial" => opt(self.serial, wide),
            "record_type" => records
                .map(|record| FieldValue::Bytes(Cow::Borrowed(record.record_type.as_bytes())))
                .collect(),
            _ => Vec::new(),
        }
    }

    fn os_family(&self) -> Option<&OsFamily> {
        Some(&self.endpoint.os_family)
    }
}

impl Event for Amsi {
    fn kind(&self) -> RawEventKind {
        RawEventKind::Amsi
    }

    fn field(&self, name: &str) -> Vec<FieldValue<'_>> {
        match name {
            "app_name" => text(&self.app_name),
            "app_family" => text(&self.app_family),
            "content_name" => opt(self.content_name.as_deref(), text),
            "session" => opt(self.session, wide),
            "process_id" => opt(self.process_id, int),
            "process_start_time" => opt(self.process_start_time, int),
            "process_image" => opt(self.process_image.as_deref(), text),
            "user_sid" => opt(self.user_sid.as_deref(), text),
            "content_state" => text(&self.content_state),
            "content_text" => opt(self.content_text.as_deref(), text),
            "content_bytes" => opt(self.content_bytes.as_deref(), bytes),
            "original_size" => wide(self.original_size),
            "truncated" => flag(self.truncated),
            "content_sha256" => text(&self.content_sha256),
            "stored_sha256" => opt(self.stored_sha256.as_deref(), text),
            "suppressed_count" => opt(self.suppressed_count, wide),
            "provider_dropped" => wide(self.provider_dropped),
            _ => Vec::new(),
        }
    }

    fn os_family(&self) -> Option<&OsFamily> {
        Some(&self.endpoint.os_family)
    }
}

/// Implements [`Event`] for a macOS record: its kind, the process columns
/// every macOS record has, the columns listed (each an expression of the
/// record bound to `$record`), then the values of any other name, an
/// expression of the record and the name bound to `$name`.
macro_rules! macos_event {
    (
        $ty:ident, |$record:ident, $name:ident| {
            $($column:literal => $value:expr,)*
            _ => $other:expr $(,)?
        }
    ) => {
        impl Event for $ty {
            fn kind(&self) -> RawEventKind {
                RawEventKind::$ty
            }

            fn field(&self, $name: &str) -> Vec<FieldValue<'_>> {
                let $record = self;
                match $name {
                    "process_id" => opt($record.process_id, int),
                    "image" => opt($record.image.as_deref(), text),
                    "signing_id" => opt($record.signing_id.as_deref(), text),
                    "team_id" => opt($record.team_id.as_deref(), text),
                    "platform_binary" => opt($record.platform_binary, flag),
                    "user_id" => opt($record.user_id, int),
                    "user" => opt($record.user.as_deref(), text),
                    $($column => $value,)*
                    _ => $other,
                }
            }

            fn os_family(&self) -> Option<&OsFamily> {
                Some(&self.endpoint.os_family)
            }
        }
    };
}

macos_event!(MacosProcessExec, |r, name| {
    "action" => text(&r.action),
    "command_line" => opt(r.command_line.as_deref(), text),
    "args" => texts(&r.args),
    "args_truncated" => opt(r.args_truncated, flag),
    "current_directory" => opt(r.current_directory.as_deref(), text),
    "script_path" => opt(r.script_path.as_deref(), text),
    "tty" => opt(r.tty.as_deref(), text),
    "cdhash" => opt(r.cdhash.as_deref(), text),
    "sha256" => opt(r.sha256.as_deref(), text),
    "quarantined" => opt(r.quarantined, flag),
    "previous_process_key" => opt(r.previous_process_key.as_deref(), bytes),
    "parent_process_key" => opt(r.parent_process_key.as_deref(), bytes),
    "parent_process_id" => opt(r.parent_process_id, int),
    "parent_image" => opt(r.parent_image.as_deref(), text),
    "parent_command_line" => opt(r.parent_command_line.as_deref(), text),
    "responsible_process_key" => opt(r.responsible_process_key.as_deref(), bytes),
    "responsible_image" => opt(r.responsible_image.as_deref(), text),
    _ => Vec::new(),
});

macos_event!(MacosProcessExit, |r, name| {
    "action" => text(&r.action),
    "exit_code" => opt(r.exit_code, int),
    "signal" => opt(r.signal, int),
    _ => Vec::new(),
});

macos_event!(MacosFile, |r, name| {
    "action" => text(&r.action),
    "target_filename" => opt(r.target_filename.as_deref(), text),
    "previous_filename" => opt(r.previous_filename.as_deref(), text),
    _ => Vec::new(),
});

macos_event!(MacosNetwork, |r, name| {
    "action" => text(&r.action),
    // A `Uuid` displays as lowercase hexadecimal with hyphens.
    "flow_id" => vec![FieldValue::from(r.flow_id.to_string().into_bytes())],
    "via_process_id" => opt(r.via_process_id, int),
    "via_image" => opt(r.via_image.as_deref(), text),
    "protocol" => opt(r.protocol, int),
    "initiated" => opt(r.initiated, flag),
    "local_ip" => opt(r.local_ip, addr),
    "local_port" => opt(r.local_port, int),
    "remote_ip" => opt(r.remote_ip, addr),
    "remote_port" => opt(r.remote_port, int),
    "remote_hostname" => opt(r.remote_hostname.as_deref(), text),
    "dns_query" => opt(r.dns_query.as_deref(), text),
    "dns_count" => opt(r.dns_count, int),
    "ended_at" => opt(r.ended_at, int),
    "bytes_in" => opt(r.bytes_in, wide),
    "bytes_out" => opt(r.bytes_out, wide),
    _ => Vec::new(),
});

macos_event!(MacosEvent, |r, name| {
    "senta_kind" => int(r.senta_kind),
    "event" => text(&r.event),
    "submitter_image" => opt(r.submitter_image.as_deref(), text),
    _ => opt(dynamic_name(name, FIELDS_PREFIX), |field_name| {
        log_fields(&r.fields, field_name).collect()
    }),
});
