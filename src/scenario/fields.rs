//! The records a scenario can name, and the fields it can use of each.

use giganto_client::RawEventKind;

/// The field holding the sources of the signature rules a record matched.
/// The caller supplies its values; no record has it.
pub(super) const SIGNATURE_SOURCE: &str = "signature.source";
/// The field holding the ids of the indicator lists a record matched. The
/// caller supplies its values; no record has it.
pub(super) const INDICATOR_LIST: &str = "indicator.list";

/// The form of the values a field gives, which decides the comparisons it
/// takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum FieldType {
    Text,
    Int,
    Addr,
}

/// What a name stands for in a scenario on one kind of record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Field {
    /// A field of the record.
    Record(&'static str, FieldType),
    /// A field whose values the caller supplies.
    Supplied(&'static str),
    /// A supplied field that this kind of record does not take.
    SuppliedElsewhere,
    /// A field that holds a password or content.
    Sensitive,
    Unknown,
}

/// A kind of record a scenario can name.
#[derive(Debug)]
pub(super) struct Record {
    /// The name `logsource` gives it.
    pub(super) category: &'static str,
    pub(super) kind: RawEventKind,
    /// The fields it has besides [`CONNECTION`].
    fields: &'static [(&'static str, FieldType)],
    /// The fields among `fields` that can be summed.
    summable: &'static [&'static str],
    /// The names refused because they hold a password or content.
    sensitive: &'static [&'static str],
    /// Whether signature rules are matched against the record, so it takes
    /// [`SIGNATURE_SOURCE`].
    has_signatures: bool,
}

use FieldType::{Addr, Int, Text};

/// The fields every record has.
const CONNECTION: &[(&str, FieldType)] = &[
    ("orig_addr", Addr),
    ("orig_port", Int),
    ("resp_addr", Addr),
    ("resp_port", Int),
    ("proto", Int),
    ("duration", Int),
    ("orig_pkts", Int),
    ("resp_pkts", Int),
    ("orig_l2_bytes", Int),
    ("resp_l2_bytes", Int),
];

/// The fields among [`CONNECTION`] that can be summed.
const CONNECTION_SUMMABLE: &[&str] = &["orig_pkts", "resp_pkts", "orig_l2_bytes", "resp_l2_bytes"];

/// Every kind of record a scenario can name.
pub(super) const RECORDS: &[Record] = &[
    Record {
        category: "conn",
        kind: RawEventKind::Conn,
        fields: &[
            ("conn_state", Text),
            ("service", Text),
            ("orig_bytes", Int),
            ("resp_bytes", Int),
        ],
        summable: &["orig_bytes", "resp_bytes"],
        sensitive: &[],
        has_signatures: true,
    },
    Record {
        category: "dns",
        kind: RawEventKind::Dns,
        fields: &[
            ("query", Text),
            ("answer", Text),
            ("qtype", Int),
            ("rcode", Int),
        ],
        summable: &[],
        sensitive: &[],
        has_signatures: true,
    },
    Record {
        category: "http",
        kind: RawEventKind::Http,
        fields: &[
            ("method", Text),
            ("host", Text),
            ("uri", Text),
            ("referer", Text),
            ("user_agent", Text),
            ("status_code", Int),
            ("request_len", Int),
            ("response_len", Int),
            ("username", Text),
            ("content_type", Text),
            ("filenames", Text),
            ("mime_types", Text),
        ],
        summable: &["request_len", "response_len"],
        sensitive: &[
            "password",
            "cookie",
            "body",
            "body.request",
            "body.response",
        ],
        has_signatures: true,
    },
    Record {
        category: "tls",
        kind: RawEventKind::Tls,
        fields: &[
            ("server_name", Text),
            ("version", Text),
            ("cipher", Int),
            ("alpn_protocol", Text),
            ("ja3", Text),
            ("ja3s", Text),
            ("ja4", Text),
            ("subject_country", Text),
            ("subject_org_name", Text),
            ("subject_common_name", Text),
            ("issuer_country", Text),
            ("issuer_org_name", Text),
            ("issuer_org_unit_name", Text),
            ("issuer_common_name", Text),
            ("serial", Text),
            ("validity_not_after", Int),
        ],
        summable: &[],
        sensitive: &[],
        has_signatures: true,
    },
    Record {
        category: "ssh",
        kind: RawEventKind::Ssh,
        fields: &[
            ("client", Text),
            ("server", Text),
            ("cipher_alg", Text),
            ("mac_alg", Text),
            ("compression_alg", Text),
            ("kex_alg", Text),
            ("host_key_alg", Text),
            ("hassh", Text),
            ("hassh_server", Text),
        ],
        summable: &[],
        sensitive: &[],
        has_signatures: true,
    },
    Record {
        category: "smb",
        kind: RawEventKind::Smb,
        fields: &[
            ("command", Int),
            ("path", Text),
            ("service", Text),
            ("file_name", Text),
            ("file_size", Int),
        ],
        summable: &["file_size"],
        sensitive: &[],
        has_signatures: false,
    },
    Record {
        category: "rdp",
        kind: RawEventKind::Rdp,
        fields: &[("cookie", Text)],
        summable: &[],
        sensitive: &[],
        has_signatures: false,
    },
    Record {
        category: "ldap",
        kind: RawEventKind::Ldap,
        fields: &[
            ("version", Int),
            ("result", Text),
            ("diagnostic_message", Text),
            ("object", Text),
        ],
        summable: &[],
        sensitive: &["argument"],
        has_signatures: false,
    },
    Record {
        category: "kerberos",
        kind: RawEventKind::Kerberos,
        fields: &[
            ("msg_type", Int),
            ("error_code", Int),
            ("client_realm", Text),
            ("cname", Text),
            ("realm", Text),
            ("sname", Text),
            ("ticket_etype", Int),
        ],
        summable: &[],
        sensitive: &[],
        has_signatures: false,
    },
    Record {
        category: "ntlm",
        kind: RawEventKind::Ntlm,
        fields: &[
            ("username", Text),
            ("hostname", Text),
            ("domainname", Text),
            ("success", Text),
        ],
        summable: &[],
        sensitive: &[],
        has_signatures: false,
    },
    Record {
        category: "dce_rpc",
        kind: RawEventKind::DceRpc,
        fields: &[("operation", Text)],
        summable: &[],
        sensitive: &[],
        has_signatures: false,
    },
    Record {
        category: "ftp",
        kind: RawEventKind::Ftp,
        fields: &[
            ("user", Text),
            ("commands.command", Text),
            ("commands.reply_code", Text),
            ("commands.file", Text),
            ("commands.file_size", Int),
        ],
        summable: &["commands.file_size"],
        sensitive: &["password"],
        has_signatures: false,
    },
];

impl Record {
    /// Returns what `name` stands for in a scenario on this record.
    pub(super) fn field(&self, name: &str) -> Field {
        if let Some((name, ty)) = CONNECTION
            .iter()
            .chain(self.fields)
            .find(|(field, _)| *field == name)
        {
            return Field::Record(name, *ty);
        }
        match name {
            INDICATOR_LIST => Field::Supplied(INDICATOR_LIST),
            SIGNATURE_SOURCE if self.has_signatures => Field::Supplied(SIGNATURE_SOURCE),
            SIGNATURE_SOURCE => Field::SuppliedElsewhere,
            name if self.sensitive.contains(&name) => Field::Sensitive,
            _ => Field::Unknown,
        }
    }

    /// Returns the fields that can be summed.
    pub(super) fn summable(&self) -> impl Iterator<Item = &'static str> {
        CONNECTION_SUMMABLE.iter().chain(self.summable).copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FieldStatus, field_status};

    #[test]
    fn every_field_is_in_the_catalog_once() {
        for record in RECORDS {
            let names: Vec<&str> = CONNECTION
                .iter()
                .chain(record.fields)
                .map(|(name, _)| *name)
                .collect();
            for (i, name) in names.iter().enumerate() {
                assert_eq!(field_status(record.kind, name), FieldStatus::Known);
                assert!(!names[..i].contains(name), "{} {name}", record.category);
                assert!(!record.sensitive.contains(name));
            }
        }
    }

    #[test]
    fn every_summable_field_is_an_integer() {
        for record in RECORDS {
            for name in record.summable() {
                assert_eq!(record.field(name), Field::Record(name, Int));
            }
        }
    }

    #[test]
    fn the_supplied_fields_are_in_no_catalog() {
        for record in RECORDS {
            for name in [SIGNATURE_SOURCE, INDICATOR_LIST] {
                assert_eq!(field_status(record.kind, name), FieldStatus::NotInKind);
            }
        }
    }
}
