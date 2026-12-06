use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use super::{DEFINITION_SCHEMA_VERSION, IndicatorError, IndicatorKind};

/// A compression wrapper applied before parsing rows.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Compression {
    /// Uncompressed UTF-8 bytes.
    None,
    /// A gzip stream, including concatenated gzip members.
    Gzip,
    /// A zip archive containing exactly one regular file.
    Zip,
}

/// A CSV column or JSON-lines field selector.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Column {
    /// A CSV header name or a top-level JSON field name.
    Name(String),
    /// A CSV column number, starting at one.
    Number(usize),
}

/// A CSV header convention, stored as behavior rather than a feed id.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Header {
    /// Every non-comment row contains values.
    None,
    /// The first non-comment row contains column names.
    FirstRow,
    /// The final leading `#` line, after removing `#` and leading spaces.
    LastComment,
}

/// A stable, explicitly tagged row format.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Format {
    /// One value per line, with blank lines and `#` comments ignored.
    Lines,
    /// CSV, optionally accepting spaces before an opening field quote.
    Csv {
        /// An ASCII separator other than quote, CR, LF, NUL or `#`.
        delimiter: u8,
        /// Where column names come from.
        header: Header,
        /// The value column.
        value: Column,
        /// Whether spaces after delimiters may precede quoted fields.
        skip_initial_space: bool,
    },
    /// One JSON object per nonempty, non-comment line.
    JsonLines {
        /// The top-level field carrying the indicator value.
        value: String,
    },
}

/// A fixed indicator kind or an exact, case-sensitive source-type mapping.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum KindSelection {
    /// All rows use this kind.
    Fixed(IndicatorKind),
    /// Read a type field/column and discard unmapped values by source type.
    Mapping {
        /// The type column or field.
        column: Column,
        /// The accepted source types and their indicator kinds.
        values: BTreeMap<String, IndicatorKind>,
    },
}

/// A row exclusion applied to a trimmed field before type/value normalization.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RowFilter {
    /// The field/column to inspect.
    pub column: Column,
    /// Case-sensitive exact matches; these strings are not themselves trimmed.
    pub exclude: BTreeSet<String>,
}

/// A final metadata check preserved in saved definitions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum MetadataCheck {
    /// The final JSON line's integer field must equal the number of data rows.
    FinalJsonRecordCount {
        /// The count field name.
        field: String,
    },
}

/// A portable extraction recipe, independent of installed built-in definitions.
///
/// Serialize with [`Self::to_json`] or Serde. Schema 1 is an enduring read
/// contract: future releases retain its semantics and do not look up feed ids
/// while reading it. Use [`Self::validate_registration`] for generic registration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Definition {
    /// The definition schema, never the crate version.
    pub schema_version: u32,
    /// Input compression.
    pub compression: Compression,
    /// Row encoding and value selection.
    pub format: Format,
    /// Fixed kind or source-type mapping.
    pub kind: KindSelection,
    /// Optional source-reference column/field, preserved as text.
    pub reference: Option<Column>,
    /// Rows matching any filter are discarded exactly once.
    pub filters: Vec<RowFilter>,
    /// Optional final metadata validation.
    pub metadata: Option<MetadataCheck>,
}

impl Definition {
    /// Validates structural consistency without generic-registration restrictions.
    ///
    /// # Errors
    ///
    /// Rejects unknown schema versions, invalid delimiters and selectors that
    /// cannot be used with the selected row format.
    pub fn validate(&self) -> Result<(), IndicatorError> {
        let invalid = |message: &str| IndicatorError::Definition(message.to_owned());
        if self.schema_version != DEFINITION_SCHEMA_VERSION {
            return Err(invalid("unsupported schema version"));
        }
        let mut columns = Vec::new();
        if let Format::Csv {
            delimiter, value, ..
        } = &self.format
        {
            if !delimiter.is_ascii() || matches!(*delimiter, 0 | b'"' | b'\r' | b'\n' | b'#') {
                return Err(invalid("invalid CSV delimiter"));
            }
            columns.push(value);
        }
        if let Format::JsonLines { value } = &self.format
            && value.is_empty()
        {
            return Err(invalid("empty JSON value field"));
        }
        if let KindSelection::Mapping { column, values } = &self.kind {
            if values.is_empty() {
                return Err(invalid("empty kind mapping"));
            }
            columns.push(column);
        }
        columns.extend(self.reference.iter());
        columns.extend(self.filters.iter().map(|filter| &filter.column));
        for column in columns {
            match (&self.format, column) {
                (Format::Lines, _) => return Err(invalid("lines cannot select columns")),
                (_, Column::Name(name)) if name.is_empty() => {
                    return Err(invalid("empty column name"));
                }
                (Format::JsonLines { .. }, Column::Number(_)) => {
                    return Err(invalid("JSON fields require names"));
                }
                (_, Column::Number(0)) => return Err(invalid("CSV columns start at one")),
                (
                    Format::Csv {
                        header: Header::None,
                        ..
                    },
                    Column::Name(_),
                ) => return Err(invalid("named CSV columns require a header")),
                _ => {}
            }
        }
        if self.metadata.is_some() && !matches!(self.format, Format::JsonLines { .. }) {
            return Err(invalid("record-count metadata requires JSON lines"));
        }
        if let Some(MetadataCheck::FinalJsonRecordCount { field }) = &self.metadata
            && field.is_empty()
        {
            return Err(invalid("empty metadata field"));
        }
        Ok(())
    }

    /// Validates a generic user registration against the supported settings.
    ///
    /// # Errors
    ///
    /// Rejects User-Agent kinds, source-reference extraction, comment headers,
    /// permissive quote spacing and source-specific metadata checks, as well as
    /// structurally invalid definitions. Built-ins use [`Self::validate`] instead.
    pub fn validate_registration(&self) -> Result<(), IndicatorError> {
        self.validate()?;
        let user_agent = match &self.kind {
            KindSelection::Fixed(kind) => *kind == IndicatorKind::UserAgent,
            KindSelection::Mapping { values, .. } => values
                .values()
                .any(|kind| *kind == IndicatorKind::UserAgent),
        };
        if user_agent
            || self.reference.is_some()
            || self.metadata.is_some()
            || matches!(
                self.format,
                Format::Csv {
                    header: Header::LastComment,
                    ..
                } | Format::Csv {
                    skip_initial_space: true,
                    ..
                }
            )
        {
            return Err(IndicatorError::Definition(
                "unsupported generic registration setting".to_owned(),
            ));
        }
        Ok(())
    }

    /// Serializes a validated definition as UTF-8 JSON using the stable schema.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid definitions or serialization failure.
    pub fn to_json(&self) -> Result<String, IndicatorError> {
        self.validate()?;
        serde_json::to_string(self).map_err(|error| IndicatorError::Definition(error.to_string()))
    }

    /// Reads a stable definition without replacing it with a current built-in.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed JSON, unknown fields or invalid settings.
    pub fn from_json(json: &str) -> Result<Self, IndicatorError> {
        let definition: Self = serde_json::from_str(json)
            .map_err(|error| IndicatorError::Definition(error.to_string()))?;
        definition.validate()?;
        Ok(definition)
    }
}

/// Returns one of the eight built-in extraction definitions by stable list id.
///
/// An unknown id returns none. Returned recipes contain their full behavior;
/// serializing them never stores a reference to the current built-in catalog.
#[must_use]
pub fn builtin_definition(id: &str) -> Option<Definition> {
    let mut definition = Definition {
        schema_version: DEFINITION_SCHEMA_VERSION,
        compression: Compression::None,
        format: Format::Lines,
        kind: KindSelection::Fixed(IndicatorKind::IpNetwork),
        reference: None,
        filters: Vec::new(),
        metadata: None,
    };
    match id {
        "spamhaus_drop_v4" | "spamhaus_drop_v6" => {
            definition.format = Format::JsonLines {
                value: "cidr".to_owned(),
            };
            definition.reference = Some(Column::Name("sblid".to_owned()));
            definition.metadata = Some(MetadataCheck::FinalJsonRecordCount {
                field: "records".to_owned(),
            });
        }
        "cert_polska" => definition.kind = KindSelection::Fixed(IndicatorKind::Domain),
        "cins_army" | "abuseipdb" => {}
        "phishtank" | "urlhaus" | "threatfox" => {
            definition.kind = KindSelection::Fixed(IndicatorKind::Url);
            definition.compression = match id {
                "phishtank" => Compression::Gzip,
                "threatfox" => Compression::Zip,
                _ => Compression::None,
            };
            definition.format = Format::Csv {
                delimiter: b',',
                header: if id == "phishtank" {
                    Header::FirstRow
                } else {
                    Header::LastComment
                },
                value: Column::Name(
                    if id == "threatfox" {
                        "ioc_value"
                    } else {
                        "url"
                    }
                    .to_owned(),
                ),
                skip_initial_space: id != "phishtank",
            };
            definition.reference = Some(Column::Name(
                match id {
                    "phishtank" => "phish_id",
                    "urlhaus" => "id",
                    _ => "ioc_id",
                }
                .to_owned(),
            ));
            if id == "threatfox" {
                definition.kind = KindSelection::Mapping {
                    column: Column::Name("ioc_type".to_owned()),
                    values: [
                        ("ip:port".to_owned(), IndicatorKind::IpNetwork),
                        ("domain".to_owned(), IndicatorKind::Domain),
                        ("url".to_owned(), IndicatorKind::Url),
                    ]
                    .into(),
                };
            }
        }
        _ => return None,
    }
    Some(definition)
}
