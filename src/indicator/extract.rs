use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    io::{Cursor, Read},
};

use flate2::read::MultiGzDecoder;
use serde_json::Value;

use super::{
    Column, Compression, Definition, DiscardReason, Extraction, Format, Header, Indicator,
    IndicatorBundle, IndicatorError, IndicatorKind, KindSelection, MAX_INDICATORS,
    MAX_UNPACKED_BYTES, MetadataCheck, Record, Sample, SampleDisposition, Summary, normalize,
    sha256,
};

/// Extracts indicators using a complete saved definition and unchanged source bytes.
///
/// `previous` supplies normalized keys for differences; scores/references do not
/// affect membership. Use [`Definition::validate_registration`] at a generic
/// registration boundary before accepting user-authored definitions.
///
/// # Errors
///
/// Rejects invalid definitions, malformed row encodings, damaged compression,
/// non-single-file zips, incorrect metadata and either product limit. No failure
/// returns a partial bundle.
pub fn extract(
    raw: &[u8],
    definition: &Definition,
    previous: Option<&IndicatorBundle>,
) -> Result<Extraction, IndicatorError> {
    definition.validate()?;
    let bytes = unpack(raw, definition.compression, MAX_UNPACKED_BYTES)?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|error| IndicatorError::Input(format!("decoding UTF-8: {error}")))?;
    let mut builder = Builder::new(MAX_INDICATORS);
    match &definition.format {
        Format::Lines => {
            for line in text.lines() {
                let line = line.split('#').next().unwrap_or_default().trim();
                if !line.is_empty() {
                    builder.row(definition, |_| None, Some(line.to_owned()))?;
                }
            }
        }
        Format::Csv {
            delimiter,
            header,
            value,
            skip_initial_space,
        } => {
            csv_rows(
                text,
                definition,
                *delimiter,
                *header,
                value,
                *skip_initial_space,
                &mut builder,
            )?;
        }
        Format::JsonLines { value } => json_rows(text, definition, value, &mut builder)?,
    }
    Ok(builder.finish(raw, previous))
}

/// Builds a list from source-adapter records, including User-Agent indicators.
///
/// `raw` is the original source used for the summary's SHA-256, independently
/// of how the adapter decoded it. Records use the same normalization, policy,
/// duplicate selection and unique-indicator limit as file extraction.
///
/// # Errors
///
/// Returns [`IndicatorError::IndicatorLimit`] if the accepted unique indicator
/// count exceeds the fixed product limit; no partial bundle is returned.
pub fn from_records(
    raw: &[u8],
    records: impl IntoIterator<Item = Record>,
    previous: Option<&IndicatorBundle>,
) -> Result<Extraction, IndicatorError> {
    let mut builder = Builder::new(MAX_INDICATORS);
    for record in records {
        builder.insert(record)?;
    }
    Ok(builder.finish(raw, previous))
}

fn bounded_read(reader: impl Read, limit: usize) -> Result<Vec<u8>, std::io::Error> {
    let mut bytes = Vec::new();
    reader
        .take(u64::try_from(limit).expect("supported platforms' byte limit fits u64") + 1)
        .read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn unpack(raw: &[u8], compression: Compression, limit: usize) -> Result<Vec<u8>, IndicatorError> {
    let damaged = |format, error: String| IndicatorError::Compression {
        format,
        message: error,
    };
    let bytes = match compression {
        Compression::None => {
            if raw.len() > limit {
                return Err(IndicatorError::UnpackedSizeLimit);
            }
            raw.to_vec()
        }
        Compression::Gzip => bounded_read(MultiGzDecoder::new(raw), limit)
            .map_err(|error| damaged("gzip", error.to_string()))?,
        Compression::Zip => {
            let mut archive = zip::ZipArchive::new(Cursor::new(raw))
                .map_err(|error| damaged("zip", error.to_string()))?;
            // len() counts unique names, so duplicate entries need a separate check.
            if archive.len() != 1 || archive.has_duplicate_names() {
                return Err(IndicatorError::ZipFileCount);
            }
            let mut file = archive
                .by_index(0)
                .map_err(|error| damaged("zip", error.to_string()))?;
            if !file.is_file()
                || file
                    .unix_mode()
                    .is_some_and(|mode| mode & 0o170_000 != 0 && mode & 0o170_000 != 0o100_000)
            {
                return Err(IndicatorError::ZipFileCount);
            }
            if file.size() > u64::try_from(limit).expect("the byte limit fits u64") {
                return Err(IndicatorError::UnpackedSizeLimit);
            }
            bounded_read(&mut file, limit).map_err(|error| damaged("zip", error.to_string()))?
        }
    };
    if bytes.len() > limit {
        return Err(IndicatorError::UnpackedSizeLimit);
    }
    Ok(bytes)
}

fn scalar(value: &Value) -> Option<String> {
    match value {
        Value::String(value) => Some(value.clone()),
        Value::Number(value) => Some(value.to_string()),
        Value::Bool(value) => Some(value.to_string()),
        _ => None,
    }
}

fn json_rows(
    text: &str,
    definition: &Definition,
    value_field: &str,
    builder: &mut Builder,
) -> Result<(), IndicatorError> {
    let mut lines = text
        .lines()
        .enumerate()
        .filter(|(_, line)| !line.trim().is_empty() && !line.trim_start().starts_with('#'))
        .peekable();
    let mut count = 0_u64;
    let mut checked = false;
    while let Some((index, line)) = lines.next() {
        let value: Value = serde_json::from_str(line)
            .map_err(|error| IndicatorError::Input(format!("JSON line {}: {error}", index + 1)))?;
        if lines.peek().is_none()
            && let Some(MetadataCheck::FinalJsonRecordCount { field }) = &definition.metadata
        {
            let records = value.get(field).and_then(Value::as_u64).ok_or_else(|| {
                IndicatorError::Metadata(format!("final line has no unsigned {field} count"))
            })?;
            if records != count {
                return Err(IndicatorError::Metadata(format!(
                    "declared {records} records, read {count}"
                )));
            }
            checked = true;
            continue;
        }
        count += 1;
        builder.row(
            definition,
            |column| match column {
                Column::Name(name) => value.get(name).and_then(scalar),
                Column::Number(_) => None,
            },
            value.get(value_field).and_then(scalar),
        )?;
    }
    if definition.metadata.is_some() && !checked {
        return Err(IndicatorError::Metadata(
            "missing final metadata line".to_owned(),
        ));
    }
    Ok(())
}

// csv follows RFC 4180 and treats a leading space before a quote as field
// content. These feeds explicitly allow it. Remove only initial ASCII spaces
// outside quotes, preserving quoted commas, newlines and doubled quotes.
fn initial_spaces(text: &str, delimiter: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    let mut start = true;
    let mut line_start = true;
    let mut quoted = false;
    let mut bytes = text.bytes().peekable();
    while let Some(byte) = bytes.next() {
        if start && byte == b' ' {
            continue;
        }
        // CSV comments cannot open quoted fields or affect the next record.
        // A hash inside a multiline quoted field is still field content.
        if line_start && !quoted && byte == b'#' {
            out.push(byte);
            for byte in bytes.by_ref() {
                out.push(byte);
                if matches!(byte, b'\n' | b'\r') {
                    break;
                }
            }
            start = true;
            continue;
        }
        if byte == b'"' {
            if quoted && bytes.peek() == Some(&b'"') {
                out.extend_from_slice(b"\"\"");
                bytes.next();
                continue;
            }
            if start || quoted {
                quoted = !quoted;
            }
        }
        out.push(byte);
        line_start = !quoted && matches!(byte, b'\n' | b'\r');
        start = !quoted && (byte == delimiter || byte == b'\n' || byte == b'\r');
    }
    out
}

fn csv_rows(
    text: &str,
    definition: &Definition,
    delimiter: u8,
    header: Header,
    value_column: &Column,
    skip_spaces: bool,
    builder: &mut Builder,
) -> Result<(), IndicatorError> {
    let mut input = text.to_owned();
    if header == Header::LastComment {
        let mut last_header = None;
        let mut offset = 0;
        for line in text.split_inclusive('\n') {
            let trimmed = line.trim();
            if let Some(comment) = trimmed.strip_prefix('#') {
                last_header = Some(comment.trim_start());
            } else if !trimmed.is_empty() {
                break;
            }
            offset += line.len();
        }
        let header = last_header
            .ok_or_else(|| IndicatorError::Input("missing final comment CSV header".to_owned()))?;
        input = format!("{header}\n{}", text.get(offset..).unwrap_or_default());
    }
    let input = if skip_spaces {
        initial_spaces(&input, delimiter)
    } else {
        input.into_bytes()
    };
    let mut reader = csv::ReaderBuilder::new()
        .delimiter(delimiter)
        .has_headers(header != Header::None)
        .comment(Some(b'#'))
        .from_reader(input.as_slice());
    let headers = if header == Header::None {
        None
    } else {
        Some(
            reader
                .headers()
                .map_err(|error| IndicatorError::Input(format!("reading CSV header: {error}")))?
                .clone(),
        )
    };
    let index = |column: &Column| match column {
        Column::Number(number) => number.checked_sub(1),
        Column::Name(name) => headers
            .as_ref()?
            .iter()
            .position(|header| header.trim() == name),
    };
    let mut columns = vec![value_column];
    columns.extend(definition.reference.iter());
    columns.extend(definition.filters.iter().map(|filter| &filter.column));
    if let KindSelection::Mapping { column, .. } = &definition.kind {
        columns.push(column);
    }
    if columns.iter().any(|column| index(column).is_none()) {
        return Err(IndicatorError::Input(
            "missing selected CSV header".to_owned(),
        ));
    }
    for row in reader.records() {
        let row =
            row.map_err(|error| IndicatorError::Input(format!("reading CSV record: {error}")))?;
        let field = |column: &Column| {
            index(column)
                .and_then(|index| row.get(index))
                .map(str::to_owned)
        };
        builder.row(definition, field, field(value_column))?;
    }
    Ok(())
}

type Key = (IndicatorKind, String);
#[derive(Clone)]
struct Metadata {
    score: Option<i64>,
    reference: Option<String>,
    framework: Option<String>,
    actor: Option<String>,
    source: Option<String>,
    source_url: Option<String>,
    review_by: Option<String>,
}

pub(super) struct Builder {
    accepted: HashMap<Key, Metadata>,
    discarded: BTreeMap<DiscardReason, usize>,
    limit: usize,
}

impl Builder {
    pub(super) fn new(limit: usize) -> Self {
        Self {
            accepted: HashMap::new(),
            discarded: BTreeMap::new(),
            limit,
        }
    }

    pub(super) fn discard(&mut self, reason: DiscardReason) {
        *self.discarded.entry(reason).or_default() += 1;
    }

    fn row(
        &mut self,
        definition: &Definition,
        field: impl Fn(&Column) -> Option<String>,
        value: Option<String>,
    ) -> Result<(), IndicatorError> {
        for filter in &definition.filters {
            let value = field(&filter.column)
                .ok_or_else(|| IndicatorError::Input("missing row-filter field".to_owned()))?;
            if filter.exclude.contains(value.trim()) {
                self.discard(DiscardReason::FilteredRow);
                return Ok(());
            }
        }
        let kind = match &definition.kind {
            KindSelection::Fixed(kind) => *kind,
            KindSelection::Mapping { column, values } => {
                let name = field(column)
                    .ok_or_else(|| IndicatorError::Input("missing kind field".to_owned()))?;
                let Some(kind) = values.get(name.trim()) else {
                    self.discard(DiscardReason::UnsupportedKind(name.trim().to_owned()));
                    return Ok(());
                };
                *kind
            }
        };
        let Some(value) = value else {
            self.discard(DiscardReason::KindMismatch);
            return Ok(());
        };
        self.insert(Record {
            kind,
            value,
            score: None,
            reference: definition.reference.as_ref().and_then(field),
            framework: None,
            actor: None,
            source: None,
            source_url: None,
            review_by: None,
        })
    }

    pub(super) fn insert(&mut self, record: Record) -> Result<(), IndicatorError> {
        let normalized = if record.kind == IndicatorKind::IpNetwork {
            match normalize::networks(&record.value) {
                Some(networks) => networks.into_iter().map(normalize::check_network).collect(),
                None => vec![Err(DiscardReason::KindMismatch)],
            }
        } else {
            vec![normalize::exact(record.kind, &record.value)]
        };
        let metadata = Metadata {
            score: record.score,
            reference: record.reference,
            framework: record.framework,
            actor: record.actor,
            source: record.source,
            source_url: record.source_url,
            review_by: record.review_by,
        };
        for value in normalized {
            let value = match value {
                Ok(value) => value,
                Err(reason) => {
                    self.discard(reason);
                    continue;
                }
            };
            let key = (record.kind, value);
            if let Some(winner) = self.accepted.get_mut(&key) {
                if metadata.score > winner.score {
                    winner.clone_from(&metadata);
                }
                self.discard(DiscardReason::Duplicate);
            } else {
                if self.accepted.len() == self.limit {
                    return Err(IndicatorError::IndicatorLimit);
                }
                self.accepted.insert(key, metadata.clone());
            }
        }
        Ok(())
    }

    pub(super) fn finish(self, raw: &[u8], previous: Option<&IndicatorBundle>) -> Extraction {
        let mut indicators: Vec<_> = self
            .accepted
            .into_iter()
            .map(|((kind, value), row)| Indicator {
                kind,
                value,
                score: row.score,
                reference: row.reference,
                framework: row.framework,
                actor: row.actor,
                source: row.source,
                source_url: row.source_url,
                review_by: row.review_by,
            })
            .collect();
        indicators
            .sort_unstable_by(|a, b| (a.kind.name(), &a.value).cmp(&(b.kind.name(), &b.value)));
        let current: BTreeSet<_> = indicators
            .iter()
            .map(|indicator| (indicator.kind, indicator.value.as_str()))
            .collect();
        let old: BTreeSet<_> = previous
            .into_iter()
            .flat_map(|bundle| bundle.indicators())
            .map(|indicator| (indicator.kind, indicator.value.as_str()))
            .collect();
        let added = current.difference(&old).count();
        let removed = old.difference(&current).count();
        let additions = current.difference(&old).map(|&(kind, value)| {
            (
                kind,
                value,
                if previous.is_some() {
                    SampleDisposition::Added
                } else {
                    SampleDisposition::Accepted
                },
            )
        });
        let removals = old
            .difference(&current)
            .map(|&(kind, value)| (kind, value, SampleDisposition::Removed));
        // Keep only the first 20 borrowed keys rather than cloning an entire
        // multi-million-indicator set just to discard all but 20 samples.
        let mut first = BTreeMap::new();
        for (kind, value, disposition) in additions.chain(removals) {
            first.insert(
                (kind.name(), value, disposition.name()),
                (kind, disposition),
            );
            if first.len() > 20 {
                first.pop_last();
            }
        }
        let samples = first
            .into_iter()
            .map(|((_, value, _), (kind, disposition))| Sample {
                kind,
                value: value.to_owned(),
                disposition,
            })
            .collect();
        let mut accepted = BTreeMap::new();
        for indicator in &indicators {
            *accepted.entry(indicator.kind).or_default() += 1;
        }
        Extraction {
            summary: Summary {
                accepted,
                discarded: self.discarded.into_iter().collect(),
                added,
                removed,
                samples,
                source_sha256: sha256(raw),
                rulec_version: crate::VERSION.to_owned(),
            },
            bundle: IndicatorBundle::new(indicators),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use flate2::{Compression as GzipCompression, write::GzEncoder};

    use super::*;

    #[test]
    fn byte_limit_boundary_and_compressed_expansion() {
        assert_eq!(MAX_UNPACKED_BYTES, 536_870_912);
        for compression in [Compression::None, Compression::Gzip, Compression::Zip] {
            for size in [15, 16, 17] {
                let data = vec![b'x'; size];
                let raw = match compression {
                    Compression::None => data.clone(),
                    Compression::Gzip => {
                        let mut encoder = GzEncoder::new(Vec::new(), GzipCompression::default());
                        encoder.write_all(&data).unwrap();
                        encoder.finish().unwrap()
                    }
                    Compression::Zip => {
                        let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
                        zip.start_file("data", zip::write::SimpleFileOptions::default())
                            .unwrap();
                        zip.write_all(&data).unwrap();
                        zip.finish().unwrap().into_inner()
                    }
                };
                let result = unpack(&raw, compression, 16);
                if size <= 16 {
                    assert_eq!(result.unwrap(), data);
                } else {
                    assert!(matches!(result, Err(IndicatorError::UnpackedSizeLimit)));
                }
            }
        }
    }

    #[test]
    fn unique_limit_counts_expansion_but_allows_duplicates() {
        assert_eq!(MAX_INDICATORS, 2_000_000);
        let mut builder = Builder::new(2);
        let record = |value: &str| Record {
            kind: IndicatorKind::IpNetwork,
            value: value.to_owned(),
            score: None,
            reference: None,
            framework: None,
            actor: None,
            source: None,
            source_url: None,
            review_by: None,
        };
        builder.insert(record("8.8.8.0-8.8.8.2")).unwrap();
        builder.insert(record("8.8.8.2")).unwrap();
        assert!(matches!(
            builder.insert(record("8.8.8.3")),
            Err(IndicatorError::IndicatorLimit)
        ));
    }
}

#[cfg(test)]
mod product_limit_tests {
    use std::io::Write;

    use flate2::{Compression as GzipCompression, write::GzEncoder};

    use super::*;

    #[test]
    fn actual_two_million_indicator_boundary_and_overflow() {
        let mut builder = Builder::new(MAX_INDICATORS);
        for index in 0..MAX_INDICATORS {
            builder
                .insert(Record {
                    kind: IndicatorKind::UserAgent,
                    value: index.to_string(),
                    score: None,
                    reference: None,
                    framework: None,
                    actor: None,
                    source: None,
                    source_url: None,
                    review_by: None,
                })
                .unwrap();
        }
        let record = |value: &str| Record {
            kind: IndicatorKind::UserAgent,
            value: value.to_owned(),
            score: None,
            reference: None,
            framework: None,
            actor: None,
            source: None,
            source_url: None,
            review_by: None,
        };
        builder.insert(record("0")).unwrap();
        assert_eq!(builder.accepted.len(), MAX_INDICATORS);
        assert!(matches!(
            builder.insert(record("one-too-many")),
            Err(IndicatorError::IndicatorLimit)
        ));
    }

    #[test]
    fn actual_512_mib_gzip_boundary_and_overflow() {
        for extra in [0, 1] {
            let mut encoder = GzEncoder::new(Vec::new(), GzipCompression::fast());
            // Generate a highly compressible stream without storing its raw input.
            let chunk = [b'x'; 1024 * 1024];
            for _ in 0..512 {
                encoder.write_all(&chunk).unwrap();
            }
            if extra == 1 {
                encoder.write_all(b"x").unwrap();
            }
            let compressed = encoder.finish().unwrap();
            match unpack(&compressed, Compression::Gzip, MAX_UNPACKED_BYTES) {
                Ok(bytes) => {
                    assert_eq!(extra, 0);
                    assert_eq!(bytes.len(), MAX_UNPACKED_BYTES);
                }
                Err(error) => {
                    assert_eq!(extra, 1);
                    assert!(matches!(error, IndicatorError::UnpackedSizeLimit));
                }
            }
        }
    }
}
