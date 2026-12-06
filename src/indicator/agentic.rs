use jiff::civil::Date;
use serde::Deserialize;

use super::{
    DiscardReason, Extraction, IndicatorBundle, IndicatorError, IndicatorKind, MAX_UNPACKED_BYTES,
    Record, extract::Builder,
};

/// The list identifier of the agentic attack source adapter.
pub const AGENTIC_ATTACK_INDICATORS: &str = "agentic_attack_indicators";
const COLUMNS: [&str; 10] = [
    "type",
    "value",
    "confidence",
    "context",
    "actor",
    "source",
    "source_url",
    "reported",
    "review_by",
    "framework",
];

#[derive(Deserialize)]
pub(crate) struct Row {
    #[serde(rename = "type")]
    pub(crate) kind: String,
    pub(crate) value: String,
    confidence: String,
    context: String,
    actor: String,
    source: String,
    source_url: String,
    review_by: String,
    framework: String,
}

// csv deliberately accepts some malformed quoting. This source contract requires
// whole-file failure, so validate RFC 4180 quoting before exposing any rows.
fn check_quotes(bytes: &[u8]) -> Result<(), IndicatorError> {
    enum State {
        Start,
        Bare,
        Quoted,
        Closed,
    }
    let mut state = State::Start;
    for &byte in bytes {
        state = match (state, byte) {
            (State::Start, b'"') => State::Quoted,
            (State::Quoted, b'"') => State::Closed,
            (State::Quoted, _) => State::Quoted,
            (State::Closed, b'"') => State::Quoted,
            (_, b',' | b'\n' | b'\r') => State::Start,
            (State::Closed, _) | (State::Bare, b'"') => {
                return Err(IndicatorError::Input("invalid CSV quoting".into()));
            }
            _ => State::Bare,
        };
    }
    if matches!(state, State::Quoted) {
        return Err(IndicatorError::Input(
            "unterminated CSV quoted field".into(),
        ));
    }
    Ok(())
}

pub(crate) fn read_csv(
    bytes: &[u8],
) -> Result<impl Iterator<Item = Result<Row, IndicatorError>> + '_, IndicatorError> {
    if bytes.len() > MAX_UNPACKED_BYTES {
        return Err(IndicatorError::UnpackedSizeLimit);
    }
    check_quotes(bytes)?;
    let mut reader = csv::Reader::from_reader(bytes);
    let headers = reader
        .headers()
        .map_err(|error| IndicatorError::Input(format!("reading agentic CSV header: {error}")))?;
    if headers.len() != COLUMNS.len()
        || COLUMNS
            .iter()
            .any(|name| headers.iter().filter(|h| h == name).count() != 1)
    {
        return Err(IndicatorError::Input("agentic CSV requires type,value,confidence,context,actor,source,source_url,reported,review_by,framework headers".into()));
    }
    Ok(reader
        .into_deserialize()
        .map(|row: Result<Row, csv::Error>| {
            row.map_err(|error| {
                IndicatorError::Input(format!("reading agentic CSV records: {error}"))
            })
        }))
}

fn optional(value: String) -> Option<String> {
    (!value.is_empty()).then_some(value)
}

/// Extracts `agentic_attack_indicators` from the source CSV at a fixed UTC date.
///
/// High and medium confidence become scores 75 and 50. Low/undefined confidence
/// and expired/invalid review dates are counted and discarded. Context belongs
/// to the highest-score duplicate row; a tie keeps the first source row.
/// This adapter is deliberately outside schema-1 builtin definitions.
///
/// # Errors
///
/// Rejects missing headers, malformed CSV/UTF-8 and the common product limits.
/// No whole-file failure returns partial indicators.
pub fn extract_agentic_attack_csv(
    csv: &[u8],
    today: Date,
    previous: Option<&IndicatorBundle>,
) -> Result<Extraction, IndicatorError> {
    let rows = read_csv(csv)?;
    let mut builder = Builder::new(super::MAX_INDICATORS);
    for row in rows {
        let row = row?;
        let kind = match row.kind.as_str() {
            "ipv4" | "ipv6" => IndicatorKind::IpNetwork,
            "domain" => IndicatorKind::Domain,
            "url" => IndicatorKind::Url,
            "user_agent" => IndicatorKind::UserAgent,
            _ => {
                builder.discard(DiscardReason::UnsupportedKind(row.kind));
                continue;
            }
        };
        let score = match row.confidence.as_str() {
            "high" => 75,
            "medium" => 50,
            "low" => {
                builder.discard(DiscardReason::LowConfidence);
                continue;
            }
            _ => {
                builder.discard(DiscardReason::UnknownConfidence);
                continue;
            }
        };
        if !row.review_by.is_empty() {
            let date = row
                .review_by
                .parse::<Date>()
                .ok()
                .filter(|date| date.to_string() == row.review_by && row.review_by.len() == 10);
            let Some(date) = date else {
                builder.discard(DiscardReason::InvalidReviewBy);
                continue;
            };
            if date < today {
                builder.discard(DiscardReason::Expired);
                continue;
            }
        }
        if kind == IndicatorKind::IpNetwork
            && !row
                .value
                .trim()
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_ipv4() == (row.kind == "ipv4"))
        {
            builder.discard(DiscardReason::KindMismatch);
            continue;
        }
        builder.insert(Record {
            kind,
            value: row.value,
            score: Some(score),
            reference: optional(row.context),
            framework: optional(row.framework),
            actor: optional(row.actor),
            source: optional(row.source),
            source_url: optional(row.source_url),
            review_by: optional(row.review_by),
        })?;
    }
    Ok(builder.finish(csv, previous))
}

/// Extracts agentic attack indicators from the same unmodified GitHub source zip.
///
/// `today` is a caller-supplied UTC date, making expiry evaluation reproducible.
/// The summary hashes the original zip bytes. No network access occurs.
///
/// # Errors
///
/// Rejects corrupt/oversized zips, invalid commit timestamps, missing CSV,
/// malformed CSV and either common product limit, without partial success.
pub fn extract_agentic_attack_indicators(
    zip: &[u8],
    today: Date,
    previous: Option<&IndicatorBundle>,
) -> Result<Extraction, IndicatorError> {
    let archive = crate::agentic_attack::unpack(zip, None)
        .map_err(|error| IndicatorError::Input(format!("reading agentic source zip: {error}")))?;
    let csv = archive
        .csv
        .as_deref()
        .ok_or_else(|| IndicatorError::Input("missing iocs/indicators.csv".into()))?;
    let mut extraction = extract_agentic_attack_csv(csv, today, previous)?;
    extraction.summary.source_sha256 = super::sha256(zip);
    Ok(extraction)
}
