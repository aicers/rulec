//! Offline indicator extraction, versioned bundles and normalized observation matching.
//!
//! Definitions use the stable JSON schema described in `docs/indicators.md`.
//! Unlike definitions, bundles can only be read by the exact [`crate::VERSION`]
//! that wrote them. Product policy (PSL, special-use networks and limits) is
//! embedded; callers cannot relax it. No API in this module accesses a network.
//!
//! ```
//! use rulec::indicator::{builtin_definition, extract, IndicatorBundle};
//!
//! let definition = builtin_definition("cert_polska").expect("known list id");
//! let result = extract(b"EVIL.example.com.\n", &definition, None)?;
//! let bundle = IndicatorBundle::from_bytes(&result.bundle.to_bytes()?)?;
//! let matcher = bundle.matcher();
//! let matched = matcher.match_domain("sub.evil.example.com");
//! assert_eq!(matched.first().expect("matching parent").value, "evil.example.com");
//! # Ok::<(), rulec::indicator::IndicatorError>(())
//! ```

pub(crate) mod agentic;
mod bundle;
mod definition;
mod extract;
mod matcher;
mod normalize;

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub use self::{
    agentic::{
        AGENTIC_ATTACK_INDICATORS, extract_agentic_attack_csv, extract_agentic_attack_indicators,
    },
    bundle::IndicatorBundle,
    definition::{
        Column, Compression, Definition, Format, Header, KindSelection, MetadataCheck, RowFilter,
        builtin_definition,
    },
    extract::{extract, from_records},
    matcher::IndicatorMatcher,
};

/// The maximum decompressed input size (512 MiB).
pub const MAX_UNPACKED_BYTES: usize = 512 * 1024 * 1024;
/// The maximum number of unique normalized indicators per list.
pub const MAX_INDICATORS: usize = 2_000_000;
/// The stable extraction-definition schema version, independent of `rulec`.
pub const DEFINITION_SCHEMA_VERSION: u32 = 1;

/// An indicator's namespace; identical values in different kinds stay distinct.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum IndicatorKind {
    /// An IPv4 or IPv6 network, including a single address.
    IpNetwork,
    /// A domain and all its subdomains at dot boundaries.
    Domain,
    /// An exact host, port and normalized URI.
    Url,
    /// An exact lowercase 32-character hexadecimal JA3 fingerprint.
    Ja3,
    /// An exact, case-sensitive User-Agent after trimming whitespace.
    UserAgent,
    /// An exact lowercase 64-character hexadecimal SHA-256 digest.
    Sha256,
}

impl IndicatorKind {
    /// Returns the stable kind name used for lexical sample ordering.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::IpNetwork => "IpNetwork",
            Self::Domain => "Domain",
            Self::Url => "Url",
            Self::Ja3 => "Ja3",
            Self::UserAgent => "UserAgent",
            Self::Sha256 => "Sha256",
        }
    }
}

/// A source-adapter record before normalization and product-policy checks.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    /// The intended kind, including User-Agent for source adapters.
    pub kind: IndicatorKind,
    /// The original value.
    pub value: String,
    /// An optional signed integer score; any score outranks an absent score.
    pub score: Option<i64>,
    /// A source reference belonging to this row, not to other duplicate rows.
    pub reference: Option<String>,
    /// The source framework.
    #[serde(default)]
    pub framework: Option<String>,
    /// The attributed actor.
    #[serde(default)]
    pub actor: Option<String>,
    /// The reporting source.
    #[serde(default)]
    pub source: Option<String>,
    /// The reporting source URL.
    #[serde(default)]
    pub source_url: Option<String>,
    /// The source review deadline, as a UTC date.
    #[serde(default)]
    pub review_by: Option<String>,
}

/// A normalized list indicator with the winning source row's metadata.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Indicator {
    /// The indicator's namespace.
    pub kind: IndicatorKind,
    /// The normalized value. URL URI bytes map one-to-one to U+0000–U+00FF,
    /// preserving even non-UTF-8 output of [`crate::normalize_uri`].
    pub value: String,
    /// The greatest score among duplicate rows, or none.
    pub score: Option<i64>,
    /// The selected row's reference, including none if it has no reference.
    pub reference: Option<String>,
    /// The source framework.
    #[serde(default)]
    pub framework: Option<String>,
    /// The attributed actor.
    #[serde(default)]
    pub actor: Option<String>,
    /// The reporting source.
    #[serde(default)]
    pub source: Option<String>,
    /// The reporting source URL.
    #[serde(default)]
    pub source_url: Option<String>,
    /// The source review deadline, as a UTC date.
    #[serde(default)]
    pub review_by: Option<String>,
}

/// A reason a row or an expanded IP network was discarded.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum DiscardReason {
    /// A value cannot be normalized as its declared kind.
    KindMismatch,
    /// A row's declared type has no configured mapping (counted per type).
    UnsupportedKind(String),
    /// A trimmed field exactly matched a configured exclusion.
    FilteredRow,
    /// An IP prefix is shorter than IPv4 /8 or IPv6 /32.
    TooBroad,
    /// An IP network overlaps product-policy forbidden space.
    ForbiddenIndicator,
    /// A domain is IP-shaped, single-label, or a public suffix itself.
    ForbiddenDomain,
    /// A normalized key already exists, whether or not metadata was replaced.
    Duplicate,
    /// A low-confidence source row.
    LowConfidence,
    /// An undefined confidence label.
    UnknownConfidence,
    /// A review deadline before the supplied UTC date.
    Expired,
    /// A nonempty review deadline is not a strict UTC calendar date.
    InvalidReviewBy,
}

/// A change classification in a deterministic sample.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SampleDisposition {
    /// Accepted, when no previous set was supplied.
    Accepted,
    /// Present only in the new set.
    Added,
    /// Present only in the previous set.
    Removed,
}

impl SampleDisposition {
    fn name(self) -> &'static str {
        match self {
            Self::Accepted => "Accepted",
            Self::Added => "Added",
            Self::Removed => "Removed",
        }
    }
}

/// A sampled normalized key and its disposition (metadata is not part of a key).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sample {
    /// The indicator's namespace.
    pub kind: IndicatorKind,
    /// The normalized value, including removed values from the previous set.
    pub value: String,
    /// Whether the key was accepted, added or removed.
    pub disposition: SampleDisposition,
}

/// An extraction summary, counting unique accepted keys and discarded rows/networks.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Summary {
    /// Unique accepted indicators per kind; absent kinds have count zero.
    pub accepted: BTreeMap<IndicatorKind, usize>,
    /// Nonzero discard counts, as pairs to support parameterized JSON reasons.
    pub discarded: Vec<(DiscardReason, usize)>,
    /// New keys, or all accepted keys when there is no previous set.
    pub added: usize,
    /// Keys missing from the new set, or zero without a previous set.
    pub removed: usize,
    /// At most 20 keys sorted lexically by kind name, value and disposition.
    pub samples: Vec<Sample>,
    /// Lowercase SHA-256 of the unchanged source bytes (before decompression).
    pub source_sha256: String,
    /// The version of `rulec` that performed extraction.
    pub rulec_version: String,
}

/// A successful extraction; limits and invalid archives never return partial success.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Extraction {
    /// The normalized, deduplicated indicators.
    pub bundle: IndicatorBundle,
    /// Counts, differences, samples and source provenance.
    pub summary: Summary,
}

/// An extraction, definition or indicator-bundle failure.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum IndicatorError {
    /// An unsupported schema or inconsistent definition.
    #[error("invalid indicator definition: {0}")]
    Definition(String),
    /// The decompressed input exceeds the fixed product limit.
    #[error("unpacking indicator input exceeds {MAX_UNPACKED_BYTES} bytes")]
    UnpackedSizeLimit,
    /// More unique accepted indicators than the fixed product limit.
    #[error("building indicator list exceeds {MAX_INDICATORS} indicators")]
    IndicatorLimit,
    /// A compressed input is damaged or cannot be read.
    #[error("unpacking indicator {format}: {message}")]
    Compression {
        /// The compression format being read.
        format: &'static str,
        /// The decoder's error.
        message: String,
    },
    /// A zip contains zero, multiple or non-regular entries.
    #[error("indicator zip must contain exactly one regular file")]
    ZipFileCount,
    /// Malformed UTF-8, CSV, JSON lines, missing fields or headers.
    #[error("reading indicator input: {0}")]
    Input(String),
    /// Missing, malformed or mismatched final source metadata.
    #[error("checking indicator source metadata: {0}")]
    Metadata(String),
    /// Bytes are not an intact indicator bundle.
    #[error("reading corrupt indicator bundle: {0}")]
    CorruptBundle(String),
    /// The bundle was produced by another version of `rulec`.
    #[error(
        "indicator bundle version {bundle_version} differs from rulec {}",
        crate::VERSION
    )]
    VersionMismatch {
        /// The version recorded in the bundle.
        bundle_version: String,
    },
}

fn sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}
