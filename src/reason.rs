//! The names of the reasons a conversion summary records dropped rules
//! under.
//!
//! These are the reasons `rulec` itself defines. A converter adds its own
//! names beside them.

/// vectorscan rejected a pattern of the rule, so compilation left it out.
pub const UNSUPPORTED_REGEX: &str = "unsupported_regex";
/// The rule is on the blocklist.
pub const BLOCKLIST: &str = "blocklist";
/// The rule uses a placeholder with no value
/// ([`ReadError::PlaceholderValueMissing`](crate::ReadError::PlaceholderValueMissing)).
pub const PLACEHOLDER_VALUE_MISSING: &str = "placeholder_value_missing";
/// The rule is a correlation rule
/// ([`ReadError::CorrelationRule`](crate::ReadError::CorrelationRule)).
pub const CORRELATION_RULE: &str = "correlation_rule";
/// A required attribute is missing
/// ([`ReadError::MissingAttribute`](crate::ReadError::MissingAttribute)).
pub const MISSING_ATTRIBUTE: &str = "missing_attribute";
/// The rule uses a modifier Clumit Sigma does not accept
/// ([`ReadError::UnsupportedModifier`](crate::ReadError::UnsupportedModifier)).
pub const UNSUPPORTED_MODIFIER: &str = "unsupported_modifier";
/// The rule is malformed ([`ReadError::Format`](crate::ReadError::Format)).
pub const FORMAT_ERROR: &str = "format_error";

/// The rule's file has no category assigned to a detection model.
pub const UNCATEGORIZED: &str = "uncategorized";
/// The rule requires state shared between packets or rules.
pub const NEEDS_STATE: &str = "needs_state";
/// The rule tests raw payload or packet properties unavailable in records.
pub const PAYLOAD_OR_PACKET_CONDITION: &str = "payload_or_packet_condition";
/// An unsupported keyword; the summary key is `unsupported_keyword:<name>`.
pub const UNSUPPORTED_KEYWORD: &str = "unsupported_keyword";
/// An unsupported buffer; the summary key is `unsupported_buffer:<name>`,
/// with the Suricata 7.0.3 dotted buffer name for ET Open or the Snort 3
/// option name without its subselector for Snort Community.
pub const UNSUPPORTED_BUFFER: &str = "unsupported_buffer";
/// The rule inspects payload without an application buffer.
pub const RAW_PAYLOAD: &str = "raw_payload";
/// The buffers or header protocol do not describe one event kind.
pub const MIXED_KINDS: &str = "mixed_kinds";
/// The rule combines request and response directions.
pub const MIXED_DIRECTIONS: &str = "mixed_directions";
/// A response buffer has only a request-side value in the event.
pub const NO_RESPONSE_VALUE: &str = "no_response_value";
/// The rule's direction contradicts a buffer's direction.
pub const DIRECTION_MISMATCH: &str = "direction_mismatch";

/// A `product: macos` logsource has no mapping to an input kind.
pub const NO_INPUT_KIND_MACOS: &str = "no_input_kind_macos";
/// A condition on `EventID` in a `{product: windows, service: sysmon}`
/// rule uses a modifier other than one of `gt`, `gte`, `lt` and `lte`, so
/// the Sysmon kinds it selects are not known; the summary key is
/// `unsupported_event_id_modifier:<name>`.
pub const UNSUPPORTED_EVENT_ID_MODIFIER: &str = "unsupported_event_id_modifier";
/// Any other source logsource has no mapping to an input kind.
pub const NO_INPUT_KIND: &str = "no_input_kind";
/// The logsource has no field for keyword searches.
pub const KEYWORDS_WITHOUT_FIELD: &str = "keywords_without_field";

/// A SigmaHQ rule that no event can match: conditions on fields with no
/// counterpart, which are always false, make its whole condition false.
pub const NEVER_MATCHES: &str = "never_matches";

/// An address-only rule fully represented in the source indicator CSV.
pub const GENERATED_FROM_INDICATORS: &str = "generated_from_indicators";

/// The rule exceeds a conversion resource limit.
pub const LIMIT_EXCEEDED: &str = "limit_exceeded";
/// The rule has no selected Snort IPS policy.
pub const NOT_SELECTED: &str = "not_selected";
/// The rule does not select HTTP service.
pub const OTHER_SERVICE: &str = "other_service";
/// The rule needs header spacing as sent, which records do not preserve.
pub const NEEDS_HEADER_AS_SENT: &str = "needs_header_as_sent";

/// The rule lacks usable author or license metadata.
pub const NO_LICENSE: &str = "no_license";
/// The rule uses an unsupported construct or duplicates a name.
pub const UNSUPPORTED_RULE: &str = "unsupported_rule";
/// The rule uses a module outside the supported set.
pub const UNSUPPORTED_MODULE: &str = "unsupported_module";
/// The rule fails compilation or refers to a rejected rule.
pub const COMPILE_ERROR: &str = "compile_error";
/// The rule exceeds the calibrated CPU budget or repeatedly times out.
pub const TOO_SLOW: &str = "too_slow";
/// The rule matches a benign script fixture.
pub const TOO_BROAD: &str = "too_broad";
