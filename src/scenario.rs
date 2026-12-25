//! Detection scenarios: detections customers write, each a condition on
//! one kind of network record and a count.
//!
//! The [crate documentation](crate#detection-scenarios) describes the
//! format.

mod engine;
mod fields;
mod read;

use std::time::Duration;

pub use engine::{
    CompiledScenarios, ExcludedScenario, ScenarioMatch, ScenarioMatcher, SuppliedValues,
    compile_scenarios,
};
use giganto_client::RawEventKind;

use crate::{
    event::{Event, FieldValue},
    expr::Test,
};

/// Why a scenario could not be read, or was left out of compilation.
///
/// Its text names the part at fault and says why, for the person who wrote
/// the scenario; [`ScenarioError::location`] gives that part alone.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ScenarioError {
    /// The scenario uses a field this version does not know for its kind
    /// of record. A later version may know it.
    #[error("`{location}`: unknown field `{field}` for this kind of record")]
    UnknownField {
        /// The name of the field.
        field: String,
        /// The part that uses it (see [`ScenarioError::location`]).
        location: String,
    },
    /// Anything else is wrong with the scenario.
    #[error("{}{reason}", .location.as_ref().map(|l| format!("`{l}`: ")).unwrap_or_default())]
    Invalid {
        /// The part at fault, if it is one part (see
        /// [`ScenarioError::location`]).
        location: Option<String>,
        /// Why it is wrong.
        reason: String,
    },
}

impl ScenarioError {
    /// Returns the part of the scenario at fault.
    ///
    /// It is `detection.<identifier>` for a condition, and the path of the
    /// key for anything else, such as `title` or
    /// `correlation.condition.gte`. An error that is not in one part has
    /// none: the text is not YAML, is too long, or does not hold two
    /// mappings as its documents.
    #[must_use]
    pub fn location(&self) -> Option<&str> {
        match self {
            Self::UnknownField { location, .. } => Some(location),
            Self::Invalid { location, .. } => location.as_deref(),
        }
    }
}

/// The addresses a scenario groups records by before it counts them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum GroupBy {
    /// The originator's address (`[orig_addr]`).
    Orig,
    /// The responder's address (`[resp_addr]`).
    Resp,
    /// The pair of both addresses (`[orig_addr, resp_addr]`).
    OrigAndResp,
}

impl GroupBy {
    /// Returns the names of the fields, as `group-by` lists them.
    #[must_use]
    pub fn fields(self) -> &'static [&'static str] {
        match self {
            Self::Orig => &["orig_addr"],
            Self::Resp => &["resp_addr"],
            Self::OrigAndResp => &["orig_addr", "resp_addr"],
        }
    }
}

/// How a scenario counts the records that match its conditions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CountMethod {
    /// The number of records (`event_count`).
    EventCount,
    /// The number of distinct values of a field (`value_count`).
    ValueCount {
        /// The name of the field.
        field: &'static str,
    },
    /// The sum of a field (`value_sum`).
    ValueSum {
        /// The name of the field.
        field: &'static str,
    },
}

impl CountMethod {
    /// Returns the name of the field counted, or `None` for
    /// [`CountMethod::EventCount`].
    #[must_use]
    pub fn field(self) -> Option<&'static str> {
        match self {
            Self::EventCount => None,
            Self::ValueCount { field } | Self::ValueSum { field } => Some(field),
        }
    }
}

/// What one record adds to a scenario's count.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CountedValues<'e> {
    /// The record itself, for [`CountMethod::EventCount`].
    Record,
    /// The values to count, for [`CountMethod::ValueCount`]: those of the
    /// field that are not empty, in stored order. They may repeat.
    Distinct(Vec<FieldValue<'e>>),
    /// The numbers to add, for [`CountMethod::ValueSum`].
    Sum(Vec<u64>),
}

/// What a condition tests. Unlike [`Test`], it has the `exists` of
/// scenarios and not that of signature rules.
#[derive(Clone, Debug, PartialEq, Eq)]
enum ConditionTest {
    /// The field has a value that is not empty (`exists`).
    HasValue,
    /// One of the tests, each a comparison with one value, holds for one
    /// of the field's values.
    AnyOf(Vec<Test>),
}

/// One condition: a search identifier, and whether `not` precedes it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Condition {
    id: String,
    negated: bool,
    field: &'static str,
    test: ConditionTest,
}

impl Condition {
    /// Returns the location errors give the condition.
    fn location(&self) -> String {
        format!("detection.{}", self.id)
    }

    /// Returns whether two conditions hold for the same records, whatever
    /// their identifiers and the order of their values.
    fn same_test(&self, other: &Self) -> bool {
        self.negated == other.negated
            && self.field == other.field
            && match (&self.test, &other.test) {
                (ConditionTest::HasValue, ConditionTest::HasValue) => true,
                (ConditionTest::AnyOf(a), ConditionTest::AnyOf(b)) => same_set(a, b, Test::eq),
                _ => false,
            }
    }
}

/// Returns whether each item of either list has a counterpart in the
/// other.
fn same_set<T>(a: &[T], b: &[T], same: impl Fn(&T, &T) -> bool) -> bool {
    let within = |a: &[T], b: &[T]| a.iter().all(|x| b.iter().any(|y| same(x, y)));
    within(a, b) && within(b, a)
}

/// A detection scenario: conditions on one kind of network record, and how
/// to count the records that match them.
///
/// The [crate documentation](crate#detection-scenarios) describes its
/// format. This crate reads scenarios ([`Scenario::from_yaml`]) and matches
/// records against their conditions ([`compile_scenarios`],
/// [`ScenarioMatcher`]). Counting is up to the caller, which takes what to
/// count from [`Scenario::counted_values`].
///
/// A scenario is not a [`Rule`](crate::Rule), and neither is accepted in
/// place of the other, because `exists` means different things in them:
///
/// ```
/// # use rulec::{Rule, Scenario, compile, compile_scenarios};
/// # fn f(rule: Rule, scenario: Scenario) {
/// let _ = compile(vec![rule]);
/// let _ = compile_scenarios(vec![scenario]);
/// # }
/// ```
///
/// ```compile_fail
/// # use rulec::{Rule, Scenario, compile, compile_scenarios};
/// # fn f(rule: Rule, scenario: Scenario) {
/// let _ = compile(vec![scenario]);
/// # }
/// ```
///
/// ```compile_fail
/// # use rulec::{Rule, Scenario, compile, compile_scenarios};
/// # fn f(rule: Rule, scenario: Scenario) {
/// let _ = compile_scenarios(vec![rule]);
/// # }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scenario {
    name: String,
    kind: RawEventKind,
    /// In document order.
    conditions: Vec<Condition>,
    group_by: GroupBy,
    timespan: Duration,
    count: CountMethod,
    threshold: u64,
}

impl Scenario {
    /// Reads a scenario from its YAML text, which must hold two documents:
    /// the conditions and the count.
    ///
    /// # Errors
    ///
    /// Returns [`ScenarioError::UnknownField`] if the scenario uses a field
    /// that scenarios do not know for its kind of record, and
    /// [`ScenarioError::Invalid`] for anything else outside the format.
    pub fn from_yaml(text: &str) -> Result<Self, ScenarioError> {
        read::scenario(text)
    }

    /// Returns the name (`title`). Scenarios may share one.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the kind of record the scenario applies to.
    #[must_use]
    pub fn kind(&self) -> RawEventKind {
        self.kind
    }

    /// Returns the names of the fields the conditions use, sorted and
    /// without repeats, including `signature.source` and `indicator.list`.
    /// The field the scenario counts is in [`Scenario::count`].
    #[must_use]
    pub fn fields(&self) -> Vec<&'static str> {
        let mut fields: Vec<_> = self.conditions.iter().map(|c| c.field).collect();
        fields.sort_unstable();
        fields.dedup();
        fields
    }

    /// Returns the addresses records are grouped by (`group-by`).
    #[must_use]
    pub fn group_by(&self) -> GroupBy {
        self.group_by
    }

    /// Returns the length of the window records are counted in
    /// (`timespan`).
    #[must_use]
    pub fn timespan(&self) -> Duration {
        self.timespan
    }

    /// Returns how records are counted (`type`), with the field counted.
    #[must_use]
    pub fn count(&self) -> CountMethod {
        self.count
    }

    /// Returns the count at which the scenario detects (`gte`).
    #[must_use]
    pub fn threshold(&self) -> u64 {
        self.threshold
    }

    /// Returns whether the two scenarios are the same but for their names
    /// and thresholds, so a count kept for one goes on for the other.
    ///
    /// They are if they have the same kind of record, conditions, grouping,
    /// window, counting method and counted field. What the names of search
    /// identifiers are, and the order of conditions and of the values in a
    /// list, make no difference, since they change no result; neither does
    /// how one value is written, such as `1d` and `24h`.
    #[must_use]
    pub fn eq_ignoring_name_and_threshold(&self, other: &Self) -> bool {
        self.kind == other.kind
            && self.group_by == other.group_by
            && self.timespan == other.timespan
            && self.count == other.count
            && same_set(&self.conditions, &other.conditions, Condition::same_test)
    }

    /// Returns what `record` adds to the count, or `None` if it is not of
    /// the scenario's kind.
    ///
    /// Use this rather than [`Event::field`], which also gives the empty
    /// values a scenario does not count. It does not check the conditions:
    /// pass it a record that matched them ([`ScenarioMatcher::matches`]).
    ///
    /// For `value_sum`, a value past [`i64::MAX`] is given in full, though a
    /// numeric condition is false for it.
    #[must_use]
    pub fn counted_values<'e, E>(&self, record: &'e E) -> Option<CountedValues<'e>>
    where
        E: Event + ?Sized,
    {
        if record.kind() != self.kind {
            return None;
        }
        Some(match self.count {
            CountMethod::EventCount => CountedValues::Record,
            CountMethod::ValueCount { field } => {
                let mut values = record.field(field);
                values.retain(|value| !value.is_empty());
                CountedValues::Distinct(values)
            }
            CountMethod::ValueSum { field } => CountedValues::Sum(
                record
                    .field(field)
                    .iter()
                    .filter_map(FieldValue::as_u64)
                    .collect(),
            ),
        })
    }
}
