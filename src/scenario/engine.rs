//! Compiles scenarios and matches records against their conditions.
//!
//! The comparisons run through the same code as those of signature rules.
//! What differs — `exists`, and the fields the caller supplies — is here.

use std::collections::HashMap;

use giganto_client::{RawEventKind, ingest::endpoint::OsFamily};
use vectorscan_rs::BlockScanner;

use super::{
    Condition, ConditionTest, Scenario, ScenarioError,
    fields::{INDICATOR_LIST, SIGNATURE_SOURCE},
};
use crate::{
    attrs::Source,
    compile::{
        CTest, CompileError, DbBuilders, ExprCompiler, FieldDb, check_expressions, expression,
    },
    event::{Event, FieldValue},
    expr::Test,
    matcher::{Context, MatchError},
};

/// The values of the fields of a record that are not in the record:
/// `signature.source` and `indicator.list`.
///
/// Values left empty make the field have no value. A record kind that does
/// not take `signature.source` ignores its values.
#[derive(Clone, Copy, Debug, Default)]
pub struct SuppliedValues<'a> {
    /// The sources of the signature rules the record matched, the values
    /// of `signature.source`.
    pub signature_sources: &'a [Source],
    /// The ids of the indicator lists the record matched, the values of
    /// `indicator.list`.
    pub indicator_lists: &'a [&'a str],
}

/// A scenario left out of compilation because vectorscan rejected one of
/// its patterns.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExcludedScenario {
    /// The position of the scenario among those passed to
    /// [`compile_scenarios`], from 0.
    pub index: usize,
    /// Which condition is at fault and why. [`ScenarioError::location`] is
    /// `None` if only the conditions together are.
    pub error: ScenarioError,
}

#[derive(Debug)]
enum CompiledTest {
    HasValue,
    AnyOf(Vec<CTest>),
}

#[derive(Debug)]
struct CompiledCondition {
    negated: bool,
    field: &'static str,
    test: CompiledTest,
}

#[derive(Debug)]
struct CompiledScenario {
    /// The position in the caller's input.
    index: usize,
    scenario: Scenario,
    conditions: Vec<CompiledCondition>,
}

/// The scenarios and databases of one kind of record, as indices into the
/// lists of [`CompiledScenarios`].
#[derive(Debug, Default)]
struct KindIndex {
    scenarios: Vec<usize>,
    dbs: Vec<usize>,
}

/// Scenarios compiled for matching.
///
/// It is `Send + Sync`: threads share one and match with a
/// [`ScenarioMatcher`] each.
#[derive(Debug)]
pub struct CompiledScenarios {
    scenarios: Vec<CompiledScenario>,
    dbs: Vec<FieldDb>,
    kinds: HashMap<RawEventKind, KindIndex>,
    excluded: Vec<ExcludedScenario>,
}

impl CompiledScenarios {
    /// Returns the scenarios left out, in input order.
    #[must_use]
    pub fn excluded(&self) -> &[ExcludedScenario] {
        &self.excluded
    }

    /// Returns the scenarios compiled, in input order, each with its
    /// position among those passed to [`compile_scenarios`].
    pub fn scenarios(&self) -> impl Iterator<Item = (usize, &Scenario)> {
        self.scenarios.iter().map(|c| (c.index, &c.scenario))
    }

    /// Returns a matcher for these scenarios. Scratch space for each
    /// database is allocated the first time it is scanned.
    #[must_use]
    pub fn matcher(&self) -> ScenarioMatcher<'_> {
        ScenarioMatcher {
            compiled: self,
            scanners: self.dbs.iter().map(|_| None).collect(),
        }
    }
}

/// Compiles scenarios, on any kinds of record, for matching.
///
/// A scenario with a pattern vectorscan rejects is left out and reported in
/// [`CompiledScenarios::excluded`], and the rest are compiled.
///
/// Only a [`Scenario`] is accepted, as [`compile`](crate::compile) accepts
/// only a [`Rule`](crate::Rule).
///
/// # Errors
///
/// Returns an error if vectorscan fails to build a field's database from
/// patterns it accepted scenario by scenario, or a field has more than
/// `u32::MAX` distinct patterns.
pub fn compile_scenarios<I>(scenarios: I) -> Result<CompiledScenarios, CompileError>
where
    I: IntoIterator<Item = Scenario>,
{
    let mut scenarios: Vec<(usize, Scenario)> = scenarios.into_iter().enumerate().collect();
    let mut excluded = Vec::new();
    // As for rules, the scenarios are checked one by one only if building
    // from all of them fails, since that does not say which is at fault.
    let built = if let Ok(built) = build(&scenarios) {
        built
    } else {
        scenarios.retain(|entry| match check_alone(entry) {
            Ok(()) => true,
            Err(error) => {
                excluded.push(ExcludedScenario {
                    index: entry.0,
                    error,
                });
                false
            }
        });
        build(&scenarios)?
    };
    let scenarios = scenarios
        .into_iter()
        .zip(built.conditions)
        .map(|((index, scenario), conditions)| CompiledScenario {
            index,
            scenario,
            conditions,
        })
        .collect();
    Ok(CompiledScenarios {
        scenarios,
        dbs: built.dbs,
        kinds: built.kinds,
        excluded,
    })
}

/// Returns the tests of a condition that compare values.
fn value_tests(condition: &Condition) -> &[Test] {
    match &condition.test {
        ConditionTest::HasValue => &[],
        ConditionTest::AnyOf(tests) => tests,
    }
}

/// Finds what vectorscan rejects in one scenario, given with its position
/// in the input.
fn check_alone(entry: &(usize, Scenario)) -> Result<(), ScenarioError> {
    for condition in &entry.1.conditions {
        for test in value_tests(condition) {
            check_expressions(expression(test)).map_err(|message| ScenarioError::Invalid {
                location: Some(condition.location()),
                reason: match test {
                    Test::Regex(regex) => format!(
                        "regular expression {:?} is not accepted: {message}",
                        regex.expr
                    ),
                    _ => format!("a value is not accepted: {message}"),
                },
            })?;
        }
    }
    // Patterns accepted one by one can still be too much for the database
    // of their field, which holds those of every condition on it.
    build(std::slice::from_ref(entry))
        .map(|_| ())
        .map_err(|e| ScenarioError::Invalid {
            location: None,
            reason: format!("the conditions together are not accepted: {e}"),
        })
}

/// What one attempt to build the databases yields.
struct Built {
    /// The conditions of each scenario, in the scenarios' order.
    conditions: Vec<Vec<CompiledCondition>>,
    dbs: Vec<FieldDb>,
    kinds: HashMap<RawEventKind, KindIndex>,
}

fn build(scenarios: &[(usize, Scenario)]) -> Result<Built, CompileError> {
    let mut builders = DbBuilders::default();
    let mut kinds: HashMap<RawEventKind, KindIndex> = HashMap::new();
    let mut conditions = Vec::with_capacity(scenarios.len());
    for (position, (_, scenario)) in scenarios.iter().enumerate() {
        let kind = scenario.kind;
        let mut compiler = ExprCompiler {
            kind,
            rule: u32::try_from(position).map_err(|_| CompileError::TooManyPatterns {
                kind,
                field: String::new(),
            })?,
            builders: &mut builders,
            fields: Vec::new(),
        };
        let compiled = scenario
            .conditions
            .iter()
            .map(|condition| {
                let test = match &condition.test {
                    ConditionTest::HasValue => CompiledTest::HasValue,
                    ConditionTest::AnyOf(tests) => CompiledTest::AnyOf(
                        tests
                            .iter()
                            .map(|test| compiler.test(condition.field, test))
                            .collect::<Result<_, _>>()?,
                    ),
                };
                Ok(CompiledCondition {
                    negated: condition.negated,
                    field: condition.field,
                    test,
                })
            })
            .collect::<Result<Vec<_>, CompileError>>()?;
        conditions.push(compiled);
        kinds.entry(kind).or_default().scenarios.push(position);
    }
    let mut dbs = Vec::new();
    for (kind, db) in builders.build()? {
        kinds.entry(kind).or_default().dbs.push(dbs.len());
        dbs.push(db);
    }
    Ok(Built {
        conditions,
        dbs,
        kinds,
    })
}

/// A scenario whose conditions a record matched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScenarioMatch<'a> {
    index: usize,
    scenario: &'a Scenario,
}

impl<'a> ScenarioMatch<'a> {
    /// Returns the position of the scenario among those passed to
    /// [`compile_scenarios`], from 0, counting the ones left out.
    #[must_use]
    pub fn index(&self) -> usize {
        self.index
    }

    /// Returns the scenario.
    #[must_use]
    pub fn scenario(&self) -> &'a Scenario {
        self.scenario
    }
}

/// Matches records against one [`CompiledScenarios`].
///
/// A matcher holds vectorscan scratch space, so each thread uses its own;
/// all of them may share one `CompiledScenarios`.
pub struct ScenarioMatcher<'a> {
    compiled: &'a CompiledScenarios,
    scanners: Vec<Option<BlockScanner<'a>>>,
}

impl<'a> ScenarioMatcher<'a> {
    /// Matches one record and returns the scenarios on its kind whose
    /// conditions all hold, in the order they were passed to
    /// [`compile_scenarios`].
    ///
    /// `supplied` holds the values of `signature.source` and
    /// `indicator.list` for this record. They come from nowhere else, a
    /// field of that name in `record` included.
    ///
    /// # Errors
    ///
    /// Returns an error if vectorscan cannot allocate scratch space or
    /// scan, or a value is too long to scan.
    pub fn matches<E>(
        &mut self,
        record: &E,
        supplied: SuppliedValues<'_>,
    ) -> Result<Vec<ScenarioMatch<'a>>, MatchError>
    where
        E: Event + ?Sized,
    {
        let compiled = self.compiled;
        let Some(index) = compiled.kinds.get(&record.kind()) else {
            return Ok(Vec::new());
        };
        let record = WithSupplied { record, supplied };
        // No scenario has a `%home_net%` value.
        let mut cx = Context::new(&[]);
        cx.scan(&compiled.dbs, &index.dbs, &mut self.scanners, &record)?;
        let mut matches = Vec::new();
        for candidate in index
            .scenarios
            .iter()
            .filter_map(|&position| compiled.scenarios.get(position))
        {
            let holds = candidate.conditions.iter().all(|condition| {
                cx.load(&record, condition.field);
                condition.holds(&cx)
            });
            if holds {
                matches.push(ScenarioMatch {
                    index: candidate.index,
                    scenario: &candidate.scenario,
                });
            }
        }
        Ok(matches)
    }
}

impl CompiledCondition {
    /// Returns whether the condition holds, given the loaded values of its
    /// field.
    fn holds(&self, cx: &Context<'_, '_>) -> bool {
        let holds = match &self.test {
            CompiledTest::HasValue => cx.values(self.field).iter().any(|v| !v.is_empty()),
            CompiledTest::AnyOf(tests) => tests.iter().any(|test| cx.leaf(self.field, test)),
        };
        holds != self.negated
    }
}

/// A record together with the values the caller supplies for it.
struct WithSupplied<'r, E: ?Sized> {
    record: &'r E,
    supplied: SuppliedValues<'r>,
}

impl<E: Event + ?Sized> Event for WithSupplied<'_, E> {
    fn kind(&self) -> RawEventKind {
        self.record.kind()
    }

    fn field(&self, name: &str) -> Vec<FieldValue<'_>> {
        match name {
            SIGNATURE_SOURCE => self
                .supplied
                .signature_sources
                .iter()
                .map(|source| FieldValue::from(source.as_str()))
                .collect(),
            INDICATOR_LIST => self
                .supplied
                .indicator_lists
                .iter()
                .map(|id| FieldValue::from(*id))
                .collect(),
            name => self.record.field(name),
        }
    }

    fn os_family(&self) -> Option<&OsFamily> {
        self.record.os_family()
    }
}
