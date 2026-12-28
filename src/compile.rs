//! Compiles rules into vectorscan databases, one per field of each event
//! kind, and the residual conditions checked without vectorscan.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};

use giganto_client::RawEventKind;
use serde::{Deserialize, Serialize};
use vectorscan_rs::{BlockDatabase, Flag, Pattern};

use crate::{
    attrs::{Model, Source},
    cidr::Cidr,
    expr::{Cmp, Expr, Piece, RegexPattern, StrPattern, Test},
    rule::Rule,
};

/// One byte, or one well-formed multi-byte UTF-8 character: what the
/// wildcard `?` is scanned as.
///
/// It accepts everything `?` matches and more: `?` takes a lead byte on its
/// own only where no well-formed character starts there, which depends on
/// the bytes after it, and a vectorscan expression cannot look at them
/// without consuming them. So a value this expression matches is checked
/// again in Rust ([`StrPattern::matches`]), which decides.
const ANY_CHAR: &[u8] = br"(?:[\x00-\xff]|[\xc2-\xdf][\x80-\xbf]|\xe0[\xa0-\xbf][\x80-\xbf]|[\xe1-\xec\xee\xef][\x80-\xbf]{2}|\xed[\x80-\x9f][\x80-\xbf]|\xf0[\x90-\xbf][\x80-\xbf]{2}|[\xf1-\xf3][\x80-\xbf]{3}|\xf4[\x80-\x8f][\x80-\xbf]{2})";

/// A count of rules for one kind of raw event.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KindCount {
    /// The kind of raw event.
    pub kind: RawEventKind,
    /// The number of rules.
    pub count: usize,
}

/// A rule left out of compilation because vectorscan rejected one of its
/// patterns.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExcludedRule {
    /// The source of the rule.
    pub source: Source,
    /// The id of the rule in its source.
    pub source_rule_id: String,
    /// The source file path, if the rule carries one.
    pub source_rule_path: Option<String>,
    /// The detection model of the rule.
    pub model: Model,
    /// The kind of raw event whose rule was excluded.
    pub kind: RawEventKind,
    /// vectorscan's message.
    pub message: String,
}

/// Statistics of one compilation.
#[derive(Clone, Debug, Default)]
pub struct CompileStats {
    accepted: BTreeMap<(Source, Model), BTreeSet<String>>,
    rule_counts: BTreeMap<(Source, String), usize>,
    excluded: Vec<ExcludedRule>,
    always_check: BTreeMap<(Source, u32), KindCount>,
    compile_time: Duration,
    db_size: usize,
}

impl CompileStats {
    /// Returns the number of rules compiled.
    #[must_use]
    pub fn accepted(&self) -> usize {
        self.rule_counts.values().sum()
    }

    /// Returns the number of distinct source rules compiled, by model:
    /// Sigma file paths when available, otherwise ids; ET Open and Snort Community SIDs.
    /// A source rule compiled for several kinds counts once.
    #[must_use]
    pub fn accepted_for(&self, source: Source) -> BTreeMap<Model, usize> {
        self.accepted
            .iter()
            .filter(|((s, _), _)| *s == source)
            .map(|((_, m), keys)| (*m, keys.len()))
            .collect()
    }

    /// Returns the number of compiled rules of `source`, by Giganto kind name.
    #[must_use]
    pub fn rule_counts_for(&self, source: Source) -> BTreeMap<String, usize> {
        self.rule_counts
            .iter()
            .filter(|((s, _), _)| *s == source)
            .map(|((_, kind), count)| (kind.clone(), *count))
            .collect()
    }

    pub(crate) fn contains_source_rule(&self, source: Source, key: &str) -> bool {
        self.accepted
            .iter()
            .any(|((s, _), keys)| *s == source && keys.contains(key))
    }

    /// Returns the rules left out, with vectorscan's message for each.
    #[must_use]
    pub fn excluded(&self) -> &[ExcludedRule] {
        &self.excluded
    }

    /// Returns the number of always-checked rules for each kind of raw
    /// event, in the order of the kinds' numbers.
    #[must_use]
    pub fn always_check(&self) -> Vec<KindCount> {
        self.always_check_where(|_| true)
    }

    /// Returns the number of always-checked rules of `source` for each kind
    /// of raw event, in the order of the kinds' numbers.
    #[must_use]
    pub fn always_check_for(&self, source: Source) -> Vec<KindCount> {
        self.always_check_where(|s| s == source)
    }

    fn always_check_where(&self, keep: impl Fn(Source) -> bool) -> Vec<KindCount> {
        let mut by_kind: BTreeMap<u32, KindCount> = BTreeMap::new();
        for ((source, number), count) in &self.always_check {
            if keep(*source) {
                by_kind
                    .entry(*number)
                    .and_modify(|c| c.count += count.count)
                    .or_insert(*count);
            }
        }
        by_kind.into_values().collect()
    }

    /// Returns how long the compilation took.
    #[must_use]
    pub fn compile_time(&self) -> Duration {
        self.compile_time
    }

    /// Returns the total size of the vectorscan databases in bytes.
    #[must_use]
    pub fn db_size(&self) -> usize {
        self.db_size
    }
}

/// An error building the vectorscan databases.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum CompileError {
    /// vectorscan failed to build the database of one field, although
    /// each rule's patterns compiled on their own.
    #[error("building the vectorscan database of field `{field}` of {kind:?}: {message}")]
    Database {
        /// The kind of raw event.
        kind: RawEventKind,
        /// The field.
        field: String,
        /// vectorscan's message.
        message: String,
    },
    /// One field has more distinct patterns than vectorscan has ids.
    #[error("field `{field}` of {kind:?} has more patterns than vectorscan can number")]
    TooManyPatterns {
        /// The kind of raw event.
        kind: RawEventKind,
        /// The field.
        field: String,
    },
}

/// A test with its patterns resolved to database entries.
#[derive(Debug)]
pub(crate) enum CTest {
    /// A pattern scanned by vectorscan: the condition holds for a value it
    /// matched, if `check` is `None` or also matches the value. `check` is
    /// the string pattern of a condition with a `?`, which vectorscan
    /// matches more widely than it means.
    Pattern {
        db: usize,
        id: u32,
        check: Option<StrPattern>,
    },
    Empty,
    Any,
    Null,
    Exists(bool),
    Num(Cmp, i64),
    Len(Cmp, u64),
    Cidr(Cidr),
    HomeNet,
    FieldRef {
        other: String,
        cased: bool,
    },
    Neq(Vec<CTest>),
}

/// An expression with its patterns resolved to database entries.
#[derive(Debug)]
pub(crate) enum CExpr {
    Never,
    And(Vec<CExpr>),
    Or(Vec<CExpr>),
    Not(Box<CExpr>),
    Leaf { field: String, test: CTest },
}

#[derive(Debug)]
pub(crate) struct CompiledRule {
    pub(crate) rule: Rule,
    pub(crate) expr: CExpr,
    /// The fields the rule reads, including the fields `fieldref` names.
    pub(crate) fields: Vec<String>,
}

/// The vectorscan database of one field of one kind of raw event.
#[derive(Debug)]
pub(crate) struct FieldDb {
    pub(crate) field: String,
    pub(crate) db: BlockDatabase,
    /// The rules that own each pattern, by pattern id.
    pub(crate) owners: Vec<Vec<u32>>,
}

/// What matching needs for one kind of raw event.
#[derive(Debug, Default)]
pub(crate) struct KindIndex {
    /// The databases of the kind's fields, as indices into `dbs`.
    pub(crate) dbs: Vec<usize>,
    /// The rules checked for every event of the kind.
    pub(crate) always: Vec<u32>,
    /// Counts the events skipped by rules with an OS, if the kind has such
    /// rules.
    pub(crate) skipped_os: Option<AtomicU64>,
}

/// Rules compiled for matching.
///
/// It is `Send + Sync`: threads share one and match with a
/// [`Matcher`](crate::Matcher) each.
#[derive(Debug)]
pub struct CompiledRules {
    pub(crate) rules: Vec<CompiledRule>,
    pub(crate) dbs: Vec<FieldDb>,
    pub(crate) kinds: HashMap<RawEventKind, KindIndex>,
    stats: CompileStats,
}

impl CompiledRules {
    /// Returns the statistics of the compilation.
    #[must_use]
    pub fn stats(&self) -> &CompileStats {
        &self.stats
    }

    /// Returns the number of events of `kind` that had no host header, so
    /// rules with an `os` were not checked against them.
    #[must_use]
    pub fn skipped_os_events(&self, kind: RawEventKind) -> u64 {
        self.kinds
            .get(&kind)
            .and_then(|k| k.skipped_os.as_ref())
            .map_or(0, |n| n.load(Ordering::Relaxed))
    }

    /// Returns the rules compiled, in input order.
    pub fn rules(&self) -> impl Iterator<Item = &Rule> {
        self.rules.iter().map(|r| &r.rule)
    }
}

/// Collects the distinct patterns of one database.
#[derive(Debug)]
struct DbBuilder {
    kind: RawEventKind,
    field: String,
    patterns: Vec<Pattern>,
    ids: HashMap<(Vec<u8>, u32), u32>,
    owners: Vec<Vec<u32>>,
}

/// Returns the vectorscan expression and flags of a string pattern. Every
/// literal byte is escaped as `\xHH`, so no byte, NUL included, keeps the
/// pattern from compiling.
pub(crate) fn str_expression(pattern: &StrPattern) -> (Vec<u8>, Flag) {
    let mut pieces = pattern.pieces.as_slice();
    let mut expr = Vec::new();
    if pieces.first() == Some(&Piece::AnyStr) {
        pieces = pieces.get(1..).unwrap_or_default();
    } else {
        expr.extend_from_slice(br"\A");
    }
    let open_end = pieces.last() == Some(&Piece::AnyStr);
    if open_end {
        pieces = pieces.get(..pieces.len() - 1).unwrap_or_default();
    }
    let escape = |expr: &mut Vec<u8>, bytes: &[u8]| {
        for b in bytes {
            expr.extend_from_slice(format!("\\x{b:02x}").as_bytes());
        }
    };
    for piece in pieces {
        match piece {
            Piece::Lit(bytes) => escape(&mut expr, bytes),
            Piece::AnyStr => expr.extend_from_slice(b".*"),
            Piece::AnyChar => expr.extend_from_slice(ANY_CHAR),
            Piece::Alt(choices) => {
                expr.extend_from_slice(b"(?:");
                for (i, choice) in choices.iter().enumerate() {
                    if i > 0 {
                        expr.push(b'|');
                    }
                    escape(&mut expr, choice);
                }
                expr.push(b')');
            }
        }
    }
    if !open_end {
        expr.extend_from_slice(br"\z");
    }
    let mut flags = Flag::DOTALL | Flag::SINGLEMATCH;
    if !pattern.cased {
        flags |= Flag::CASELESS;
    }
    (expr, flags)
}

/// Returns the vectorscan expression and flags of a regular expression.
/// A NUL character, which vectorscan cannot take in an expression, is
/// written as the escape `\x00` it stands for.
pub(crate) fn regex_expression(pattern: &RegexPattern) -> (Vec<u8>, Flag) {
    let mut expr = Vec::with_capacity(pattern.expr.len());
    let mut backslashes = 0_usize;
    for &b in pattern.expr.as_bytes() {
        if b == 0 {
            // After an odd run of backslashes the NUL is escaped already,
            // and `x00` completes the escape.
            if backslashes.is_multiple_of(2) {
                expr.push(b'\\');
            }
            expr.extend_from_slice(b"x00");
            backslashes = 0;
            continue;
        }
        backslashes = if b == b'\\' { backslashes + 1 } else { 0 };
        expr.push(b);
    }
    let mut flags = Flag::SINGLEMATCH;
    if pattern.caseless {
        flags |= Flag::CASELESS;
    }
    if pattern.multiline {
        flags |= Flag::MULTILINE;
    }
    if pattern.dotall {
        flags |= Flag::DOTALL;
    }
    (expr, flags)
}

/// Returns the vectorscan expression and flags of a test, if it is matched
/// by vectorscan.
pub(crate) fn expression(test: &Test) -> Option<(Vec<u8>, Flag)> {
    match test {
        Test::Str(p) => Some(str_expression(p)),
        Test::Regex(r) => Some(regex_expression(r)),
        _ => None,
    }
}

/// Collects every vectorscan expression of a rule.
fn rule_expressions(expr: &Expr) -> Vec<(Vec<u8>, Flag)> {
    let mut out = Vec::new();
    expr.for_each_leaf(&mut |leaf| match &leaf.test {
        Test::Neq(inner) => out.extend(inner.iter().filter_map(expression)),
        test => out.extend(expression(test)),
    });
    out
}

fn compile_message(error: vectorscan_rs::Error) -> String {
    match error {
        vectorscan_rs::Error::HyperscanCompile(message, _) => message,
        other => other.to_string(),
    }
}

/// Returns vectorscan's message if it rejects the patterns of a rule
/// compiled together in one database. A rule without patterns passes.
pub(crate) fn check_alone(rule: &Rule) -> Result<(), String> {
    check_expressions(rule_expressions(&rule.detection))
}

/// Returns vectorscan's message if it rejects `expressions` compiled
/// together in one database. No expressions pass.
pub(crate) fn check_expressions(
    expressions: impl IntoIterator<Item = (Vec<u8>, Flag)>,
) -> Result<(), String> {
    let patterns: Vec<Pattern> = expressions
        .into_iter()
        .map(|(expr, flags)| Pattern::new(expr, flags, None))
        .collect();
    if patterns.is_empty() {
        return Ok(());
    }
    BlockDatabase::new(patterns)
        .map(|_| ())
        .map_err(compile_message)
}

/// Compiles rules, from any number of sources, for matching.
///
/// The database of each field is built from all the rules first. Only if
/// that fails is each rule checked on its own: a rule vectorscan rejects is
/// left out and reported in [`CompileStats::excluded`], and the rest are
/// compiled. Rules with the same source and id are all compiled.
///
/// # Errors
///
/// Returns an error if vectorscan fails to build a field's database from
/// patterns it accepted rule by rule, or a field has more than `u32::MAX`
/// distinct patterns.
pub fn compile<I>(rules: I) -> Result<CompiledRules, CompileError>
where
    I: IntoIterator<Item = Rule>,
{
    compile_with(rules, check_alone)
}

/// Compiles rules as [`compile`] does, checking a rule on its own with
/// `check`, which returns the message of a rejected rule. `check` is called
/// once for each rule, in input order, and only if the databases cannot be
/// built from all the rules.
fn compile_with<I>(
    rules: I,
    mut check: impl FnMut(&Rule) -> Result<(), String>,
) -> Result<CompiledRules, CompileError>
where
    I: IntoIterator<Item = Rule>,
{
    let start = Instant::now();
    let mut rules: Vec<Rule> = rules.into_iter().collect();
    let mut excluded = Vec::new();
    // The error of the first attempt does not say which rule is at fault,
    // so it is dropped, and the rules are checked one by one.
    let built = if let Ok(built) = build(&rules) {
        built
    } else {
        rules.retain(|rule| match check(rule) {
            Ok(()) => true,
            Err(message) => {
                excluded.push(ExcludedRule {
                    source: rule.source(),
                    source_rule_id: rule.source_rule_id().to_string(),
                    source_rule_path: rule.source_rule_path().map(str::to_string),
                    model: rule.model(),
                    kind: rule.kind(),
                    message,
                });
                false
            }
        });
        build(&rules)?
    };
    let Built {
        exprs,
        dbs,
        kinds,
        mut stats,
    } = built;
    let rules = rules
        .into_iter()
        .zip(exprs)
        .map(|(rule, (expr, fields))| CompiledRule { rule, expr, fields })
        .collect();
    stats.excluded = excluded;
    stats.compile_time = start.elapsed();
    Ok(CompiledRules {
        rules,
        dbs,
        kinds,
        stats,
    })
}

/// What one attempt to build the databases of borrowed rules yields.
struct Built {
    /// The expression and the fields of each rule, in the rules' order.
    exprs: Vec<(CExpr, Vec<String>)>,
    dbs: Vec<FieldDb>,
    kinds: HashMap<RawEventKind, KindIndex>,
    /// The statistics, but for the excluded rules and the time.
    stats: CompileStats,
}

/// Builds the database of each field from the patterns of all `rules`.
fn build(rules: &[Rule]) -> Result<Built, CompileError> {
    let mut stats = CompileStats::default();
    let mut builders = DbBuilders::default();
    let mut kinds: HashMap<RawEventKind, KindIndex> = HashMap::new();
    let mut exprs = Vec::with_capacity(rules.len());
    for (index, rule) in rules.iter().enumerate() {
        let rule_index = u32::try_from(index).map_err(|_| CompileError::TooManyPatterns {
            kind: rule.kind(),
            field: String::new(),
        })?;
        let mut cx = ExprCompiler {
            kind: rule.kind(),
            rule: rule_index,
            builders: &mut builders,
            fields: Vec::new(),
        };
        let expr = cx.expr(&rule.detection)?;
        let mut fields = cx.fields;
        fields.sort_unstable();
        fields.dedup();

        let entry = kinds.entry(rule.kind()).or_default();
        if rule.os().is_some() && entry.skipped_os.is_none() {
            entry.skipped_os = Some(AtomicU64::new(0));
        }
        if always_check(&expr) != Tri::False {
            entry.always.push(rule_index);
            stats
                .always_check
                .entry((rule.source(), u32::from(rule.kind())))
                .or_insert(KindCount {
                    kind: rule.kind(),
                    count: 0,
                })
                .count += 1;
        }
        stats
            .accepted
            .entry((rule.source(), rule.model()))
            .or_default()
            .insert(rule.source_rule_key().to_string());
        *stats
            .rule_counts
            .entry((rule.source(), crate::attrs::kind_name(rule.kind())))
            .or_default() += 1;
        exprs.push((expr, fields));
    }

    let mut dbs = Vec::new();
    for (kind, db) in builders.build()? {
        stats.db_size += db.db.size().map_err(|e| CompileError::Database {
            kind,
            field: db.field.clone(),
            message: compile_message(e),
        })?;
        kinds.entry(kind).or_default().dbs.push(dbs.len());
        dbs.push(db);
    }
    Ok(Built {
        exprs,
        dbs,
        kinds,
        stats,
    })
}

/// The databases being collected, one per field of each kind.
#[derive(Debug, Default)]
pub(crate) struct DbBuilders {
    builders: Vec<DbBuilder>,
    index: HashMap<(RawEventKind, String), usize>,
}

impl DbBuilders {
    /// Builds every database, in the order the `db` of a
    /// [`CTest::Pattern`] numbers them.
    pub(crate) fn build(self) -> Result<Vec<(RawEventKind, FieldDb)>, CompileError> {
        self.builders
            .into_iter()
            .map(|builder| {
                let db =
                    BlockDatabase::new(builder.patterns).map_err(|e| CompileError::Database {
                        kind: builder.kind,
                        field: builder.field.clone(),
                        message: compile_message(e),
                    })?;
                Ok((
                    builder.kind,
                    FieldDb {
                        field: builder.field,
                        db,
                        owners: builder.owners,
                    },
                ))
            })
            .collect()
    }
}

/// Resolves the tests of one rule, or of one scenario, whose number is
/// `rule`, collecting their patterns in `builders`.
pub(crate) struct ExprCompiler<'b> {
    pub(crate) kind: RawEventKind,
    pub(crate) rule: u32,
    pub(crate) builders: &'b mut DbBuilders,
    /// The fields the expression reads.
    pub(crate) fields: Vec<String>,
}

impl ExprCompiler<'_> {
    fn expr(&mut self, expr: &Expr) -> Result<CExpr, CompileError> {
        Ok(match expr {
            Expr::Never => CExpr::Never,
            Expr::And(items) => CExpr::And(self.exprs(items)?),
            Expr::Or(items) => CExpr::Or(self.exprs(items)?),
            Expr::Not(item) => CExpr::Not(Box::new(self.expr(item)?)),
            Expr::Leaf(leaf) => {
                self.fields.push(leaf.field.clone());
                CExpr::Leaf {
                    field: leaf.field.clone(),
                    test: self.test(&leaf.field, &leaf.test)?,
                }
            }
        })
    }

    fn exprs(&mut self, items: &[Expr]) -> Result<Vec<CExpr>, CompileError> {
        items.iter().map(|item| self.expr(item)).collect()
    }

    pub(crate) fn test(&mut self, field: &str, test: &Test) -> Result<CTest, CompileError> {
        Ok(match test {
            Test::Str(p) => {
                let (expr, flags) = str_expression(p);
                let check = p.has_any_char().then(|| p.clone());
                self.pattern(field, expr, flags, check)?
            }
            Test::Regex(r) => {
                let (expr, flags) = regex_expression(r);
                self.pattern(field, expr, flags, None)?
            }
            Test::Empty => CTest::Empty,
            Test::Any => CTest::Any,
            Test::Null => CTest::Null,
            Test::Exists(b) => CTest::Exists(*b),
            Test::Num(cmp, n) => CTest::Num(*cmp, *n),
            Test::Len(cmp, n) => CTest::Len(*cmp, *n),
            Test::Cidr(net) => CTest::Cidr(*net),
            Test::HomeNet => CTest::HomeNet,
            Test::FieldRef { other, cased } => {
                self.fields.push(other.clone());
                CTest::FieldRef {
                    other: other.clone(),
                    cased: *cased,
                }
            }
            Test::Neq(inner) => CTest::Neq(
                inner
                    .iter()
                    .map(|t| self.test(field, t))
                    .collect::<Result<_, _>>()?,
            ),
        })
    }

    fn pattern(
        &mut self,
        field: &str,
        expr: Vec<u8>,
        flags: Flag,
        check: Option<StrPattern>,
    ) -> Result<CTest, CompileError> {
        let key = (self.kind, field.to_string());
        let db = match self.builders.index.get(&key) {
            Some(db) => *db,
            None => {
                let db = self.builders.builders.len();
                self.builders.builders.push(DbBuilder {
                    kind: self.kind,
                    field: field.to_string(),
                    patterns: Vec::new(),
                    ids: HashMap::new(),
                    owners: Vec::new(),
                });
                self.builders.index.insert(key, db);
                db
            }
        };
        let too_many = || CompileError::TooManyPatterns {
            kind: self.kind,
            field: field.to_string(),
        };
        let builder = self.builders.builders.get_mut(db).ok_or_else(too_many)?;
        let id = match builder.ids.get(&(expr.clone(), flags.bits())) {
            Some(id) => *id,
            None => {
                let id = u32::try_from(builder.patterns.len()).map_err(|_| too_many())?;
                builder
                    .patterns
                    .push(Pattern::new(expr.clone(), flags, Some(id)));
                builder.ids.insert((expr, flags.bits()), id);
                builder.owners.push(Vec::new());
                id
            }
        };
        if let Some(owners) = usize::try_from(id)
            .ok()
            .and_then(|i| builder.owners.get_mut(i))
            && owners.last() != Some(&self.rule)
        {
            owners.push(self.rule);
        }
        Ok(CTest::Pattern { db, id, check })
    }
}

/// A value of three-valued logic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tri {
    True,
    False,
    Unknown,
}

/// Evaluates an expression with every vectorscan pattern false and every
/// other condition unknown. A rule whose result is not false can match an
/// event no pattern matched, so it is checked for every event.
fn always_check(expr: &CExpr) -> Tri {
    match expr {
        CExpr::Never => Tri::False,
        CExpr::And(items) => {
            let mut result = Tri::True;
            for item in items {
                match always_check(item) {
                    Tri::False => return Tri::False,
                    Tri::Unknown => result = Tri::Unknown,
                    Tri::True => {}
                }
            }
            result
        }
        CExpr::Or(items) => {
            let mut result = Tri::False;
            for item in items {
                match always_check(item) {
                    Tri::True => return Tri::True,
                    Tri::Unknown => result = Tri::Unknown,
                    Tri::False => {}
                }
            }
            result
        }
        CExpr::Not(item) => match always_check(item) {
            Tri::True => Tri::False,
            Tri::False => Tri::True,
            Tri::Unknown => Tri::Unknown,
        },
        CExpr::Leaf { test, .. } => match test {
            CTest::Pattern { .. } => Tri::False,
            _ => Tri::Unknown,
        },
    }
}

#[cfg(test)]
mod tests {
    use giganto_client::ingest::endpoint::OsFamily;

    use super::*;
    use crate::{Event, FieldValue};

    /// A selection vectorscan rejects: it does not support back-references.
    const REJECTED: &str = "uri|re: '(a)\\1'";

    /// An event with one text value for each field.
    struct TextEvent(RawEventKind, &'static [(&'static str, &'static str)]);

    impl Event for TextEvent {
        fn kind(&self) -> RawEventKind {
            self.0
        }

        fn field(&self, name: &str) -> Vec<FieldValue<'_>> {
            self.1
                .iter()
                .filter(|(field, _)| *field == name)
                .map(|(_, value)| FieldValue::from(*value))
                .collect()
        }

        fn os_family(&self) -> Option<&OsFamily> {
            None
        }
    }

    /// Reads a rule whose detection ANDs `conditions`.
    fn rule(id: &str, kind: &str, conditions: &[&str]) -> Rule {
        let selection: String = conditions
            .iter()
            .map(|c| format!("        {c}\n"))
            .collect();
        Rule::from_yaml(&format!(
            "title: rule {id}\nsource: sigma_hq\nsource_rule_id: '{id}'\n\
             model: SigmaSignature\nlogsource:\n    category: {kind}\ndetection:\n    \
             sel:\n{selection}    condition: sel\n"
        ))
        .unwrap()
    }

    /// Rules of several kinds and fields, none of which is rejected.
    fn valid_rules() -> Vec<Rule> {
        vec![
            rule("uri", "http", &["uri|contains: '/evil'"]),
            rule("sni", "tls", &["server_name|endswith: '.example'"]),
            rule("agent", "http", &["user_agent|re: 'bot[0-9]+'"]),
            rule("port", "tls", &["resp_port: 443"]),
            rule("query", "dns", &["query|startswith: 'c2.'"]),
        ]
    }

    /// Compiles `rules` with the real check, and returns the result and the
    /// ids of the rules checked on their own.
    fn compile_counted(rules: Vec<Rule>) -> (Result<CompiledRules, CompileError>, Vec<String>) {
        let mut checked = Vec::new();
        let compiled = compile_with(rules, |rule| {
            checked.push(rule.source_rule_id().to_string());
            check_alone(rule)
        });
        (compiled, checked)
    }

    fn ids<'r>(rules: impl IntoIterator<Item = &'r Rule>) -> Vec<String> {
        rules
            .into_iter()
            .map(|r| r.source_rule_id().to_string())
            .collect()
    }

    fn matched(compiled: &CompiledRules, event: &TextEvent) -> Vec<String> {
        ids(compiled
            .matcher()
            .matches(event, &[])
            .unwrap()
            .iter()
            .map(|m| m.rule()))
    }

    /// Asserts that two compilations hold the same rules and databases and
    /// agree on every statistic but the excluded rules and the time.
    fn assert_same(a: &CompiledRules, b: &CompiledRules) {
        assert!(a.rules().eq(b.rules()));
        assert_eq!(a.stats.accepted(), b.stats.accepted());
        assert_eq!(a.stats.accepted, b.stats.accepted);
        assert_eq!(a.stats.rule_counts, b.stats.rule_counts);
        assert_eq!(a.stats.always_check, b.stats.always_check);
        assert_eq!(a.stats.db_size, b.stats.db_size);
        let dbs = |c: &CompiledRules| -> Vec<(String, Vec<Vec<u32>>)> {
            c.dbs
                .iter()
                .map(|db| (db.field.clone(), db.owners.clone()))
                .collect()
        };
        assert_eq!(dbs(a), dbs(b));
        assert_eq!(a.kinds.len(), b.kinds.len());
        for (kind, index) in &a.kinds {
            let other = b.kinds.get(kind).unwrap();
            assert_eq!(index.dbs, other.dbs);
            assert_eq!(index.always, other.always);
        }
    }

    #[test]
    fn no_rule_is_checked_alone_when_none_is_rejected() {
        let rules = valid_rules();
        let (compiled, checked) = compile_counted(rules.clone());
        let compiled = compiled.unwrap();
        assert!(checked.is_empty(), "checked alone: {checked:?}");
        assert!(compiled.stats().excluded().is_empty());
        assert!(compiled.rules().eq(&rules));
        assert_eq!(
            matched(
                &compiled,
                &TextEvent(
                    RawEventKind::Http,
                    &[("uri", "/evil"), ("user_agent", "bot7")]
                )
            ),
            ["uri", "agent"]
        );
    }

    #[test]
    fn the_check_does_not_decide_when_the_databases_build() {
        let rules = valid_rules();
        let mut calls = 0_usize;
        let compiled = compile_with(rules.clone(), |_| {
            calls += 1;
            Err("rejected".to_string())
        })
        .unwrap();
        assert_eq!(calls, 0);
        assert!(compiled.stats().excluded().is_empty());
        assert!(compiled.rules().eq(&rules));
    }

    #[test]
    fn rejected_rules_are_left_out_in_input_order() {
        let mut rules = valid_rules();
        rules.insert(1, rule("backref", "http", &[REJECTED]));
        rules.insert(4, rule("empty_re", "http", &["uri|re: 'x*'"]));
        let (compiled, checked) = compile_counted(rules.clone());
        let compiled = compiled.unwrap();
        assert_eq!(checked, ids(&rules));

        let alone: Vec<ExcludedRule> = [&rules[1], &rules[4]]
            .into_iter()
            .flat_map(|r| compile([r.clone()]).unwrap().stats().excluded().to_vec())
            .collect();
        assert_eq!(alone.len(), 2);
        assert_eq!(compiled.stats().excluded(), alone);
        assert_eq!(compiled.stats().excluded()[0].source_rule_id, "backref");
        assert_eq!(compiled.stats().excluded()[1].source_rule_id, "empty_re");
        assert_same(&compiled, &compile(valid_rules()).unwrap());
    }

    #[test]
    fn a_failure_in_the_last_database_leaves_nothing_behind() {
        // The databases of the valid rules' fields are built before that of
        // `host`, which only the rejected rule tests. That rule also adds a
        // pattern to the first database.
        let mut rules = valid_rules();
        rules.push(rule(
            "late",
            "http",
            &["uri|contains: '/late'", "host|re: '(a)\\1'"],
        ));
        assert_eq!(
            build(&rules).err(),
            Some(CompileError::Database {
                kind: RawEventKind::Http,
                field: "host".to_string(),
                message: check_alone(&rules[5]).unwrap_err(),
            })
        );
        let (compiled, checked) = compile_counted(rules.clone());
        let compiled = compiled.unwrap();
        assert_eq!(checked, ids(&rules));
        assert_eq!(compiled.stats().excluded().len(), 1);
        assert_eq!(compiled.stats().excluded()[0].source_rule_id, "late");

        let expected = compile(valid_rules()).unwrap();
        assert!(expected.stats().excluded().is_empty());
        assert_same(&compiled, &expected);
    }

    #[test]
    fn a_rule_sharing_a_pattern_with_a_rejected_rule_matches() {
        let rules = vec![
            rule("bad", "http", &["host|contains: 'shared'", REJECTED]),
            rule("good", "http", &["host|contains: 'shared'"]),
        ];
        let (compiled, checked) = compile_counted(rules);
        let compiled = compiled.unwrap();
        assert_eq!(checked, ["bad", "good"]);
        assert_eq!(compiled.stats().excluded().len(), 1);
        assert_eq!(compiled.stats().excluded()[0].source_rule_id, "bad");
        assert_eq!(
            matched(
                &compiled,
                &TextEvent(RawEventKind::Http, &[("host", "a.shared.b"), ("uri", "aa")])
            ),
            ["good"]
        );
    }

    #[test]
    fn a_failure_of_the_second_attempt_is_returned() {
        let mut rules = valid_rules();
        rules.push(rule("backref", "http", &[REJECTED]));
        let mut checked = Vec::new();
        let result = compile_with(rules.clone(), |rule| {
            checked.push(rule.source_rule_id().to_string());
            Ok(())
        });
        assert_eq!(checked, ids(&rules));
        match result {
            Err(CompileError::Database { kind, field, .. }) => {
                assert_eq!(kind, RawEventKind::Http);
                assert_eq!(field, "uri");
            }
            other => panic!("not a database error: {other:?}"),
        }
    }

    #[test]
    fn rules_without_patterns_and_no_rules_compile() {
        let rules = vec![
            rule("port", "http", &["resp_port: 80"]),
            rule("addr", "http", &["resp_addr|cidr: 10.0.0.0/8"]),
        ];
        for rule in &rules {
            assert_eq!(check_alone(rule), Ok(()));
        }
        let (compiled, checked) = compile_counted(rules.clone());
        let compiled = compiled.unwrap();
        assert!(checked.is_empty());
        assert!(compiled.rules().eq(&rules));
        assert!(compiled.stats().excluded().is_empty());
        assert_eq!(compiled.stats().db_size(), 0);
        assert_eq!(
            compiled.stats().always_check(),
            [KindCount {
                kind: RawEventKind::Http,
                count: 2
            }]
        );
        assert_eq!(
            matched(
                &compiled,
                &TextEvent(
                    RawEventKind::Http,
                    &[("resp_port", "80"), ("resp_addr", "10.1.1.1")]
                )
            ),
            ["port", "addr"]
        );

        let (compiled, checked) = compile_counted(Vec::new());
        let compiled = compiled.unwrap();
        assert!(checked.is_empty());
        assert_eq!(compiled.rules().count(), 0);
        assert!(compiled.stats().excluded().is_empty());
        assert_eq!(compiled.stats().accepted(), 0);
        assert_eq!(compiled.stats().db_size(), 0);
    }
}
