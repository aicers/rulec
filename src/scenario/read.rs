//! Reads a scenario from its two YAML documents.

use std::time::Duration;

use super::{
    Condition, ConditionTest, CountMethod, GroupBy, Scenario, ScenarioError,
    fields::{Field, FieldType, RECORDS, Record, SIGNATURE_SOURCE},
};
use crate::{
    attrs::Source,
    cidr::Cidr,
    detection::{self, sigma_string},
    expr::{Piece, Test},
    yaml::{self, Node},
};

/// The most bytes a scenario's text may take.
const MAX_TEXT_LEN: usize = 16 * 1024;
/// The most characters a name may have.
const MAX_NAME_CHARS: usize = 64;
/// The most conditions a scenario may have.
const MAX_CONDITIONS: usize = 20;
/// The most values one condition may list.
const MAX_VALUES: usize = 200;
/// The longest window, in minutes.
const MAX_MINUTES: u64 = 24 * 60;
/// The search identifier the second document refers to the first one by.
const BASE: &str = "base";
/// The words a `condition` gives a meaning of their own, in Clumit Sigma
/// at large, so no search identifier can have them as its name.
const CONDITION_WORDS: [&str; 5] = ["and", "or", "not", "of", "them"];
/// Characters that break a line but are not control characters.
const LINE_SEPARATORS: [char; 2] = ['\u{2028}', '\u{2029}'];

const FIRST: &str = "the first document";
const SECOND: &str = "the second document";

fn invalid(location: impl Into<String>, reason: impl Into<String>) -> ScenarioError {
    ScenarioError::Invalid {
        location: Some(location.into()),
        reason: reason.into(),
    }
}

fn unplaced(reason: impl Into<String>) -> ScenarioError {
    ScenarioError::Invalid {
        location: None,
        reason: reason.into(),
    }
}

/// Joins names as `` `a`, `b` and `c` ``.
fn listed<'n>(names: impl IntoIterator<Item = &'n str>) -> String {
    let mut quoted: Vec<String> = names.into_iter().map(|n| format!("`{n}`")).collect();
    let last = quoted.pop().unwrap_or_default();
    if quoted.is_empty() {
        last
    } else {
        format!("{} and {last}", quoted.join(", "))
    }
}

/// A mapping that has only the keys it may have.
struct Mapping<'n> {
    /// Where it stands, or `None` for a document's own mapping.
    path: Option<&'static str>,
    entries: &'n [(String, Node)],
}

impl<'n> Mapping<'n> {
    /// Reads `node`, called `what` in errors, as a mapping that has no key
    /// but `keys`.
    fn read(
        path: Option<&'static str>,
        what: &str,
        node: &'n Node,
        keys: &[&str],
    ) -> Result<Self, ScenarioError> {
        let Node::Map(entries) = node else {
            let reason = format!("{what} is {}, not a mapping", node.type_name());
            return Err(match path {
                Some(path) => invalid(path, reason),
                None => unplaced(reason),
            });
        };
        let mapping = Self { path, entries };
        if let Some((key, _)) = entries.iter().find(|(k, _)| !keys.contains(&k.as_str())) {
            return Err(invalid(
                mapping.location(key),
                format!("{what} takes only {}", listed(keys.iter().copied())),
            ));
        }
        Ok(mapping)
    }

    fn location(&self, key: &str) -> String {
        match self.path {
            Some(path) => format!("{path}.{key}"),
            None => key.to_string(),
        }
    }

    fn get(&self, key: &str) -> Option<&'n Node> {
        self.entries.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    fn required(&self, key: &str) -> Result<&'n Node, ScenarioError> {
        self.get(key)
            .ok_or_else(|| invalid(self.location(key), "is missing"))
    }

    fn required_text(&self, key: &str) -> Result<&'n str, ScenarioError> {
        match self.required(key)? {
            Node::Str(text) => Ok(text),
            other => Err(invalid(
                self.location(key),
                format!("is {}, not a string", other.type_name()),
            )),
        }
    }
}

/// Reads a scenario.
pub(super) fn scenario(text: &str) -> Result<Scenario, ScenarioError> {
    if text.len() > MAX_TEXT_LEN {
        return Err(unplaced(format!(
            "the text takes {} bytes, more than {MAX_TEXT_LEN}",
            text.len()
        )));
    }
    let documents = yaml::load_all(text).map_err(|e| unplaced(format!("YAML: {e}")))?;
    let [first, second] = documents.as_slice() else {
        return Err(unplaced(format!(
            "the number of YAML documents is {}, not 2",
            documents.len()
        )));
    };

    let first = Mapping::read(
        None,
        FIRST,
        first,
        &["title", "name", "logsource", "detection"],
    )?;
    let second = Mapping::read(None, SECOND, second, &["title", "correlation"])?;
    let name = title(&first, &second)?;
    if first.required_text("name")? != BASE {
        return Err(invalid("name", format!("is not `{BASE}`")));
    }
    let record = logsource(first.required("logsource")?)?;
    let conditions = detection(first.required("detection")?, record)?;
    let correlation = correlation(second.required("correlation")?, record)?;
    Ok(Scenario {
        name: name.to_string(),
        kind: record.kind,
        conditions,
        group_by: correlation.group_by,
        timespan: correlation.timespan,
        count: correlation.count,
        threshold: correlation.threshold,
    })
}

/// Reads the name, which both documents give.
fn title<'n>(first: &Mapping<'n>, second: &Mapping<'n>) -> Result<&'n str, ScenarioError> {
    const TITLE: &str = "title";

    let name = first.required_text(TITLE)?;
    let chars = name.chars().count();
    if !(1..=MAX_NAME_CHARS).contains(&chars) {
        return Err(invalid(
            TITLE,
            format!("has {chars} characters, not 1 to {MAX_NAME_CHARS}"),
        ));
    }
    if name
        .chars()
        .any(|c| c.is_control() || LINE_SEPARATORS.contains(&c))
    {
        return Err(invalid(TITLE, "has a control character or a line break"));
    }
    if second.required_text(TITLE)? != name {
        return Err(invalid(TITLE, "is not the same in the two documents"));
    }
    Ok(name)
}

fn logsource(node: &Node) -> Result<&'static Record, ScenarioError> {
    let logsource = Mapping::read(Some("logsource"), "`logsource`", node, &["category"])?;
    let category = logsource.required_text("category")?;
    RECORDS
        .iter()
        .find(|record| record.category == category)
        .ok_or_else(|| {
            invalid(
                "logsource.category",
                format!(
                    "{category:?} is not one of {}",
                    listed(RECORDS.iter().map(|record| record.category))
                ),
            )
        })
}

/// Reads the conditions, in the order the document gives them.
fn detection(node: &Node, record: &Record) -> Result<Vec<Condition>, ScenarioError> {
    const DETECTION: &str = "detection";
    const CONDITION: &str = "condition";
    const LOCATION: &str = "detection.condition";

    let Node::Map(entries) = node else {
        return Err(invalid(
            DETECTION,
            format!("is {}, not a mapping", node.type_name()),
        ));
    };
    let searches: Vec<_> = entries.iter().filter(|(id, _)| id != CONDITION).collect();
    if !(1..=MAX_CONDITIONS).contains(&searches.len()) {
        return Err(invalid(
            DETECTION,
            format!(
                "has {} conditions, not 1 to {MAX_CONDITIONS}",
                searches.len()
            ),
        ));
    }
    let mut conditions = searches
        .into_iter()
        .map(|(id, body)| condition(id, body, record))
        .collect::<Result<Vec<_>, _>>()?;
    match entries.iter().find(|(id, _)| id == CONDITION) {
        Some((_, Node::Str(text))) => {
            combine(text, &mut conditions).map_err(|reason| invalid(LOCATION, reason))?;
        }
        Some((_, other)) => {
            return Err(invalid(
                LOCATION,
                format!("is {}, not a string", other.type_name()),
            ));
        }
        None => return Err(invalid(LOCATION, "is missing")),
    }
    Ok(conditions)
}

/// Reads the text of `condition` and marks the conditions it negates. It
/// must name each of `conditions` exactly once.
fn combine(text: &str, conditions: &mut [Condition]) -> Result<(), String> {
    const FORM: &str = "it takes only search identifiers, each alone or after `not`, joined \
                        by `and`";

    let mut used: Vec<&str> = Vec::with_capacity(conditions.len());
    let mut words = text.split_whitespace();
    loop {
        let ends_early = || format!("ends early; {FORM}");
        let mut word = words.next().ok_or_else(ends_early)?;
        let negated = word == "not";
        if negated {
            word = words.next().ok_or_else(ends_early)?;
        }
        let Some(condition) = conditions.iter_mut().find(|c| c.id == word) else {
            return Err(format!("`{word}` is not a search identifier; {FORM}"));
        };
        if used.contains(&word) {
            return Err(format!("uses search identifier `{word}` more than once"));
        }
        used.push(word);
        condition.negated = negated;
        match words.next() {
            None => break,
            Some("and") => {}
            Some(other) => return Err(format!("has `{other}` where `and` belongs; {FORM}")),
        }
    }
    match conditions.iter().find(|c| !used.contains(&c.id.as_str())) {
        Some(unused) => Err(format!("does not use search identifier `{}`", unused.id)),
        None => Ok(()),
    }
}

/// How a condition compares a field with its values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Comparison {
    Equal,
    Contains,
    StartsWith,
    EndsWith,
    Regex,
    Order,
    Cidr,
    Exists,
}

impl Comparison {
    /// Returns the comparison a modifier names.
    fn from_modifier(name: &str) -> Option<Self> {
        Some(match name {
            "contains" => Self::Contains,
            "startswith" => Self::StartsWith,
            "endswith" => Self::EndsWith,
            "re" => Self::Regex,
            "gt" | "gte" | "lt" | "lte" => Self::Order,
            "cidr" => Self::Cidr,
            "exists" => Self::Exists,
            _ => return None,
        })
    }
}

/// Returns whether `field` takes `comparison`, and if not, what it takes.
fn check_comparison(field: Field, comparison: Comparison) -> Result<(), &'static str> {
    use Comparison::{Cidr, Contains, EndsWith, Equal, Exists, Order, Regex, StartsWith};

    let (allowed, description): (&[Comparison], _) = match field {
        Field::Record(_, FieldType::Text) => (
            &[Equal, Contains, StartsWith, EndsWith, Regex, Exists],
            "a text field takes no modifier, `contains`, `startswith`, `endswith`, `re` or \
             `exists`",
        ),
        Field::Record(_, FieldType::Int) => (
            &[Equal, Order, Exists],
            "an integer field takes no modifier, `gt`, `gte`, `lt`, `lte` or `exists`",
        ),
        Field::Record(_, FieldType::Addr) => {
            (&[Cidr, Exists], "an address field takes `cidr` or `exists`")
        }
        _ => (&[Equal, Exists], "the field takes no modifier or `exists`"),
    };
    if allowed.contains(&comparison) {
        Ok(())
    } else {
        Err(description)
    }
}

/// Reads one search identifier: one condition on one field.
fn condition(id: &str, body: &Node, record: &Record) -> Result<Condition, ScenarioError> {
    let location = format!("detection.{id}");
    let fail = |reason: String| invalid(location.as_str(), reason);

    if CONDITION_WORDS.contains(&id) {
        return Err(fail(
            "is a word of `condition`, not a name for a search identifier".to_string(),
        ));
    }
    // `condition` is split at these characters, and parentheses group in
    // Clumit Sigma at large.
    if id.is_empty() || id.contains(|c: char| c.is_whitespace() || matches!(c, '(' | ')')) {
        return Err(fail(
            "a search identifier needs a name without spaces and parentheses".to_string(),
        ));
    }
    let entries = match body {
        Node::Map(entries) => entries,
        other => {
            return Err(fail(format!(
                "is {}, not a mapping of one field condition",
                other.type_name()
            )));
        }
    };
    let [(key, value)] = entries.as_slice() else {
        return Err(fail(format!(
            "has {} field conditions, not one",
            entries.len()
        )));
    };

    // The field comes first: a reader that does not know the field cannot
    // judge the rest.
    let mut parts = key.split('|');
    let name = parts.next().unwrap_or_default();
    if name.is_empty() {
        return Err(fail(format!("`{key}` names no field")));
    }
    let field = record.field(name);
    let field_name = match field {
        Field::Record(name, _) | Field::Supplied(name) => name,
        other => return Err(refused_field(name, other, record, &location)),
    };
    let modifiers: Vec<&str> = parts.collect();
    let comparison = match modifiers.as_slice() {
        [] => Comparison::Equal,
        [modifier] => Comparison::from_modifier(modifier)
            .ok_or_else(|| fail(format!("`{key}`: modifier `{modifier}` is not accepted")))?,
        _ => {
            return Err(fail(format!(
                "`{key}` has {} modifiers; a condition takes at most one",
                modifiers.len()
            )));
        }
    };
    check_comparison(field, comparison)
        .map_err(|description| fail(format!("`{key}`: {description}")))?;

    let test = if comparison == Comparison::Exists {
        if *value != Node::Bool(true) {
            return Err(fail(format!("`{key}` takes only `true`")));
        }
        ConditionTest::HasValue
    } else {
        ConditionTest::AnyOf(
            tests(key, value, field, comparison)
                .map_err(|reason| fail(format!("`{key}`: {reason}")))?,
        )
    };
    Ok(Condition {
        id: id.to_string(),
        negated: false,
        field: field_name,
        test,
    })
}

/// Reads the values of a comparison into tests, one of which must hold.
fn tests(
    key: &str,
    value: &Node,
    field: Field,
    comparison: Comparison,
) -> Result<Vec<Test>, String> {
    let values = match value {
        Node::Seq(items) => items.as_slice(),
        other => std::slice::from_ref(other),
    };
    if !(1..=MAX_VALUES).contains(&values.len()) {
        return Err(format!(
            "lists {} values, not 1 to {MAX_VALUES}",
            values.len()
        ));
    }
    for value in values {
        check_value(value, field, comparison)?;
    }
    // What a comparison means is what it means in a signature rule.
    let expr = detection::field_condition(key, value).map_err(|e| e.to_string())?;
    let mut tests = Vec::with_capacity(values.len());
    expr.for_each_leaf(&mut |leaf| tests.push(leaf.test.clone()));
    Ok(tests)
}

/// Checks one value of a comparison.
fn check_value(value: &Node, field: Field, comparison: Comparison) -> Result<(), String> {
    if matches!(field, Field::Record(_, FieldType::Int)) {
        return match value {
            Node::Int(_) => Ok(()),
            other => Err(format!("takes an integer, not {}", other.type_name())),
        };
    }
    let Node::Str(text) = value else {
        return Err(format!("takes a string, not {}", value.type_name()));
    };
    match comparison {
        Comparison::Cidr => {
            return text.parse::<Cidr>().map(|_| ()).map_err(|e| e.to_string());
        }
        Comparison::Contains
        | Comparison::StartsWith
        | Comparison::EndsWith
        | Comparison::Regex
            if text.is_empty() =>
        {
            return Err(
                "has an empty string, which every record with the field matches".to_string(),
            );
        }
        _ => {}
    }
    if comparison != Comparison::Regex
        && sigma_string(text, false)
            .iter()
            .any(|piece| matches!(piece, Piece::AnyStr | Piece::AnyChar))
    {
        return Err(format!(
            "{text:?} has a wildcard; write `\\*` or `\\?` for the character itself"
        ));
    }
    if field == Field::Supplied(SIGNATURE_SOURCE) {
        text.parse::<Source>().map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Returns the error for a name that is not a field the place takes.
fn refused_field(name: &str, field: Field, record: &Record, location: &str) -> ScenarioError {
    match field {
        Field::Sensitive => invalid(
            location,
            format!("field `{name}` is sensitive: it can hold a password or content"),
        ),
        Field::SuppliedElsewhere => invalid(
            location,
            format!("`{}` records do not take field `{name}`", record.category),
        ),
        Field::Supplied(_) => invalid(location, format!("field `{name}` cannot be counted")),
        // The callers take every field of the record themselves.
        Field::Record(..) | Field::Unknown => ScenarioError::UnknownField {
            field: name.to_string(),
            location: location.to_string(),
        },
    }
}

struct Correlation {
    group_by: GroupBy,
    timespan: Duration,
    count: CountMethod,
    threshold: u64,
}

fn correlation(node: &Node, record: &Record) -> Result<Correlation, ScenarioError> {
    const TYPE: &str = "correlation.type";
    const GTE: &str = "correlation.condition.gte";

    let correlation = Mapping::read(
        Some("correlation"),
        "`correlation`",
        node,
        &["type", "rules", "group-by", "timespan", "condition"],
    )?;
    let method = correlation.required_text("type")?;
    let rules = correlation.required("rules")?;
    if *rules != Node::Seq(vec![Node::Str(BASE.to_string())]) {
        return Err(invalid("correlation.rules", format!("is not `[{BASE}]`")));
    }
    let group_by = group_by(correlation.required("group-by")?)?;
    let timespan = timespan(correlation.required_text("timespan")?)?;
    let condition = Mapping::read(
        Some("correlation.condition"),
        "`correlation.condition`",
        correlation.required("condition")?,
        &["field", "gte"],
    )?;
    let (count, limits) = match method {
        "event_count" => {
            if condition.get("field").is_some() {
                return Err(invalid(
                    condition.location("field"),
                    "`event_count` takes no field",
                ));
            }
            (CountMethod::EventCount, 1..=1_000_000)
        }
        "value_count" => {
            let field = value_count_field(&condition, record, group_by)?;
            (CountMethod::ValueCount { field }, 2..=1_000)
        }
        "value_sum" => {
            let field = value_sum_field(&condition, record)?;
            (
                CountMethod::ValueSum { field },
                1..=1_000_000_000_000_000_u64,
            )
        }
        other => {
            return Err(invalid(
                TYPE,
                format!("{other:?} is not `event_count`, `value_count` or `value_sum`"),
            ));
        }
    };
    let threshold = match condition.required("gte")? {
        Node::Int(n) => u64::try_from(*n).ok().filter(|n| limits.contains(n)),
        other => {
            return Err(invalid(
                GTE,
                format!("is {}, not an integer", other.type_name()),
            ));
        }
    };
    let threshold = threshold.ok_or_else(|| {
        invalid(
            GTE,
            format!(
                "is not from {} to {}, the limits of `{method}`",
                limits.start(),
                limits.end()
            ),
        )
    })?;
    Ok(Correlation {
        group_by,
        timespan,
        count,
        threshold,
    })
}

fn group_by(node: &Node) -> Result<GroupBy, ScenarioError> {
    let named = |group_by: &GroupBy| match node {
        Node::Seq(items) => items
            .iter()
            .map(|item| match item {
                Node::Str(text) => Some(text.as_str()),
                _ => None,
            })
            .eq(group_by.fields().iter().copied().map(Some)),
        _ => false,
    };
    [GroupBy::Orig, GroupBy::Resp, GroupBy::OrigAndResp]
        .into_iter()
        .find(named)
        .ok_or_else(|| {
            invalid(
                "correlation.group-by",
                "is not `[orig_addr]`, `[resp_addr]` or `[orig_addr, resp_addr]`",
            )
        })
}

fn timespan(text: &str) -> Result<Duration, ScenarioError> {
    const SECONDS_PER_MINUTE: u64 = 60;

    let fail = |reason: &str| invalid("correlation.timespan", format!("{text:?} {reason}"));
    let form = "is not an integer followed by `m`, `h` or `d`";
    let (digits, minutes_per_unit) = [('m', 1), ('h', 60), ('d', 24 * 60)]
        .into_iter()
        .find_map(|(unit, minutes)| Some((text.strip_suffix(unit)?, minutes)))
        .ok_or_else(|| fail(form))?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(fail(form));
    }
    // Digits alone fail to parse only when the number is too large.
    let minutes = digits
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(minutes_per_unit))
        .filter(|minutes| (1..=MAX_MINUTES).contains(minutes))
        .ok_or_else(|| fail("is not from 1 minute to 24 hours"))?;
    Ok(Duration::from_secs(minutes * SECONDS_PER_MINUTE))
}

/// Reads `field` of `value_count`: any field of the record but an address
/// the records are grouped by.
fn value_count_field(
    condition: &Mapping<'_>,
    record: &Record,
    group_by: GroupBy,
) -> Result<&'static str, ScenarioError> {
    let location = condition.location("field");
    let name = condition.required_text("field")?;
    match record.field(name) {
        Field::Record(name, _) if group_by.fields().contains(&name) => Err(invalid(
            location,
            format!("field `{name}` is in `group-by`, so it has one value in each group"),
        )),
        Field::Record(name, _) => Ok(name),
        other => Err(refused_field(name, other, record, &location)),
    }
}

/// Reads `field` of `value_sum`.
fn value_sum_field(
    condition: &Mapping<'_>,
    record: &Record,
) -> Result<&'static str, ScenarioError> {
    let location = condition.location("field");
    let name = condition.required_text("field")?;
    match record.field(name) {
        Field::Record(name, _) if record.summable().any(|field| field == name) => Ok(name),
        Field::Record(name, _) => Err(invalid(
            location,
            format!(
                "field `{name}` cannot be summed; `{}` records can sum {}",
                record.category,
                listed(record.summable())
            ),
        )),
        other => Err(refused_field(name, other, record, &location)),
    }
}
