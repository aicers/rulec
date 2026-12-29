//! Text requirements exposed without the executable detection representation.

use giganto_client::RawEventKind;

use crate::{
    Os, Source,
    expr::{Expr, Piece, StrPattern, Test},
};

const MAX_COMBINATIONS: usize = 1_024;

/// A rule's metadata and text-only detection outline.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleOutline {
    /// The rule's source.
    pub source: Source,
    /// The rule's identifier in its source.
    pub source_rule_id: String,
    /// The rule's title.
    pub title: String,
    /// The complete author attribute, when present.
    pub author: Option<String>,
    /// The source classification, when present.
    pub classification: Option<String>,
    /// The rule's MITRE ATT&CK technique identifiers.
    pub techniques: Vec<String>,
    /// The source severity, when present.
    pub severity: Option<String>,
    /// The operating system restriction, when present.
    pub os: Option<Os>,
    /// The kind of raw event the rule applies to.
    pub kind: RawEventKind,
    /// The text requirements and boolean structure of the detection.
    pub condition: OutlineCondition,
}

/// A boolean outline of text requirements, including unknown conditions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OutlineCondition {
    /// A conjunction of nonempty conditions, with at least two items.
    And(Vec<OutlineCondition>),
    /// A disjunction of nonempty conditions, with at least two items.
    Or(Vec<OutlineCondition>),
    /// The negation of a condition, including any unread parts.
    Not(Box<OutlineCondition>),
    /// A condition whose truth cannot be determined from the outline.
    Unread,
    /// A condition that is always false.
    Never,
    /// A literal text requirement on a field.
    Text(OutlineText),
}

/// A literal text requirement and its permitted field boundaries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutlineText {
    /// The field name used by this crate, such as `uri.normalized`.
    pub field: String,
    /// The UTF-8 literal text, including any encoding modifier's output.
    pub text: String,
    /// Whether the field may contain more bytes before the text.
    pub open_start: bool,
    /// Whether the field may contain more bytes after the text.
    pub open_end: bool,
    /// Whether matching distinguishes ASCII letter case.
    pub case_sensitive: bool,
}

fn group(mut items: Vec<OutlineCondition>, and: bool) -> OutlineCondition {
    if items.is_empty() {
        return OutlineCondition::Unread;
    }
    if items.len() == 1 {
        return items.pop().expect("the vector has exactly one item");
    }
    if and {
        OutlineCondition::And(items)
    } else {
        OutlineCondition::Or(items)
    }
}

fn text(field: &str, bytes: &[u8], start: bool, end: bool, cased: bool) -> OutlineCondition {
    match std::str::from_utf8(bytes) {
        Ok(value) if !value.is_empty() => OutlineCondition::Text(OutlineText {
            field: field.to_owned(),
            text: value.to_owned(),
            open_start: start,
            open_end: end,
            case_sensitive: cased,
        }),
        _ => OutlineCondition::Unread,
    }
}

pub(crate) fn condition(expr: &Expr, under_not: bool) -> OutlineCondition {
    match expr {
        Expr::And(items) | Expr::Or(items) => group(
            items
                .iter()
                .filter(|item| {
                    under_not
                        || !matches!(expr, Expr::Or(_))
                        || !matches!(item, Expr::Leaf(leaf) if !leaf.outline_selected)
                })
                .map(|item| condition(item, under_not))
                .collect(),
            matches!(expr, Expr::And(_)),
        ),
        Expr::Not(item) => OutlineCondition::Not(Box::new(condition(item, true))),
        Expr::Never => OutlineCondition::Never,
        Expr::Leaf(leaf) => match &leaf.test {
            Test::Str(pattern) => string(&leaf.field, pattern, under_not),
            Test::Regex(regex) if !under_not => match &regex.content_chain {
                Some(chain) => group(
                    chain
                        .iter()
                        .map(|fragment| match &fragment.bytes {
                            Some(bytes) => text(
                                &leaf.field,
                                bytes,
                                fragment.open_start,
                                fragment.open_end,
                                fragment.cased,
                            ),
                            None => OutlineCondition::Unread,
                        })
                        .collect(),
                    true,
                ),
                None => OutlineCondition::Unread,
            },
            _ => OutlineCondition::Unread,
        },
    }
}

fn string(field: &str, pattern: &StrPattern, under_not: bool) -> OutlineCondition {
    let pieces = &pattern.pieces;
    let first_literal = pieces
        .iter()
        .position(|p| matches!(p, Piece::Lit(_) | Piece::Alt(_)));
    let last_literal = pieces
        .iter()
        .rposition(|p| matches!(p, Piece::Lit(_) | Piece::Alt(_)));
    let splits = pieces.iter().enumerate().any(|(i, p)| match p {
        Piece::AnyChar => true,
        Piece::AnyStr => {
            first_literal.is_some_and(|first| first < i)
                && last_literal.is_some_and(|last| i < last)
        }
        _ => false,
    });
    if under_not && splits {
        return OutlineCondition::Unread;
    }
    // Expand only under negation; outside it the first alternative suffices.
    let mut variants = vec![Vec::new()];
    for piece in pieces {
        if let Piece::Alt(choices) = piece {
            let count = if under_not {
                choices.len()
            } else {
                usize::from(!choices.is_empty())
            };
            if count == 0 || variants.len().saturating_mul(count) > MAX_COMBINATIONS {
                return OutlineCondition::Unread;
            }
            if count == 1 {
                let choice = choices.first().expect("a nonempty choice was counted");
                for variant in &mut variants {
                    variant.push(Piece::Lit(choice.clone()));
                }
                continue;
            }
            variants = variants
                .into_iter()
                .flat_map(|prefix| {
                    choices.iter().take(count).map(move |choice| {
                        let mut variant = prefix.clone();
                        variant.push(Piece::Lit(choice.clone()));
                        variant
                    })
                })
                .collect();
        } else {
            for variant in &mut variants {
                variant.push(piece.clone());
            }
        }
    }
    group(
        variants
            .iter()
            .map(|variant| split(field, variant, pattern.cased))
            .collect(),
        false,
    )
}

fn split(field: &str, pieces: &[Piece], cased: bool) -> OutlineCondition {
    let mut items = Vec::new();
    let mut bytes = Vec::new();
    let mut open_start = false;
    for piece in pieces {
        match piece {
            Piece::Lit(literal) => bytes.extend_from_slice(literal),
            Piece::AnyStr | Piece::AnyChar => {
                if !bytes.is_empty() {
                    items.push(text(field, &bytes, open_start, true, cased));
                    bytes.clear();
                }
                open_start = true;
            }
            Piece::Alt(_) => unreachable!("alternatives have been expanded before splitting"),
        }
    }
    if !bytes.is_empty() {
        items.push(text(field, &bytes, open_start, false, cased));
    }
    group(items, true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Rule, RuleBundle,
        expr::{ContentFragment, Leaf, RegexPattern},
    };

    #[test]
    fn retained_chain_below_any_negation_and_at_bundle_depth_limit() {
        let chain = Expr::Leaf(Leaf {
            field: "uri".into(),
            outline_selected: true,
            test: Test::Regex(RegexPattern {
                expr: "abc".into(),
                content_chain: Some(vec![ContentFragment {
                    bytes: Some(b"abc".to_vec()),
                    open_start: true,
                    open_end: true,
                    cased: true,
                }]),
                caseless: false,
                multiline: false,
                dotall: false,
            }),
        });
        assert!(matches!(
            condition(&chain, false),
            OutlineCondition::Text(_)
        ));
        let mut rule = Rule::from_yaml("source: sigma_hq\nsource_rule_id: outline\nmodel: SigmaSignature\ntitle: synthetic\nlogsource:\n  category: http\ndetection:\n  s:\n    uri: abc\n  condition: s\n").unwrap();
        rule.detection = chain;
        let mut expected = OutlineCondition::Unread;
        for _ in 0..32 {
            rule.detection = Expr::Not(Box::new(rule.detection));
            expected = OutlineCondition::Not(Box::new(expected));
            assert_eq!(rule.outline().condition, expected);
        }
        let outline = rule.outline();
        let bundle = RuleBundle::new(rule.source(), vec![rule]).unwrap();
        let restored = RuleBundle::from_bytes(&bundle.to_bytes().unwrap()).unwrap();
        assert_eq!(restored.rules().first().unwrap().outline(), outline);
    }

    #[test]
    fn invalid_utf8_affects_only_its_split_text() {
        let pattern = StrPattern {
            pieces: vec![
                Piece::Lit(vec![255]),
                Piece::AnyChar,
                Piece::Lit(b"abc".to_vec()),
            ],
            cased: true,
        };
        assert_eq!(
            string("uri", &pattern, false),
            OutlineCondition::And(vec![
                OutlineCondition::Unread,
                text("uri", b"abc", true, false, true),
            ])
        );
        assert_eq!(string("uri", &pattern, true), OutlineCondition::Unread);
    }
}
