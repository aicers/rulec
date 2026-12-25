# Endpoint target

The optional `endpoint` feature exports `rulec::endpoint`. Call
`endpoint::convert(source, &source_version, &rules)` with the already converted
SigmaHQ release or emerging-threat rules. Other sources and mixed-source input
return errors. No archive is opened and no network access occurs.

The result contains senta-protocol 0.10.0 `EndpointRule` values and a serializable
`Summary`. Rules are strictly sorted by source tag, upstream ID and kind;
summary lists are sorted as well. Every input rule contributes once to either
`retained` (by Giganto kind name) or `dropped` (by reason, with upstream ID and
Giganto kind name). `source_version` uses the supplied version string and
`converter_version` is `rulec::VERSION`. Metadata comes from the converted rule.

Sysmon kinds use their event IDs: 1–17, 22, 23, 25, 26 and 255. Windows and Linux
share those numbers. Windows event log, AMSI, journald and auditd use 1000, 1001,
1100 and 1101 respectively. Network kinds, ETW and the five macOS kinds
(`endpoint_macos_*`) have no endpoint target.
Windows event log rules proven to require only event IDs 4688/4689 are excluded;
uncertain expressions remain eligible.

## Rejection priority

The public `endpoint::Reason` enum serializes and displays these stable strings.
Only the first applicable reason is recorded:

1. `endpoint_no_kind`: unsupported kind or exclusively excluded event IDs.
   Every rule converted from a macOS logsource has this reason.
2. `endpoint_os`: missing OS, or macOS on a supported kind.
3. `endpoint_placeholder`: `%home_net%`, including inside negated conditions.
4. `endpoint_construct`: invalid/missing severity, duplicate source/ID/kind,
   invalid UTF-8 expanded bytes, or an operation without equivalent semantics.
5. `endpoint_regex`: unsupported or uncompilable pattern.
6. `endpoint_too_large`: per-rule format limit exceeded.

The converter uses senta-protocol's public limits: 256 predicates, 4096 bytes per
value, 1024 bytes per regex and expression depth 64. Pack-wide count and byte
limits belong to the caller selecting a customer pack. Combined-pack compilation
resources are checked by senta when it applies the pack.

## Semantics

Resolved boolean expressions become named selections and a condition AST.
`add` has already become equality; `all` becomes conjunctive predicates.
`!never` becomes `never`, null becomes `exists false`, and existence, byte length
and field references preserve their operations. Encodings and windash use the
bytes already expanded by rulec. Bytes must be UTF-8 to enter text operands.

String operations ignore ASCII case unless `cased`; regex ignores ASCII case
only with `i`. Numeric equality uses an anchored decimal pattern accepting the
same sign and leading zeros as Hog's integer parser. Numeric inequalities use
numeric operators. IPv4 CIDR adds its IPv4-mapped IPv6 range. `neq` is retained
only for literal equality operands with one case policy; other combinations are
rejected as constructs, including numeric and address inequality.

Simple literal `*text*`, `text*` and `*text` patterns use the native `contains`,
`startswith` and `endswith` operations. Other wildcards become byte regexes:
`*` matches any bytes including newlines. Leading and trailing `*` omit the
corresponding start and end anchors; only a retained end anchor needs
`right_context`.
Patterns containing `?` are rejected as `endpoint_regex`: its fallback to one
byte at an invalid UTF-8 position cannot be expressed by the available regex
engine without lookahead. Approximating it would change Hog's result.

## PCRE translation

| vectorscan PCRE | Endpoint translation |
| --- | --- |
| `$` without `m` | `(?:\n?\z)` |
| `\Z` | `(?:\n?\z)` |
| `\Q…\E` | Escaped literal bytes |
| Non-ASCII literals, also in `\Q…\E` | UTF-8 byte `\xNN` escapes |
| `\x{HH}` | Single byte `\xHH`; values above FF rejected |
| `\<`, `\>` and escaped punctuation | Literal bytes |
| `\b{…}`, `\B{…}`, class set operations | Rejected |
| Initial `]` in a class (also after `^`) | Literal `\x5d` |
| Octal `\0nn`, `\nnn`, `\o{…}` | Byte `\xNN` escape |
| Modifier `i`, `m`, `s` | Scoped flags with ASCII case handling |
| `.`, `\w`, `\d`, `\s`, `\b`, byte classes | Byte mode, Unicode disabled |
| Backreferences, lookaround, atomic groups, possessive quantifiers | Rejected |
| Recursion, conditionals, `\G`, `\K`, Unicode modes | Rejected |
| Inline `i`, `m`, `s` mode changes | Preserved, including scoped changes |
| Counted quantifiers `{n}`, `{n,}`, `{n,m}` | Preserved, ASCII digits only |
| Other unescaped `{` outside classes, including counts with spaces | Rejected |
| Unpaired `}` outside classes | Literal `\x7d` |

The consuming replacements for non-multiline `$` and `\Z` are accepted only
at the end of the entire expression (possibly inside closing groups). A suffix
could observe their consumption of a final newline, so such patterns are rejected.

Translated values exceeding 4 KiB are rejected as `endpoint_too_large` before
the complete Hog database check; explicit translation errors still take priority.
Condition count, expression depth and regex size limits follow that check.

Each rule must also be accepted when Hog's vectorscan compilation is run on it
by itself, that is, the database of each of its fields must build; patterns Hog
excludes (including some regexes that can match empty input) are rejected as
`endpoint_regex`. Translated patterns compile with the evaluator's 32 MiB size
and 16 MiB DFA limits.
`right_context` is true for `$`, `\z`, `\Z`, `\b`, `\B` and wildcard end anchors.
It is false for patterns without such assertions (for example `evil\.exe` and
`^cmd`). The evaluator uses this marker to avoid accepting a match whose truth
could depend on the omitted suffix of a truncated field. Differential tests use
complete Giganto field values and compare both rule hits and evidence fields.
