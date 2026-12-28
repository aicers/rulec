# YARA-Forge core

Enable the optional `yara` feature to use `read_yara_forge_version`,
`convert_yara_forge`, `YaraBundle`, and YARA-X scanning. Conversion accepts
caller-supplied zip bytes and a blocklist, without network or disk access.
`Source::YaraForge` (`yara_forge`) pairs only with
`Model::YaraSignature` (`YaraSignature`). Their names, rejection reasons and
blocklist entries exist without the feature. YARA-X is pinned to 1.25.0;
a release changing that dependency must change `rulec::VERSION` as well.

A zip must contain exactly one `.yar` file. Directories and other files are
ignored. Only the first comment supplies package metadata: `Name: core` and
`Creation Date: YYYY-MM-DD`. Version text joins that date and the first 12
hexadecimal digits of the zip SHA-256. Its ordering key is the date, without
a number or release name. Version reading rejects dates at least two UTC
days beyond the supplied clock; conversion permits reconversion of stored
future-dated archives. The content digest includes every rule's name and
original text, including rejected and malformed rules, and ignores comments
outside rules. Parser recovery records malformed declarations and resumes at
the next declaration, preserving subsequent valid rules, imports, and rule
accounting. If the parser exhausts its internal processing budget before the
end of the file, both public functions reject the entire archive with
`YaraForgeError::IncompleteParse`; no partial digest or conversion is returned.

Selection records the first applicable rejection reason in this order:

1. `limit_exceeded`: rule text over 64 KiB, name over 200 bytes, or joined
   authors over 1,024 bytes. Unreadable or oversized names use
   `yara-rules-core.yar:<line>` as the accounting key.
2. `blocklist`: the rule name occurs on the source blocklist.
3. `no_license`: absent, empty, or `N/A` author or license URL. Repeated
   author values are checked individually; at least one must be usable.
4. `unsupported_rule`: global rules and duplicate names, including names
   whose earlier occurrence was rejected. Includes are never followed and
   are recorded with their line number outside the rule count.
5. `unsupported_module`: uses a module other than `pe`, `dotnet`, `elf`,
   `macho`, `lnk`, `math`, `hash`, or `string`. Unused imports do not reject
   unrelated rules.
6. `compile_error`: YARA-X rejects the rule or it transitively references a
   rejected rule, including dependencies rejected by subsequent screening.
7. `too_slow`: exceeds CPU or timeout limits twice consecutively for one
   stress body, or times out twice consecutively on one benign script body.
8. `too_broad`: matches any of three original benign PowerShell, VBScript,
   and JScript fixtures.

Private rules remain as dependencies, do not count as accepted detections,
and skip broadness screening. They and private strings never appear in
scan results. Summary counts use `YaraSignature` and `endpoint_amsi` for
public retained rules. Compilation time measures the final joint compilation.

CPU screening fills a 128 KiB body from each of the first 256 strings,
using fixed prefixes for regex and hex patterns and `a` when no prefix
exists. Regex prefixes include every backslash-escaped ASCII punctuation
character as a literal, including `<` and `>`; character classes and
boundary escapes end the prefix. Rules without strings use one body filled
with `a`, so expensive conditions without patterns are screened too.
Wide-only strings use
UTF-16LE; fullword strings have separating
spaces. Each rule is compiled with its dependencies. The budget is a named
multiple of the median of five same-thread baseline scans, measured using
thread CPU time. The reference includes a fixed CPU workload so that short
pattern scans and timer overhead do not dominate calibration. This fixed,
bounded reference has no wall deadline, so scheduling delays cannot invalidate
CPU calibration. The starting
multiple is 15, calibrated in a release build against the 2026-12-27 core
package, rechecked on macOS ARM64 after including escaped punctuation
(about 106 ms against a 7.07 ms baseline, with the slowest accepted
public rule near 49.74 ms). Each body also has a
two-second wall timeout. Benign script scans use the same timeout and
consecutive-timeout policy, so a rule that times out only on small bodies is
also rejected as `too_slow`. These limits
and the screening parameters are starting values without production tuning.
The two built-in YARA blocklist entries are known expensive mail/log rules.

`YaraBundle::rules()` exposes full untruncated source and metadata: name as
id, description as title (or id), joined authors, reference, license URL,
private flag, and an optional integer score in 0–100. Severity is Major for
80–100, Minor for 65–79, and Informational otherwise. Source text is retained
rather than translated into field-oriented Sigma.

`to_bytes` and `from_bytes` use the `RuleBundle` versioned, gzip JSON format
with distinct magic `YARACBDL`. Equal content produces equal bytes. Bundles
written by another crate version, truncated data, and Sigma bundles are
rejected. Compiled machine code is never stored.

Call `bundle.compile()`, share the resulting immutable program (for example
in an `Arc`) among
threads, and call `compiled.scanner()` separately on each scanning thread.
The compiled program owns its metadata; the original bundle may be dropped.
`scanner.scan(bytes, timeout)` returns every matching public rule with its
metadata and each matching public string's identifier, first byte offset,
and byte length. It never returns matched bytes. The scanner remains usable
after a distinct timeout error. YARA-X rounds timeouts up to whole seconds
and may stop up to one second early. Both conversion and scanning cap
matches per pattern at 1,000: conditions like `#a > 1000` cannot become true.

Compilation errors expose only rule ids and YARA-X error codes. Runtime
initialization failures, including hosts forbidding executable memory,
return a separate error and abort conversion instead of rejecting individual
rules. The conversion panic guard also reports `RuntimeUnavailable` for
unexpected internal panics after initialization; this error alone does not
prove a host memory-policy restriction. Console output is discarded.

The ignored archive checks can be reproduced without storing source rules
in the repository. Supply the downloaded 2026-12-27 zip through
`RULEC_YARA_CORE_ZIP` and run
`cargo test --release --features yara --lib core_cpu_calibration -- --ignored --nocapture`
and
`cargo test --release --features yara --lib core_measurement -- --ignored --nocapture`.
The latter asserts the reference package's version, selection counts, and
both expensive rules' `too_slow` rejection with an empty blocklist.
