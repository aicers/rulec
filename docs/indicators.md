# Offline indicators

`rulec::indicator` is separate from the rule compiler. It accepts source
bytes already acquired by the caller and never collects feeds or uses the
network. REview and Hog can use the same definitions, product policy and
observation normalizers.

## API

```rust
use rulec::indicator::{builtin_definition, extract, IndicatorBundle};

let definition = builtin_definition("cert_polska").expect("known list id");
let saved = definition.to_json()?;
let definition = rulec::indicator::Definition::from_json(&saved)?;
let result = extract(b"EVIL.example.com.\n", &definition, None)?;
let stored = result.bundle.to_bytes()?;
let bundle = IndicatorBundle::from_bytes(&stored)?;
let matcher = bundle.matcher();
let matches = matcher.match_domain("sub.evil.example.com");
assert_eq!(matches[0].value, "evil.example.com");
# Ok::<(), rulec::indicator::IndicatorError>(())
```

Source adapters use `from_records(original_bytes, records, previous)`.
Each `Record` supplies a kind, value, optional signed integer score and
optional source reference, plus optional `framework`, `actor`, `source`,
`source_url` and `review_by` strings. All six kinds, including `UserAgent`,
use the same normalization, product policy, deduplication and indicator
limit.
Any score outranks no score; the largest wins; ties keep the first row.
The winning row's entire context stays with its score, including absent
fields.

`Extraction` contains an immutable `IndicatorBundle` and a `Summary`.
`previous: Option<&IndicatorBundle>` compares only `(kind, value)` keys.
Without a previous set, `added` is the accepted size and `removed` is zero.
Samples contain accepted keys without a previous set, otherwise only added
and removed keys. They are the first 20 in lexical order of the stable
English kind name, normalized value and disposition name. Metadata-only
changes do not appear in differences. Accepted counts are unique keys;
missing kind counts mean zero. `discarded` contains nonzero reason/count
pairs, including each unsupported source type separately. Blank and
comment lines are ignored. IP ranges may yield several accepted or
discarded CIDRs. A duplicate counts once per repeated normalized key.
The source hash covers unchanged bytes, including compression wrappers.

`IndicatorMatcher` borrows its bundle. IP matching uses a hash table per
occupied prefix length, domain matching walks dot-separated parents, and
URL/JA3/SHA-256/User-Agent matching uses exact hash lookups. Matching
returns the list indicators and their scores, references and optional
context; it never substitutes an observed host, address or subdomain for
the stored key. Overlapping CIDRs
return all matches in ascending prefix order; domains return all parents,
most specific first. Invalid observations yield no matches.

## Agentic attack source adapter

`extract_agentic_attack_csv(csv_bytes, utc_today, previous)` and
`extract_agentic_attack_indicators(zip_bytes, utc_today, previous)` extract
the `agentic_attack_indicators` list. The latter reads the same unmodified
GitHub source zip as the [rule converter](agentic-attacks.md). The former
accepts raw CSV for callers that already hold it. The caller supplies a
`jiff::civil::Date` in UTC; no library code reads today's date or accesses
the network. The zip summary hashes zip bytes; the CSV summary hashes CSV
bytes. The same 512 MiB expansion and 2,000,000 unique-indicator limits,
normalization, safety policy and duplicate selection apply.

All ten headers must be present exactly once, in any order:
`type,value,confidence,context,actor,source,source_url,reported,review_by,framework`.
CSV quoting supports commas, newlines and doubled quotes. Missing CSV,
missing/duplicate headers, malformed quoting/UTF-8 and inconsistent row
lengths fail the whole extraction. A bad value in a well-formed row only
discards that row. No whole-file failure returns partial results.

Types `ipv4` and `ipv6` require literal addresses of that family and map
to `IpNetwork`; `domain`, `url` and `user_agent` map to `Domain`, `Url` and
`UserAgent`. Other types are counted separately as `UnsupportedKind`.
`context` becomes the existing `reference`. The five optional context
fields preserve the source row's strings; empty strings become `None`.
`reported` is not retained. User-Agent trims only surrounding whitespace
and preserves case. All type and confidence labels are case-sensitive.

Scores remain `Option<i64>` signed integers. The source adapter uses a
percentage-integer scale: `high` is `Some(75)`, `medium` is `Some(50)`.
`low` is discarded as `LowConfidence`; other labels as `UnknownConfidence`.
A blank `review_by` is accepted. A nonempty value must be a strict
`YYYY-MM-DD` calendar date: invalid dates report `InvalidReviewBy`, dates
before `utc_today` report `Expired`, and today is included. Kind selection
precedes confidence, then review date, then value normalization and safety
checks, so each discarded row has one reason.

Duplicate identity remains `(kind, normalized value)`. The highest-score
accepted row supplies **all** context; equal scores keep the earlier CSV
row. Bundles preserve kinds, values, signed scores and context, and matcher
results borrow those same indicators. Generic extraction continues to
produce `None` context fields and generic registration still prohibits
User-Agent. Adding the optional fields to public `Record` and `Indicator`
is a Rust struct-literal API break; callers must initialize them.

Schema-1 `Definition` cannot encode confidence, deadlines or this context,
so `agentic_attack_indicators` is a dedicated adapter, never a
`builtin_definition` entry. Existing saved definitions are unchanged.

## Definition storage and registration

`Definition` is the common public type for generic and built-in recipes.
Its UTF-8 JSON has a `schema_version` independent of the crate version.
Schema 1 is a permanent read contract: future releases must keep its
meaning and its reader. Adding a future schema must retain this reader
and the frozen `tests/fixtures/indicators/definitions-v1.json` and
`generic-definitions-v1.json` regression fixtures. These cover built-in
recipes and generic named/numbered selectors, mappings and row filters.
Unknown fields and unknown schema versions are rejected rather
than silently changing an extraction. Saved definitions contain full
behavior, never a built-in id to resolve again.

A generic definition can use `Lines`, `Csv` or `JsonLines`, wrapped in
`None`, `Gzip` or single-file `Zip` compression. CSV selects an ASCII
separator, `None` or `FirstRow` headers and a `Name` or one-based `Number`
value column. JSON lines select a top-level value field. Blank lines and
`#` comments are ignored; plain lines also accept trailing `#` comments.
CSV supports standard quoting, embedded separators, doubled quotes and
multiline fields. JSON scalar strings, numbers and booleans are text;
null or structured indicator values count as `KindMismatch`.

`KindSelection` fixes one kind or maps source-type text from a CSV column
or JSON field. Type text is trimmed before an exact case-sensitive lookup.
`RowFilter` drops a row when its trimmed field matches any string in its
case-sensitive `exclude` set. Multiple filters use OR; a row counts once.
Missing required filter/type fields and missing selected CSV headers are
input errors. Filters run before kind and value checks.

Call `validate_registration()` before storing a generic user registration.
It permits IP/CIDR, Domain, URL, JA3 and `Sha256`, and rejects User-Agent
both as a fixed kind and anywhere in a mapping. Source-reference extraction,
comment headers, quote spacing and final metadata checks are built-in
settings and are rejected at that boundary. `validate()`, `to_json()`,
`from_json()` and `extract()` accept complete source recipes; the source
adapter API accepts User-Agent. Deserializing a definition does not itself
establish that it is suitable for generic registration.

Built-in ids are `spamhaus_drop_v4`, `spamhaus_drop_v6`, `cert_polska`,
`cins_army`, `phishtank`, `urlhaus`, `threatfox` and `abuseipdb`.
Spamhaus's final JSON metadata row checks `records` against original data
rows before filtering, policy checks or deduplication. `sblid` is the
reference. PhishTank selects gzip CSV `url` and reference `phish_id`.
URLhaus selects `url` and reference `id`; ThreatFox selects zipped CSV
`ioc_value`, reference `ioc_id` and maps `ip:port`, `domain`, `url`.
Other ThreatFox types are counted and discarded individually.
URLhaus and ThreatFox use the last leading comment as a CSV header,
removing `#` and leading whitespace, and accept spaces before quoted
fields after separators. Their stored settings reproduce that behavior.
CERT Polska accepts a final line without a newline.

## Normalization and errors

IP inputs accept addresses, CIDRs, address ranges and IPv4 or bracketed
IPv6 socket addresses. Ports are discarded, host bits cleared, addresses
become /32 or /128, and ranges become an exact minimum CIDR cover. Width
limits (IPv4 /8, IPv6 /32) apply per resulting CIDR. Any overlap with a
forbidden block discards that entire CIDR, including globally reachable
special-purpose allocations; width failures take precedence.

Domains trim whitespace, trailing dots and a leading `*.`, and normalize
IDNA and ASCII case. A trailing dot produced by IDNA conversion (for
example, from `BÜCHER.de。`) is also removed; empty intermediate labels
remain invalid. Loading rejects IP-shaped names, single labels and
public suffixes from both PSL sections, including wildcard/exception
semantics. Observations use the same normalization without these loading
checks, then match stored domains at dot boundaries. An observed public
suffix such as `s3.amazonaws.com` can therefore match a stored parent
`amazonaws.com`, while loading `s3.amazonaws.com` remains forbidden.
IP-shaped and single-label observations return no domain matches.

Loaded URLs require absolute HTTP(S). They discard scheme and fragment,
normalize host whitespace, trailing dots, IDNA, case and IP literals,
retain IPv6 brackets, and remove only the scheme's default port. Empty URL
ports, as in `http://example.com:/a` or
`http://[2606:4700::1]:/a`, are treated as omitted, including in HTTP Host
and absolute request targets. URL hosts deliberately allow IPs (including
forbidden networks), single labels and public suffixes. Paths and queries
use the existing
`normalize_uri` behavior with `/` for an empty path. That function can
produce non-UTF-8 bytes; the URL key maps each normalized URI byte directly
to the same-numbered Unicode character U+0000–U+00FF. This is lossless,
including NUL and non-ASCII bytes, and matching uses the same encoding.
The host remains normal ASCII/IDNA text. Do not feed a stored URL key back
through extraction: URI decoding is intentionally performed once.

`match_http_url(host, uri)` gives absolute HTTP(S) request targets
precedence over Host. Relative targets remove only Host port 80, discard
fragments, and normalize path/query in the same way. For example,
`Example.COM:80` and `/a/../b` match loaded `http://example.com/b`.
A URL inside a query-only target, such as `?next=https://other.example/a`,
stays in the query and does not override Host.
`match_http_domain(host)` removes any valid port before domain matching.

`Sha256` trims surrounding whitespace and accepts exactly 64 ASCII hex
digits (`0-9`, `a-f`, `A-F`), storing lowercase. Other lengths, non-hex
characters, prefixes such as `0x` or `SHA256=`, and internal whitespace
are `KindMismatch`. No `TooBroad`, `ForbiddenIndicator` or `ForbiddenDomain`
filtering applies. Deduplication, metadata selection and the unique-indicator
limit apply as for every other kind. Schema version 1 includes `Sha256`.
Plain lists with one hash per line support no compression, gzip and zip;
blank lines and `#` comments follow the usual line-list rules.

`match_sha256(observed)` applies the same normalization and returns the
exact stored SHA-256 indicator with its score and reference. Invalid or
absent hashes return `None`; matching never crosses indicator kinds.
Callers extract the `SHA256=` entry from Sysmon `Hashes` before calling it.

`match_ja3` accepts only 32 hex digits and lowercases them;
`match_user_agent` only trims whitespace and preserves case.
Existing rule `normalize_host` and `normalize_uri` semantics are unchanged.

All extraction is atomic from the caller's perspective. More than
512 MiB decompressed bytes or 2,000,000 unique accepted indicators fails
the whole extraction, as do damaged compression, zero/multiple/non-file
zip entries (including multiple entries with the same name), incorrect
metadata and malformed input encoding. Typed
`IndicatorError` variants distinguish these failures. Invalid kind values,
unsupported types, filtered rows, broad prefixes, forbidden networks,
forbidden domains and duplicates appear in reason counts instead.

Bundles use `RULECIOC1`, a little-endian u16 writer-version byte length,
UTF-8 `rulec::VERSION`, JSON indicators and a 32-byte SHA-256 digest of all
preceding bytes. The reader checks framing, digest, exact writer version,
JSON, duplicate keys and the indicator limit. Other crate versions must
re-extract the original source. The digest detects corruption; bundles
are not authenticated signatures.

## Embedded product data and provenance

These files are release-managed product data, never caller overrides:

- `data/indicators/public_suffix_list.dat`: complete ICANN and PRIVATE
  [Public Suffix List][psl], fetched 2026-12-06, upstream version
  `2026-12-05_15-43-10_UTC`, commit
  `e371ced15b1b762f8665f8c7e966cf57f8eb9819`. Its MPL-2.0 notice is
  retained in the file.
- `data/indicators/iana-ipv4-special-registry.csv` and
  `iana-ipv6-special-registry.csv`: complete [IPv4][iana4] and
  [IPv6][iana6] IANA special-purpose registry CSV snapshots fetched
  2026-12-06; both registry pages report last update 2025-10-09.
  Every address-block entry is blocked, including nested entries and
  terminated allocations. Multicast `224.0.0.0/4` and `ff00::/8` is
  additionally blocked.
- `builtin_definition` in `src/indicator/definition.rs`: the eight
  issue-specified recipes. The synthetic [URLhaus][urlhaus] and
  [ThreatFox][threatfox] export fixtures include full source-style
  column headers, multiple comments and spaces before quoted fields.
  No threat-feed collection or API key is required by tests or CI.
  Authenticated live-file validation remains a subsequent laboratory
  exercise, as required by the issue.

Update snapshots and recipes only in a reviewed product release. Keep
saved-definition compatibility tests when updating built-in defaults.

## Reproducible benchmarks and validation

```sh
cargo bench --bench indicators
```

The benchmark generates fixed offline populations, with no random seed
or downloaded feed: 150,000 domains `d000000.example.com` upwards;
50,000 URLs `http://u000000.example.com/a?q=0` upwards; and 20,000
nonoverlapping /24 CIDRs starting at `11.0.0.0/24`. Row `i` has score
`i % 101` and reference `row-i`. Each timed iteration matches eight
observations: indexes `0`, `n/3`, `n/2`, `n-1`, `n`, `n+1`, `n+2`,
`n+3`, giving four hits and four misses. Domain probes add `sub.`;
URL probes use uppercase Host with port 80 and matching path/query;
IP probes use the network's second address. Population construction
and index building, including observation-string generation, are outside
measurement. There is no performance
acceptance threshold.

`cargo test` runs the fixed recipes and schema compatibility contract,
compression and normalization cases, matching, summaries, damaged
bundles and actual product-limit boundary tests. Those last tests use
up to a 512 MiB decompressed buffer and two million in-memory keys;
small-limit tests also cover all three compression wrappers and range
expansion. Existing rule tests and daily example tests remain included.
The daily orchestrator tests run with:

```sh
python3 -m unittest discover -s .github/daily -p 'test_*.py'
```

[psl]: https://publicsuffix.org/list/public_suffix_list.dat
[iana4]: https://www.iana.org/assignments/iana-ipv4-special-registry/
[iana6]: https://www.iana.org/assignments/iana-ipv6-special-registry/
[urlhaus]: https://urlhaus.abuse.ch/api/
[threatfox]: https://threatfox.abuse.ch/export/
