# rulec

rulec is the rule compiler for public signature rules: one Rust library
crate that unpacks the ET Open, Snort Community and SigmaHQ rule sets,
converts them into one Sigma-based rule format, compiles them with
vectorscan and matches them against raw events. REview uses it to convert
and check rules, and Hog uses the same crate to compile and match them,
so a rule REview accepts runs the same way in Hog.

## Status

Early development. The crate reads rules in its Sigma-based format,
Clumit Sigma, stores one source's rules as a versioned bundle, compiles
rules with vectorscan and matches events against them through an event
interface. `giganto-client`'s network records (`Conn`, `Dns`, `Http`,
`Tls`, `Ssh`, `Smb`, `Rdp`, `Ldap`, `Kerberos`, `Ntlm`, `DceRpc`, `Ftp`)
implement that interface, with derived fields such as a normalized URI
and an unpacked body, and a catalog of their fields lets a converter
check the fields a rule uses. The crate documentation
describes the format, the fields and how values are normalized.

ET Open Suricata 7.0.3 bundles can be converted with `convert_et_open`;
`read_et_open_version` reads their source version without converting or
compiling. Both take archive bytes and an optional external version
number and perform no network access. The conversion applies a supplied
blocklist, checks the field catalog, compiles accepted rules and reports
rejections and compilation statistics. For a local archive:

```sh
cargo run --example et_open_summary -- emerging.rules.tar.gz 11342
```

Snort 3 Community bundles use `read_snort_community_version(bundle, now)`
and `convert_snort_community(bundle, blocklist)`, without network or disk I/O.
The source `snort_community` and model `SnortSignature` pair exclusively.
Only the exact regular file `snort3-community-rules/snort3-community.rules`
is included, with a 32 MiB decompressed archive limit and 50,000 rule limit.
Versions combine its UTC tar timestamp and a bundle hash; content digests
ignore packaging timestamps. Only version reading rejects future versions.

Selection requires connectivity-ips or balanced-ips policy and HTTP service.
Conversion maps supported HTTP buffers to existing record fields, shares ET
literal, position and address conditions, resets cursors on buffer selection,
and ignores header ports. Rejection precedence is line length (8 KiB),
unreadable syntax, blocklist, policy, service, ET semantic reasons, then
pattern/position/repetition limits (64/2,048/2,048). Compilation failures are
`unsupported_regex`; ambiguous repeats and extended-mode line comments use
that reason too. Mixed absolute/relative or duplicate content position
modifiers are format errors. Only URL references to the exact MITRE host
supply techniques. A bundle with no retained rules fails. The crate's
Snort Community documentation details buffers, syntax, attributes and reasons.
The built-in blocklist also excludes rules alerting on legitimate traffic,
including sid 26576. To summarize a local archive:

```sh
cargo run --example snort_community_summary -- snort3-community-rules.tar.gz
```

SigmaHQ release and emerging-threats zip converters are available, with
OS-specific mappings, host field catalogs and version-only inspection.
They accept zip bytes and make no network requests. See the crate
documentation for mapping data, conversion summaries and `!never`
conditions.

The [agentic attack source](docs/agentic-attacks.md) converts Sigma and
Suricata rules from the same GitHub source zip, and extracts its indicators
with a caller-supplied UTC evaluation date.

Network records and host records (Sysmon, Windows event logs, journald,
auditd, AMSI and macOS endpoint records) implement the event interface,
so the engine matches `giganto-client` records as they are.

The crate also reads detection scenarios, the detections customers
write: two YAML documents holding conditions on one kind of network
record and, in the form of a Sigma correlation rule, how to count the
records that match. `Scenario::from_yaml` checks one,
`compile_scenarios` compiles any number of them, and a
`ScenarioMatcher` tells which scenarios a record matches. Counting is up
to the caller. Scenarios are not signature rules: `Rule::from_yaml`
still rejects correlation rules. The crate documentation describes the
format and the fields it takes.

The separate [offline indicator API](docs/indicators.md) extracts, stores
and matches IP networks, domains, URLs, JA3, SHA-256 and User-Agent
indicators. It includes eight saved feed definitions and embedded
PSL/special-use policy.

## Daily source checks

The independent [daily workflow](docs/daily.md) audits the latest five
source conversions, compares ET Open against Suricata 7.0.3 on public
captures and a fixed synthetic probe, and compares Snort Community against
a hash-pinned Alpine Snort 3 on offline HTTP probes built from accepted rules.
A Snort accepted-count decrease above 20% fails against the nearest scheduled
successful conversion, even when that workflow failed for another reason.
Snort results publish only identifiers, counts, classifications, reasons and
versions. The two comparisons share the daily issue quota. HTTP response
coverage in the ET comparison still relies on its fixed synthetic probe, a
documented deviation from the requirement for existing public captures.
The documentation covers field provenance, coverage,
artifacts, failure handling, issue filing and local replay.

## Building

The crate builds a vendored copy of vectorscan from source through
[`vectorscan-rs`][vectorscan-rs], so a local build needs CMake, Boost's
headers (1.57 or later) and a C++ compiler besides Rust.

On Ubuntu:

```sh
sudo apt-get update
sudo apt-get install -y build-essential cmake libboost-dev
```

On macOS, with the Xcode Command Line Tools (`xcode-select --install`)
and [Homebrew][homebrew]:

```sh
brew install cmake boost
```

Then build and test as usual:

```sh
cargo build
cargo test
```

## Benchmarks

`benches/throughput.rs` measures compile time, the size of the
vectorscan databases and matching throughput per kind of record:

```sh
cargo bench --bench throughput
```

It compiles 1,000 synthetic rules for each of `conn`, `dns`, `http`,
`tls` and `ssh` and matches synthetic records. To measure a real rule
set against a sample of real records as well, point two environment
variables at them; the measurement on local data runs only when both
are set:

```sh
RULEC_BENCH_RULES=path/to/rules RULEC_BENCH_RECORDS=path/to/records \
    cargo bench --bench throughput
```

- `RULEC_BENCH_RULES` is a directory of Clumit Sigma files (`.yml` or
  `.yaml`), or one rule bundle file as `RuleBundle::to_bytes` writes it.
- `RULEC_BENCH_RECORDS` is a directory holding `conn.jsonl`,
  `dns.jsonl`, `http.jsonl`, `ssh.jsonl` and `tls.jsonl`; a missing file
  is skipped. Each line is one `giganto-client` record of that kind
  written with `serde_json`, such as this line of `conn.jsonl`:

  ```json
  {"orig_addr":"10.0.0.1","orig_port":49152,"resp_addr":"192.0.2.10","resp_port":80,"proto":6,"conn_state":"SF","start_time":1700000000000000000,"duration":1500000000,"service":"http","orig_bytes":512,"resp_bytes":2048,"orig_pkts":6,"resp_pkts":5,"orig_l2_bytes":900,"resp_l2_bytes":2500,"continued":false,"orig_missed_bytes":0,"resp_missed_bytes":0,"origin":{"input_port":"","channel_vlan":null,"vlan":null}}
  ```

  `Http::body` is written as an array of byte values.

## License

Copyright 2026 ClumL Inc.

Licensed under [Apache License, Version 2.0][apache-license] (the "License");
you may not use this crate except in compliance with the License.

Unless required by applicable law or agreed to in writing, software distributed
under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR
CONDITIONS OF ANY KIND, either express or implied. See [LICENSE](LICENSE) for
the specific language governing permissions and limitations under the License.

## Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in the work by you, as defined in the [Apache-2.0
license][apache-license], shall be licensed as above, without any additional
terms or conditions.

[apache-license]: http://www.apache.org/licenses/LICENSE-2.0
[homebrew]: https://brew.sh
[vectorscan-rs]: https://crates.io/crates/vectorscan-rs

## Endpoint feature

Enable `endpoint` to translate converted SigmaHQ rules into senta-protocol
endpoint rules and rejection summaries. See [the endpoint target](docs/endpoint.md).

## YARA-Forge

The optional `yara` feature converts caller-supplied YARA-Forge **core** zip
bundles, selects licensed rules with ordered exclusions and CPU/broadness
screening, and stores original YARA source in `YaraBundle`. Shared compiled
YARA-X programs provide independent scanners for byte bodies, returning
metadata and string offsets and lengths. Private dependencies remain in the
bundle but never appear as detections. See the [YARA guide](docs/yara.md) for
selection reasons and order, resource limits, metadata, and bundle APIs.

YARA-X is pinned to 1.25.0. Version changes require a new `rulec::VERSION` and
reconversion. Scans cap each pattern at 1,000 matches, so `#a > 1000` cannot
become true. Timeouts round up to seconds and can stop up to one second
early; scanners remain reusable afterward. Runtime initialization failures
are returned as errors, and console output is discarded.

A core zip has exactly one `.yar` file. The first comment supplies its core
package name and creation date; version text combines that date with the
first 12 hexadecimal digits of the zip SHA-256. The content digest includes
every rule's name and text, including rejected rules, independently of
outside comments and dates.

Selection takes the first applicable reason in this order:
`limit_exceeded`, `blocklist`, `no_license`, `unsupported_rule`,
`unsupported_module`, `compile_error`, `too_slow`, then `too_broad`.
References to rejected rules propagate `compile_error` transitively, even
when CPU or broadness screening rejected the dependency. Includes are never
followed, and unused imports do not reject unrelated rules.

CPU screening scans 128 KiB bodies built from up to 256 pattern prefixes,
including wide and fullword handling. It measures thread CPU time against a
multiple of the median of five baseline scans on the same thread. Two
consecutive overruns reject a rule; each body also has a two-second timeout.
Broadness screening rejects public rules matching any of three original
benign PowerShell, VBScript, or JScript fixtures.

`YaraBundle` keeps complete source and metadata, with a distinct magic and
the same versioned gzip JSON format as `RuleBundle`. The two reject each
other's bytes, and a different crate version requires reconversion. Matching
returns every public rule's metadata and each matching public string's name,
first offset, and length, without returning matched bytes or source-bearing
compiler diagnostics.
