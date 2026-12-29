# Changelog

This file documents recent notable changes to this project. The format of this
file is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/), and
this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.11.1](https://github.com/aicers/rulec/compare/0.11.0...0.11.1) - 2026-12-29

### Fixed

- correct daily YARA license attribution and bound threshold detection ([#133](https://github.com/aicers/rulec/pull/133))

## [0.11.0](https://github.com/aicers/rulec/compare/0.10.0...0.11.0) - 2026-12-29

### Added

- [**breaking**] expose text-only rule outlines ([#129](https://github.com/aicers/rulec/pull/129))

### Fixed

- match Linux executable aliases and invoked names ([#126](https://github.com/aicers/rulec/pull/126))
- attribute daily YARA rules to their package repository and license ([#128](https://github.com/aicers/rulec/pull/128))
- correct daily YARA header context and count alias checks ([#124](https://github.com/aicers/rulec/pull/124))
- reject Snort Community rules requiring original header spacing ([#122](https://github.com/aicers/rulec/pull/122))

### Other

- *(deps)* [**breaking**] upgrade senta-protocol to 0.11.2 ([#131](https://github.com/aicers/rulec/pull/131))

## [0.10.0](https://github.com/aicers/rulec/compare/0.9.1...0.10.0) - 2026-12-28

### Upgrading

The layouts of SMB and DCE/RPC records have changed. Consumers that also use `giganto-client` must upgrade it to `0.44.0` alongside rulec. The fields available to rules and scenarios and their behavior are unchanged.

### Other

- add daily YARA-Forge checks and benign file scans ([#114](https://github.com/aicers/rulec/pull/114))
- *(deps)* [**breaking**] require giganto-client 0.44.0 and its new SMB and DCE/RPC record formats ([#119](https://github.com/aicers/rulec/pull/119))

## [0.9.1](https://github.com/aicers/rulec/compare/0.9.0...0.9.1) - 2026-12-28

### Added

- add YARA-Forge core conversion and scanning ([#108](https://github.com/aicers/rulec/pull/108))

### Fixed

- screen escaped punctuation in YARA regexes ([#113](https://github.com/aicers/rulec/pull/113))

### Other

- add daily Snort Community checks and Snort 3 differential tests ([#109](https://github.com/aicers/rulec/pull/109))

## [0.9.0](https://github.com/aicers/rulec/compare/0.8.0...0.9.0) - 2026-12-27

### Added

- convert Snort Community HTTP rules to Clumit Sigma ([#102](https://github.com/aicers/rulec/pull/102))

### Fixed

- accept all supported Snort header actions ([#107](https://github.com/aicers/rulec/pull/107))
- refuse an ET Open bundle that unpacks to more than 256 MiB ([#98](https://github.com/aicers/rulec/pull/98))
- distinguish absent request headers in Sigma null conditions ([#95](https://github.com/aicers/rulec/pull/95))

## [0.8.0](https://github.com/aicers/rulec/compare/0.7.2...0.8.0) - 2026-12-26

### Other

- *(deps)* [**breaking**] require giganto-client 0.43.0 and its new FTP record format ([#94](https://github.com/aicers/rulec/pull/94))
- try a download of the daily checks again ([#90](https://github.com/aicers/rulec/pull/90))

## [0.7.2](https://github.com/aicers/rulec/compare/0.7.1...0.7.2) - 2026-12-26

### Added

- match SigmaHQ web rules on the request path and query ([#87](https://github.com/aicers/rulec/pull/87))
- drop SigmaHQ rules that can never match and list those that lost a negated condition ([#84](https://github.com/aicers/rulec/pull/84))

## [0.7.1](https://github.com/aicers/rulec/compare/0.7.0...0.7.1) - 2026-12-25

### Added

- read detection scenarios from YAML and match network records against their conditions ([#82](https://github.com/aicers/rulec/pull/82))
- match seven more network record kinds and JA4, and accept ET rules with ip6 and icmpv6 headers ([#79](https://github.com/aicers/rulec/pull/79))

## [0.7.0](https://github.com/aicers/rulec/compare/0.6.0...0.7.0) - 2026-12-25

### Added

- [**breaking**] read macOS endpoint records as events and convert SigmaHQ macOS rules ([#78](https://github.com/aicers/rulec/pull/78))

## [0.6.0](https://github.com/aicers/rulec/compare/0.5.0...0.6.0) - 2026-12-25

### Other

- *(deps)* [**breaking**] require giganto-client 0.41.0 and its new record format ([#73](https://github.com/aicers/rulec/pull/73))
- update shared instruction blocks to 0.7.4 ([#70](https://github.com/aicers/rulec/pull/70))

## [0.5.0](https://github.com/aicers/rulec/compare/0.4.2...0.5.0) - 2026-12-24

### Other

- *(deps)* [**breaking**] require giganto-client 0.39.0 and its new network record format ([#69](https://github.com/aicers/rulec/pull/69))
- compile rule sets with no rejected rules in less than half the time ([#67](https://github.com/aicers/rulec/pull/67))

## [0.4.2](https://github.com/aicers/rulec/compare/0.4.1...0.4.2) - 2026-12-23

### Fixed

- match http.uri and http.host content in ET rules exactly as written ([#64](https://github.com/aicers/rulec/pull/64))

### Other

- check endpoint case-insensitivity, wildcards, cidr and !never on host records ([#60](https://github.com/aicers/rulec/pull/60))

## [0.4.1](https://github.com/aicers/rulec/compare/0.4.0...0.4.1) - 2026-12-18

### Added

- convert SigmaHQ rules for endpoint evaluation ([#57](https://github.com/aicers/rulec/pull/57))

## [0.4.0](https://github.com/aicers/rulec/compare/0.3.0...0.4.0) - 2026-12-17

### Added

- [**breaking**] add SHA-256 indicators and upgrade giganto-client to 0.38.0 ([#55](https://github.com/aicers/rulec/pull/55))

## [0.3.0](https://github.com/aicers/rulec/compare/0.2.0...0.3.0) - 2026-12-10

### Added

- [**breaking**] read host records as events and map Sysmon 4, 16 and 255 ([#50](https://github.com/aicers/rulec/pull/50))

### Other

- update shared instruction blocks to 0.7.0 ([#47](https://github.com/aicers/rulec/pull/47))

## [0.2.0](https://github.com/aicers/rulec/compare/0.1.1...0.2.0) - 2026-12-06

### Added

- [**breaking**] add agentic attack rule and indicator conversion with daily validation ([#46](https://github.com/aicers/rulec/pull/46))
- add offline indicator extraction and matching ([#44](https://github.com/aicers/rulec/pull/44))
- [**breaking**] emit Sigma rules for every matching kind and support AMSI ([#40](https://github.com/aicers/rulec/pull/40))

### Fixed

- [**breaking**] count Sigma source rules by file ([#42](https://github.com/aicers/rulec/pull/42))

### Other

- *(deps)* [**breaking**] adopt giganto-client 0.36.0 DNS answer records ([#45](https://github.com/aicers/rulec/pull/45))
- update shared instruction blocks to 0.6.6 ([#37](https://github.com/aicers/rulec/pull/37))

## [0.1.1](https://github.com/aicers/rulec/compare/0.1.0...0.1.1) - 2026-11-28

### Added

- expose ET Open diagnostics and rule fields ([#24](https://github.com/aicers/rulec/pull/24))

### Fixed

- *(deps)* move zip to 9 to clear security advisories ([#32](https://github.com/aicers/rulec/pull/32))

### Other

- count two-way mismatches in both classes ([#27](https://github.com/aicers/rulec/pull/27))

## [0.1.0](https://github.com/aicers/rulec/releases/tag/0.1.0) - 2026-11-27

### Added

- convert SigmaHQ rule sets ([#22](https://github.com/aicers/rulec/pull/22))
- convert ET Open rule bundles ([#23](https://github.com/aicers/rulec/pull/23))
- read fields out of giganto-client network records ([#17](https://github.com/aicers/rulec/pull/17))
- add the Clumit Sigma rule format, rule bundles, compilation and matching ([#13](https://github.com/aicers/rulec/pull/13))
- add the rulec crate with vectorscan and giganto-client dependencies ([#11](https://github.com/aicers/rulec/pull/11))

### Fixed

- stop dechunking at the output cap ([#21](https://github.com/aicers/rulec/pull/21))
- match ? one byte at a time where no well-formed UTF-8 character starts ([#18](https://github.com/aicers/rulec/pull/18))

### Other

- document the modifier combinations and the per-value expansion limit ([#16](https://github.com/aicers/rulec/pull/16))
- update shared instruction blocks to 0.6.5 ([#3](https://github.com/aicers/rulec/pull/3))
- add shared agent instructions and release-plz automation ([#2](https://github.com/aicers/rulec/pull/2))
- Initial commit
