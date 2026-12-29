//! A rule compiler for public signature rules.
//!
//! `rulec` turns public signature rules into one rule
//! format, **Clumit Sigma**, compiles rules in that format with vectorscan,
//! and matches them against raw events of `giganto-client`. The server that
//! keeps converted rules uses this crate to convert and compile them, which
//! checks them; the engine that matches events uses the same crate to
//! compile and match. Both run the same code, so a rule that passes the
//! check runs the same way in the engine.
//!
//! It also reads [detection scenarios](#detection-scenarios), the detections
//! customers write, and matches network records against their conditions
//! ([`Scenario::from_yaml`], [`compile_scenarios`], [`ScenarioMatcher`]).
//!
//! This version reads the format ([`Rule::from_yaml`], [`read_rules`]),
//! stores one source's rules as bytes ([`RuleBundle`]), compiles rules
//! ([`compile`]) and matches events ([`Matcher`]) through the [`Event`]
//! trait, and defines what converters record ([`ConversionSummary`],
//! [`SourceVersion`], [`content_digest`], [`Blocklist`]). It reads fields out
//! of `giganto-client`'s network and host records, which implement [`Event`]
//! (see [Network records](#network-records) and
//! [Host records](#host-field-catalog-and-value-forms)), keeps the catalog of
//! their fields ([`catalog_fields`], [`field_status`], [`unknown_fields`]),
//! and provides
//! the normalization functions the records apply to values
//! ([`normalize_uri`], [`normalize_host`], [`decode_body`],
//! [`join_cert_name`], [`join_header_names`], [`header_block`],
//! [`split_ssh_banner`]). It converts ET Open bundles ([`convert_et_open`])
//! and Snort Community bundles ([`convert_snort_community`]),
//! SigmaHQ releases and emerging threats ([`convert_sigma_hq`],
//! [`convert_sigma_hq_emerging`]), and agentic attack source zips
//! ([`convert_agentic_attack_detections`], [`read_agentic_attack_version`]).
//!
//! # Rule outlines
//!
//! [`Rule::outline`] returns a [`RuleOutline`] containing the rule's unchanged
//! metadata and a text-only [`OutlineCondition`]. It describes which literal
//! text is sought in which crate field; consumers decide how to use it.
//! It does not evaluate events. `Unread` means a condition exists whose truth
//! the outline cannot determine; `Never` means an always-false condition.
//! Boolean `And`, `Or` and `Not` structure is retained. Groups are nonempty;
//! a group with one item is represented by that item.
//!
//! [`OutlineText::open_start`] and [`OutlineText::open_end`] say whether the
//! field may continue before or after the literal. `case_sensitive` retains
//! the original ASCII case behavior. Only UTF-8 text is exposed: an invalid
//! fragment becomes `Unread` without discarding its siblings. Encoding
//! modifiers expose the bytes they produced, interpreted as UTF-8.
//!
//! The following table applies at every depth. “Under `Not`” includes all
//! descendants, even below another `Not`.
//!
//! | Detection condition | Outside `Not` | Under `Not` |
//! | --- | --- | --- |
//! | Plain value, `contains`, `startswith`, `endswith`, with no wildcard except edge `*` | One `Text`; plain values close both ends, `contains` opens both, `startswith` opens the end, `endswith` opens the start; edge `*` also opens that edge | Same |
//! | Interior `*`, or `?` anywhere | Split at wildcards into an `And` of texts, opening each split boundary | `Unread` |
//! | `windash` alternatives | Choose the first alternative at each position, then produce text | An `Or` of texts for every combination; `Unread` above 1,024 combinations |
//! | `windash` with interior wildcards | Choose first alternatives, then split | `Unread` |
//! | A converted regex content chain, including a single positional content | An `And` of original content fragments; PCRE entries stay `Unread` in place | `Unread` |
//! | `!never` | `Never` | `Never` |
//! | Original `pcre` or `re`, numbers, lengths, addresses, `exists`, `null`, empty values, any value (`*`), `neq`, `fieldref` | `Unread` | `Unread` |
//!
//! If splitting leaves no literal (for example `???`), the result is `Unread`.
//! Content fragments retain their individual bytes and case behavior. Their
//! ends are open except when the content must match at the buffer's very
//! beginning or end. Their retained provenance distinguishes converted chains
//! from original regular expressions, even when the regex text is identical.
//! This provenance is informational and never used by matching, field lists,
//! prefilters, endpoint translation or detection scenarios.
//!
//! [`RuleBundle`] preserves the outline on round trips. Bundles remain readable
//! only by the release that wrote them. The content provenance changes the
//! stored format: bundle writers and readers must upgrade and deploy together
//! with the same release containing this change. There is no older-bundle
//! migration path.
//!
//! # Offline indicators
//!
//! The separate [`indicator`] API extracts IP networks, domains, URLs, JA3, SHA-256
//! and User-Agent indicators, stores versioned bundles and matches normalized
//! observations. It includes portable extraction definitions and embedded
//! product policy without collecting feeds or making network requests.
//!
//! # Snort Community conversion
//!
//! [`read_snort_community_version`] and [`convert_snort_community`] accept
//! caller-supplied Snort 3 Community tar.gz bytes entirely in memory. Only the
//! exact regular file `snort3-community-rules/snort3-community.rules` is read;
//! missing and duplicate files are distinct errors. Decompression stops above
//! 32 MiB, counting the entire tar and every gzip member. At most 50,000 active
//! physical lines are allowed; blank and comment lines are ignored.
//!
//! The version is the file's UTC tar timestamp plus the first 12 hex digits
//! of the received bundle's SHA-256. Its order key holds the UTC date and Unix
//! seconds; there is no release name. The content digest hashes the path and
//! contents, independently of archive timestamps. Both functions reject zero
//! or unreadable timestamps. Only version reading rejects timestamps more
//! than one day beyond its explicit `now`; stored bundles remain convertible.
//! Conversion fails if no rule survives conversion and compilation.
//!
//! The source `snort_community` pairs exclusively with `SnortSignature`.
//! Both header forms accept `alert`, `block`, `drop`, `log`, `pass`, `reject`,
//! `react` and `rewrite`; the action does not affect selection or conversion.
//! Every converted rule has kind `http` and license `GPL-2.0`. Selection needs
//! `policy connectivity-ips` or `policy balanced-ips` metadata, irrespective
//! of its trailing action. The header protocol or the `service` list must
//! identify `http`. Ports and transport protocol are ignored, including unknown
//! port variables. HOME_NET and EXTERNAL_NET have the ET meaning. The Snort
//! HTTP, SMTP, SQL, DNS, TELNET, FTP, SIP and SSH server address variables all
//! mean HOME_NET; other address variables are rejected.
//!
//! Snort comma-separated content modifiers preserve commas and escaped quotes
//! inside strings. Matches are case-sensitive unless `nocase` is specified.
//! Selecting any buffer resets its cursor, even when selecting it again:
//! initial distance/within become offset/depth, and initial PCRE R is ignored.
//! Mixing absolute and relative content positions, or repeating a position
//! modifier, is a format error even at the start of a buffer.
//! `bufferlen` tests the current buffer, with exclusive `a<>b` and inclusive
//! `a<=>b` bounds (including empty intervals). Relative buffer lengths, byte
//! tests, and every `isdataat` are unavailable packet conditions. PCRE accepts
//! only i, m, s, R and O; extra comma-separated PCRE arguments are format errors.
//! Repetition checks distinguish PCRE comments, quoted text, character classes
//! and character-code escapes. Extended-mode line comments, uncertain regex
//! syntax and ambiguous repeats such as `{,n}` or `{ n,m }` are unsupported.
//! Fast-pattern offsets and lengths, detection_filter,
//! gid and rem do not affect matching. Unknown options are never discarded.
//!
//! Supported buffers map to existing record fields: http_method to method,
//! http_uri to uri.normalized, http_raw_uri to uri, http_header to header_block,
//! http_cookie and http_raw_cookie to cookie, http_client_body to body.request,
//! http_stat_code and http_stat_msg to status_code and status_msg. file_data
//! selects body.request or body.response by direction. http_header:field accepts
//! user-agent, content-type, host (unnormalized), referer, accept,
//! accept-encoding, accept-language and connection, case-insensitively. Other
//! buffers and subselectors are unsupported. Flow and inferred buffer
//! directions, partial-header counting, literal and position chains, and
//! address conditions share the ET definitions; record values are unchanged.
//!
//! `header_block` reconstructs headers with exactly one space after each colon.
//! A rule with positive or negated `http_header` content requiring different
//! spacing is dropped as `needs_header_as_sent`; its SID appears under that
//! reason in the conversion summary. A nonempty RFC 9110 token before a colon
//! is a header name immediately after CRLF, or at the start of the content if
//! it is a known request header name (case-insensitive, listed in the converter).
//! When bytes follow that colon, they must start with one space and a
//! non-whitespace byte. Content ending at the colon or its single space remains
//! accepted, as do value fragments such as `http://`, `urn:`, `C:/` and `:443`.
//! Content is never rewritten. PCRE and header names/values split across content
//! conditions are not checked for this reason.
//!
//! Rejections record one reason per physical rule, using sid when readable
//! and otherwise `snort3-community.rules:<line>`. The precedence is:
//!
//! 1. `limit_exceeded` for a line over 8 KiB, excluding its newline.
//! 2. `format_error` for invalid UTF-8 or inseparable header/options.
//! 3. `blocklist`.
//! 4. `not_selected` for absent selected policy.
//! 5. `other_service` for non-HTTP rules.
//! 6. ET semantic precedence: format_error, missing_attribute, needs_state,
//!    payload_or_packet_condition, unsupported_keyword, unsupported_buffer,
//!    raw_payload, mixed_kinds, mixed_directions, no_response_value,
//!    direction_mismatch, placeholder_value_missing, unsupported_regex.
//!    Unsupported keyword/buffer keys append `:<Snort option name>`.
//! 7. `limit_exceeded` for more than 64 content/PCRE conditions, absolute
//!    position arguments over 2,048, or any explicit PCRE repetition bound over
//!    2,048. Nested repeats are not multiplied; stars and pluses are uncounted.
//! 8. `needs_header_as_sent`, after every existing rejection, including regex
//!    compilation failures.
//!
//! Compilation rejections are `unsupported_regex` under sid. Flowbits,
//! including set-only rules, require state. No buffer or pkt_data means raw
//! payload; a rule with no content, PCRE or bufferlen is a packet condition.
//! Priority 1 means Major, 2 Minor, and 3 or greater Informational. Without
//! priority, Major classifications are attempted-user, unsuccessful-user,
//! successful-user, attempted-admin, successful-admin, shellcode-detect,
//! trojan-activity, web-application-attack, inappropriate-content, file-format,
//! malware-cnc and client-side-exploit. Informational classifications are
//! not-suspicious, unknown, string-detect, network-scan, protocol-command-decode,
//! misc-activity, icmp-event and tcp-connection. Every other classification,
//! including policy-violation and absent classifications, is Minor. MITRE technique
//! URL references with the exact host attack.mitre.org and /techniques/ paths
//! supply validated Tdddd or Tdddd.ddd techniques (HTTP(S) scheme optional); tactics
//! remain empty. Titles, revisions, classifications and references follow ET.
//!
//! # ET Open conversion
//!
//! [`convert_et_open`] accepts the bytes of the Suricata 7.0.3 ET Open
//! `emerging.rules.tar.gz`, an optional number from `version.txt` supplied
//! by the caller, and a [`Blocklist`]. It performs no network access and
//! returns a [`Conversion`]: catalog-checked, compiled rules and a summary.
//! [`read_et_open_version`] reads the same source version without converting
//! or compiling. Both APIs unpack the archive first, up to 256 MiB for the
//! whole tar. A larger one is [`EtOpenError::TooLarge`], and one damaged before
//! that limit is [`EtOpenError::NotATarGz`]. Then they validate the tar, require
//! included rule files, and then readable `metadata: updated_at YYYY_MM_DD` on
//! an active rule. The latest such date supplies the order key, even when that rule
//! cannot be converted. A supplied number is the display version; without
//! one it is `upd-YYYY-MM-DD-<first 12 lowercase hex SHA-256 of the archive>`.
//! The content digest covers included files' paths relative to `rules/`
//! and their unchanged bytes, independently of archive ordering.
//!
//! Only regular `*.rules` files directly inside `rules/` are included
//! (leading `./` is accepted). Retired rules, the IP reputation files
//! `botcc`, `botcc.portgrouped`, `ciarmy`, `compromised`, `drop`, `dshield`,
//! `tor`, and `threatview*` are excluded, as are comments and blank lines.
//! Exclusions do not count as dropped rules. Continuations ending in `\`
//! are joined without inserting whitespace, preserving the next line's
//! indentation and any `#` bytes, and retain their first physical line number.
//!
//! Every dropped rule has exactly one reason, in this precedence order:
//!
//! 1. `blocklist`
//! 2. `uncategorized`
//! 3. `format_error`, `missing_attribute`
//! 4. `needs_state`
//! 5. `payload_or_packet_condition`
//! 6. `unsupported_keyword:<name>`
//! 7. `unsupported_buffer:<name>`
//! 8. `raw_payload`
//! 9. `mixed_kinds`
//! 10. `mixed_directions`
//! 11. `no_response_value`
//! 12. `direction_mismatch`
//! 13. `placeholder_value_missing`
//! 14. `unsupported_regex` during conversion, then during compilation
//!
//! Constants for these keys are in [`reason`]. Prefix keys have exactly one
//! colon and no spaces. Buffer names use the Suricata 7.0.3 dotted spelling,
//! including buffers selected by old content modifiers or PCRE flags.
//! For multiple unsupported keywords or buffers, the first occurrence wins.
//! Dropped ids are decimal `sid`s; when no sid can be read, they are
//! `<path relative to rules/>:<first line number, starting at 1>`, for
//! example `emerging-dns.rules:42`. A missing sid is `missing_attribute`.
//!
//! Content literals are `!bytes`, with `cased` unless `nocase` was given,
//! so literal `*`, `?`, and `%` never become Sigma wildcards. As in
//! Suricata, only the buffer is normalized, never the rule: an `http.uri`
//! or `http.host` literal keeps the bytes the rule gives, once its `|..|`
//! hex and `\` escapes are read, and is looked for in `uri.normalized` or
//! `host.normalized`, which hold the output of [`normalize_uri`] and
//! [`normalize_host`]. So `content:"%41"` does not match a URI whose `%41`
//! was decoded to `A`, an `http.host` literal holding a `:8080` port does
//! not match a host whose port was dropped, and one with an uppercase
//! letter and no `nocase` does not match the lowercased host. PCRE
//! expressions remain unchanged too. Relative/positional chains
//! use byte regexes with scoped case and newline flags. Unsupported regexes
//! are dropped rather than matched with a different engine. HOME_NET stays
//! dynamic (`addr|expand|cidr: '%home_net%'`); other network and port
//! variables use the Suricata 7.0.3 default configuration.
//!
//! Independent negated content and PCRE require the field to exist before
//! negating the match, so an absent buffer never satisfies them. An existing
//! empty value can satisfy a negated match. Raw string fields such as
//! `user_agent` store both an absent header and a present empty header as
//! an empty string; ET Open conversion treats both as an existing empty
//! buffer, regardless of `request_header_names`.
//!
//! An initial PCRE `R` flag searches from cursor zero. Later relative PCRE
//! beginning/word assertions are rejected because they see a sliced subject
//! in Suricata. A PCRE followed by a relative test (or an end test) is accepted
//! only for simple fixed-width sequences of literals, character classes,
//! dots and byte escapes. Groups, alternatives and quantifiers in that
//! position are rejected: a combined regex could backtrack to a different
//! end than Suricata's committed PCRE cursor. These combinations count as
//! `unsupported_regex`; standalone PCRE keeps its usual supported syntax.
//!
//! The `references` attribute expands `reference:<type>,<value>` with the
//! prefix from Suricata 7.0.3's built-in `etc/reference.config`, ignoring
//! archive copies. For example `url,www.example.com/a` becomes
//! `http://www.example.com/a`; unknown types remain `<type>,<value>`.
//!
//! Response rules using `http.header`, `http.header_names`, `http.cookie`,
//! `http.content_type`, `http.connection`, or `http.protocol` are dropped as
//! `no_response_value`: Suricata 7.0.3 registers both directions but the
//! record exposes only request values. Other contradictory buffer
//! directions are `direction_mismatch`. Response TLS and SSH buffers are
//! supported. Direction-neutral buffers produce paired alternatives,
//! each keeping that direction's fields with its address/port mapping.
//! Transport headers retain their `proto` checks on buffer rules as well.
//!
//! The header protocol `ip6` is accepted wherever `ip` is, with or without
//! application buffers. It means what `ip` does and also requires both
//! endpoint addresses to be IPv6 (`orig_addr|cidr: '::/0'` and
//! `resp_addr|cidr: '::/0'`), whatever `proto` is. `icmpv6` is accepted
//! wherever `icmp` is, that is, only without application buffers, and
//! requires `proto` 58, as `icmp` requires 1; neither covers the other. An
//! `icmpv6` rule with an application buffer is dropped as `mixed_kinds`.
//!
//! `header_values_partly_missing` counts accepted rules whose `http.header`
//! content literals (including those in regex chains) contain a header
//! name followed by `:` and at least one more byte, when the name is not in
//! [`HEADER_BLOCK_HEADERS`] ignoring ASCII case. The name is the run of
//! non-whitespace, non-`:` bytes immediately before the colon. For example
//! `X-Foo: bar` and `Cookie: a` count; `User-Agent: x` and `X-Foo:` do not.
//! These rules are retained. [`inspect_et_open_rule`] exposes the same
//! per-rule header diagnostic and whether a threshold is ignored;
//! [`Rule::fields`] lists all fields a rule uses for input-availability checks.
//! Other partial-condition and unmapped-field
//! counters are empty for ET Open. Compilation fills model counts,
//! always-checked counts, elapsed time and database size in the summary.
//!
//! # SigmaHQ conversion
//!
//! [`convert_sigma_hq`] takes the bytes of a release's `sigma_all_rules.zip`,
//! an optional GitHub release `tag_name`, and a [`Blocklist`].
//! [`convert_sigma_hq_emerging`] takes an unmodified GitHub source zip
//! (`archive/<SHA>.zip` or master zip) and a blocklist. Neither accesses the
//! network. [`Conversion`] contains the accepted rules and a serializable
//! [`ConversionSummary`], whose `source_version` is the source's version,
//! display release name, UTC date order key and [`content_digest`].
//! [`read_sigma_hq_version`] and [`read_sigma_hq_emerging_version`] inspect
//! that same version and digest without parsing rules or compiling patterns;
//! they return the same archive errors as conversion, in the order invalid
//! zip, no selected files, missing version/commit information. Selected files
//! and release `version.txt` are limited to 8 MiB each and 256 MiB combined
//! after decompression; exceeding either limit returns [`SigmaHqError::NotAZip`]
//! from both APIs. Out-of-scope entries are never decompressed.
//!
//! Release conversion selects only `rules/**/*.yml` and `rules/**/*.yaml`,
//! excluding any `deprecated` directory below `rules/`. Emerging conversion
//! selects only `rules-emerging-threats/**/*.yml` and `**/*.yaml`. Both accept
//! the directory at the zip root or inside a sole top-level directory.
//! `status: deprecated` and `status: unsupported` rules are skipped without
//! being counted as dropped. All selected files, including those skipped
//! for status, contribute to the digest under their path relative to the
//! selected directory. Each file must be UTF-8 and contain one YAML document.
//!
//! Releases require sibling `version.txt` lines `Label:` and `Release Date:`
//! (the latter a valid `YYYY-MM-DD`). The version is `<Label> (<date>)`;
//! `Commit-Hash:` is ignored. Emerging archives require a zip comment of
//! exactly 40 hexadecimal SHA characters and one identical extended UTC
//! mtime (`0x5455`) on every entry. Their version is `master@<7 chars>
//! (<UTC date>)`; no timezone-less DOS timestamp fallback is guessed.
//! Both order keys have no number. Only releases carry the caller's optional
//! release name. Use [`Blocklist::builtin`] for the built-in exclusions.
//!
//! The built-in blocklist (`data/blocklist.txt`) takes four kinds of rules,
//! each put there by a person who read the rule: rules whose conversion is
//! wrong, so that they differ from the original engine, and SigmaHQ rules
//! that lost their core condition to a field with no counterpart and so
//! match ordinary records widely. The converter does not decide which
//! condition is the core one. A rule that only loses an exception stays.
//! The third kind is a rule that alerts on ordinary legitimate traffic, such
//! as Snort sid 26576 on WordPress installer downloads. The fourth kind
//! takes too long to scan.
//!
//! ## Mapping and added conditions
//!
//! In SigmaHQ and Agentic Attack Sigma web rules, `null` on a field mapped
//! to `referer`, `user_agent`, or `cookie` tests whether the corresponding
//! request header (`Referer`, `User-Agent`, or `Cookie`) is absent from
//! `request_header_names`, comparing names without ASCII case sensitivity.
//! A present header with an empty value does not satisfy `null`. When the
//! name list is empty, presence is unknown and the original field's null
//! test is used; the stored empty string remains an existing value. Other
//! conditions, including equality with an empty string, still compare the
//! stored value even when the header is absent. ET Open rules retain their
//! existing buffer semantics.
//!
//! These header `null` tests become conditions on `request_header_names`.
//! With a nonempty name list, a matching test or its negation contributes
//! `request_header_names` to [`RuleMatch::fields`], rather than the header's
//! value field. Several such tests share that one reported entry. With an
//! empty name list, a matching positive `null` contributes both
//! `request_header_names` and the original field; a matching negated `null`
//! contributes neither. Other conditions can still report their own fields.
//! [`Rule::fields`] includes `request_header_names` as a field read by these
//! converted conditions.
//!
//! `data/sigma_hq_mapping.yaml`, embedded with `include_str!`, is the complete
//! mapping data. Each list entry has `logsource`, `kind`, optional `os`,
//! `fields` (explicit source-to-target names), optional `fields_with` (other
//! targets for names in `fields`, for a rule that uses a given source field,
//! below), `unmapped` (names that must not map), `other` (`none`,
//! `snake_case_column`, or `{prefix: ...}`), optional `add` (an AND map; list
//! values are OR), optional `keywords` (the destination of keyword lists, with
//! `contains`), and optional `select_by` (a source field selecting the entry by
//! Sysmon event ID, below).
//! `unmapped` wins over `fields_with`, which wins over `fields`; then `other`
//! applies. `snake_case_column` inserts `_` before an uppercase character
//! following a lowercase character or digit, lowercases the result and accepts
//! only fixed catalog columns, excluding normalized aliases of `unmapped`
//! names too. The table excludes agent metadata and `logon_id_full`.
//! `product`, `category`, and `service` match exactly, including absence;
//! other logsource keys are ignored. Every matching entry produces one rule,
//! in table order, unless `select_by` leaves it out; each (`logsource`,
//! `kind`) pair must be unique. Rules share source id and source attributes
//! but use each entry's kind, OS, fields, added conditions, keywords and
//! prefilter.
//! `ps_script` produces both Windows event log (4104) and AMSI rules. AMSI maps
//! `ScriptBlockText` to `content_text` and adds `app_family: powershell`, without
//! filtering `content_state`, so truncated `rate_limited` text can match too.
//! The data's header documents the schema, and tests validate targets and guards.
//!
//! `{product: windows, service: sysmon}` has one entry per Sysmon kind, each
//! with `select_by: EventID`. Such an entry produces a rule only if a map
//! of conditions, in any search identifier, has conditions on `EventID` and
//! all of them match the kind's Sysmon event ID (the derived `event_id`, see
//! [Host records](#host-field-catalog-and-value-forms)): a plain value or
//! list by equality, with an integer or its decimal text, and a condition
//! with one of `gt`, `gte`, `lt` and `lte` numerically; a list matches if
//! any of its values does. So `EventID: 16` produces a
//! `sysmon_config_change` rule, `EventID: [4, 16]` a
//! `sysmon_service_state_change` and a `sysmon_config_change` rule, and
//! `EventID|gte: 25` rules for the kinds with IDs 25, 26 and 255, while
//! `{EventID|gt: 3, EventID|lt: 6}` selects only IDs 4 and 5. Values no
//! Sysmon kind has, such as 27, produce no rule; a rule none of whose
//! conditions selects a kind, including one without an `EventID` condition,
//! is dropped as `no_input_kind`. A rule with an `EventID` condition using
//! any other modifier, alone or after a comparison, produces no rule and is
//! dropped as `unsupported_event_id_modifier:<name>`, naming the first such
//! modifier in source order. Sysmon's own channel never arrives as a
//! Windows event log, so no Windows event log entry maps `service: sysmon`.
//! `{product: windows, category: sysmon_status}` produces
//! `sysmon_service_state_change` and `sysmon_config_change` rules, and
//! `category: sysmon_error` a `sysmon_error` rule. Every Sysmon entry maps
//! `EventID` to `event_id` through `snake_case_column`, since `event_id` is
//! a Sysmon catalog field. `{product: linux, service: sshd}` adds
//! `fields.SYSLOG_IDENTIFIER: [sshd, sshd-session]`: from OpenSSH 9.8 the
//! authentication lines are logged as `sshd-session`.
//!
//! `{category: proxy}` and `{category: webserver}` map `cs-uri-stem` to
//! `uri.path`. SigmaHQ rules mean two things by `cs-uri-query`, so its target
//! depends on whether the rule's `detection` also uses `cs-uri-stem`:
//!
//! - If it does not, `cs-uri-query` is `uri`. Such rules look for paths in it
//!   too (`cs-uri-query|endswith: /mgmt/tm/util/bash`), meaning the whole
//!   request target. As `uri` always has a value, a `null` condition is then
//!   never true.
//! - If it does, `cs-uri-query` is `uri.query`, as those rules mean by it only
//!   what follows the `?` (`cs-uri-query|startswith: cmd=`), or, by `null`,
//!   that there is no `?`.
//!
//! `cs-uri-stem` counts as used if a condition of any search identifier is on
//! it or names it by `fieldref`, even if `condition` leaves that identifier
//! out. Neither the rule's id nor the values it compares matter. The table
//! says all this in `fields_with`.
//!
//! No escape is decoded in `uri`, `uri.path` or `uri.query`, since these rules
//! look for `%2f`, `%252f` or `%00` as written. So they miss a request whose
//! path an attacker escaped, `/%65cp/` for `/ecp/`, as the source rules do.
//!
//! `{product: zeek, service: http}` maps `client_header_names` to
//! `request_header_names`, a field with several values: a condition holds if
//! any one name matches, without regard to case unless `cased` is given
//! (Zeek writes the names in uppercase, a record as they were sent). It maps
//! `request_body_len` to `request_len`, which differs slightly: Zeek's value
//! is the length of the body it received, and the record's is what the
//! sensor read from `Content-Length`, 0 for a request without that header
//! (a chunked one). So a rule that excludes `request_body_len: 0` misses
//! requests sent chunked.
//!
//! Two macOS logsources have an entry. `{product: macos, category:
//! process_creation}` produces an `endpoint_macos_process_exec` rule and adds
//! `action: exec`, so a `fork` record never matches; it maps `Image`,
//! `CommandLine`, `ParentImage`, `ParentCommandLine`, `CurrentDirectory` and
//! `User`. `{product: macos, category: file_event}` produces an
//! `endpoint_macos_file` rule and adds `action: [create, rename]`, so a
//! `delete` record never matches; it maps `Image`, `TargetFilename` and
//! `User`. Any other field, `OriginalFileName` say, is unmapped (below).
//!
//! On macOS `/tmp`, `/var` and `/etc` are links to the same names under
//! `/private`, and a record holds the path the link leads to, such as
//! `/private/tmp/x`. So in a rule converted by an entry with `os: macos`, an
//! equality or `startswith` condition on `image`, `parent_image` or
//! `target_filename` takes a value as matched if the value, or the value with
//! `/private` before it, matches:
//!
//! - It applies to a value starting with `/tmp`, `/var` or `/etc` followed by
//!   `/`, a wildcard (`*` or `?`) or the end of the value, one with wildcards
//!   included: `/tmp`, `/tmp/*` and `/etc/hosts`, but not `/variable/x`. The
//!   case of the three names counts only under `cased`.
//! - It applies to each value of a list on its own. With `all`, each value
//!   has to match in one of its two forms; `neq` and `not` hold only if
//!   neither form matches.
//! - Conditions with `contains`, `endswith`, `re` or an encoding modifier
//!   (`windash`, `base64`, `base64offset`, `utf16le`, `utf16be`, `utf16`,
//!   `wide`), and conditions on other fields, `command_line` say, are left as
//!   they are, as are the rules of Windows and network entries.
//!
//! Linux `image` and `parent_image` equality and `endswith` conditions also
//! accept distribution-specific real paths. A final `/rm`, `/cp`, `/mv`,
//! `/df` or `/true` gains a `gnu` prefix on its basename; `/bin` and
//! `/usr/bin` forms use `/usr/bin/gnu<name>`. Other names directly below
//! `/bin` or `/usr/bin` also accept `/usr/lib/cargo/bin/coreutils/<name>`.
//! This includes leading-wildcard suffix patterns and applies under `not`
//! and `neq` too. Lists retain OR semantics; `all` becomes an AND of lists
//! of each value's alternatives. Case follows `cased`.
//!
//! A positive condition for a basename suffix (`/nc`, including `*/nc`)
//! or a direct child of `/bin`, `/usr/bin`, `/sbin` or `/usr/sbin` also
//! accepts that invoked name as the first word of `command_line` (or
//! `parent_command_line`), if the record kind has that field. One regex per
//! name accepts the bare name, a login-shell `-` prefix, or one of those
//! four directories, followed by a space or end of text. Names containing
//! whitespace, wildcards or another slash, and suffixes without a slash,
//! do not gain this alternative. Each invocation alternative requires an
//! image present and unequal to `/bin/busybox` and `/usr/bin/busybox`.
//! The original image alternative remains. Maps split into lists of maps,
//! preserving their other conditions and their selection names.
//! Before splitting, the converter counts the projected maps across all
//! selections and map lists in this rule conversion. If the total would
//! exceed 1,024, it skips invocation alternatives for the entire rule.
//! The rule retains its original conditions and real-file alternatives.
//! The unexpanded rule must pass the normal 32-level expression-depth
//! limit. Generated Linux alternatives may add at most three levels;
//! the resulting rule remains within the bundle reader's nesting limit.
//!
//! Invocation alternatives are not added under `all`, `neq`, or in any
//! selection used under an odd number of `not`s, including selection
//! patterns. Rule `3be619f4-d9ec-4ea8-a173-18fdd01996ab` is also exempt:
//! ufw routinely invokes iptables while configuring its own logging chains.
//! Other fields, Windows and macOS output, and Linux `contains`,
//! `startswith`, `re`, `windash` and encoding conditions are unchanged.
//! `expand` follows the same handling as macOS path alternatives.
//!
//! The converter maps field names and `fieldref` targets, preserving values,
//! modifiers and conditions, except for the header `null` tests and
//! macOS and Linux path alternatives above. Unmapped field conditions retain
//! their original key and become `!never ''`; unknown
//! modifier names are checked before this replacement. Journald maps keyword
//! lists to `fields.MESSAGE|contains: [values]`, and `sysmon_status` and
//! `sysmon_error` map them to `event_title|contains: [values]`; other entries
//! have no keyword field. The output `logsource` contains only
//! `category: <kind>`. Network mappings use raw `uri` and `host`, or a part of
//! raw `uri`, without normalization. Host records implement [`Event`]
//! following the value forms below, so a converted rule matches the records
//! as they are.
//!
//! An `add` condition is named `rulec_logsource`. All original identifiers
//! are renamed with `s_`; condition names and patterns receive the same
//! prefix (`1 of sel*` becomes `1 of s_sel*`). `1 of them` and `all of them`
//! expand to a parenthesized OR or AND of the renamed identifiers whose
//! original names did not start with `_`, in document order. For example,
//! `all of them` with identifiers `a`, `_aux`, `b` becomes `(s_a and s_b)`;
//! explicit references and patterns can still select `s__aux`. The
//! condition becomes `(<renamed original>) and rulec_logsource`, for each
//! member of a condition list. Thus the added condition cannot be selected
//! by the original `them` or name patterns. Mappings without `add` keep
//! original identifier names and conditions.
//!
//! Attributes retain `title`, `author`, `references`, and `level` as
//! `severity`. Rules have the selected SigmaHQ source, the Sigma `id` as
//! `source_rule_id`, model `SigmaSignature`, and license `DRL-1.1`.
//! `attack.tNNNN[.NNN]` tags become technique IDs; all 14 Enterprise tactic
//! names, with hyphens or underscores, map to their `TA` IDs without repeats.
//! Other tags are ignored. OS comes from the mapping. Revision and
//! classification are absent. The informational `prefilter` is the longest
//! literal byte fragment between unescaped `*` and `?` in converted string
//! condition values, with Sigma escapes decoded and the first fragment
//! winning ties; regex, numeric, CIDR, fieldref, never and added conditions
//! are excluded. It is taken before macOS and Linux alternatives are added,
//! and is absent if no nonempty fragment exists. The engine does not use it
//! for matching: an added alternative need not contain that fragment.
//!
//! ## Dropped rules and partial conditions
//!
//! Each fully dropped source rule has exactly one reason, in this priority order:
//!
//! 1. `blocklist` (only when an id can be read).
//! 2. `format_error` or `missing_attribute` (missing Sigma `id` or `title`).
//! 3. `correlation_rule`.
//! 4. `no_input_kind_macos` (a `product: macos` logsource with no entry),
//!    then `unsupported_event_id_modifier:<name>` (only for `select_by`
//!    entries, above), then `no_input_kind` for other unmapped logsources.
//! 5. `unsupported_modifier:<name>` (one colon, no spaces; the first name
//!    in source order).
//! 6. `placeholder_value_missing` (only `%home_net%` has a value).
//! 7. `keywords_without_field`.
//! 8. `never_matches` (the condition is false for every event, below).
//! 9. `unsupported_regex` (vectorscan rejected a rule's pattern).
//!
//! The corresponding constants live in [`reason`]; `UNSUPPORTED_MODIFIER`
//! is the prefix, and [`ReadError::reason`] alone does not append the name.
//! Dropped lists use the file path relative to the selected directory, for example
//! `windows/process_creation/proc_creation_win_x.yml`. Compilation fills the
//! accepted count, regex exclusions, always-check counts, time and DB size;
//! returned rules exclude every compile failure and pass the catalog check.
//! Whole-database compilation failure is an error, not a per-rule exclusion.
//!
//! A converted rule is dropped as `never_matches` if its condition is false
//! with every never condition taken as false and every other condition as
//! unknown, in three-valued logic: a never condition that an `and` requires
//! decides it, while one in a single branch of an `or`, or only under a
//! `not`, does not. This applies to the two SigmaHQ sources alone; rules of
//! other sources are kept.
//!
//! Source-wide failures through placeholder validation are recorded once.
//! Mapping conversion, `never_matches` and regex failures are evaluated per kind.
//! `accepted` counts a source rule once when any kind survives; `dropped` contains only
//! sources with no retained kind, using the earliest reason above across kinds.
//! `rules_by_kind` counts retained rules by Giganto kind name for every source.
//! `partially_dropped` maps each partly retained source file path to dropped kind names
//! and reasons. Missing new fields deserialize as empty maps in older summaries.
//! Accepted model counts plus dropped source counts equal the input source count;
//! the sum of kind counts equals the number of returned rules.
//! Sigma source rules are counted per file even when their ids are equal.
//! Converted rules retain this path as `source_rule_path` through serialization
//! and recompilation; their original `source_rule_id` is unchanged. Rules without
//! a path fall back to their id for accounting. ET Open and Snort Community
//! always count unique SIDs.
//!
//! `partly_never_true` counts retained output rules with a never condition
//! in identifiers actually used by `condition`; `partly_never_true_under_not` counts those
//! with one under an odd number of `not`s. If an identifier appears with
//! both parities it contributes to the latter. `never_true_under_not` lists
//! the rules the latter counts: the same keys as in `dropped`, then the kind
//! name of each such output rule, then the original names of the fields its
//! never conditions under an odd number of `not`s use. A `fieldref`
//! condition uses its own field and those it refers to, so both are listed
//! even if only one has no counterpart. Older summaries read it as empty.
//! `unmapped_fields` counts
//! retained output rules per original source field, once per rule, including
//! fields in unused identifiers. `header_values_partly_missing` is zero.
//!
//! # Clumit Sigma
//!
//! A Clumit Sigma rule is a YAML document in the rule syntax of the
//! [Sigma specification 2.1][sigma]: search identifiers under `detection`
//! (a mapping is the AND of its field conditions, a list of mappings the OR
//! of the mappings), values with wildcards `*` and `?` and the backslash
//! escape, `null`, and a `condition` with `and`, `or`, `not`, parentheses,
//! `1 of` and `all of` over an identifier pattern or `them`. A list of
//! conditions is their OR. A list of values without a field name (a
//! keyword search) is rejected: a converter decides which field such a
//! value searches and writes it as a field condition. YAML aliases are
//! read, up to a bound on what they copy in all (2^20 nodes and text
//! bytes); a rule past it is rejected as malformed.
//!
//! `logsource` names one kind of raw event: its `category` is the name
//! `giganto-client`'s `RawEventKind` parses (`http`, `tls`,
//! `process_create`, ...), and it has no `product` or `service`. Field names
//! are those of the [`Event`] trait. Correlation rules are rejected; a
//! [detection scenario](#detection-scenarios) is not a rule, and only
//! [`Scenario::from_yaml`] reads one.
//!
//! ## Attributes
//!
//! Each rule carries these top-level keys besides Sigma's own:
//!
//! | Key | Meaning | Required |
//! | --- | --- | --- |
//! | `source` | `et_open`, `snort_community`, `sigma_hq`, `sigma_hq_emerging`, `agentic_attack_detections` or `yara_forge` ([`Source`]) | yes |
//! | `source_rule_id` | the rule's id in the source (ET/Snort `sid`, Sigma `id`) | yes |
//! | `source_rule_path` | source accounting path ([`Rule::source_rule_path`]) | no |
//! | `model` | `EtSignature`, `EtPolicySignature`, `SnortSignature`, `SigmaSignature`, `AgenticAttackSignature` or `YaraSignature` ([`Model`]) | yes |
//! | `title` | the title | yes |
//! | `source_rule_rev` | ET/Snort `rev` | no |
//! | `license` | the rule's license | no |
//! | `severity` | the source rule's severity, as text | no |
//! | `classification` | ET/Snort classtype | no |
//! | `techniques` | MITRE ATT&CK technique ids (`T1059`, `T1059.001`) | no |
//! | `tactics` | MITRE ATT&CK tactic ids (`TA0001`) | no |
//! | `author` | the author | no |
//! | `os` | `windows`, `linux` or `macos` ([`Os`]) | no |
//! | `prefilter` | a prefilter literal, kept for information only | no |
//! | `references` | reference URLs | no |
//!
//! The ET models pair only with `et_open`, `SnortSignature` only with
//! `snort_community`, and `SigmaSignature` only with
//! the two SigmaHQ sources. `AgenticAttackSignature` pairs only with
//! `agentic_attack_detections`. `YaraSignature` pairs only with `yara_forge`
//! and is stored separately in a YARA bundle. Other top-level keys are ignored.
//!
//! ## Modifiers
//!
//! The modifiers of Sigma 2.1 are accepted with their meaning there:
//! `contains`, `startswith`, `endswith`, `all`, `exists`, `cased`, `neq`,
//! `windash`, `re` (with `i`, `m` and `s`), `base64`, `base64offset`,
//! `utf16le`, `utf16be`, `utf16`, `wide`, `lt`, `lte`, `gt`, `gte`, `cidr`,
//! `expand` and `fieldref`. Any other modifier, the time modifiers
//! (`minute`, `hour`, `day`, `week`, `month`, `year`) included, is
//! rejected.
//!
//! Clumit Sigma adds one: **`len`** compares the length of a field's value
//! in bytes. Alone it tests equality; with `lt`, `lte`, `gt` or `gte` it
//! makes that comparison: `uri|len|gt: 100`.
//!
//! Some combinations are pinned down:
//!
//! - A field condition names each modifier at most once, and takes at most
//!   one numeric comparison (`lt`, `lte`, `gt`, `gte`) and at most one of
//!   `contains`, `startswith` and `endswith`. `i`, `m` and `s` follow `re`.
//! - The modifiers that transform a value — `contains`, `startswith`,
//!   `endswith` and the encodings — apply in the order written, as Sigma
//!   2.1 defines. `contains`, `startswith` and `endswith` add a `*`, so
//!   `utf16|contains` finds the encoded value with its BOM anywhere, and
//!   `contains|utf16` finds it anywhere after a BOM at the start. A value
//!   with wildcards cannot be Base64-encoded — `contains|base64` is
//!   rejected, `base64|contains` is not — and `?` cannot be encoded in
//!   UTF-16.
//! - `all` needs a list of values and does not combine with `neq`.
//! - `neq` holds when the field has a value that none of the listed values
//!   matches. Where a listed value compares a number, for an integer, or
//!   an address, for `cidr|neq`, a field value must read as one to count:
//!   a value that does not read makes `neq` false, as it does the
//!   comparison `neq` negates.
//! - What a condition compares decides which modifiers it takes beside the
//!   one that names it; any other modifier is rejected:
//!   - `exists` stands alone.
//!   - `fieldref` takes `neq`, `cased` and `all`.
//!   - `cidr` takes `expand`, `neq`, `cased` and `all`; a `%home_net%`
//!     value is written only as `field|expand|cidr`, with no other
//!     modifier (see below).
//!   - `re` takes `i`, `m`, `s`, `neq`, `cased` and `all`.
//!   - `len` takes one numeric comparison, `neq`, `cased` and `all`.
//!   - A numeric comparison without `len` takes only `cased` and `all`, so
//!     `status|gt|neq` is rejected.
//!   - A string condition takes `contains`, `startswith`, `endswith`,
//!     `windash`, `base64`, `base64offset`, `utf16le`, `utf16be`, `utf16`,
//!     `wide`, `expand`, `cased`, `all` and `neq`.
//!
//!   Each list is still subject to the rules for `all` and `neq` above.
//! - `null` takes no modifier and is not listed with other values.
//! - A Base64 encoding spells out the `windash` alternatives of a value,
//!   and `base64offset` makes three forms of each. Each value — the
//!   scalar, or each member of a list on its own — expands into at most
//!   1024 values that way; a rule with a value past that is rejected as
//!   malformed. The ceiling is neither shared by the members of a list nor
//!   a limit on how many members a list has:
//!   `f|windash|base64: ['a----', 'b----']` expands each member into 625
//!   values, 1250 in all, and is read.
//! - A source detection nests `and`, `or` and `not` at most 32 deep, counting
//!   those a search identifier's mappings and lists stand for, and a
//!   `condition` nests `not` and parentheses at most 64 deep; a rule past
//!   either is rejected as malformed. The first bound keeps every rule a
//!   rule bundle stores readable from it, including the three reserved
//!   levels for generated Linux path alternatives.
//! - A rule's YAML nests sequences and mappings at most 64 deep, the
//!   rule's own top-level mapping included and every collection an alias
//!   copies in counted where it lands; a rule past that is rejected as
//!   malformed.
//!
//! ## Case
//!
//! A string condition that is not a regular expression — a plain value,
//! `contains`, `startswith`, `endswith`, a wildcard value, and the values
//! the encoding modifiers produce — ignores case unless `cased` is given.
//! A `re` condition is case-sensitive unless `re|i` is given. Ignoring case
//! applies to ASCII letters only, as vectorscan's `CASELESS` does.
//!
//! ## Regular expressions
//!
//! A `re` value is not held to the metacharacters of Sigma 2.1: it is taken
//! in the PCRE syntax vectorscan accepts. A rule with an expression
//! vectorscan rejects — a back-reference, say, or one that matches an empty
//! value, as vectorscan compiles without `ALLOWEMPTY` — is read, then left
//! out when compiled (see [`CompileStats::excluded`]).
//!
//! ## Bytes
//!
//! A value tagged `!bytes` is a byte string: `\xHH` is the byte with hex
//! value `HH`, `\\` is a backslash, and every other character is its UTF-8
//! encoding. Such a value is literal — `*`, `?` and `%` are plain bytes —
//! and it takes the string modifiers except `windash` and the UTF-16 ones:
//!
//! ```yaml
//! payload|contains: !bytes 'GET \x00\xff /'
//! ```
//!
//! A plain Sigma string never carries a tag, so the two cannot be confused.
//! Without the tag, a backslash keeps its Sigma meaning.
//!
//! ## Never
//!
//! The local tag `!never` marks an impossible field condition:
//!
//! ```yaml
//! OriginalField|any_modifier: !never ''
//! ```
//!
//! Only an empty string directly in a field map's value position is valid,
//! including maps in a search identifier's OR list. A nonempty tagged value,
//! a tagged list element, or a tagged search identifier itself is malformed.
//! The original key is opaque: neither its field name nor its modifiers are
//! parsed or cataloged. It contributes no vectorscan pattern, no field to
//! [`unknown_fields`], and no witness in [`RuleMatch::fields`]. Its value is
//! constant false, so `not` makes it true. Three-valued always-check analysis
//! also knows it is false: `!never` AND a CIDR condition is never an
//! always-checked rule.
//!
//! ## `%home_net%`
//!
//! `expand` accepts one placeholder, `%home_net%`, standing for the ranges
//! the caller passes when matching. It is written only as a whole value of
//! `field|expand|cidr`, with `expand` and `cidr` in that order and no other
//! modifier; the list may hold plain ranges beside it:
//!
//! ```yaml
//! resp_addr|expand|cidr:
//!     - '%home_net%'
//!     - 192.0.2.0/24
//! ```
//!
//! Any other placeholder is rejected as having no value
//! ([`ReadError::PlaceholderValueMissing`]).
//!
//! ## Values
//!
//! - **Fields with several values.** A condition on a field holds if it
//!   holds for one of the field's values. `all` is the AND of the rule's
//!   values, each of which holds if it holds for one of the field's values.
//! - **Fields with no value.** Only `null` and `exists: false` hold; every
//!   other condition, `neq` included, is false. An empty value is a value:
//!   it matches `''`, and not `null`. `fieldref` is false if either field
//!   has no value.
//! - **Numbers.** A numeric comparison, and a plain integer value, read the
//!   event's value as a decimal integer (`i64`); a value that does not read
//!   as one makes them false.
//! - **Addresses.** `cidr` takes an address value as it is and reads a byte
//!   value as an IP address; a value that does not read as one makes it
//!   false. An IPv4 range also holds the IPv4-mapped IPv6 form
//!   (`::ffff:a.b.c.d`) of its addresses; an IPv6 range compares an IPv6
//!   address as it is, and holds no IPv4 address.
//! - **Conditions that match an empty value.** A plain, `contains`,
//!   `startswith` or `endswith` condition whose value is `''` or only `*`
//!   is checked without vectorscan, as Sigma defines it.
//! - **`?`** matches one UTF-8 encoded character, or one byte where no
//!   character starts. A character is a well-formed encoding by RFC 3629
//!   (as Rust's `str` reads UTF-8): no overlong encoding, no surrogate,
//!   nothing above U+10FFFF. What `?` takes depends only on the bytes where
//!   it starts: the whole character if one starts there, else that one
//!   byte — a continuation byte, a byte that starts no character, or a lead
//!   byte whose character is cut short or followed by a byte out of range,
//!   whose following bytes each count as one byte. So `??` matches the
//!   bytes `E3 81` and `?A` the bytes `E3 41`, while `?` alone matches
//!   neither, nor the overlong `C0 80`. An empty value matches no `?`.
//! - Rules with the same source and id are all compiled and matched.
//!
//! # Network records
//!
//! `giganto-client`'s `Conn`, `Dns`, `Http`, `Tls`, `Ssh`, `Smb`, `Rdp`,
//! `Ldap`, `Kerberos`, `Ntlm`, `DceRpc` and `Ftp` records
//! (`giganto_client::ingest::network`) implement [`Event`] as they are, so
//! a record is passed to [`Matcher::matches`] directly. Their kinds are
//! `conn`, `dns`, `http`, `tls`, `ssh`, `smb`, `rdp`, `ldap`, `kerberos`,
//! `ntlm`, `dce_rpc` and `ftp`, and none has a host header, so
//! [`Event::os_family`] is `None` for all of them. Of these kinds, the
//! converters of public rules produce only the first five.
//!
//! ## Fields
//!
//! Records expose the columns and derived fields below. `Dns` exposes
//! `answer` and `ttl` derived from the answer section only; its structural
//! columns `ad_flag`, `cd_flag`, `answers`, `authorities`, `additionals` and
//! `edns` are not rule fields. Neither are `continued`, `orig_missed_bytes`
//! and `resp_missed_bytes` of `Conn`, `file_sha256` and `omitted_files` of
//! `Http`, and `origin` of every kind, with the `input_port`,
//! `channel_vlan` and `vlan` inside it. Of `Smb`, `Rdp`, `Ldap`, `Kerberos`,
//! `Ntlm`, `DceRpc` and `Ftp`, nothing but the fields below is exposed. In
//! particular `password` of `Ftp` and `argument` of `Ldap`, which hold
//! passwords, are not available under any name. [`catalog_fields`]
//! lists the fields of each kind, [`field_status`] says whether a kind has a
//! field, and [`unknown_fields`] names the fields a rule uses that its kind
//! lacks. A name not in the catalog has no value.
//!
//! | Kind | Columns | Derived fields |
//! | --- | --- | --- |
//! | all twelve | `orig_addr`, `orig_port`, `resp_addr`, `resp_port`, `proto`, `start_time`, `duration`, `orig_pkts`, `resp_pkts`, `orig_l2_bytes`, `resp_l2_bytes` | |
//! | `conn` | `conn_state`, `service`, `orig_bytes`, `resp_bytes` | |
//! | `dns` | `query`, `trans_id`, `rtt`, `qclass`, `qtype`, `rcode`, `aa_flag`, `tc_flag`, `rd_flag`, `ra_flag` | `answer`: answer section only, from `Dns::answer_texts()`; `ttl`: answer section only, from `Dns::answer_ttls()` |
//! | `http` | `method`, `host`, `uri`, `referer`, `version`, `user_agent`, `request_len`, `response_len`, `status_code`, `status_msg`, `username`, `password`, `cookie`, `content_encoding`, `content_type`, `cache_control`, `filenames`, `mime_types`, `body`, `state`, `request_header_names`, `accept`, `connection`, `accept_encoding`, `accept_language`, `pragma` | `uri.normalized`, `uri.path`, `uri.query`, `host.normalized`, `body.request`, `body.response`, `header_names.joined`, `header_block` |
//! | `tls` | `server_name`, `alpn_protocol`, `ja3`, `version`, `client_cipher_suites`, `client_extensions`, `cipher`, `extensions`, `ja3s`, `serial`, `subject_country`, `subject_org_name`, `subject_common_name`, `validity_not_before`, `validity_not_after`, `subject_alt_name`, `issuer_country`, `issuer_org_name`, `issuer_org_unit_name`, `issuer_common_name`, `last_alert`, `ja4` | `subject.joined`, `issuer.joined` |
//! | `ssh` | `client`, `server`, `cipher_alg`, `mac_alg`, `compression_alg`, `kex_alg`, `host_key_alg`, `hassh_algorithms`, `hassh`, `hassh_server_algorithms`, `hassh_server`, `client_shka`, `server_shka` | `client.proto`, `client.software`, `server.proto`, `server.software` |
//! | `smb` | `command`, `path`, `service`, `file_name`, `file_size` | |
//! | `rdp` | `cookie` | |
//! | `ldap` | `version`, `result`, `diagnostic_message`, `object` | |
//! | `kerberos` | `msg_type`, `error_code`, `client_realm`, `cname`, `realm`, `sname`, `ticket_etype` | |
//! | `ntlm` | `username`, `hostname`, `domainname`, `success` | |
//! | `dce_rpc` | | `operation` |
//! | `ftp` | `user` | `commands.command`, `commands.reply_code`, `commands.file`, `commands.file_size` |
//!
//! ## Value forms
//!
//! | Column type | Values |
//! | --- | --- |
//! | `String` | one byte value, its UTF-8 bytes; an empty string is one empty value, not no value |
//! | `Vec<u8>` (`Http::body`) | one byte value, the bytes as they are; an empty body is one empty value |
//! | integer (`u8`, `u16`, `u32`, `i32`, `i64`, `u64`, `usize`) | one [`FieldValue::Int`]; a `u64` or `usize` past `i64::MAX` is one byte value, its decimal text |
//! | `bool` | one byte value, `true` or `false` |
//! | `IpAddr` | one [`FieldValue::Addr`] |
//! | `Vec<String>`, `Vec<u16>`, `Vec<u32>` | one value per element, as above, in stored order; an empty list is no value |
//! | `Option<i32>` (`Kerberos::ticket_etype`) | the value inside, as above; `None` is no value |
//!
//! So `status_code` 200 is `Int(200)`, which both `status_code|gte: 200`
//! and `status_code: '200'` match. DNS `ttl` values come from a `u32` list,
//! so they are nonnegative integers, including values above `i32::MAX`.
//! DNS `answer` values are the UTF-8 bytes of `answer_texts()` strings, in
//! order; `ttl` values follow `answer_ttls()` order. Empty answer sections
//! give no values for either field.
//!
//! ## Derived fields
//!
//! DNS `answer` and `ttl` are the lists described above, and the fields of
//! `dce_rpc` and `ftp` the lists described below. Each other derived
//! field is one byte value made from the record's columns, by the public
//! function where one is named, or no value where said:
//!
//! - `uri.normalized`: [`normalize_uri`] of `uri`, as Suricata 7.0.3 builds
//!   `http.uri` — escapes decoded, dot segments and repeated `/` removed.
//!   No value if `uri` is empty.
//! - `uri.path`: what precedes the first `?` of `uri`. If that is an absolute
//!   address (`http://host/path`), only its path, which may be empty; a
//!   target of another form, `*` or the `host:port` of `CONNECT`, is kept
//!   whole. Escapes are not decoded: `%2f` stays `%2f`. No value if `uri` is
//!   empty.
//! - `uri.query`: what follows the first `?` of `uri`, an empty value if
//!   nothing does. Escapes are not decoded. No value if `uri` has no `?`.
//! - `host.normalized`: [`normalize_host`] of `host` — lowercased, port
//!   dropped. No value if `host` is empty.
//! - `body.request`: [`decode_body`] of `body` if `method` is `POST`, byte
//!   for byte; `body.response` the same if `method` is `GET`. No value for
//!   any other method (`post` and `HEAD` included) or an empty body.
//! - `header_names.joined`: [`join_header_names`] of
//!   `request_header_names` — `\r\nHost\r\nUser-Agent\r\n\r\n`. No value
//!   if the list is empty.
//! - `header_block`: [`header_block`] of `request_header_names`, a
//!   `<name>: <value>\r\n` line per name in order, the values of the headers
//!   in [`HEADER_BLOCK_HEADERS`] filled in from the record (matching names
//!   without regard to ASCII case) and every other header's value empty.
//!   `Cookie` gets no line, as in Suricata's `http.header`. No value if no
//!   line is written.
//! - `subject.joined` and `issuer.joined`: [`join_cert_name`] —
//!   `C=…, O=…, OU=…, CN=…`, empty parts skipped; the subject has no `OU`.
//!   No value if every part is empty.
//! - `client.proto`, `client.software`, `server.proto`, `server.software`:
//!   [`split_ssh_banner`] of `client` or `server`, as Suricata 7.0.3 splits
//!   the banner. No value if the banner is not `SSH-<proto>-<software>…`,
//!   and no software value if the banner has none.
//!
//! The `commands.` fields of `ftp` give one value per element of
//! `Ftp::commands`, in stored order: its `command`, `reply_code`, `file` and
//! `file_size`. No commands is no value. The field `user` is `Ftp::user`; the
//! `user` of a command is not a rule field.
//!
//! ## DCE/RPC operations
//!
//! `operation` of `dce_rpc` gives one value,
//! `<interface UUID>:<operation number>`, per element of `DceRpc::request`,
//! in order and with repeats. An element is
//! `<context id>:<operation number>`, both decimal, such as `0:3`. A context
//! id means something only within its TCP connection or, inside SMB, within
//! one open pipe. SMB records are emitted separately for each open pipe,
//! and a pipe can have several records. The id is replaced by the interface
//! the record's `context` gives it, so the same operation of the same
//! interface has the same value across connections and pipes:
//!
//! - The interface is the `abstract_syntax` of the entry of
//!   `DceRpc::context` with that id. An entry whose `abstract_syntax` is 0 is
//!   unknown and skipped; the first of the others is used, whether or not the
//!   context was accepted.
//! - The UUID is written in its standard form, lowercase with hyphens.
//!   `abstract_syntax` is the 16 bytes of the packet read in order, and the
//!   packet holds the first three parts of the UUID in little-endian order,
//!   so the bytes of each of them are reversed: operation 3 of
//!   `0x0883_AFE1_1F5D_C911_91A4_0800_2B14_A0FA` is
//!   `e1af8308-5d1f-11c9-91a4-08002b14a0fa:3`.
//! - An element of another form, or with an id no usable entry has, gives no
//!   value. The other elements keep theirs.
//!
//! ## Bodies
//!
//! [`decode_body`] unpacks the chunked transfer coding, then one layer of
//! gzip, zlib or raw deflate, recognizing each from the bytes, since a
//! record holds no response headers and may hold only the start of a
//! body. A body cut short gives what it unpacks to up to the cut; a body
//! it cannot unpack is returned as it is. Raw deflate is used only when
//! the whole body is one complete stream, or when inflating it reaches
//! [`MAX_DECODED_BODY_LEN`] before the stream ends, so a plain body is
//! not misread as one. Unpacked output is cut at [`MAX_DECODED_BODY_LEN`]
//! (1 MiB), and unpacking stops there. Its documentation has the rules in
//! full.
//!
//! # Detection scenarios
//!
//! A detection scenario is a detection a customer writes: conditions on one
//! kind of network record, and the count of matching records that detects.
//! It is exchanged as YAML, and [`Scenario::from_yaml`] accepts only what
//! this section describes, which is what the form scenarios are written in
//! can show. This crate reads scenarios and matches records against their
//! conditions. Counting, windows and detections are the caller's, and so is
//! leaving out records that are not to be counted.
//!
//! ```
//! use rulec::{CountMethod, Scenario, SuppliedValues, compile_scenarios};
//!
//! let scenario = Scenario::from_yaml(
//!     "\
//! title: Large upload
//! name: base
//! logsource:
//!   category: conn
//! detection:
//!   c1:
//!     orig_addr|cidr: 10.20.0.0/16
//!   c2:
//!     resp_addr|cidr:
//!       - 10.0.0.0/8
//!       - 198.51.100.192/26
//!   condition: c1 and not c2
//! ---
//! title: Large upload
//! correlation:
//!   type: value_sum
//!   rules: [base]
//!   group-by: [orig_addr, resp_addr]
//!   timespan: 24h
//!   condition:
//!     field: orig_bytes
//!     gte: 5000000000
//! ",
//! )?;
//! assert_eq!(scenario.count(), CountMethod::ValueSum { field: "orig_bytes" });
//!
//! let compiled = compile_scenarios([scenario])?;
//! assert!(compiled.excluded().is_empty());
//! # let record: giganto_client::ingest::network::Conn = serde_json::from_str(r#"{
//! #     "orig_addr": "10.20.0.1", "orig_port": 49152, "resp_addr": "192.0.2.10",
//! #     "resp_port": 443, "proto": 6, "conn_state": "SF", "start_time": 0, "duration": 1,
//! #     "service": "tls", "orig_bytes": 512, "resp_bytes": 1, "orig_pkts": 1,
//! #     "resp_pkts": 1, "orig_l2_bytes": 1, "resp_l2_bytes": 1, "continued": false,
//! #     "orig_missed_bytes": 0, "resp_missed_bytes": 0,
//! #     "origin": {"input_port": "", "channel_vlan": null, "vlan": null}}"#)?;
//! # let mut matches = 0;
//! for found in compiled.matcher().matches(&record, SuppliedValues::default())? {
//!     // `found.index()` is the position of the scenario passed in.
//!     let counted = found.scenario().counted_values(&record);
//! #   assert_eq!(counted, Some(rulec::CountedValues::Sum(vec![512])));
//! #   matches += 1;
//! }
//! # assert_eq!(matches, 1);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! ## Form
//!
//! The text takes at most 16 KiB (16,384 bytes) and holds exactly two YAML
//! documents. A key not named here is an error wherever it stands, and so
//! are the tags `!bytes` and `!never`. An anchor is known only in its own
//! document. `title` is the scenario's name: the same string in both
//! documents, of 1 to 64 characters, without control characters or line
//! breaks. Several scenarios may have the same name.
//!
//! The first document has `title`, `name` (always `base`), `logsource` and
//! `detection`:
//!
//! - `logsource` has only `category`, one of `conn`, `dns`, `http`, `tls`,
//!   `ssh`, `smb`, `rdp`, `ldap`, `kerberos`, `ntlm`, `dce_rpc` and `ftp`.
//! - `detection` has 1 to 20 search identifiers, each a mapping of one field
//!   condition, and `condition`, a string that names every one of them
//!   exactly once, each alone or after `not`, joined by `and`.
//!   An identifier has no spaces or parentheses, and is not `and`, `or`,
//!   `not`, `of` or `them`.
//! - A field condition has one value or a list of 1 to 200, one of which has
//!   to match. The type of the field, which is the form of the values
//!   records give, decides the comparisons it takes:
//!
//!   | Field | Comparisons | Value |
//!   | --- | --- | --- |
//!   | text | no modifier (equality), `contains`, `startswith`, `endswith`, `re` | a string |
//!   | integer | no modifier (equality), `gt`, `gte`, `lt`, `lte` | an integer |
//!   | address | `cidr` | a range or an address, as a string |
//!   | any | `exists` | `true` alone, not in a list |
//!
//! A condition takes at most one modifier, so the sub-modifiers of `re` are
//! not accepted. Comparisons mean what they mean in [Clumit
//! Sigma](#clumit-sigma), case, backslashes, regular expressions, fields
//! with several values or none and integers past [`i64::MAX`] included. But
//! a value other than a regular expression cannot have a wildcard: `*` and
//! `?` are written `\*` and `\?`. An empty string is refused as a value of
//! `contains`, `startswith`, `endswith` and `re`; as a value of equality it
//! matches an empty value.
//!
//! **An empty string is not a value to `exists`.** `exists: true` holds if
//! the field has a value that is not empty, and `not` makes it the exact
//! opposite, which holds for an empty string and an empty list. An integer
//! or an address is a value even if it is 0. In a signature rule, `exists`
//! takes an empty string as a value. The two are kept apart by type: a
//! [`Scenario`] is compiled only by [`compile_scenarios`], and a [`Rule`]
//! only by [`compile`].
//!
//! The second document has `title` and `correlation`, which has all of
//! these keys:
//!
//! - `type` and `condition`, by the table below. `condition` has the
//!   threshold `gte`, an integer, and `field` where the type needs one.
//! - `rules`, always `[base]`.
//! - `group-by`: `[orig_addr]`, `[resp_addr]` or `[orig_addr, resp_addr]`.
//! - `timespan`: an integer followed by `m`, `h` or `d`, from 1 minute to 24
//!   hours. `1d` and `24h` are the same.
//!
//! | `type` | `field` | `gte` |
//! | --- | --- | --- |
//! | `event_count` | none | 1 to 1,000,000 |
//! | `value_count` | a field of the record (below), but not an address in `group-by` | 2 to 1,000 |
//! | `value_sum` | a field that can be summed (below) | 1 to 1,000,000,000,000,000 |
//!
//! [`Scenario::counted_values`] gives what a record adds to the count. Use
//! it rather than [`Event::field`]: `value_count` does not count empty
//! strings, and [`Event::field`] gives them. For `value_sum` it gives the
//! integers to add.
//!
//! ## Fields of scenarios
//!
//! Conditions and `value_count` take only these fields, whatever else is in
//! the field catalog:
//!
//! | Record | Fields |
//! | --- | --- |
//! | all twelve | `orig_addr`, `orig_port`, `resp_addr`, `resp_port`, `proto`, `duration`, `orig_pkts`, `resp_pkts`, `orig_l2_bytes`, `resp_l2_bytes` |
//! | `conn` | `conn_state`, `service`, `orig_bytes`, `resp_bytes` |
//! | `dns` | `query`, `answer`, `qtype`, `rcode` |
//! | `http` | `method`, `host`, `uri`, `referer`, `user_agent`, `status_code`, `request_len`, `response_len`, `username`, `content_type`, `filenames`, `mime_types` |
//! | `tls` | `server_name`, `version`, `cipher`, `alpn_protocol`, `ja3`, `ja3s`, `ja4`, `subject_country`, `subject_org_name`, `subject_common_name`, `issuer_country`, `issuer_org_name`, `issuer_org_unit_name`, `issuer_common_name`, `serial`, `validity_not_after` |
//! | `ssh` | `client`, `server`, `cipher_alg`, `mac_alg`, `compression_alg`, `kex_alg`, `host_key_alg`, `hassh`, `hassh_server` |
//! | `smb` | `command`, `path`, `service`, `file_name`, `file_size` |
//! | `rdp` | `cookie` (the name of the user who connects) |
//! | `ldap` | `version`, `result`, `diagnostic_message`, `object` |
//! | `kerberos` | `msg_type`, `error_code`, `client_realm`, `cname`, `realm`, `sname`, `ticket_etype` |
//! | `ntlm` | `username`, `hostname`, `domainname`, `success` |
//! | `dce_rpc` | `operation` |
//! | `ftp` | `user`, `commands.command`, `commands.reply_code`, `commands.file`, `commands.file_size` |
//!
//! `value_sum` takes `orig_pkts`, `resp_pkts`, `orig_l2_bytes` and
//! `resp_l2_bytes` of every record, `orig_bytes` and `resp_bytes` of `conn`,
//! `request_len` and `response_len` of `http`, `file_size` of `smb` and
//! `commands.file_size` of `ftp`.
//!
//! These fields hold passwords or content, and are refused as sensitive:
//! `password`, `cookie`, `body`, `body.request` and `body.response` of
//! `http`, `password` of `ftp`, and `argument` of `ldap`.
//!
//! ## Supplied fields
//!
//! Two fields are in no record. The caller passes their values with the
//! record, as [`SuppliedValues`], and nothing else gives them a value;
//! without any, they have none.
//!
//! | Field | Values | Records |
//! | --- | --- | --- |
//! | `signature.source` | the sources ([`Source`]) of the signature rules the record matched | `conn`, `dns`, `http`, `tls`, `ssh` |
//! | `indicator.list` | the ids of the indicator lists the record matched | all twelve |
//!
//! They take equality and `exists: true`, so
//! `signature.source|exists: true` holds if any rule matched. A value
//! compared with `signature.source` has to be the name of a [`Source`].
//! Only conditions of scenarios take these fields: they cannot be counted,
//! and they are not in the field catalog, so to a signature rule they are
//! unknown.
//!
//! ## Errors of scenarios
//!
//! [`ScenarioError::UnknownField`] tells a field the tables above lack from
//! every other error, and holds its name. Where two programs with different
//! versions of this crate read the same scenario, it says that the older
//! one does not know the field yet. A sensitive field, and a supplied one
//! where it is not taken, are not unknown.
//!
//! The text of an error names the part at fault and the reason, and
//! [`ScenarioError::location`] gives the part alone:
//! `detection.<identifier>` for a condition, and the path of the key, such
//! as `correlation.condition.gte`, for anything else.
//!
//! [`compile_scenarios`] leaves out every scenario with a regular
//! expression vectorscan rejects and compiles the rest.
//! [`CompiledScenarios::excluded`] lists those left out, each with its
//! position and the same kind of error.
//!
//! [`Scenario::eq_ignoring_name_and_threshold`] says whether a scenario
//! edited to another can go on with the same count.
//!
//! # Host field catalog and value forms
//!
//! [`catalog_fields`] also covers every Sysmon kind from
//! `giganto-client::ingest::sysmon` (the exact struct columns except
//! `endpoint`, including `logon_id_full`, then the derived Sysmon fields
//! below), `endpoint_windows_event_log`, `endpoint_journald`,
//! `endpoint_auditd`, `endpoint_amsi`, `endpoint_etw`, and the five macOS
//! kinds `endpoint_macos_process_exec`, `endpoint_macos_process_exit`,
//! `endpoint_macos_file`, `endpoint_macos_network` and
//! `endpoint_macos_event`. AMSI exposes all `Amsi` columns except `endpoint`;
//! ETW exposes all `Etw` columns except `endpoint` and `properties`; the
//! macOS kinds expose all columns of their records except `endpoint`, and
//! `endpoint_macos_event` also excludes `fields`. Other raw kinds remain
//! uncataloged.
//!
//! The 22 Sysmon records (`giganto_client::ingest::sysmon`),
//! `WindowsEventLog`, `Journald`, `Auditd` and `Amsi`
//! (`giganto_client::ingest::log`), and `MacosProcessExec`,
//! `MacosProcessExit`, `MacosFile`, `MacosNetwork` and `MacosEvent`
//! (`giganto_client::ingest::macos`) implement [`Event`] as they are, so a
//! record is passed to [`Matcher::matches`] directly. [`Event::kind`] is the
//! record's kind (`sysmon::FileCreate` is `file_create`, `WindowsEventLog`
//! is `endpoint_windows_event_log`), and [`Event::os_family`] is the
//! `os_family` of the record's `endpoint` header; a Sysmon record without a
//! header has none, so a rule with an OS never matches it. `Etw` and host
//! state records do not implement [`Event`]. A name not in the catalog,
//! `endpoint` included, has no value.
//!
//! Sysmon kinds have two derived fields. `event_id` is the kind's Sysmon
//! event ID, one [`FieldValue::Int`]: the kind's number less 30
//! (`process_create`, 31, is 1; `sysmon_service_state_change`, 34, is 4;
//! `sysmon_config_change`, 46, is 16; `process_tamper`, 55, is 25), except
//! `sysmon_error` (285), which is 255. `event_title` is the Sysmon event
//! title, one byte value, on three kinds only: `Sysmon service state
//! changed` for `sysmon_service_state_change`, `Sysmon config state changed`
//! for `sysmon_config_change`, and `Error report` for `sysmon_error`.
//!
//! Windows event log fixed columns are `channel`, `provider`, `event_id`,
//! `version`, `level`, `task`, `opcode`, `keywords`, `record_id`, `computer`,
//! `user_sid`, `user_data_xml`; auditd fixed columns are `serial` and
//! `record_type`; journald has no fixed columns. Every macOS kind has
//! `process_id`, `image`, `signing_id`, `team_id`, `platform_binary`,
//! `user_id` and `user`, and besides them:
//!
//! | Kind | Columns |
//! | --- | --- |
//! | `endpoint_macos_process_exec` | `action`, `command_line`, `args`, `args_truncated`, `current_directory`, `script_path`, `tty`, `cdhash`, `sha256`, `quarantined`, `previous_process_key`, `parent_process_key`, `parent_process_id`, `parent_image`, `parent_command_line`, `responsible_process_key`, `responsible_image` |
//! | `endpoint_macos_process_exit` | `action`, `exit_code`, `signal` |
//! | `endpoint_macos_file` | `action`, `target_filename`, `previous_filename` |
//! | `endpoint_macos_network` | `action`, `flow_id`, `via_process_id`, `via_image`, `protocol`, `initiated`, `local_ip`, `local_port`, `remote_ip`, `remote_port`, `remote_hostname`, `dns_query`, `dns_count`, `ended_at`, `bytes_in`, `bytes_out` |
//! | `endpoint_macos_event` | `senta_kind`, `event`, `submitter_image` |
//!
//! [`catalog_field_prefixes`] returns `["event_data."]` for Windows event
//! logs, `["fields."]` for journald, auditd and `endpoint_macos_event`,
//! `["properties."]` for ETW, and an empty slice for other kinds.
//! `properties.<name>` gives that named ETW property value. Prefixes require
//! a nonempty, case-preserved suffix: `event_data.CommandLine`,
//! `fields.MESSAGE`, `fields.a0`, and `properties.CommandLine` are known,
//! while `event_data.`, `fields.`, `properties.`, and `endpoint` are not.
//! [`field_status`] and [`unknown_fields`] check both fixed and dynamic
//! names; [`catalog_fields`] returns fixed columns only.
//!
//! Fixed columns use the network [value forms](#value-forms): strings give
//! one UTF-8 [`FieldValue::Bytes`] (including one zero-length value for an
//! empty string), integers one [`FieldValue::Int`] (a `u64` beyond `i64`
//! gives decimal bytes), booleans `true`/`false` bytes, and addresses one
//! [`FieldValue::Addr`]. Vectors give one such value per element in stored
//! order (Sysmon `hashes`, say); an empty vector or `Option::None` gives no
//! values. `Amsi::content_bytes` and the process keys of `MacosProcessExec`
//! (`previous_process_key`, `parent_process_key` and
//! `responsible_process_key`) give one byte value, the bytes as they are.
//! `MacosNetwork::flow_id` gives one byte value, the UUID as lowercase
//! hexadecimal text with hyphens. The one exception is the Windows event
//! log's `user_data_xml`: it is a cataloged column, but never has a value,
//! and its XML is not parsed, so no `event_data.` name reads anything inside
//! it either.
//!
//! `event_data.X` gives each `EventData` value whose name is exactly `X`, in
//! stored order; unnamed `EventData` contributes to no field. `fields.x`
//! gives each `LogField` with the exact name `x`, text as UTF-8 bytes and
//! `Bytes` unchanged, in stored order; auditd uses record order and stored
//! order within each record. `record_type` gives one value per auditd record,
//! in record order.
//!
//! # Endpoint target
//!
//! The optional `endpoint` feature translates the same converted SigmaHQ rules
//! used by Hog into senta-protocol endpoint rules and serializable rejection
//! summaries. See the [endpoint target documentation](https://github.com/aicers/rulec/blob/main/docs/endpoint.md)
//! for input/output, kind numbers, semantics, rejection priority, the PCRE mapping
//! table and right-context assertions. It performs no network access.
//!
//! [sigma]: https://github.com/SigmaHQ/sigma-specification/tree/v2.1.0

#![doc = include_str!("../docs/yara.md")]

mod agentic_attack;
mod attrs;
mod bestfit;
mod body;
mod bundle;
mod catalog;
mod cidr;
mod compile;
mod condition;
mod convert;
mod derived;
mod detection;
#[cfg(feature = "endpoint")]
#[doc = include_str!("../docs/endpoint.md")]
pub mod endpoint;
mod et_open;
mod snort_community;
pub use snort_community::{
    SnortCommunityError, convert_snort_community, read_snort_community_version,
};
mod event;
mod expr;
mod host;
pub mod indicator;
mod matcher;
mod network;
mod normalize;
mod outline;
pub mod reason;
mod rule;
mod scenario;
mod sigma_hq;
mod sigma_hq_mapping;
mod summary;
mod values;
mod wildcard;
mod yaml;

#[cfg(feature = "yara")]
mod yara;
#[cfg(feature = "yara")]
mod yara_forge;

pub use agentic_attack::{convert_agentic_attack_detections, read_agentic_attack_version};
pub use attrs::{Model, Os, Source, UnknownName};
pub use body::{MAX_DECODED_BODY_LEN, decode_body};
pub use bundle::{BundleError, RuleBundle};
pub use catalog::{
    FieldStatus, KindNotCataloged, catalog_field_prefixes, catalog_fields, field_status,
    unknown_fields,
};
pub use cidr::{Cidr, CidrParseError};
pub use compile::{CompileError, CompileStats, CompiledRules, ExcludedRule, KindCount, compile};
pub use convert::Conversion;
pub use derived::{
    HEADER_BLOCK_HEADERS, SshBanner, header_block, join_cert_name, join_header_names,
    split_ssh_banner,
};
pub use et_open::{
    EtOpenDiagnostics, EtOpenError, EtOpenInspectionError, convert_et_open, inspect_et_open_rule,
    read_et_open_version,
};
pub use event::{Event, FieldValue};
pub use matcher::{MatchError, Matcher, RuleMatch};
pub use normalize::{normalize_host, normalize_uri};
pub use outline::{OutlineCondition, OutlineText, RuleOutline};
pub use rule::{ReadError, Rule, read_rules};
pub use scenario::{
    CompiledScenarios, CountMethod, CountedValues, ExcludedScenario, GroupBy, Scenario,
    ScenarioError, ScenarioMatch, ScenarioMatcher, SuppliedValues, compile_scenarios,
};
pub use sigma_hq::{
    SigmaHqError, convert_sigma_hq, convert_sigma_hq_emerging, read_sigma_hq_emerging_version,
    read_sigma_hq_version,
};
pub use summary::{
    Blocklist, BlocklistError, ConversionSummary, OrderKey, SourceVersion, content_digest,
};
#[cfg(feature = "yara")]
pub use yara::{
    CompiledYara, YaraBundle, YaraCompileError, YaraMatch, YaraRule, YaraScanError, YaraScanner,
    YaraSeverity, YaraStringMatch,
};
#[cfg(feature = "yara")]
pub use yara_forge::{YaraConversion, YaraForgeError, convert_yara_forge, read_yara_forge_version};

/// The version of `rulec`, as Cargo gives it. Rule bundles and conversion
/// summaries carry it.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod tests {
    use vectorscan_rs::{BlockDatabase, Flag, Pattern, Scan};

    /// Compiles one pattern with vectorscan and scans one input with it,
    /// which fails to build or run unless vectorscan is linked.
    #[test]
    fn vectorscan_compiles_and_scans() {
        const PATTERN_ID: u32 = 7;

        let pattern = Pattern::new(b"rule[0-9]+c".to_vec(), Flag::empty(), Some(PATTERN_ID));
        let db = BlockDatabase::new(vec![pattern]).expect("compile the pattern");
        let mut scanner = db.create_scanner().expect("allocate scratch space");

        let mut matches = Vec::new();
        scanner
            .scan(b"a rule42c match", |id, _from, to, _flags| {
                matches.push((id, to));
                Scan::Continue
            })
            .expect("scan the input");
        assert_eq!(matches, vec![(PATTERN_ID, 9)]);

        let mut misses = 0_usize;
        scanner
            .scan(b"no hit here", |_, _, _, _| {
                misses += 1;
                Scan::Continue
            })
            .expect("scan the input");
        assert_eq!(misses, 0);
    }
}
