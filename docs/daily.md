# Daily conversion and differential checks

[The daily workflow](../.github/workflows/daily.yml) runs once daily, on
manual dispatch, and on pull requests changing its implementation or
inputs. A single concurrency group serializes all runs. It is independent
of `ci.yml` and `CI Gate`, and is not a required branch check.
Only a running execution is protected from cancellation: GitHub replaces a
pending run when another enters the group. PR path filters cover the daily
workflow, its tools, dependency manifest and documentation, reducing the
chance of a pending scheduled run being displaced by unrelated library PRs.

The workflow downloads ET Open's Suricata 7.0.3 archive and adjacent
`version.txt`, SigmaHQ's latest `sigma_all_rules.zip` and release
`tag_name`, and the emerging-threats source archive at the last commit
changing that directory. It also checks the latest release of
ThreatDefence/agentic-attack-detections through `releases/latest` and
converts the **tag source zip**, including Sigma rules and
`iocs/indicators.csv`. Its `utc_date` input fixes the UTC date used for
indicator expiry; the downloader records today's UTC date. See the
[agentic source contract and pinned replay](agentic-attacks.md).
Archives and bundles remain in the runner's temporary directory until the
workflow's final cleanup.
The Rust example consumes local files; the library and Rust tests never
make network requests. Only development dependencies support the example.
GitHub API metadata requests use the job's read-only token to avoid the
shared runner's anonymous API limit. Downloads on other hosts receive no
token, and redirects to another host or scheme strip authentication headers.
Local source downloads optionally use `GH_TOKEN` for the same purpose.

## Conversion audit and history

For each of the original four sources the example writes the unmodified
conversion summary, its independently counted input total, accepted IDs,
and an optional failure reason. It checks that accepted model counts plus
dropped reason counts equal the input total, that model counts match distinct
retained source keys (Sigma file paths or ET Open SIDs), that the sum of
`rules_by_kind` equals the returned rule count and its per-kind breakdown,
that a dropped key has exactly one entry/reason, and that recompilation of the
complete returned list excludes no rules. `accepted` counts each source rule
once when at least one
kind survives; `dropped` contains only source rules with no retained kind,
using the earliest rejection reason in the crate documentation.
Snort Community uses the public projection described in its section below.
`partially_dropped` lists dropped kinds and their reasons for partly retained
source file paths. Sigma files count separately even when their IDs are equal.
Accepted IDs are distinct even when several files or kinds survive.

All matching mapping entries produce rules in table order. In particular,
PowerShell `ps_script` produces Windows event log and AMSI rules.
`partly_never_true`, `partly_never_true_under_not`, and `unmapped_fields`
count retained output rules, not source rules. Unmapped fields count once
per rule even in unused identifiers; never-true counts consider only
identifiers used by `condition`. The under-not count requires an odd number
of negations (including identifiers used under both parities); `not not`
does not qualify. `never_true_under_not` lists the rules that count covers,
by source key and kind, with the original names of the fields involved.
SigmaHQ rules whose condition can never be true are dropped as
`never_matches` and appear in none of these.

The independent ET reader includes only regular `.rules` files directly
under `rules/`, allowing leading `./`. It excludes retired and reputation
files exactly as listed in `src/lib.rs`; comments and blank lines are
ignored, and backslash continuations are one rule. The independent Sigma
reader selects release `rules/**` (excluding `deprecated` directories) or
`rules-emerging-threats/**`, at the root or inside a sole top-level directory.
Root selection takes precedence; the reader never mixes several wrappers.
YAML documents with status `deprecated` or `unsupported` are not inputs.
Malformed selected YAML still counts as an input to be rejected.
The agentic input audit shares the converter's bounded YAML reader, so
excessive nesting or alias expansion counts as a format error before
status filtering and cannot expand an unrestricted tree during the audit.

The baseline is the last successful **scheduled** run on the default
branch, excluding the current run. Manual and PR runs never become the
baseline. `changes.json` records source and rulec versions before/after,
model and rejection-reason count deltas, newly dropped source keys
(Sigma file paths or ET Open SIDs), and newly accepted IDs.
Agentic reports also carry the complete commit SHA, indicator summary or
error, evaluation date, and `address_rules_not_in_indicators`. The visible
summary includes rule and indicator count deltas, including unsupported
indicator kinds and discard reasons. Older reports without the new counter
compare as zero; missing older indicator summaries report an unavailable
indicator comparison with a reason. Indicator extraction failure fails the
source check while preserving the independent rule result.
The initial run explicitly reports no baseline. A missing,
expired, or unreadable artifact on an existing baseline is recorded as
an unavailable comparison with its reason. It never silently substitutes
an older run or calls a retrieval failure the first run.

## Snort Community conversion and reduction check

The fifth source, `snort_community`, downloads the keyless
[official Snort 3 Community archive](https://www.snort.org/downloads/community/snort3-community-rules.tar.gz).
Its short-lived signed redirect is followed in memory. Neither the redirect nor
exception text from this download is logged. `sources.json` fixes the download's
UTC `now`; the offline example passes that clock to
`read_snort_community_version`, then separately calls `convert_snort_community`.
Either failure fails this source. The independent audit counts active physical
lines only in the exact regular file
`snort3-community-rules/snort3-community.rules`, with the same 32 MiB archive
bound. It applies the same accounting, recompilation and bundle round-trip
checks as the other sources.

Download failures publish a fixed reason distinguishing TCP connection,
certificate verification and TLS handshake failures. Unclassifiable socket
failures use the TLS category; HTTP errors retain the generic download failure.
Identified handshake failures are not retried. The Rust reporting boundary
accepts only these typed categories and discards arbitrary download error text.
The [repository TLS settings](../AGENTS.md#tls-key-exchange-settings) record the
external tool exceptions: the Python downloader, Docker and the image's `wget`
retain library defaults because they expose no TLS 1.3 supported-group setting.
No hybrid-only compatibility verdict is claimed for these connections.

`snort-reduction.json` has a **separate baseline**: the nearest earlier completed
scheduled run on the default branch with successful Snort Community conversion
and audit. The overall workflow conclusion does not matter. Failed conversions
are skipped; all result pages are searched. Runs with no `daily-results`
artifact or without `conversion.json` are skipped too: setup failures,
cancellations and interrupted conversion tools cannot establish a successful
conversion. An existing artifact that is expired or unreadable stops
the lookup and reports an unavailable comparison without failing this check.
PR and manual runs never supply the baseline.

A strict decrease of **more than 20%** in the sum of `accepted` fails the run.
The check uses `after * 5 < before * 4`, so exactly 20% passes. These are initial,
unmeasured thresholds. The report and run summary include both counts and both
source versions. A successful conversion on the decreased day becomes the next
schedule's baseline even if that day's reduction check or ET test failed, so an
unchanged decreased count passes the following day. The baseline for
`changes.json` remains the last wholly successful scheduled run, as above.

## Snort 3 offline differential test

The reference is Alpine's `snort` **3.9.2.0-r0**, on `linux/amd64` even when
replaying locally on another architecture. The
[Dockerfile](../.github/daily/snort.Dockerfile) pins the Alpine image by SHA-256;
[the APK lock](../.github/daily/snort-apks.sha256) pins Snort and its additional
runtime packages by SHA-256. The build verifies every APK before installation.
A missing pinned image/package or a different `snort -V` version fails; no other
version or mirror is substituted. All replays use the immutable built image ID
with `--network none` and `--cap-drop=ALL`. They run as the invoking user's
UID/GID so Snort can write runner-owned log directories without capabilities.
They cannot transmit generated traffic.

Only configuration overrides are written to the temporary directory. The GPLv2
source and packaged default configuration stay inside the container. The tool
includes the packaged configuration, sets `HOME_NET` to
`[192.168.0.0/16,10.0.0.0/8,172.16.0.0/12]` and `EXTERNAL_NET` to `!$HOME_NET`,
then reloads the packaged defaults and installs their variables in `ips`.
This propagates the networks to server variables such as `HTTP_SERVERS`;
command-line network overrides are not used. Lua assertions check the effective
networks and HTTP server variable during loading. Packaged AppID detection and
file-type signatures are disabled: they are not rules in the accepted set.
`event_queue.max_queue` and `event_queue.log` are 100,000 and
`search_engine.max_queue_events` is 100, its maximum in this version.

To upgrade, choose an Alpine release and `linux/amd64` image digest, obtain the
exact Snort APK and its runtime dependencies from that release's official main
repository, calculate their SHA-256 values, and update the Dockerfile, APK lock,
`snort.VERSION`, and this document together. Rebuild without cache, check the
reported version, load handwritten rules and replay their synthetic pcaps, then
review a PR's actual daily results. If an old pin disappears, make this reviewed
update; do not add fallback behavior.

### Traffic and record construction

Each accepted SID/revision is joined to its original line in that day's archive.
The generator uses the source's flow direction, address expressions (including
server variables), header ports, sticky HTTP buffers, positive content and
bounded PCRE witnesses. It pads simple position and length constraints, leaves
negative literals out, and supplies an HTTP request/response over a complete TCP
handshake. Uncertain syntax, unsupported regex witnesses or unrepresentable text
are counted as generation failures by SID. The generator does not change the
original rule, and a generated witness is not assumed to match: both actual
engines decide that.

Raw and normalized URI constraints share one request target. When the raw URI
has only length constraints, normalized content supplies the target; explicit
raw content is preserved for the engines to verify its normalized conditions.
Exact, upper and lower `bufferlen` bounds apply to the completed URI.
PCRE `\h` uses space/tab witnesses, including inside character
classes; neither engine's matching semantics are changed by witness synthesis.

Every generated transaction has one pcap and one complete `Http` record. The
pcap writer segments long data without truncating it. Request method, raw URI,
status, ordered request header names and supported header values, actual body
lengths and complete body bytes populate the record directly from the same
transaction. The record carries the response body for response probes and the
request body otherwise. Unknown request header values cannot be stored in this
record type. No EVE decoder or record size limit is used for these probes.
Source header spacing is preserved on the wire, including a colon with no
following space. Only an [RFC 9110 token](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.2)
before a colon is interpreted as a header name. Other header witnesses use a
supported value field, preferring `User-Agent`, then `Referer`, `Cache-Control`,
`Pragma`, `Accept` or `Accept-Language`, avoiding explicit headers and negative
header literals. Bare `X-` token witnesses become header names with empty values.
If no supported field can carry a value, generation fails for that SID instead
of putting it in an unknown header whose value the record would lose.
Record values keep their normal parsed representation, so a
header-spacing mismatch remains visible. The generator adds `Connection: close`
only when the rule supplies no such header and no negative header literal
forbids it. Duplicate request
header names, ignoring ASCII case,
cannot be preserved by the scalar record and count as generation failures.

Both engines load **all accepted rules**, including rules without a generated
transaction. Snort receives their unchanged original source lines, and rulec
loads the audited converted bundle. Private SHA-256 checks bind the archive,
original rule file and converted bundle across preparation and replay. Both
sides verify the complete SID/revision list and the same HOME_NET/complement
EXTERNAL_NET. `--pedantic` rejects rule-loading warnings, and the loaded-rule
count must equal the entire accepted set. Snort diagnostics remain captured and
private even on error. Replay failures report only the target SID and a fixed
reason distinguishing process failure, missing or invalid alert output, and
alert rule identity disagreement.

### Pair classifications and explanations

The unit is `(target probe SID, matched SID)`. Every hit on every probe counts,
including cross-hits on rules other than the target. Pair counts are `equal`,
`snort_only` and `rulec_only`. When neither engine hits a probe's target, that SID
is **untested**, not a mismatch. Generation failures are also untested. Results
include both counts and SID lists. A rule can have several pair classifications.

Rules whose `http_header` content requires headers as sent are dropped during
Snort Community conversion as `needs_header_as_sent`, so they do not enter the
differential test. Their count appears in the source table's **이유별 버림**
column. Header-name and spacing cases the converter does not recognize
remain unexplained mismatches and become issue candidates as before.

The following marks describe representation differences:

<!-- Keep each diagnostic mapping on one table row. -->
<!-- markdownlint-disable MD013 -->
| Mark | Alignment used to re-evaluate rulec against the reference verdict |
| --- | --- |
| `percent_encoding` | Decode percent escapes twice in `http_header`, `http_cookie` and `http_client_body`, matching the pinned inspector; preserve `file_data` and deeper encodings |
| `uri_plus` | Replace literal URI `+` with space, then use rulec URI normalization |
| `multipart_file` | Project the single uploaded file instead of the full multipart body |
| `unknown_header_value` | Fill unknown `header_block` values from the actual request |
| `trailing_header_crlf` | Remove the final CRLF from `header_block` |
| `missing_record_body` | Supply the body buffer hidden by the record's method projection |
| `detection_filter` | Rulec-only pair whose original source has `detection_filter` |
<!-- markdownlint-enable MD013 -->

For the first six marks, the offline matcher evaluates subsets of applicable
alignments, starting with the smallest. A pair receives a mark only when the
aligned verdict equals the actual Snort verdict. Combined differences must be
eliminated together. Source buffer names also restrict applicability: for
example multipart alignment is for `file_data`, not `http_client_body`, and
`http_raw_uri` does not acquire a plus mark. Special characters or multipart
syntax alone never explain a pair. An unrelated remaining mismatch stays
unmarked. This is a diagnostic event adapter; it does not change library
conversion or ordinary matching. `detection_filter` alone needs no re-evaluation:
a single transaction cannot reach Snort's rate condition.

Percent alignment preserves the original cookie for rules using
`http_raw_cookie`, while still aligning normalized headers and bodies.
Rules without a raw-cookie condition receive the decoded cookie. A raw-cookie condition
does not disable explanations for other buffers in the same rule.
Body alignments preserve rulec's existing chunk/compression decoding before
decoding percent escapes for `http_client_body`. A percent mark cannot restore
framing bytes and hide an unrelated body-decoding mismatch. Rules using
`file_data` preserve their body's percent escapes on both requests and
responses, even when a header or cookie in that rule needs percent alignment.
Multipart alignment supplies the extracted file buffer and preserves its
percent escapes too.

The limitation accepted in [the alignment design](https://github.com/aicers/rulec/issues/100)
is that re-evaluation uses one representation per rule when a rule reads the same
body through both `file_data` and `http_client_body`, or combines `http_cookie`
and `http_raw_cookie`. An otherwise explainable difference can therefore remain
unmarked and become an issue candidate. This can add a candidate, but cannot
remove one.

Disagreement alone does not fail. Wrong Snort version, any unloaded rule,
nonzero engine exit, missing output, changed archive/rules/bundle/networks or
reference target coverage **below half of all accepted rules** fails. The
coverage denominator includes generation failures, even if every generated
probe matched. Exactly half passes. This is another initial, unmeasured
threshold. Conversion failure skips only this differential with a reason;
ET and Snort retain independent results and failures.

### Snort publication and issue keys

For this source, public reports use an allowlist: SID/revision, counts,
classifications, marks, rejection/failure reasons, versions and run URLs.
Unidentified rejected inputs retain a `null` SID slot for counting; their source
line/path is not published. Snort reports omit compilation timing, database
size and content digests. Rules (including `msg`), converted rules, generated
traffic, records, raw Snort output and signed URLs stay in `daily-work` and
never enter artifacts, summaries, logs or issues.

`snort-differential.json` and `snort-reduction.json` join the existing public
reports. A Snort rule is an issue candidate if **any** mismatched pair remains
unmarked, even if another pair of that rule is explained. The publishing code
shares one limit of 20 with ET, including earlier attempts of the same run.
Only default-branch schedules publish; PR/manual runs report candidates.
Snort's durable marker includes the source:

```text
<!-- rulec-differential:source=snort_community;sid=123456;rev=7 -->
```

Existing ET markers below remain recognized unchanged. Both open and closed
issues suppress the same source/SID/revision; a new revision is a new key.
Snort issue bodies include only the allowed metadata, aggregate pair counts and
marks. They never include ET-style messages, tuples or field evidence.

## Reference engine and public corpus

The reference engine is Ubuntu 24.04's apt package
`suricata=1:7.0.3-1build3`; the runner verifies `suricata -V` reports exactly
`7.0.3`. [The overrides](../.github/daily/suricata.yaml) replace EVE
output settings and disable Ubuntu's system command socket: offline replay
needs no control socket or permission to write under `/var/run`.
`--set vars.address-groups.HOME_NET=...` preserves all
sibling default variables. Both engines use the unchanged 7.0.3 defaults
`192.168.0.0/16`, `10.0.0.0/8`, `172.16.0.0/12`. The report checks that the
archive SHA-256 agrees across both stages. Before replay, the Python tool
reads `suricata --dump-config` with the same configuration arguments used
for replay, validates its effective HOME_NET and records those networks for
the Rust comparison to check against its matcher configuration.
Suricata's rules come from the exact archive bytes converted by rulec,
using the same included-file scope. No updater or extra rule source runs.
`--init-errors-fatal` rejects partial signature loading. `-k none` disables
packet checksum validation for offline captures, not protocol inspection.

[The manifest](../.github/daily/pcaps.json) records URLs, SHA-256, provenance,
redistribution terms, and record kind/direction for every pcap. Captures
are checked before replay; a changed digest is never used.

HTTP requests, DNS, SSH, and TLS use existing public captures pinned to a
commit of OISF's `suricata-verify`, under its
[MIT license](https://github.com/OISF/suricata-verify/blob/923478ed7df163c6b126a07e841bc38ecba045d8/LICENSE.txt).
Follow the notice's copyright/permission requirements if redistributing
them. These captures remain temporary downloads, outside artifacts and git.
Their bytes are unmodified. The manifest identifies each capture's protocol
and direction.

### Known deviation: synthetic HTTP response coverage

The issue requires existing public captures and prohibits fixtures made to
fill scopes. HTTP response coverage still uses the Apache-2.0
`protocol-probes.pcap` generated by
[make_probes.py](../.github/daily/make_probes.py). This is an explicit
unfulfilled requirement, not evidence of coverage by real captured traffic.
The existing public captures tested during review produced response alerts
only for rules rejected by the current converter, so removing the probe
would leave the required accepted-response scope empty. Changing converter
support to admit those alerts is outside this workflow's scope.

The fixed probe was originally constructed against the then-current ET
rules: its `curl53` user agent, `example.top` DNS query, `Burp proxy error`
response body, and nested SSH banner deliberately exercise known signature
conditions. Its bytes remain fixed; it is not regenerated to chase later
upstream rule changes. It also contributes request, DNS and SSH traffic;
its observations retain the separate `protocol-probes` pcap identity in
results and issues. The independent public captures above add coverage
from existing traffic. The probe's response observation must be replaced
by a suitable existing public capture to remove this deviation.
CI downloads the probe at the PR head revision; local replay can use its
bundled copy. Neither this probe nor the downloaded captures enter artifacts.

Coverage is measured afresh each run: an accepted ET rule must actually alert in
Suricata in each of these five scopes: HTTP request, HTTP response,
TLS certificate response (`subject.joined`/`issuer.joined`), SSH server
software (`server.software`), and DNS. Checking only the SSH protocol
version does not establish server software coverage. Each scope lists
the observed accepted SIDs and their classifications. A direction-neutral
SSH rule only establishes server
coverage when a Suricata alert is oriented from server to client; a
client-banner alert cannot establish that scope. Similarly, a neutral
HTTP `file.data` rule establishes request or response coverage only when
an alert is observed in that direction. An unknown alert direction
establishes neither side for these neutral rules. A scope with accepted
rules but no observed Suricata alert fails the run. If all source rules
for a scope were rejected, the result's `no_comparable_rules` and run
summary instead report **견줄 규칙 없음** (no comparable rule) with every
rejected SID and its actual conversion reason, without adding a missing scope or
failing the run. Source option names (including legacy
buffer names, HTTP PCRE buffer flags and `urilen`), flow direction,
accepted fields, and rejection IDs from
the same archive determine this distinction anew, without special cases
for a scope or source version. A PCRE `H` (header) flag counts toward
HTTP response under `flow` `to_client` or `from_server` and toward HTTP
request otherwise; `urilen` counts toward HTTP request. Quoted messages
and content are not syntax.
An absent or unrecognized scope without rejected candidates still fails.
Adding pcaps cannot fill a scope whose source rules are all rejected;
converter support must first be addressed in a separate reviewed change.
More corpus entries can be added
in a normal reviewed PR, with provenance, licensing and checksum.

## Record extraction: every field's provenance

Suricata 7.0.3 is also the public pcap decoder. Its EVE protocol events
become actual `giganto-client` `Http`, `Dns`, `Tls`, `Ssh`, and `Conn`
records, which are passed through the library's existing `Event`
implementations. This intentionally shares protocol parsing with the
reference engine; the comparison tests conversion and matching, not an
independent packet parser. EVE fields follow the
[7.0.3 EVE format](https://docs.suricata.io/en/suricata-7.0.3/output/eve/eve-json-format.html).
No values are inferred from a signature or from whether it alerted.

Each protocol event emits one record; every EVE `flow` emits one `Conn`.
The final EVE flow record supplies client/server orientation for all
records and alerts sharing its `flow_id`. A missing final flow record uses
the event tuple, and unavailable values remain empty. The identity is
`(pcap name, EVE flow_id, sid)`, retaining the oriented five-tuple in
results. Distinct flows reusing a five-tuple remain distinct. Transactions
and repeated alerts within one flow collapse to the specified flow unit.

“Empty” below means `""`, `[]`, `0` or `false`, according to the existing
record type. Unknown protocols and unparseable or out-of-range times also stay empty.
The example separately tracks unavailable fields, including
derived dependencies, so those placeholder values do not hide extraction
limits. A supplied empty value is distinguished from an unavailable one.

### Common fields of the five kinds

<!-- Tables keep each field/source mapping on one row. -->
<!-- markdownlint-disable MD013 -->
| Record field | Source or empty |
| --- | --- |
| `orig_addr`, `orig_port` | Final EVE flow `src_ip`, `src_port` |
| `resp_addr`, `resp_port` | Final EVE flow `dest_ip`, `dest_port` |
| `proto` | EVE flow protocol: TCP=6, UDP=17, ICMP=1, IPv6-ICMP=58; others empty |
| `start_time` | `flow.start`, UTC Unix nanoseconds |
| `duration` | `flow.end - flow.start`, nanoseconds |
| `orig_pkts`, `resp_pkts` | `flow.pkts_toserver`, `flow.pkts_toclient` |
| `orig_l2_bytes`, `resp_l2_bytes` | Empty; EVE byte counters are not layer-2 byte counts |
<!-- markdownlint-enable MD013 -->

### Columns that are not rule fields

The daily check extracts only the five kinds above; rulec also reads `Smb`,
`Rdp`, `Ldap`, `Kerberos`, `Ntlm`, `DceRpc` and `Ftp` records, but no public
rule is converted into a rule of those kinds.

EVE has no value for the columns below, so they always hold the value that
means unknown. They are not rule fields: no rule can use them, and they are
never counted among the unavailable fields.

| Record | Column | Value |
| --- | --- | --- |
| `Conn` | `continued` | `false` |
| `Conn` | `orig_missed_bytes`, `resp_missed_bytes` | `0` |
| `Http` | `file_sha256` | `[]`, because `filenames` is always empty |
| `Http` | `omitted_files` | `0` |
| all five | `origin` | `input_port` `""`, `channel_vlan` and `vlan` `null` |

### Conn

| Record field | Source or empty |
| --- | --- |
| `service` | EVE `app_proto` |
| `conn_state` | Empty; EVE TCP state is not a Zeek connection state |
| `orig_bytes`, `resp_bytes` | Empty; EVE flow counters include headers |

### Http

<!-- Tables keep each field/source mapping on one row. -->
<!-- markdownlint-disable MD013 -->
| Record field | Source or empty |
| --- | --- |
| `method`, `uri` | `http.http_method`, `http.url` |
| `version` | `http.protocol` |
| `host`, `user_agent`, `referer` | Request `Host`, `User-Agent`, `Referer`; `http.hostname`, `http.http_user_agent`, `http.http_refer` are fallbacks when the header list is unavailable |
| `status_code` | `http.status` |
| `response_len` | `http.length` (received response body length), when representable as `usize` |
| `request_len`, `status_msg` | Empty; EVE does not log the received request body length or response reason phrase |
| `username`, `password` | Empty |
| `cookie` | Request `Cookie` |
| `content_encoding`, `content_type`, `cache_control` | Request `Content-Encoding`, `Content-Type`, `Cache-Control`; response headers never fill these fields |
| `filenames`, `mime_types`, `body`, `state` | Empty; EVE does not provide complete body bytes |
| `request_header_names` | `http.request_headers[].name`, preserving case and order |
| `accept`, `connection` | Request `Accept`, `Connection` |
| `accept_encoding`, `accept_language`, `pragma` | Request `Accept-Encoding`, `Accept-Language`, `Pragma` |
| `uri.normalized`, `host.normalized` | Existing rulec normalization of `uri`, `host` |
| `uri.path`, `uri.query` | Existing rulec split of `uri` |
| `body.request`, `body.response` | Empty, because `body` is empty |
| `header_names.joined`, `header_block` | Existing rulec derivation from request names and the supported request header values above |
<!-- markdownlint-enable MD013 -->

EVE HTTP logging enables `dump-all-headers: both`. Header values come only
from `http.request_headers` and are matched by name ignoring ASCII case.
A complete request header list establishes that an absent header has an
empty value; it is not an extraction limit. A missing list, malformed entry,
or duplicate values that a scalar record cannot preserve remain marked
incomplete, including dependent derived fields. Unknown header values still
follow the library's `header_values_partly_missing` diagnostic.
`Content-Length` is a declared length, not evidence of how many request
body bytes were received; it does not fill `request_len` (chunked, truncated
and incomplete messages would otherwise get invented lengths).

### Dns

<!-- Tables keep each field/source mapping on one row. -->
<!-- markdownlint-disable MD013 -->
| Record field | Source or empty |
| --- | --- |
| `query` | `dns.rrname`, or first `dns.queries[].rrname` in response |
| `answer` | Answer section only: `Dns::answer_texts()` from imported `dns.answers[].rdata` strings |
| `trans_id` | `dns.id` |
| `qtype` | `rrtype` of query (or first response query): A, NS, CNAME, SOA, PTR, MX, TXT, AAAA, SRV, ANY, or a numeric string; others empty |
| `rcode` | `dns.rcode`: NOERROR=0, SERVFAIL=2, NXDOMAIN=3, numeric string; others empty |
| `ttl` | Answer section only: `Dns::answer_ttls()` from `dns.answers[].ttl` representable as u32 |
| `rtt`, `qclass`, `aa_flag`, `tc_flag`, `rd_flag`, `ra_flag` | Empty |
<!-- markdownlint-enable MD013 -->

Each Suricata answer with a string `rdata` and a TTL representable as u32
becomes one answer-section resource record with `DnsRecordData::Text`
data and that TTL. Thus `answer` preserves the exact UTF-8 bytes of
`rdata`. The unused record name is empty and its type and class are zero.
If any item lacks either value or has an unrepresentable TTL, the whole
item is omitted and both `answer` and `ttl` are marked incomplete for
input-limit checks. A supplied empty answer array is complete; an absent
array is unavailable. Authority and additional sections stay empty, and
`ad_flag`, `cd_flag` and `edns` are not rule fields.

### Tls

<!-- Tables keep each field/source mapping on one row. -->
<!-- markdownlint-disable MD013 -->
| Record field | Source or empty |
| --- | --- |
| `server_name`, `version`, `serial` | `tls.sni`, `tls.version`, `tls.serial` |
| `ja3`, `ja3s` | `tls.ja3.hash`, `tls.ja3s.hash` when present |
| `subject_country`, `subject_org_name`, `subject_common_name` | Unique `C`, `O`, `CN` in `tls.subject` |
| `issuer_country`, `issuer_org_name`, `issuer_org_unit_name`, `issuer_common_name` | Unique `C`, `O`, `OU`, `CN` in `tls.issuerdn` |
| `validity_not_before`, `validity_not_after` | `tls.notbefore`, `tls.notafter`, Unix seconds; EVE dates without an offset are UTC |
| `subject_alt_name` | Empty |
| `alpn_protocol`, `client_cipher_suites`, `client_extensions` | Empty |
| `cipher`, `extensions`, `last_alert` | Empty |
| `ja4` | Empty; EVE 7.0.3 has no JA4, so it counts as an unavailable field |
| `subject.joined`, `issuer.joined` | Existing rulec joining of the certificate component fields |
<!-- markdownlint-enable MD013 -->

Certificate RDN parsing accepts only unambiguous comma-space separated
names. Escapes, multi-valued RDNs (`+`), duplicate components, and absent
components stay empty. Subject organizational units and other attributes
without a corresponding record field cannot be preserved. A joined name
that omits any such attribute is marked incomplete even when every
representable component is present. These are extraction limits, not
guessed certificate identities.

### Ssh

<!-- Tables keep each field/source mapping on one row. -->
<!-- markdownlint-disable MD013 -->
| Record field | Source or empty |
| --- | --- |
| `client`, `server` | `SSH-` + EVE `ssh.client/server.proto_version` + `-` + `software_version` |
| `cipher_alg`, `mac_alg`, `compression_alg`, `kex_alg`, `host_key_alg` | Empty |
| `hassh_algorithms`, `hassh`, `hassh_server_algorithms`, `hassh_server` | Empty |
| `client_shka`, `server_shka` | Empty |
| `client.proto`, `client.software`, `server.proto`, `server.software` | Existing rulec banner splitting of `client` and `server` |
<!-- markdownlint-enable MD013 -->

## Classification and failures

Each observed `(pcap, flow, sid)` is `equal`, `suricata_only`, or
`rulec_only`. A rule is `equal` when no pair differs, including a rule
that never fires. Otherwise it belongs to `suricata_only` if any pair is
Suricata-only and to `rulec_only` if any pair is rulec-only, so a rule
whose pairs disagree in both directions belongs to both classes. A rule's
`classification` in the result lists every class it belongs to, as do its
coverage entries, the run summary's per-scope listing and a filed issue's
classification field. The per-class rule counts count such a rule in each
of its classes, so they may add up to more than the number of compared
rules. Only mismatched pairs
need evidence in the result; they include pcap, flow ID, five-tuple, record
kind and, for rulec hits, the fields whose conditions were true.

A Suricata-only pair has an **input limit** mark if its rule satisfies the
library's exact `header_values_partly_missing` definition, or all candidate
records of that kind in the flow lack a field the rule uses. If no record
of that kind exists, all of its fields are unavailable. The public
`inspect_et_open_rule` API uses the converter's parser and header test;
`Rule::fields` exposes all used fields, including field references. No
per-rule meaning is guessed from an aggregate counter.

A rulec-only pair has a **threshold** mark when the original rule contains
`threshold` or `detection_filter`, which rulec ignores. Marks are aggregated
to the rule if any mismatched pair carries them. Alerts on rejected rules
are separate: counts and distinct SIDs per rejection reason. Repeated
alerts count individually there; they never become mismatches.

A download that fails with a server error (5xx), a timeout or a broken
connection is tried up to three times, and each new try is logged. Other
failures, a 4xx answer among them, count at once.

A source download/conversion/audit failure records that source's error,
continues the other sources and fails the run at the final status step.
An ET failure explicitly skips differential checks, records the reason
and still retains Sigma results. A pcap download/hash/replay failure
excludes only that pcap, records its reason, replays the rest and fails
the run. Wrong Suricata version, extraction errors, archive/HOME_NET
disagreement, or a coverage gap for accepted rules also fail. A scope whose
source rules were all rejected does not fail, with the rejection reasons
reported as described above. The final assertion prints the saved summary
to its job log before checking the exit status, so source errors, excluded
pcaps and coverage gaps are visible in the failed step's logs as well as the run
summary and artifacts. **Disagreement alone
does not fail the run.**

Pinned Suricata installation runs separately from build prerequisites and may
fail without stopping conversion or the Snort comparison. The ET replay records
a missing executable or wrong version as its own failure; final status still
fails while retaining the other sources and Snort results.

## Artifacts, issue filing and follow-up

The `daily-results` artifact contains only source reports,
`conversion.json`, `changes.json`, `differential.json`,
`snort-differential.json`, `snort-reduction.json`, `status.json`, and
`summary.md`; public-repository retention is the maximum 90 days.
`$GITHUB_STEP_SUMMARY` shows model/rejection counts, differential counts,
coverage SIDs, excluded pcaps and failure/skip reasons. Archives, original
or converted rules, serialized bundles, records, pcaps and raw Suricata
logs are never uploaded. In particular, signatures printed in Suricata
error logs never enter public artifacts or console logs.

The read-only planning job writes candidate Korean issue titles and
bodies to `daily-issue-plan`. The publishing job alone has `issues: write`,
and runs only for a schedule on the default branch. Manual and PR runs
only plan. It queries all issues (open **and** closed, excluding PRs),
checks again immediately before each creation, verifies the created
issue with a structured read, and creates at most 20 issues. Retries
sharing the same run URL subtract
issues already created by that run, including closed issues, from its
quota. Artifact uploads replace the earlier attempt of the same run.
The durable key is this exact HTML comment:

```text
<!-- rulec-differential:sid=123456;rev=7 -->
```

Keep the marker when editing an issue. Closing an issue does not permit a
new issue for the same SID/revision; a different revision is a different
key. Equal or marked rules are excluded. Candidates beyond 20 are listed
as deferred and reconsidered on the next run. Bodies contain only SID,
revision, message, classification, mismatched pcaps/flows, run URL and
source/rulec versions; no original or converted signature is included.
`daily-filed-issues` records creation URLs. Failures retain any completed
creation results, and a retry re-reads existing keys.

A maintainer investigates each issue and fixes the converter or proposes
a blocklist change through a normal PR. This workflow does neither and
does not merge anything.

## Local replay and validation

On Ubuntu 24.04, install CMake/Boost as in the README, plus the pinned
Suricata package and Docker (with `linux/amd64` support). The Snort command
builds the pinned image and downloads only the locked APKs. From the repository
root:

```sh
sudo apt-get install -y suricata=1:7.0.3-1build3
python3 -m unittest discover -s .github/daily -p 'test_*.py'
cargo test
cargo build --release --example daily --features endpoint,yara
daily_input=$(mktemp -d)
trap 'rm -rf "$daily_input"' EXIT
python3 .github/daily/run.py download --work "$daily_input"
target/release/examples/daily convert "$daily_input" daily-results
python3 .github/daily/run.py yara --work "$daily_input"
python3 .github/daily/run.py suricata --work "$daily_input"
target/release/examples/daily compare "$daily_input" daily-results
python3 .github/daily/run.py snort --work "$daily_input"
python3 .github/daily/run.py finish
python3 -c 'import json; raise SystemExit(int(json.load(open("daily-results/status.json"))["failed"]))'
```

Use new work/output directories for a fresh run, or remove prior local
results first. `--work`/`--output` select those directories on the Python
commands; pass the same paths as positional arguments to the Rust tool.
Local `finish` reports an initial baseline unless GitHub workflow
credentials/context are explicitly provided. Local replay never files
issues. The Python test suite uses a fake API for every issue write and
fake downloads for failure tests; the Rust example tests include
accounting, source failures, record extraction, pair/rule classification,
marks, rejected alerts and missing coverage. All are offline.

Release mode keeps vectorscan compilation optimized for full upstream
archives. The standard Rust format, clippy and doc commands in `AGENTS.md` also
apply. `cargo test` includes the example's tests via `test = true`.
`markdownlint-cli2` checks this documentation. Remote PR run URLs and their
actual counts belong in the PR body after the pipeline runs; they cannot
be asserted from a local replay.

## Endpoint summaries

The daily example builds with `--features endpoint`. Each SigmaHQ source report
includes `endpoint_summary` beside the conversion summary. Its retained counts
by Giganto kind plus the number of entries across all rejection reasons must
equal the number of converted input rules; the example fails on any mismatch.
The visible daily report also includes this endpoint summary, including rejection
identities. The conversion summary is preserved if endpoint conversion fails.
This accounts for endpoint targeting separately from upstream conversion.

## YARA-Forge core and benign files

The sixth source downloads `yara-forge-rules-core.zip` from the latest
`YARAHQ/yara-forge` GitHub release. An API `digest`, when present, must
match SHA-256. The fixed download clock is passed to version inspection;
conversion runs separately. The audit counts declarations directly in the
archive (including private rules, excluding includes), then requires
`input = accepted + retained private + dropped`. Reports include rejection
counts, conversion seconds, whole-bundle `compile_time` seconds and changes
from the scheduled baseline. Fixed download categories preserve TLS,
certificate, TCP, HTTP, missing-asset and digest-mismatch failures through
the source report and summary without publishing raw diagnostics.

For every retained rule, including private dependencies, the preceding
top-level repository header's `LICENSE` text is classified as DRL 1.1, BSD, Apache
2.0, GPL-3.0, MIT or `unknown`. Classification recognizes short license
identifiers case-insensitively (including Apache 2.0/Apache-2.0, GPLv3
and common BSD names), known headings and standard grant/redistribution
wording in the
primary heading or opening grant. Later third-party notices do not determine
the primary license. Duplicate rule IDs retain the first declaration's
repository and license context, matching conversion. Top-level block comments
with a `Repository:` field before a `LICENSE` marker start a new context even
when decorative or descriptive lines precede those fields. Fields occupy their
own lines after removing decorative stars and whitespace; incidental prose
mentions are not fields. Headers whose first nonempty line is `YARA Rule Set`
or starts with `Repository:` also reset context when fields are missing,
including the short `/* Repository: ...` form. Repository fields inside license
text, line comments, rule-body comments and strings do not change context.
Every new header resets it: missing repository or license information uses
`unknown` for that field instead of inheriting it.
Unversioned Apache/GPL, LGPL-3.0, AGPL-3.0 and Apache License 1.1
remain unknown. Missing text is unknown. Counts and baseline
changes are reported; unknown licenses do not discard rules. Repository
and license-text hash identify unknown-license candidates. Conditions that
compare string match counts with constants at least the scanner's shared
1,000-match limit are reported, including reversed comparisons, integer and
floating-point arithmetic, bitwise operations, unary minus, parentheses,
hexadecimal and KB constants and loops over strings. Both match-count aliases
and fixed numeric thresholds bound by `with` are resolved, including alias
chains and supported arithmetic on numeric bindings. Declarations are evaluated
in lexical order with nested scopes and name shadowing. All six comparison
operators and either operand order are checked. Sums of counts and bindings to
other values are not treated as count aliases. Expressions depending on file
contents, loop variables or external values are not constants, including when
bound through `with`.
Arithmetic overflow and division by zero do not produce findings.
Shifts follow YARA-X: left shifts discard high bits, signed right shifts
extend the sign, and shifts by 64 or more yield zero.
File-size comparisons do not count.
These findings also do not discard rules or fail the run.

The benign corpus is the official `mcr.microsoft.com/dotnet/sdk` image,
pinned to a Linux amd64 manifest digest in `.github/daily/yara.py` (`IMAGE`).
Docker pulls that exact digest, creates a disposable container and exports
its filesystem without starting it. Every DLL and PowerShell
`.ps1`, `.psm1`, `.psd1` file, including links resolved inside the archive,
is scanned with the day's complete bundle.
DLLs use their first 128 KiB. PowerShell BOM encodings are first converted
to UTF-8 without the BOM, then limited to the last complete character
within 128 KiB. Enough encoded input is retained to fill that decoded
prefix; malformed input encountered during decoding fails the file.
Each scan has a five-second deadline. The report
records the image digest, counts for both file kinds, and matching IDs,
complete authors, logic hashes, paths and counts.

To update the image, select an official SDK tag, query its manifest at
`mcr.microsoft.com/v2/dotnet/sdk/manifests/TAG`, select the Linux amd64
manifest digest and replace `IMAGE` in a reviewed PR. Run the offline tests
and the PR daily check, inspect both nonzero file counts and all findings,
and record the new digest and results in the PR. A missing pinned image is
a failure; the job never substitutes a tag or another digest.

Download, version, conversion, accounting and whole-bundle compilation
failures fail the source. Image acquisition/export, an empty DLL or
PowerShell corpus, any file read/decode/scan error or timeout fail the
benign check. File errors are collected by path while the remaining files
continue to be scanned. Absolute links resolve against the image root;
unresolvable links fail extraction and report their image path. Source failure
skips only its benign check, with a reason.
ET, Snort and other source failures preserve YARA candidates and results.

Known limitations: there is no deadline for the complete corpus scan, and
symbolic links in intermediate path directories are not resolved.

YARA issues use `<!-- rulec-yara:KIND:SHA256 -->`, with kinds `benign`,
`cap`, `license`. The first two hash the rule ID and metadata `logic_hash`,
falling back to rule-text SHA-256 only when absent. Repository commit/date
changes therefore do not repeat an issue. License issues hash repository
and license-text hash. Open and closed issues both suppress duplicates.
Existing ET/Snort markers remain recognized. All sources share the limit
of twenty issues per run, including reruns. Only default-branch scheduled
runs publish; PRs produce a candidate plan. Complete authors are inside
JSON code fences to prevent mentions, with backticks escaped. Issue titles
distinguish rules by marker digest (benign), ID (cap), or repository (license).
Issues and summaries show total path counts and at most ten paths within a
4,096-character JSON path budget per finding; full lists remain in the
report artifacts. The entire run summary is bounded to 1,048,576 UTF-8
bytes. Within that limit, existing source reports keep their full lists
and original JSON formatting, including one-line classification counts.
Only oversized summaries shorten lists: YARA lists first, longest first,
then other lists, retaining counts, complete sampled entries and omitted
counts. If still oversized, individual strings over 2,000 characters are
marked as truncated; sampled authors remain complete. The final fallback
points to the artifacts and preserves source results, versions, failure
reasons and the image digest. Full artifacts and issue markers are unchanged.
A publication failure is
recorded by marker in `issues.json`; remaining planned candidates are tried
before the issue job fails.

Public outputs contain only IDs, authors, logic hashes (or fallback
hashes), discard reasons, counts, times, versions, run URLs, repositories,
license URLs/kinds/text hashes, image digest and file paths. Source text,
archives, serialized bundles and image files stay in temporary storage and
are deleted after execution. Compiler diagnostics are never published.

For a local run, build `cargo build --release --example daily --features
endpoint,yara`. Use an external temporary directory for inputs, download
sources with `run.py download --work DIR`, convert with
`target/release/examples/daily convert DIR daily-results`, then run
`python3 .github/daily/run.py yara --work DIR`. Remove `DIR` afterwards.
Docker must be available; no container is executed. Orchestration fixtures
run without network or containers using
`python3 -m unittest discover -s .github/daily -p 'test_*.py'`; Rust audit
fixtures run with `cargo test --example daily --features yara`.
