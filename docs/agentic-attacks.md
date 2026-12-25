# Agentic attack detections

`convert_agentic_attack_detections(zip, release_name, blocklist)` converts
rules from an unmodified GitHub source zip of
[ThreatDefence/agentic-attack-detections][upstream].
`read_agentic_attack_version(zip, release_name)` inspects the same input.
Both are offline. Accepted Sigma and Suricata rules have source
`agentic_attack_detections` and model `AgenticAttackSignature`, with source
IDs, severity and the existing converters' metadata preserved. No ET
category classification is applied. Experimental Sigma rules are inputs.
The existing Sigma policy skips `deprecated` and `unsupported` statuses.

## Archive and selection contract

The archive must have a single wrapper directory, a 40-character hex
commit SHA in its zip comment, and one identical extended UTC mtime on
**every** entry, including unselected entries and directories. Missing or
inconsistent metadata is an error; DOS timestamps are never a fallback.
This is the same timestamp reader used for SigmaHQ emerging threats.
The order key is that commit's UTC date, never a tag or download time.
`release_name` preserves a caller-supplied tag and displays it as
`<tag> (<date>)`. Without a tag, display is `main@<short-sha> (<date>)`.
The daily report separately preserves the complete commit SHA.

[Source selection data](../data/agentic-attack-detections.json) selects
repository-relative `**/sigma/**/*.yml`, `**/sigma/**/*.yaml` and
`**/suricata/*.rules`, after removing the wrapper directory. Any directory
component named `generated`, `lab`, `tests`, `deploy` or `waf` excludes its
entire subtree. Parent names such as `frameworks`, `behaviors` and
`general` have no special meaning. Suricata files must be directly in a
`suricata` directory; Sigma subdirectories can have any depth.

The stable path/content digest includes all selected rule files and the
unchanged `iocs/indicators.csv`, if present, using repository-relative
paths. Invalid CSV bytes still participate. Wrapper names and member
ordering do not affect it: tag and main archives for the same commit have
the same digest. Changing only the CSV changes the digest. Selected
members and CSV share a 512 MiB expansion budget. Damaged zip members are
archive errors, including a CSV whose bytes cannot be decompressed.

Sigma rules use the SigmaHQ mapping, which includes macOS
`process_creation` and `file_event`. Sigma correlations report
`correlation_rule`, unmapped macOS logsources `no_input_kind_macos`, and
other unmapped logsources `no_input_kind`. Suricata flowbits report
`needs_state`; thresholds and detection filters use the existing ET
output-limit contract. Other conversion and compilation exclusions keep
the existing reason keys. Accounting keys are Sigma repository paths or
Suricata repository paths followed by their first physical line number.
The original Sigma ID or Suricata SID remains `source_rule_id`.

## Generated address rules and indicators

Only address-only `ip` rules in `**/suricata/*-ip.rules` are candidates for
replacement by indicators. Every literal IP in their bracket lists must
occur with the same spelling in a CSV `ipv4` or `ipv6` row. Variables are
ignored. A negation, CIDR, literal outside a list, payload/state condition
or other semantic restriction keeps the ordinary rule path. File names
alone never remove a rule. Matching uses the complete, successfully
parsed CSV before confidence, expiry and indicator safety filtering.

Fully covered candidates report `generated_from_indicators`. Candidates
with a missing address report
`ConversionSummary.address_rules_not_in_indicators` and proceed through
ordinary conversion. Missing CSV or a whole-file header/encoding/syntax
failure removes no candidates, counts all candidates as unverified and
still allows rule conversion. A CSV value error affects only its row.
Malformed CSV cannot contribute even an earlier, readable address to
elision. Missing CSV contributes no bytes to the digest.

The [indicator adapter](indicators.md#agentic-attack-source-adapter) returns
`Extraction` from either CSV or source zip bytes and a fixed UTC date.
Indicator errors are independent of rule errors. The daily job reports
both summaries, their changes against the previous successful scheduled
run, commit/tag, rulec version, evaluation date and unverified address
rule count. No general-purpose public indicator feeds are downloaded.

## Reproducing a release conversion

The implementation was checked against the latest release observed on
2026-12-07: `v2.14.0`, commit
`cef26ab9a9203fdf81360689cb0d281233f34ab7`, with evaluation date
`2026-12-07` (UTC). Its commit date is `2026-12-06`.
Run the following from the repository root. The download, pin information
and reports remain temporary; the command verifies the exact zip SHA-256
and commit before conversion. Build prerequisites are in [README](../README.md).

```sh
work=$(mktemp -d)
export RULEC_AGENTIC_WORK="$work"
trap 'rm -rf "$work"' EXIT
python3 - <<'PY'
import hashlib
import io
import json
import os
from pathlib import Path
import urllib.request
import zipfile

work = Path(os.environ['RULEC_AGENTIC_WORK'])
tag = 'v2.14.0'
commit = 'cef26ab9a9203fdf81360689cb0d281233f34ab7'
sha256 = '6aa3be40ac2639b9e1625baa4c2fdda2aff4a10c083a576695d826692446ad48'
today = '2026-12-07'
base = 'https://github.com/ThreatDefence/agentic-attack-detections'
raw = urllib.request.urlopen(f'{base}/archive/refs/tags/{tag}.zip').read()
assert hashlib.sha256(raw).hexdigest() == sha256, 'archive changed'
with zipfile.ZipFile(io.BytesIO(raw)) as archive:
    assert archive.comment.decode('ascii') == commit, 'commit changed'
(work / 'source.zip').write_bytes(raw)
(work / 'sources.json').write_text(json.dumps([{
    'source': 'agentic_attack_detections', 'path': 'source.zip',
    'version': tag, 'utc_date': today, 'error': None,
}]))
(work / 'pin.json').write_text(json.dumps({
    'tag': tag, 'commit': commit, 'zip_sha256': sha256, 'utc_date': today,
}))
PY
cargo run --example daily -- convert "$work" "$work/results"
python3 - <<'PY'
import csv
import io
import json
import os
from pathlib import Path
import zipfile

work = Path(os.environ['RULEC_AGENTIC_WORK'])
report = json.loads((work / 'results/conversion.json').read_text())[0]
assert report['error'] is None, report['error']
assert report['indicator_error'] is None, report['indicator_error']
rules, indicators = report['summary'], report['indicator_summary']
accepted = sum(rules['accepted'].values())
dropped = {k: len(v) for k, v in rules['dropped'].items()}
assert report['input_count'] == accepted + sum(dropped.values())
with zipfile.ZipFile(work / 'source.zip') as archive:
    path = next(p for p in archive.namelist()
                if p.endswith('/iocs/indicators.csv'))
    rows = list(csv.DictReader(io.StringIO(archive.read(path).decode())))
assert len(rows) == (sum(indicators['accepted'].values())
                     + sum(n for _, n in indicators['discarded']))
print(json.dumps({
    'pin': json.loads((work / 'pin.json').read_text()),
    'source_version': rules['source_version'],
    'rulec_version': rules['rulec_version'],
    'rule_inputs': report['input_count'], 'accepted': accepted,
    'dropped': dropped,
    'generated_ip_drops': dropped.get('generated_from_indicators', 0),
    'unverified_address_rules': rules['address_rules_not_in_indicators'],
    'indicator_rows': len(rows), 'indicator_counts': indicators['accepted'],
    'indicator_discards': indicators['discarded'],
}, ensure_ascii=False, indent=2))
PY
```

The daily example independently counts selected rules, checks accounting,
recompiles retained rules and verifies rule and indicator bundle round
trips. To observe a new latest release, first inspect
`https://api.github.com/repos/ThreatDefence/agentic-attack-detections/releases/latest`
and record its `tag_name`, source-zip comment, zip SHA-256 and evaluation
date, then replace all four pins above. Never use a release asset as a
substitute for the tag source zip: assets may omit Sigma rules.

[upstream]: https://github.com/ThreatDefence/agentic-attack-detections
