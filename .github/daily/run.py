#!/usr/bin/env python3
"""Network/process boundary for the offline Rust example; standard library only."""
import argparse
from datetime import datetime, timezone
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import socket
import ssl
import subprocess
import tarfile
import time
import urllib.error
import urllib.request
import urllib.parse
import zipfile

import snort
import yara

HERE = Path(__file__).resolve().parent
HOME_NET = ["192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12"]
ARTIFACT = "daily-results"
# How long to wait, in seconds, before the second and the third try of a download.
RETRY_WAITS = (5, 20)
KEY_PATTERN = re.compile(r"<!-- rulec-differential:(?:source=(?:et_open|snort_community);)?sid=\d+;rev=(?:\d+|None) -->")
SNORT_DOWNLOAD_FAILURES = {
    "tls": "TLS handshake failed: the peer may not accept TLS 1.3 and the post-quantum key exchange X25519MLKEM768",
    "certificate": "Snort Community certificate verification failed",
    "tcp": "Snort Community TCP connection failed",
}


def save(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n")
    temporary.replace(path)


def load(path):
    return json.loads(Path(path).read_text())


def failure_reason(error):
    if isinstance(error, urllib.error.HTTPError):
        return f"HTTP {error.code} ({error.reason})"
    if isinstance(error, urllib.error.URLError):
        return f"network error: {error.reason}"
    return f"{type(error).__name__}: {error}"


def download_causes(error):
    """Read wrapped causes without exposing their messages to the caller's output."""
    cause = error.reason if isinstance(error, urllib.error.URLError) else error
    chain, seen = [], set()
    while cause is not None and id(cause) not in seen:
        seen.add(id(cause))
        chain.append(cause)
        cause = getattr(cause, "__cause__", None) or getattr(cause, "__context__", None)
    return chain


def identified_tls_failure(error):
    return any(isinstance(c, ssl.SSLError) or any(word in str(c).lower() for word in ("handshake", "protocol_version", "no common group")) for c in download_causes(error))


def snort_download_failure(error):
    """Classify without publishing exception text or a signed redirect URL."""
    if isinstance(error, urllib.error.HTTPError):
        return None  # HTTP failures retain the existing download-failure behavior.
    chain = download_causes(error)
    message = " ".join(str(c) for c in chain).lower()
    if any(isinstance(c, ssl.SSLCertVerificationError) for c in chain) or any(word in message for word in ("certificate verify failed", "certificate verification failed", "certificate_verify_failed")):
        return "certificate"
    if identified_tls_failure(error):
        return "tls"
    if any(isinstance(c, (socket.gaierror, ConnectionRefusedError, TimeoutError)) for c in chain):
        return "tcp"
    # An opaque socket failure cannot establish whether TCP or TLS failed.
    return "tls"


class PublicDownloadRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, new_url):
        redirected = super().redirect_request(request, response, code, message, headers, new_url)
        if redirected is not None and urllib.parse.urlsplit(new_url)[:2] != urllib.parse.urlsplit(request.full_url)[:2]:
            redirected.remove_header("Authorization")
        return redirected


def is_temporary(error):
    """Whether a download that failed with `error` may succeed if it is tried again."""
    if isinstance(error, urllib.error.HTTPError):
        return error.code >= 500
    if isinstance(error, urllib.error.URLError):
        error = error.reason
    return isinstance(error, (TimeoutError, ConnectionError, ssl.SSLEOFError, http.client.IncompleteRead))


def fetch(url, token=None):
    """Download `url`, in up to three tries as long as the failure is a temporary one."""
    for wait in RETRY_WAITS:
        try:
            return fetch_once(url, token)
        except Exception as error:
            address = urllib.parse.urlsplit(url)
            if (address.hostname == "www.snort.org" or "/YARAHQ/yara-forge/" in address.path) and snort_download_failure(error) == "tls":
                if identified_tls_failure(error):
                    raise  # Identified handshake refusals never retry.
            if not is_temporary(error):
                raise
            # The query is left out: that of a download may carry a signature.
            address = urllib.parse.urlsplit(url)
            if "/YARAHQ/yara-forge/" in address.path:
                print(f"YARA-Forge download failed; trying again in {wait} s", flush=True)
            elif address.hostname == "www.snort.org":
                print(f"Snort Community download failed; trying again in {wait} s", flush=True)
            else:
                print(f"{address.hostname}{address.path}: {failure_reason(error)}; trying again in {wait} s", flush=True)
        time.sleep(wait)
    return fetch_once(url, token)


def fetch_once(url, token=None):
    github_api = urllib.parse.urlsplit(url)[:2] == ("https", "api.github.com")
    headers = {"User-Agent": "rulec-daily", "Accept": "application/vnd.github+json"} if github_api else {"User-Agent": "rulec-daily"}
    if token and github_api:
        headers["Authorization"] = "Bearer " + token
    opener = urllib.request.build_opener(PublicDownloadRedirect())
    with opener.open(urllib.request.Request(url, headers=headers), timeout=120) as response:
        return response.read()


def download_sources(work, get=fetch):
    work.mkdir(parents=True, exist_ok=True)
    sources = []
    for name in ("et_open", "sigma_hq", "sigma_hq_emerging", "agentic_attack_detections", "snort_community", "yara_forge"):
        item = {"source": name, "path": None, "version": None, "error": None}
        try:
            if name == "yara_forge":
                item["now"] = datetime.now(timezone.utc).isoformat()
                data = yara.download(get)
                path = work / "yara.zip"
            elif name == "et_open":
                base = "https://rules.emergingthreats.net/open/suricata-7.0.3/"
                item["version"] = str(int(get(base + "version.txt").strip()))
                data = get(base + "emerging.rules.tar.gz")
                path = work / "et.tar.gz"
            elif name == "snort_community":
                # Signed redirects and their errors are private, including retry diagnostics.
                item["now"] = datetime.now(timezone.utc).isoformat()
                data = get("https://www.snort.org/downloads/community/snort3-community-rules.tar.gz")
                path = work / "snort.tar.gz"
            elif name == "sigma_hq":
                release = json.loads(get("https://api.github.com/repos/SigmaHQ/sigma/releases/latest"))
                item["version"] = release["tag_name"]
                asset = next((a for a in release["assets"] if a["name"] == "sigma_all_rules.zip"), None)
                if asset is None:
                    raise ValueError("latest release has no sigma_all_rules.zip asset")
                data = get(asset["browser_download_url"])
                path = work / "sigma.zip"
            elif name == "agentic_attack_detections":
                release = json.loads(get("https://api.github.com/repos/ThreatDefence/agentic-attack-detections/releases/latest"))
                tag = release["tag_name"]
                if not isinstance(tag, str) or not tag.strip():
                    raise ValueError("latest agentic release has no nonempty tag_name")
                item["version"] = tag
                item["utc_date"] = datetime.now(timezone.utc).date().isoformat()
                data = get("https://github.com/ThreatDefence/agentic-attack-detections/archive/refs/tags/" + urllib.parse.quote(tag, safe="") + ".zip")
                path = work / "agentic.zip"
            else:
                commits = json.loads(get("https://api.github.com/repos/SigmaHQ/sigma/commits?path=rules-emerging-threats&per_page=1"))
                sha = commits[0]["sha"]
                if not re.fullmatch(r"[0-9a-fA-F]{40}", sha):
                    raise ValueError("invalid upstream commit SHA")
                item["version"] = sha
                data = get(f"https://github.com/SigmaHQ/sigma/archive/{sha}.zip")
                path = work / "emerging.zip"
            path.write_bytes(data)
            item["path"] = path.name
        except Exception as error:  # One source must not prevent the others.
            item["error"] = "YARA-Forge download failed" if name == "yara_forge" else "Snort Community download failed" if name == "snort_community" else "download failed: " + failure_reason(error)
            if name == "yara_forge":
                kind = (error.kind if isinstance(error, yara.DownloadFailure) else
                        "http" if isinstance(error, urllib.error.HTTPError) else
                        snort_download_failure(error) if isinstance(error, (urllib.error.URLError, OSError)) else "other")
                item["yara_download_failure"] = kind
            if name == "snort_community":
                kind = snort_download_failure(error)
                item["snort_download_failure"] = kind
                item["error"] = SNORT_DOWNLOAD_FAILURES.get(kind, item["error"])
        sources.append(item)
    save(work / "sources.json", sources)
    return sources


def checked_pcap(entry, work, get=fetch):
    url = entry["url"]
    if "{revision}" in url and not os.environ.get("SOURCE_REVISION"):
        data = (HERE / "pcaps" / Path(entry["bundled_path"]).name).read_bytes()
    else:
        url = url.format(repository=os.environ.get("SOURCE_REPOSITORY", "aicers/rulec"), revision=os.environ.get("SOURCE_REVISION", "main"))
        data = get(url)
    if hashlib.sha256(data).hexdigest() != entry["sha256"]:
        raise ValueError("pcap SHA-256 mismatch")
    path = work / (entry["name"] + ".pcap")
    path.write_bytes(data)
    return path


def included_et(name):
    while name.startswith("./"):
        name = name[2:]
    if not name.startswith("rules/"):
        return False
    name = name[6:]
    return ("/" not in name and name.endswith(".rules") and not name.startswith("threatview") and name not in {
        "emerging-retired.rules", "botcc.rules", "botcc.portgrouped.rules", "ciarmy.rules", "compromised.rules", "drop.rules", "dshield.rules", "tor.rules"})


def run_suricata(work, output, manifest=HERE / "pcaps.json", get=fetch, execute=subprocess.run):
    (output / "differential.json").unlink(missing_ok=True)
    reports = load(output / "conversion.json")
    et = next(r for r in reports if r["source"] == "et_open")
    if et["error"]:
        save(work / "pcap-runs.json", [])
        return  # Rust compare writes the explicit skip report.
    version = execute(["suricata", "-V"], capture_output=True, text=True, check=True).stdout.strip()
    print(version, flush=True)
    match = re.search(r"\bversion ([0-9.]+)\b", version)
    if not match or match[1] != "7.0.3":
        raise ValueError("expected exactly Suricata 7.0.3")
    archive = work / "et.tar.gz"
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    config = ["-c", "/etc/suricata/suricata.yaml", "--include", str(HERE / "suricata.yaml"), "--set", "vars.address-groups.HOME_NET=[" + ",".join(HOME_NET) + "]"]
    effective = execute(["suricata", *config, "--dump-config"], capture_output=True, text=True, check=True).stdout
    home_net = re.search(r"^vars\.address-groups\.HOME_NET = \[([^\]]*)\]$", effective, re.MULTILINE)
    if not home_net or [part.strip() for part in home_net[1].split(",")] != HOME_NET:
        raise ValueError("Suricata effective HOME_NET does not match the comparison networks")
    save(work / "suricata.json", {"version": match[1], "et_archive_sha256": digest, "home_net": [part.strip() for part in home_net[1].split(",")]})
    # Never extract archive paths. The same bytes used by rulec supply only the
    # documented included rule files to Suricata. These files remain ephemeral.
    rules = work / "suricata.rules"
    with tarfile.open(archive, "r:gz") as tar, rules.open("wb") as target:
        for entry in tar:
            if entry.isfile() and included_et(entry.name):
                with tar.extractfile(entry) as source:
                    target.write(source.read())
                    target.write(b"\n")
    runs = []
    for entry in load(manifest):
        item = {"name": entry["name"], "eve": None, "error": None}
        try:
            path = checked_pcap(entry, work, get)
            log = work / entry["name"]
            log.mkdir(parents=True, exist_ok=True)
            command = ["suricata", "--runmode", "single", *config, "--init-errors-fatal", "-S", str(rules.resolve()), "-r", str(path.resolve()), "-l", str(log.resolve()), "-k", "none"]
            result = execute(command, capture_output=True, text=True)
            # Suricata diagnostics may contain entire rejected signatures. Do not
            # copy them into results, console logs, or uploaded artifacts.
            if result.returncode:
                raise RuntimeError(f"Suricata exited {result.returncode}")
            item["eve"] = str((log / "eve.json").relative_to(work))
            if not (log / "eve.json").is_file():
                raise RuntimeError("missing EVE output")
        except Exception as error:
            item["error"] = str(error) if isinstance(error, (ValueError, RuntimeError)) else "pcap processing failed: " + failure_reason(error)
        runs.append(item)
        save(work / "pcap-runs.json", runs)


def indicator_delta(current, previous):
    after, before = current.get("indicator_summary"), previous.get("indicator_summary")
    if current.get("source") != "agentic_attack_detections":
        return None
    if not after or not before or current.get("indicator_error") or previous.get("indicator_error"):
        return {"comparison_unavailable": True, "error": current.get("indicator_error") or previous.get("indicator_error") or "이전 지표 요약이 없습니다."}
    def counts(summary, field):
        value = summary[field]
        return {json.dumps(k, ensure_ascii=False, sort_keys=True): v for k, v in value} if isinstance(value, list) else value
    def difference(field):
        a, b = counts(before, field), counts(after, field)
        return {key: b.get(key, 0) - a.get(key, 0) for key in sorted(a.keys() | b.keys())}
    return {"accepted_delta": difference("accepted"), "discarded_delta": difference("discarded"), "evaluation_date": {"before": previous.get("evaluation_date"), "after": current.get("evaluation_date")}, "source_sha256": {"before": before["source_sha256"], "after": after["source_sha256"]}}


def delta(current, previous):
    if previous is None:
        return {"first_run": True, "message": "직전 성공한 예약 실행 결과가 없습니다."}
    prior = {r["source"]: r for r in previous}
    changes = []
    for item in current:
        old = prior.get(item["source"])
        if item["error"] or not old or old["error"]:
            changes.append({"source": item["source"], "error": item["error"], "baseline_unavailable": not old or bool(old["error"]), "reason": item["error"] or (old or {}).get("error") or "원천의 이전 요약이 없습니다."})
            continue
        before, after = old["summary"], item["summary"]
        def counts(summary, field):
            return {k: len(v) if isinstance(v, list) else v for k, v in summary[field].items()}
        def changes_in(field):
            a, b = counts(before, field), counts(after, field)
            return {key: b.get(key, 0) - a.get(key, 0) for key in sorted(a.keys() | b.keys())}
        old_drop = {sid for ids in before["dropped"].values() for sid in ids}
        new_drop = {sid for ids in after["dropped"].values() for sid in ids}
        if item["source"] == "yara_forge":
            changes.append({"source":"yara_forge", "rulec_version":{"before":before.get("rulec_version"),"after":after.get("rulec_version")}, "source_version":{"before":before["source_version"],"after":after["source_version"]}, "accepted_delta": changes_in("accepted"), "dropped_delta": changes_in("dropped"), "newly_dropped_ids": sorted(new_drop - old_drop, key=lambda sid: sid or ""), "newly_accepted_ids": sorted(set(item["accepted_ids"]) - set(old["accepted_ids"])), "private_delta":item.get("private_count",0)-old.get("private_count",0), "license_delta":{k:item["licenses"].get(k,0)-old["licenses"].get(k,0) for k in sorted(item["licenses"].keys() | old["licenses"].keys())}})
            continue
        indicator_change = indicator_delta(item, old)
        changes.append({"source": item["source"], "source_commit": {"before": old.get("source_commit"), "after": item.get("source_commit")}, "indicators": indicator_change, "address_rules_not_in_indicators": {"before": before.get("address_rules_not_in_indicators", 0), "after": after.get("address_rules_not_in_indicators", 0), "delta": after.get("address_rules_not_in_indicators", 0) - before.get("address_rules_not_in_indicators", 0)}, "source_version": {"before": before["source_version"], "after": after["source_version"]}, "rulec_version": {"before": before["rulec_version"], "after": after["rulec_version"]}, "accepted_delta": changes_in("accepted"), "dropped_delta": changes_in("dropped"), "newly_dropped_ids": sorted(new_drop - old_drop, key=lambda sid: sid or ""), "newly_accepted_ids": sorted(set(item["accepted_ids"]) - set(old["accepted_ids"]))})
    return {"first_run": False, "sources": changes}


class Github:
    def __init__(self, repository, token):
        self.base = "https://api.github.com/repos/" + repository
        self.token = token

    def request(self, path, body=None):
        request = urllib.request.Request(self.base + path, data=None if body is None else json.dumps(body).encode(), headers={"Authorization": "Bearer " + self.token, "Accept": "application/vnd.github+json", "User-Agent": "rulec-daily", "X-GitHub-Api-Version": "2022-11-28"})
        with urllib.request.urlopen(request, timeout=120) as response:
            return json.load(response)

    def issues(self):
        # REST issues includes PRs. Exclude them; inspect open AND closed issues.
        result = []
        page = 1
        while True:
            items = self.request(f"/issues?state=all&per_page=100&page={page}")
            result.extend(i for i in items if "pull_request" not in i)
            if len(items) < 100:
                return result
            page += 1

    def create(self, title, body):
        created = self.request("/issues", {"title": title, "body": body})
        # Verify identity/type and persisted content after the write.
        verified = self.request("/issues/" + str(created["number"]))
        if "pull_request" in verified or verified["title"] != title or verified["body"] != body or "/issues/" not in verified["html_url"]:
            raise ValueError("created issue verification failed")
        return verified["html_url"]


def marker(rule):
    source = rule.get("source", "et_open")
    prefix = "source=snort_community;" if source == "snort_community" else ""
    if source == "yara_forge":
        return rule["marker"]
    return f'<!-- rulec-differential:{prefix}sid={rule["sid"]};rev={rule["rev"]} -->'


def issue_plan(rules, existing, limit=20):
    seen = {match.group(0).replace("source=et_open;", "") for issue in existing for match in KEY_PATTERN.finditer(issue.get("body") or "")}
    seen.update(match.group(0) for issue in existing for match in yara.KEY_PATTERN.finditer(issue.get("body") or ""))
    planned, deferred = [], []
    for rule in rules:
        key = marker(rule)
        if rule.get("source") == "yara_forge":
            eligible = True
        elif rule.get("source") == "snort_community":
            eligible = any(p["classification"] != "equal" and not p["marks"] for p in rule["pairs"])
        else:
            eligible = rule["classification"] != ["equal"] and not rule["input_limit"] and not rule["threshold"]
        if not eligible or key in seen:
            continue
        seen.add(key)
        (planned if len(planned) < limit else deferred).append(rule)
    return planned, deferred


def issue_body(rule, context):
    if rule.get("source") == "yara_forge":
        return yara.body(rule, context)
    if rule.get("source") == "snort_community":
        # Strict allowlist: no upstream message, signature, record, tuple or raw output.
        details = {"source": "snort_community", "sid": rule["sid"], "rev": rule["rev"], "classification": rule["classification"], "counts": {c: sum(p["classification"] == c for p in rule["pairs"]) for c in ("equal", "snort_only", "rulec_only")}, "marks": sorted({m for p in rule["pairs"] for m in p["marks"]}), "run_url": context["run_url"], "source_version": context.get("snort_source_version")}
        return marker(rule) + "\n\nSnort 3과 rulec의 판정이 다릅니다.\n\n```json\n" + json.dumps(details, ensure_ascii=False, indent=2) + "\n```\n"
    pairs = [{"pcap": pair["key"]["pcap"], "flow_id": pair["key"]["flow"], "classification": pair["classification"], "records": [{"five_tuple": e["tuple"], "kind": e["kind"], "true_fields": e["fields"]} for e in pair["evidence"]]} for pair in rule["pairs"]]
    # All values are serialized in a fence, avoiding incidental issue references
    # or Markdown injection from upstream msg values. No signature text is used.
    details = {"sid": rule["sid"], "rev": rule["rev"], "msg": rule["msg"], "분류": rule["classification"], "어긋난 쌍": pairs, "발견한 실행": context["run_url"], "원천 판": context["source_version"], "rulec 판": context["rulec_version"]}
    data = json.dumps(details, ensure_ascii=False, indent=2).replace("`", "\\u0060")
    return f'{marker(rule)}\n\nSuricata 7.0.3과 rulec의 판정이 다릅니다. 변환기 수정 또는 차단 목록 변경은 별도 PR로 검토합니다.\n\n```json\n{data}\n```\n'


def publish(output, api, event, branch, default_branch, context):
    differential = load(output / "differential.json")
    existing = api.issues()
    # Attempts of one workflow run share its run URL and its twenty-issue quota.
    run_url = json.dumps(context["run_url"], ensure_ascii=False)
    earlier = [issue for issue in existing if (KEY_PATTERN.search(issue.get("body") or "") or yara.KEY_PATTERN.search(issue.get("body") or "")) and run_url in (issue.get("body") or "")]
    remaining = max(0, 20 - len(earlier))
    snort_result = load(output / "snort-differential.json") if (output / "snort-differential.json").exists() else {}
    planned, deferred = issue_plan(differential.get("rules", []) + snort_result.get("rules", []) + yara.candidates(output), existing, limit=remaining)
    allowed = event == "schedule" and branch == default_branch
    result = {"publishing_enabled": allowed, "planned": [({"source":"yara_forge", "marker":r["marker"], "title": yara.title(r), "body": issue_body(r, context)} if r.get("source") == "yara_forge" else {"sid": r["sid"], "rev": r["rev"], "source": r.get("source", "et_open"), "title": f'{"Snort Community" if r.get("source") == "snort_community" else "ET"} 규칙 sid {r["sid"]} rev {r["rev"]} 판정 차이', "body": issue_body(r, context)}) for r in planned], "deferred": [({"source":"yara_forge", "marker": marker(r)} if r.get("source") == "yara_forge" else {"source": r.get("source", "et_open"), "sid":r["sid"], "rev":r["rev"]}) for r in deferred], "created": []}
    result["candidate_counts"] = {source: sum(r.get("source", "et_open") == source for r in planned + deferred) for source in ("et_open", "snort_community", "yara_forge")}
    result["already_created_this_run"] = len(earlier)
    result["previously_created_urls"] = [issue["html_url"] for issue in earlier if issue.get("html_url")]
    save(output / "issues.json", result)
    if allowed:
        for candidate in result["planned"]:
            # Re-query before each write to avoid duplicates if another actor filed
            # an issue after the plan. Workflow concurrency serializes our runs.
            rule = candidate
            try:
                if any(marker(rule) in (i.get("body") or "").replace("source=et_open;", "") for i in api.issues()):
                    continue
                result["created"].append(api.create(candidate["title"], candidate["body"]))
            except Exception:
                # A lost response may still have created an issue. The plan has
                # at most the remaining quota; never replace failed candidates.
                result.setdefault("publication_errors", []).append(marker(candidate))
            save(output / "issues.json", result)
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a") as target:
            target.write("\n차분 이슈 후보: " + str(len(planned) + len(deferred)) + "; 계획: " + str(len(planned)) + "; 다음 실행으로 미룸: " + str(len(deferred)) + "\n")
    if result.get("publication_errors"):
        raise RuntimeError("one or more issue publications failed; see issues.json")
    return result


def baseline(output, api, default_branch):
    try:
        runs = api.request("/actions/workflows/daily.yml/runs?event=schedule&status=success&per_page=100&branch=" + urllib.parse.quote(default_branch, safe=""))
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return None  # A new PR workflow is not registered on the default branch yet.
        raise
    candidates = [r for r in runs["workflow_runs"] if r["head_branch"] == default_branch and str(r["id"]) != os.environ.get("GITHUB_RUN_ID")]
    if not candidates:
        return None
    # Never silently substitute an older run if the last successful run's
    # artifact expired or cannot be read.
    artifacts = api.request(f'/actions/runs/{candidates[0]["id"]}/artifacts?per_page=100')["artifacts"]
    artifact = next((a for a in artifacts if a["name"] == ARTIFACT and not a["expired"]), None)
    if artifact is None:
        raise ValueError("last successful scheduled run has no unexpired daily-results artifact")
    data = fetch(artifact["archive_download_url"], api.token)
    import io
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        return json.loads(archive.read("conversion.json"))


def snort_baseline(api, default_branch, get=fetch, current_id=None):
    """Nearest prior completed schedule with successful source conversion, even on a failed run."""
    import io
    page = 1
    current_id = current_id or os.environ.get("GITHUB_RUN_ID")
    while True:
        runs = api.request("/actions/workflows/daily.yml/runs?event=schedule&status=completed&per_page=100&page=" + str(page) + "&branch=" + urllib.parse.quote(default_branch, safe=""))["workflow_runs"]
        for run in runs:
            if run["head_branch"] != default_branch or (current_id and int(run["id"]) >= int(current_id)):
                continue
            artifacts = api.request(f'/actions/runs/{run["id"]}/artifacts?per_page=100')["artifacts"]
            artifact = next((a for a in artifacts if a["name"] == ARTIFACT), None)
            if artifact is None:
                # A run that never uploaded results cannot establish a
                # successful conversion (for example, setup failed).
                continue
            if artifact["expired"]:
                raise ValueError("previous scheduled conversion artifact unavailable")
            with zipfile.ZipFile(io.BytesIO(get(artifact["archive_download_url"], api.token))) as archive:
                if "conversion.json" not in archive.namelist():
                    # The tool may have stopped before writing its report.
                    continue
                reports = json.loads(archive.read("conversion.json"))
            report = next((r for r in reports if r["source"] == "snort_community"), None)
            if report and not report["error"]:
                return report
        if len(runs) < 100:
            return None
        page += 1


def snort_reduction(current, previous, error=None):
    result = {"threshold_percent": 20, "failed": False}
    if not isinstance(current, dict) or current.get("error") or not isinstance(previous, dict) or previous.get("error") or error:
        return {**result, "comparison_unavailable": True, "reason": error or "successful Snort Community conversion baseline unavailable"}
    try:
        old_counts, new_counts = previous["summary"]["accepted"].values(), current["summary"]["accepted"].values()
        if any(type(n) is not int or n < 0 for n in [*old_counts, *new_counts]):
            raise TypeError("invalid counts")
        before, after = sum(old_counts), sum(new_counts)
        return {**result, "before": before, "after": after, "before_version": previous["summary"]["source_version"], "after_version": current["summary"]["source_version"], "failed": after * 5 < before * 4}
    except (KeyError, TypeError, AttributeError):
        return {**result, "comparison_unavailable": True, "reason": "Snort Community conversion baseline unreadable"}


SUMMARY_LIMIT = 1024 * 1024


def summary_json(value, compact=False):
    """Preserve the established JSON format until the complete summary exceeds its limit."""
    return json.dumps(value, ensure_ascii=False, **({} if compact else {"indent": 2}))


def bound_summary(template, blocks, fallback):
    """Trim YARA lists first, longest first, without changing report artifacts."""
    def render():
        result = template
        for token, value, compact, yara_source in blocks:
            data = summary_json(value, compact)
            result = result.replace(token, data.replace("`", "\\u0060") if yara_source else data)
        return result

    def lists(value, parent, key, yara_source):
        if isinstance(value, dict):
            yara_source = yara_source or value.get("source") == "yara_forge"
            if set(value) == {"count", "items", "omitted_count"}:
                if value["items"]:
                    yield yara_source, len(summary_json(value).encode()), parent, key
                return
            for k, v in value.items():
                yield from lists(v, value, k, yara_source)
        elif isinstance(value, list):
            # Source records and fixed tuples are structural, not finding lists.
            if value and key != "sources" and not all(isinstance(v, dict) and "source" in v for v in value):
                yield yara_source, len(summary_json(value).encode()), parent, key
            else:
                for i, entry in enumerate(value):
                    yield from lists(entry, value, i, yara_source)

    result = render()
    if len(result.encode()) <= SUMMARY_LIMIT:
        return result
    while True:
        candidates = [entry for block in blocks for entry in lists(block[1], block, 1, block[3])]
        if not candidates:
            break
        _, _, parent, key = max(candidates, key=lambda entry: entry[:2])
        value = parent[key]
        count, items = (value["count"], value["items"]) if isinstance(value, dict) else (len(value), value)
        items = items[:len(items) // 2]
        parent[key] = {"count": count, "items": items, "omitted_count": count - len(items)}
        result = render()
        if len(result.encode()) <= SUMMARY_LIMIT:
            return result

    def clip(value):
        if isinstance(value, dict):
            # Authors are attribution and must always remain complete.
            return {k: v if k == "author" else clip(v) for k, v in value.items()}
        if isinstance(value, list):
            return [clip(v) for v in value]
        if isinstance(value, str) and len(value) > 2000:
            return value[:2000] + " [truncated]"
        return value

    for block in blocks:
        block[1] = clip(block[1])
    # Plain Markdown sections also carry errors and coverage lists.
    template = "\n".join(clip(line) for line in template.split("\n"))
    result = render()
    if len(result.encode()) <= SUMMARY_LIMIT:
        return result
    return "## 결과 요약 (전체 결과는 daily-results 산출물)\n\n```json\n" + summary_json(clip(fallback)).replace("`", "\\u0060") + "\n```\n"


def finish(output, previous=None, baseline_error=None, snort_previous=None, snort_baseline_error=None):
    reports = load(output / "conversion.json")
    for report in reports:
        if report["source"] == "yara_forge" and os.environ.get("RUN_URL"):
            report["run_url"] = os.environ["RUN_URL"]
            save(output / "yara_forge.json", report)
    save(output / "conversion.json", reports)
    differential = load(output / "differential.json")
    try:
        changes = delta(reports, previous)
    except Exception as error:
        changes = {"first_run": False, "comparison_unavailable": True, "error": "요약 비교 실패: " + failure_reason(error)}
    if baseline_error:
        changes = {"first_run": False, "comparison_unavailable": True, "error": baseline_error}
    save(output / "changes.json", changes)
    snort_report = load(output / "snort-differential.json") if (output / "snort-differential.json").exists() else {"errors": ["Snort comparison result missing"]} if any(r["source"] == "snort_community" for r in reports) else {}
    reduction = snort_reduction(next((r for r in reports if r["source"] == "snort_community"), None), snort_previous, snort_baseline_error)
    save(output / "snort-reduction.json", reduction)
    yara_scan = load(output / "yara-scan.json") if (output / "yara-scan.json").exists() else {"error":"benign scan result missing"} if any(r["source"] == "yara_forge" for r in reports) else {}
    failed = bool(yara_scan.get("error")) or bool(snort_report.get("errors")) or reduction["failed"] or any(r["error"] or r.get("indicator_error") for r in reports) or bool(differential.get("errors"))
    blocks = []
    def encoded(value, compact=False, yara_source=False):
        token = f"\x00daily-json-{len(blocks)}\x00"
        # Rendering projections must never mutate the artifacts or issue candidates.
        blocks.append([token, json.loads(json.dumps(value)), compact, yara_source])
        return token

    def render():
        lines = ["## 원천 매일 변환과 Suricata/Snort 차분 시험", "", "| 원천 | 입력 | 모델별 받아들임 | 이유별 버림 | 상태 |", "| --- | ---: | --- | --- | --- |"]
        for report in reports:
            summary = report["summary"] or {"accepted": {}, "dropped": {}}
            accepted = ", ".join(f"{k}: {v}" for k, v in summary["accepted"].items())
            dropped = ", ".join(f"{k}: {len(v)}" for k, v in summary["dropped"].items())
            lines.append(f'| {report["source"]} | {report["input_count"]} | {accepted} | {dropped} | {report["error"] or "성공"} |')
            if report["source"] == "yara_forge":
                # Keep the summary small enough for GitHub; complete accepted/drop
                # ID lists remain in the artifact and history deltas below.
                visible = {k: v for k, v in report.items() if k != "accepted_ids"}
                if report["summary"]:
                    visible["summary"] = {**report["summary"], "dropped": {k: len(v) for k, v in report["summary"]["dropped"].items()}}
                lines += ["", "```json", encoded({"conversion":visible,"scan":yara.scan_summary(yara_scan)}, yara_source=True), "```", ""]
            if report["source"] == "agentic_attack_detections":
                provenance = {"원천 판": summary.get("source_version"), "커밋": report.get("source_commit"), "rulec 판": summary.get("rulec_version"), "기준 UTC 날짜": report.get("evaluation_date"), "지표에 없는 주소 규칙": summary.get("address_rules_not_in_indicators", 0), "지표 요약": report.get("indicator_summary"), "지표 오류": report.get("indicator_error")}
                lines += ["", "```json", encoded(provenance), "```", ""]
        for report in reports:
            if report.get("endpoint_summary") is not None:
                lines += ["", f'### {report["source"]} 단말 요약', "", "```json", encoded(report["endpoint_summary"]), "```", ""]
        # Include actual deltas and explicit per-source comparison failures in the visible report.
        lines += ["", "```json", encoded(changes), "```", ""]
        lines += ["", changes.get("message", changes.get("error", "직전 성공한 예약 실행과 비교했습니다.")), "", f'Suricata: {differential.get("suricata_version", "미실행")}', f'차분 상태: {differential["status"]} {differential.get("reason") or ""}', "", "분류: " + encoded(differential.get("counts", {}), compact=True), ""]
        for scope, rules in differential.get("coverage", {}).items():
            rejected = differential.get("no_comparable_rules", {}).get(scope)
            if rejected:
                lines.append(f'- {scope}: 견줄 규칙 없음; ' + ", ".join(f'{r["sid"]} ({r["reason"]})' for r in rejected))
            else:
                lines.append(f'- {scope}: ' + (", ".join(f'{r["sid"]} ({", ".join(r["classification"])})' for r in rules) or "견준 규칙 없음"))
        for excluded in differential.get("excluded_pcaps", []):
            lines.append(f'- 제외한 pcap {excluded["pcap"]}: {excluded["reason"]}')
        for error in differential.get("errors", []):
            lines.append("- 실패: " + error)
        lines += ["", "### Snort Community", "", "```json", encoded({"reduction": reduction, **{k: v for k, v in snort_report.items() if k != "rules"}}), "```", ""]
        summary = "\n".join(lines) + "\n"
        return summary
    save(output / "status.json", {"failed": failed})
    fallback = {
        "sources": [{"source": r["source"], "result": "failed" if r.get("error") or r.get("indicator_error") else "success", "version": (r.get("summary") or {}).get("source_version"), "reason": r.get("error"), "indicator_error": r.get("indicator_error")} for r in reports],
        "scan": {"image": yara_scan.get("image"), "result": "failed" if yara_scan.get("error") else "success", "reason": yara_scan.get("error")},
        "baseline_error": changes.get("error"),
        "differential": {"status": differential.get("status"), "reason": differential.get("reason"), "errors": "\n".join(differential.get("errors", []))},
        "snort": {"errors": "\n".join(snort_report.get("errors", [])), "reduction": reduction},
    }
    summary = bound_summary(render(), blocks, fallback)
    (output / "summary.md").write_text(summary)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as target:
            target.write(summary)
    return failed


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=["download", "suricata", "snort", "yara", "finish", "issues"])
    parser.add_argument("--work", type=Path, default=Path("daily-work"))
    parser.add_argument("--output", type=Path, default=Path("daily-results"))
    args = parser.parse_args()
    if args.command == "download":
        token = os.environ.get("GH_TOKEN")
        download_sources(args.work, lambda url: fetch(url, token))
    elif args.command == "suricata":
        try:
            run_suricata(args.work, args.output)
        except Exception as error:
            save(args.output / "differential.json", {"status": "failed", "reason": str(error), "errors": [str(error)], "rules": [], "counts": {}, "coverage": {}})
    elif args.command == "yara":
        yara.scan(args.work, args.output, save)
    elif args.command == "snort":
        snort.run(args.work, args.output, save)
    elif args.command == "finish":
        previous, error, snort_previous, snort_error = None, None, None, None
        if os.environ.get("GITHUB_REPOSITORY"):
            try:
                api = Github(os.environ["GITHUB_REPOSITORY"], os.environ["GH_TOKEN"])
                previous = baseline(args.output, api, os.environ["DEFAULT_BRANCH"])
            except Exception as cause:
                error = "직전 실행 산출물을 읽지 못했습니다: " + failure_reason(cause)
            try:
                snort_previous = snort_baseline(api, os.environ["DEFAULT_BRANCH"])
            except Exception:
                snort_error = "previous scheduled Snort conversion result unreadable"
        finish(args.output, previous, error, snort_previous, snort_error)
    else:
        reports = load(args.output / "conversion.json")
        et = next(r for r in reports if r["source"] == "et_open")
        context = {"run_url": os.environ["RUN_URL"], "source_version": (et["summary"] or {}).get("source_version"), "rulec_version": (et["summary"] or {}).get("rulec_version")}
        community = next((r for r in reports if r["source"] == "snort_community"), {})
        context["snort_source_version"] = (community.get("summary") or {}).get("source_version")
        api = Github(os.environ["GITHUB_REPOSITORY"], os.environ["GH_TOKEN"])
        publish(args.output, api, os.environ["EVENT_NAME"], os.environ["BRANCH_NAME"], os.environ["DEFAULT_BRANCH"], context)


if __name__ == "__main__":
    main()
