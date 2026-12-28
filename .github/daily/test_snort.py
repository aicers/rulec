"""Handwritten inputs only; no network, Docker or Snort required."""
import contextlib
from copy import deepcopy
import gzip
import io
import json
from pathlib import Path
import struct
import socket
import ssl
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock
import zipfile

import run
import snort
from test_run import FakeGithub, report, rule


def source(sid=1, rev=1, options='http_uri; content:"/handwritten";', head='alert tcp $EXTERNAL_NET any -> $HOME_NET 80', flow='to_server'):
    return f'{head} (msg:"private fixture message"; flow:established,{flow}; {options} metadata:policy balanced-ips drop; service:http; sid:{sid}; rev:{rev};)'


def snort_rule(sid=1, rev=1, candidate=True):
    return {"source": "snort_community", "sid": str(sid), "rev": rev, "candidate": candidate, "classification": ["snort_only"], "pairs": [{"sid": "2", "classification": "snort_only", "marks": []}], "msg": "DO NOT PUBLISH", "record": "DO NOT PUBLISH"}


def archive_report(output, count, version="v1", error=None):
    result = report("snort_community", error)
    result["summary"]["accepted"] = {"SnortSignature": count}
    result["summary"]["source_version"] = {"version": version}
    return result


class ReductionTests(unittest.TestCase):
    def test_exact_twenty_larger_and_sustained_drop(self):
        old = archive_report(None, 100, "old")
        twenty = archive_report(None, 80, "twenty")
        lower = archive_report(None, 79, "lower")
        self.assertFalse(run.snort_reduction(twenty, old)["failed"])
        result = run.snort_reduction(lower, old)
        self.assertTrue(result["failed"])
        self.assertEqual((result["before"], result["after"]), (100, 79))
        self.assertEqual(result["before_version"], {"version": "old"})
        self.assertEqual(result["after_version"], {"version": "lower"})
        self.assertFalse(run.snort_reduction(lower, lower)["failed"])

    def test_finish_fails_only_when_reduction_exceeds_twenty_percent(self):
        previous = archive_report(None, 100, "previous")
        for accepted, failed in [(79, True), (80, False)]:
            with self.subTest(accepted=accepted), tempfile.TemporaryDirectory() as name:
                output = Path(name)
                run.save(output / "conversion.json", [archive_report(None, accepted, "current")])
                run.save(output / "differential.json", {"status": "completed", "errors": []})
                run.save(output / "snort-differential.json", {"status": "completed", "errors": []})
                self.assertIs(run.finish(output, snort_previous=previous), failed)
                self.assertIs(run.load(output / "status.json")["failed"], failed)

    def test_missing_failed_or_unreadable_baseline(self):
        for baseline, error in [(None, None), (archive_report(None, 100, error="failed"), "unavailable"), ({"bad": 1}, None), (archive_report(None, 100), "cannot read")]:
            current = archive_report(None, 1)
            result = run.snort_reduction(current, baseline, error)
            self.assertTrue(result["comparison_unavailable"])
            self.assertFalse(result["failed"])

    def test_baseline_ignores_overall_failure_but_skips_failed_source(self):
        reports = {9: archive_report(None, 80, "lower"), 8: archive_report(None, 100, error="conversion"), 7: archive_report(None, 100, "old")}
        seen = []
        class Api:
            token = "fake-token"
            def request(self, path):
                seen.append(path)
                if "/artifacts" in path:
                    number = int(path.split("/")[3])
                    return {"artifacts": [{"name": run.ARTIFACT, "expired": False, "archive_download_url": str(number)}]}
                return {"workflow_runs": [{"id": i, "head_branch": "main", "conclusion": "failure"} for i in (10, 9, 8, 7)]}
        def fetch(url, token):
            buffer = io.BytesIO()
            with zipfile.ZipFile(buffer, "w") as z:
                z.writestr("conversion.json", json.dumps([reports[int(url)]]))
            return buffer.getvalue()
        old = run.snort_baseline(Api(), "main", fetch, current_id="9")
        self.assertEqual(old["summary"]["source_version"]["version"], "old")
        self.assertFalse(run.snort_reduction(reports[9], old)["failed"])  # exactly 20%
        lower = deepcopy(reports[9]); lower["summary"]["accepted"]["SnortSignature"] = 79
        self.assertTrue(run.snort_reduction(lower, old)["failed"])
        # The following failed run's successful conversion becomes tomorrow's baseline.
        self.assertEqual(run.snort_baseline(Api(), "main", fetch, current_id="10"), reports[9])
        self.assertIn("status=completed", seen[0])
        self.assertNotIn("status=success", seen[0])

    def test_run_without_artifact_does_not_hide_reduction(self):
        old = archive_report(None, 100, "old")
        seen = []
        class Api:
            token = "fake-token"
            def request(self, path):
                seen.append(path)
                if "/runs/7/artifacts" in path:
                    return {"artifacts": [{"name": run.ARTIFACT, "expired": False, "archive_download_url": "7"}]}
                if "/artifacts" in path:
                    return {"artifacts": []}
                return {"workflow_runs": [{"id": i, "head_branch": "main", "conclusion": conclusion} for i, conclusion in [(8, "failure"), (7, "success")]]}
        def fetch(url, token):
            buffer = io.BytesIO()
            with zipfile.ZipFile(buffer, "w") as archive:
                archive.writestr("conversion.json", json.dumps([old]))
            return buffer.getvalue()
        previous = run.snort_baseline(Api(), "main", fetch, current_id="9")
        self.assertTrue(run.snort_reduction(archive_report(None, 79, "today"), previous)["failed"])
        self.assertTrue(any("/runs/8/artifacts" in path for path in seen))

    def test_only_runs_without_artifacts_has_no_baseline(self):
        class Api:
            def request(self, path):
                return {"artifacts": []} if "/artifacts" in path else {"workflow_runs": [{"id": 8, "head_branch": "main", "conclusion": "cancelled"}]}
        self.assertIsNone(run.snort_baseline(Api(), "main", current_id="9"))

    def test_artifact_without_conversion_report_is_skipped(self):
        class Api:
            token = "fake-token"
            def request(self, path):
                if "/artifacts" in path:
                    return {"artifacts": [{"name": run.ARTIFACT, "expired": False, "archive_download_url": path.split("/")[3]}]}
                return {"workflow_runs": [{"id": i, "head_branch": "main", "conclusion": "failure"} for i in (8, 7)]}
        def fetch(url, token):
            buffer = io.BytesIO()
            with zipfile.ZipFile(buffer, "w") as archive:
                if url == "7":
                    archive.writestr("conversion.json", json.dumps([archive_report(None, 100, "old")]))
                else:
                    archive.writestr("sources.json", "{}")
            return buffer.getvalue()
        previous = run.snort_baseline(Api(), "main", fetch, current_id="9")
        self.assertTrue(run.snort_reduction(archive_report(None, 79), previous)["failed"])
        self.assertIsNone(run.snort_baseline(Api(), "main", lambda *_: fetch("8", None), current_id="9"))

    def test_expired_or_unreadable_artifact_does_not_use_older_result(self):
        for expired in (True, False):
            seen = []
            class Api:
                token = "fake-token"
                def request(self, path):
                    seen.append(path)
                    if "/artifacts" in path:
                        return {"artifacts": [{"name": run.ARTIFACT, "expired": expired, "archive_download_url": "8"}]}
                    return {"workflow_runs": [{"id": i, "head_branch": "main"} for i in (8, 7)]}
            with self.subTest(expired=expired), self.assertRaises((ValueError, zipfile.BadZipFile)):
                run.snort_baseline(Api(), "main", lambda *_: b"unreadable", current_id="9")
            self.assertFalse(any("/runs/7/artifacts" in path for path in seen))

    def test_baseline_searches_later_pages_for_successful_source(self):
        pages = []
        class Api:
            token = "fake-token"
            def request(self, path):
                if "/artifacts" in path:
                    number = path.split("/")[3]
                    return {"artifacts": [{"name": run.ARTIFACT, "expired": False, "archive_download_url": number}]}
                page = int(path.split("page=")[-1].split("&")[0])
                pages.append(page)
                ids = range(200, 100, -1) if page == 1 else [100]
                return {"workflow_runs": [{"id": n, "head_branch": "main", "conclusion": "failure"} for n in ids]}
        def fetch(url, token):
            buffer = io.BytesIO()
            item = archive_report(None, 42, error=None if url == "100" else "conversion failed")
            with zipfile.ZipFile(buffer, "w") as archive:
                archive.writestr("conversion.json", json.dumps([item]))
            return buffer.getvalue()
        result = run.snort_baseline(Api(), "main", fetch, current_id="201")
        self.assertEqual(sum(result["summary"]["accepted"].values()), 42)
        self.assertEqual(pages, [1, 2])


class ProbeTests(unittest.TestCase):
    def test_request_request_body_response_and_negation(self):
        for opts, flow, head, expected, body in [
            ('http_uri; content:"/handwritten"; content:!"absent";', 'to_server', 'alert tcp $EXTERNAL_NET any -> $HOME_NET 80', b'/handwritten', b''),
            ('http_client_body; content:"body-fixture";', 'to_server', 'alert tcp $EXTERNAL_NET any -> $HTTP_SERVERS 80', b'body-fixture', b'body-fixture'),
            ('file_data; content:"response-fixture";', 'to_client', 'alert tcp $HOME_NET 80 -> $EXTERNAL_NET any', b'response-fixture', b'response-fixture'),
        ]:
            with self.subTest(opts=opts):
                probe = snort.synthesize(source(options=opts, flow=flow, head=head))
                data = snort.record(probe)
                self.assertEqual(bytes(data["body"]), body)
                self.assertTrue(snort.address_matches("$EXTERNAL_NET", data["orig_addr"]))
                self.assertTrue(snort.address_matches("$HOME_NET", data["resp_addr"]))
                wire = self.wire(snort.pcap(probe))
                self.assertIn(expected, b"".join(wire))
                self.assertIn(probe["request"], b"".join(wire))
                self.assertIn(probe["response"], b"".join(wire))
                self.assertNotIn(b"absent", b"".join(wire))

    @staticmethod
    def wire(pcap):
        result, offset = [], 24
        while offset < len(pcap):
            _, _, size, original = struct.unpack_from("<IIII", pcap, offset)
            assert size == original
            frame = pcap[offset + 16:offset + 16 + size]
            # Ethernet (14), fixed IP (20), fixed TCP (20).
            result.append(frame[54:])
            offset += 16 + size
        return result

    def test_long_body_complete_segments_and_header_fields(self):
        probe = snort.synthesize(source(options='http_header:field user-agent; content:"fixture-agent"; http_client_body; content:"body";'))
        probe["request_body"] = b"payload" * 3000
        probe["request"] = b"POST / HTTP/1.1\r\nContent-Length: 21000\r\n\r\n" + probe["request_body"]
        data = snort.record(probe)
        self.assertEqual(len(data["body"]), 21000)
        self.assertEqual(data["user_agent"], "fixture-agent")
        self.assertIn(probe["request"], b"".join(self.wire(snort.pcap(probe))))

    def test_regex_position_and_header_witnesses(self):
        probe = snort.synthesize(source(options='http_uri; content:"path"; pcre:"/^path[0-9]{2}/";'))
        self.assertEqual(probe["uri"], b"/path00")
        probe = snort.synthesize(source(options='http_header; content:"X-Unknown|3a 20|value";'))
        self.assertIn((b"X-Unknown", b"value"), probe["headers"])

    def test_header_values_with_and_without_colons_survive_in_record(self):
        for value in (b"{fixture:marker}", b"/fixture/Host:value", b"fixture-marker"):
            with self.subTest(value=value):
                probe = snort.synthesize(source(options=f'http_header; content:"{value.decode()}";'))
                data = snort.record(probe)
                self.assertIn((b"User-Agent", value), probe["headers"])
                self.assertEqual(data["user_agent"].encode(), value)
                self.assertIn(b"User-Agent: " + value + b"\r\n", b"".join(self.wire(snort.pcap(probe))))
                self.assertNotIn("unknown_header_value", {m for v in snort.variants(probe, data) for m in v["marks"]})

    def test_header_name_witnesses_need_no_unrepresentable_value(self):
        for name in (b"X-Forwarded-For", b"X-Fixture-"):
            with self.subTest(name=name):
                probe = snort.synthesize(source(options=f'http_header; content:"{name.decode()}";'))
                data = snort.record(probe)
                self.assertIn((name, b""), probe["headers"])
                self.assertIn(name.decode(), data["request_header_names"])
                self.assertIn(name + b": \r\n", b"".join(self.wire(snort.pcap(probe))))
                self.assertNotIn("unknown_header_value", {m for v in snort.variants(probe, data) for m in v["marks"]})

    def test_header_value_carrier_avoids_used_and_forbidden_fields(self):
        for suffix in (
            ' content:!"User-Agent:";',
            ' http_header:field user-agent; content:"reserved";',
            ' http_header:field user-agent; content:!"fixture";',
            ' http_header; content:"|0d 0a|User-Agent: reserved";',
        ):
            with self.subTest(suffix=suffix):
                probe = snort.synthesize(source(options='http_header; content:"fixture";' + suffix))
                data = snort.record(probe)
                self.assertIn((b"Referer", b"fixture"), probe["headers"])
                self.assertEqual(data["referer"], "fixture")
                self.assertIn(b"Referer: fixture\r\n", b"".join(self.wire(snort.pcap(probe))))
        negatives = ' '.join(f'content:!"{name.decode()}:";' for name in snort.VALUE_HEADERS)
        with self.assertRaisesRegex(ValueError, "no representable HTTP header"):
            snort.synthesize(source(options='http_header; content:"fixture"; ' + negatives))

    def test_only_rfc_token_prefixes_are_split_as_header_lines(self):
        for name in (b"X-Fixture", b"X!#$%&'*+.^_`|~123"):
            with self.subTest(name=name):
                header = name + b":fixture:marker"
                text = header.decode().replace("|", "|7c|")
                probe = snort.synthesize(source(options=f'http_header; content:"{text}";'))
                self.assertIn((name, b"fixture:marker"), probe["headers"])
                self.assertIn(header + b"\r\n", probe["request"])

    def test_shared_uri_content_and_completed_length_constraints(self):
        for constraint, size in [("12", 12), ("<12", 8), (">12", 13)]:
            for raw_first in (False, True):
                raw = f'http_raw_uri; bufferlen:{constraint};'
                normalized = 'http_uri; content:"/fixture";'
                opts = raw + normalized if raw_first else normalized + raw
                with self.subTest(constraint=constraint, raw_first=raw_first):
                    probe = snort.synthesize(source(options=opts))
                    data = snort.record(probe)
                    self.assertTrue(probe["uri"].startswith(b"/fixture"))
                    self.assertEqual(len(probe["uri"]), size)
                    self.assertEqual(data["uri"].encode(), probe["uri"])
                    self.assertIn(b"GET " + probe["uri"] + b" HTTP/1.1", b"".join(self.wire(snort.pcap(probe))))
        probe = snort.synthesize(source(options='http_raw_uri; bufferlen:12; http_uri; content:"/a b";'))
        self.assertEqual(probe["uri"], b"/a%20bAAAAAA")
        with self.assertRaisesRegex(ValueError, "incompatible URI length"):
            snort.synthesize(source(options='http_raw_uri; bufferlen:<4; http_uri; content:"/fixture";'))
        probe = snort.synthesize(source(options='http_raw_uri; content:"/FIXTURE"; bufferlen:8; http_uri; content:"/fixture",nocase;'))
        self.assertEqual(probe["uri"], b"/FIXTURE")

    def test_horizontal_whitespace_pcre_witnesses(self):
        for expression in [r"/^fixture\h+value/", r"/^fixture[\h]+value/"]:
            probe = snort.synthesize(source(options=f'http_header; pcre:"{expression}";'))
            self.assertIn(b"fixture value", probe["request"])
        self.assertEqual(snort.regex_witness(r'"/^fixture\\h/"'), b"fixture\\h")

    def test_wire_header_spacing_and_negative_connection_are_preserved(self):
        for header, field, value in [("Accept:*/*", "accept", "*/*"), ("Connection:Close;", "connection", "Close;")]:
            probe = snort.synthesize(source(options=f'http_header; content:"{header}";'))
            data = snort.record(probe)
            self.assertIn(header.encode() + b"\r\n", b"".join(self.wire(snort.pcap(probe))))
            self.assertEqual(data[field], value)
        probe = snort.synthesize(source(options='http_header; content:!"Connection"; http_uri; content:"/fixture";'))
        self.assertNotIn(b"Connection", probe["request"])
        self.assertNotIn("Connection", snort.record(probe)["request_header_names"])
        probe = snort.synthesize(source(options='http_header:field connection; content:!"close";'))
        self.assertNotIn(b"Connection", probe["request"])
        self.assertEqual(snort.record(snort.synthesize(source()))["connection"], "close")

    def test_marks_are_possible_alignments_not_presence_heuristics(self):
        probe = snort.synthesize(source(options='http_uri; content:"/a+b"; http_client_body; content:"%41";'))
        data = snort.record(probe)
        variants = snort.variants(probe, data)
        combined = next(v for v in variants if v["marks"] == ["percent_encoding", "uri_plus"])
        self.assertEqual(bytes(combined["fields"]["body.request"]), b"%41")
        self.assertEqual(bytes(combined["fields"]["__uri_plus"]), b"/a b")
        self.assertNotIn("multipart_file", {m for v in variants for m in v["marks"]})


class ComparisonTests(unittest.TestCase):
    def test_all_pairs_cross_hits_untested_and_mixed_marks(self):
        rules = [{"sid": str(s), "rev": 1} for s in (1, 2, 3, 4)]
        probes = {
            "1": {"hits": ["1", "2"], "variants": [{"marks": ["uri_plus"], "hits": ["1"]}]},
            "2": {"hits": ["1"], "variants": []},
            "3": {"hits": [], "variants": []},
        }
        alerts = {"1": {"1"}, "2": {"2"}, "3": set()}
        result = snort.classify(rules, probes, alerts, ["4"], set())
        self.assertEqual(result["counts"], {"equal": 1, "snort_only": 1, "rulec_only": 2})
        self.assertEqual(result["untested"], ["3", "4"])
        self.assertEqual(result["own_hits"], 2)
        self.assertEqual(result["errors"], [])
        two = result["rules"][1]
        self.assertTrue(two["candidate"])  # marked and unmarked pairs of same rule
        self.assertEqual(two["pairs"][0]["marks"], ["uri_plus"])
        self.assertEqual(two["pairs"][1]["marks"], [])
        self.assertTrue(result["rules"][0]["candidate"])

    def test_each_mark_combined_marks_and_unrelated_shapes(self):
        for marks in [[m] for m in snort.MARKS] + [["percent_encoding", "multipart_file"]]:
            for explained in (True, False):
                with self.subTest(marks=marks, explained=explained):
                    probes = {"1": {"hits": [], "variants": [{"marks": marks, "hits": ["1"] if explained else []}]}}
                    result = snort.classify([{"sid": "1", "rev": 1}], probes, {"1": {"1"}}, [], set())
                    pair = result["rules"][0]["pairs"][0]
                    self.assertEqual(pair["marks"], marks if explained else [])
                    self.assertEqual(result["candidate_count"], 0 if explained else 1)

    def test_detection_filter_only_marks_rulec_only(self):
        probes = {"1": {"hits": ["1"], "variants": []}}
        result = snort.classify([{"sid": "1", "rev": 1}], probes, {"1": set()}, [], {"1"})
        self.assertEqual(result["rules"][0]["pairs"][0]["marks"], ["detection_filter"])
        self.assertEqual(result["candidate_count"], 0)
        probes["1"]["hits"] = []
        result = snort.classify([{"sid": "1", "rev": 1}], probes, {"1": {"1"}}, [], {"1"})
        self.assertTrue(result["rules"][0]["candidate"])

    def test_coverage_denominator_includes_generation_failures(self):
        rules = [{"sid": str(s), "rev": 1} for s in range(10)]
        result = snort.classify(rules, {"0": {"hits": ["0"], "variants": []}}, {"0": {"0"}}, [str(s) for s in range(1, 10)], set())
        self.assertEqual(result["accepted_count"], 10)
        self.assertEqual(result["own_hits"], 1)
        self.assertTrue(result["errors"])


class IssueTests(unittest.TestCase):
    def test_source_sid_rev_dedup_and_combined_cap(self):
        et, community = rule(1), snort_rule(1)
        existing = [{"body": run.marker(et), "state": "closed"}, {"body": run.marker(community), "state": "open"}]
        planned, _ = run.issue_plan([et, community, snort_rule(1, 2), rule(1, 2)], existing)
        self.assertEqual(len(planned), 2)
        planned, deferred = run.issue_plan([rule(n) for n in range(15)] + [snort_rule(n) for n in range(15)], [])
        self.assertEqual((len(planned), len(deferred)), (20, 10))
        self.assertIn("source=snort_community;", run.marker(community))
        self.assertEqual(run.marker(et), '<!-- rulec-differential:sid=1;rev=1 -->')

    def test_publish_is_fake_preview_and_scheduled_with_private_fields_removed(self):
        with tempfile.TemporaryDirectory() as name:
            output = Path(name)
            run.save(output / "differential.json", {"rules": [rule(n) for n in range(19)]})
            run.save(output / "snort-differential.json", {"rules": [snort_rule(n) for n in range(3)]})
            api = FakeGithub()
            context = {"run_url": "https://example.test/run", "source_version": "ET version", "rulec_version": "0.1", "snort_source_version": "snort version"}
            result = run.publish(output, api, "preview", "main", "main", context)
            self.assertEqual(len(result["planned"]), 20)
            self.assertEqual(len(result["deferred"]), 2)
            self.assertEqual(api.writes, [])
            text = (output / "issues.json").read_text()
            self.assertNotIn("DO NOT PUBLISH", text)
            self.assertIn("snort version", text)
            result = run.publish(output, api, "schedule", "main", "main", context)
            self.assertEqual(len(api.writes), 20)
            retry = run.publish(output, api, "schedule", "main", "main", context)
            self.assertEqual(retry["already_created_this_run"], 20)
            self.assertEqual(len(retry["created"]), 0)
            self.assertEqual(len(retry["deferred"]), 2)


class OrchestrationTests(unittest.TestCase):
    def test_download_failure_categories_never_publish_exception_text(self):
        cases = [
            (ssl.SSLCertVerificationError("PRIVATE signed URL"), "certificate"),
            (ssl.SSLError("PRIVATE handshake_failure"), "tls"),
            (ssl.SSLEOFError("PRIVATE signed URL"), "tls"),
            (socket.gaierror("PRIVATE signed URL"), "tcp"),
            (ConnectionRefusedError("PRIVATE signed URL"), "tcp"),
            (TimeoutError("PRIVATE signed URL"), "tcp"),
            (OSError("PRIVATE opaque socket failure"), "tls"),
            (run.urllib.error.HTTPError("https://signed.invalid/?PRIVATE", 503, "PRIVATE", {}, None), None),
        ]
        for cause, kind in cases:
            for wrapped in (False, True):
                if isinstance(cause, run.urllib.error.HTTPError) and wrapped:
                    continue
                error = run.urllib.error.URLError(cause) if wrapped else cause
                with self.subTest(kind=kind, wrapped=wrapped), tempfile.TemporaryDirectory() as name:
                    def fetch(url):
                        raise error
                    result = next(r for r in run.download_sources(Path(name), fetch) if r["source"] == "snort_community")
                    self.assertEqual(result["snort_download_failure"], kind)
                    self.assertEqual(result["error"], run.SNORT_DOWNLOAD_FAILURES.get(kind, "Snort Community download failed"))
                    self.assertNotIn("PRIVATE", json.dumps(result))

    def test_identified_tls_refusals_do_not_retry_but_tcp_timeouts_do(self):
        url = "https://www.snort.org/downloads/community/snort3-community-rules.tar.gz"
        opaque = ConnectionResetError("PRIVATE")
        opaque.__cause__ = ssl.SSLEOFError("PRIVATE")
        for cause in (ssl.SSLEOFError("PRIVATE"), ssl.SSLError("handshake_failure PRIVATE"), opaque):
            with mock.patch.object(run, "fetch_once", side_effect=run.urllib.error.URLError(cause)) as get, mock.patch.object(run.time, "sleep") as wait:
                with self.assertRaises(run.urllib.error.URLError):
                    run.fetch(url)
                self.assertEqual(get.call_count, 1)
                wait.assert_not_called()
        with mock.patch.object(run, "fetch_once", side_effect=[run.urllib.error.URLError(TimeoutError("PRIVATE")), b"ok"]) as get, mock.patch.object(run.time, "sleep"), contextlib.redirect_stdout(io.StringIO()) as console:
            self.assertEqual(run.fetch(url), b"ok")
            self.assertEqual(get.call_count, 2)
            self.assertNotIn("PRIVATE", console.getvalue())

    def fixture(self, root, count=2):
        work, output = root / "work", root / "output"
        work.mkdir(); output.mkdir()
        data = b"\n".join(source(sid=n).encode() for n in range(1, count + 1))
        with tarfile.open(work / "snort.tar.gz", "w:gz") as tar:
            member = tarfile.TarInfo(snort.RULE_PATH); member.size = len(data)
            tar.addfile(member, io.BytesIO(data))
        (work / "snort.bundle").write_bytes(b"private converted fixture")
        rules = [{"sid": str(n), "rev": 1} for n in range(1, count + 1)]
        provenance = {"archive": snort.digest(work / "snort.tar.gz"), "bundle": snort.digest(work / "snort.bundle"), "home_net": snort.HOME_NET, "external_net": snort.EXTERNAL_NET, "rules": rules}
        run.save(work / "snort-provenance.json", provenance)
        conversion = archive_report(None, count)
        conversion["accepted_ids"] = [r["sid"] for r in rules]
        conversion["input_count"] = count
        run.save(output / "conversion.json", [conversion])
        return work, output, provenance

    def fake_engine(self, work, provenance, fault=None):
        def execute(command, **kwargs):
            # Every error includes private text to prove diagnostics cannot leak.
            result = SimpleNamespace(returncode=0, stdout="", stderr="")
            if "build" in command:
                if fault == "package":
                    raise OSError(source() + "?signature=DO_NOT_PUBLISH")
                result.stdout = "sha256:" + "a" * 64
            elif "-V" in command:
                result.stdout = "Version " + ("3.0.0.0" if fault == "version" else snort.VERSION)
            elif "-T" in command:
                result.stdout = "total rules loaded: " + ("1" if fault == "load" else str(len(provenance["rules"])))
                if fault == "reject":
                    result.returncode, result.stderr = 1, source()
            elif "-r" in command:
                if fault == "crash":
                    result.returncode, result.stderr = -11, source()
                elif fault != "missing":
                    sid = Path(command[command.index("-r") + 1]).stem
                    path = work / ("snort-" + sid) / "alert_json.txt"
                    run.save(path, {"sid": int(sid), "rev": 1})
                    # The real alert file contains one JSON object per line.
                    path.write_text(json.dumps({"sid": int(sid), "rev": 1}) + "\n")
            elif "snort-match" in command:
                data = {**provenance, "probes": {r["sid"]: {"hits": [r["sid"]], "variants": []} for r in provenance["rules"] if r["sid"] in run.load(work / "snort-records.json")["probes"]}}
                if fault in ("bundle", "home_net", "external_net", "rules"):
                    data[fault] = "different"
                if fault == "archive_changed":
                    (work / "snort.tar.gz").write_bytes(b"changed private archive")
                if fault == "reference_rules_changed":
                    (work / "snort.rules").write_text(source(sid=99))
                run.save(work / "snort-rulec.json", data)
            else:
                self.fail("unexpected process boundary")
            return result
        return execute

    def test_every_failure_keeps_static_reason_and_other_results(self):
        for fault in [None, "package", "version", "load", "reject", "crash", "missing", "bundle", "home_net", "external_net", "rules", "archive_changed", "reference_rules_changed"]:
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as name:
                work, output, provenance = self.fixture(Path(name))
                et = {"status": "completed", "counts": {"equal": 4}, "errors": []}
                run.save(output / "differential.json", et)
                with contextlib.redirect_stdout(io.StringIO()) as console:
                    result = snort.run(work, output, run.save, self.fake_engine(work, provenance, fault))
                self.assertEqual(run.load(output / "differential.json"), et)
                self.assertEqual(result["status"], "failed" if fault else "completed")
                run.finish(output)
                text = console.getvalue() + "".join(p.read_text() for p in output.iterdir())
                for private in ["private fixture", "handwritten", "alert tcp", "signature=", "converted fixture"]:
                    self.assertNotIn(private, text)

    def test_containers_use_runner_identity_with_no_network_or_capabilities(self):
        with tempfile.TemporaryDirectory() as name:
            work, output, provenance = self.fixture(Path(name))
            engine = self.fake_engine(work, provenance)
            replays = []
            def execute(command, **kwargs):
                if command[:2] == ["docker", "run"]:
                    self.assertEqual(command[command.index("--user") + 1], "1001:1002")
                    self.assertEqual(command[command.index("--network") + 1], "none")
                    self.assertIn("--cap-drop=ALL", command)
                    self.assertIn("--rm", command)
                    if "-r" in command:
                        replays.append(command)
                return engine(command, **kwargs)
            with mock.patch.object(snort.os, "getuid", return_value=1001), mock.patch.object(snort.os, "getgid", return_value=1002):
                result = snort.run(work, output, run.save, execute)
            self.assertEqual(result["status"], "completed")
            self.assertEqual(len(replays), 2)

    def test_empty_alert_output_counts_untested_and_keeps_other_probes(self):
        with tempfile.TemporaryDirectory() as name:
            work, output, provenance = self.fixture(Path(name))
            engine = self.fake_engine(work, provenance)
            def execute(command, **kwargs):
                result = engine(command, **kwargs)
                if "-r" in command and command[command.index("-r") + 1] == "/work/2.pcap":
                    (work / "snort-2" / "alert_json.txt").write_text("")
                elif "snort-match" in command:
                    data = run.load(work / "snort-rulec.json")
                    data["probes"]["2"]["hits"] = []
                    run.save(work / "snort-rulec.json", data)
                return result
            result = snort.run(work, output, run.save, execute)
            self.assertEqual(result["status"], "completed")
            self.assertEqual(result["untested"], ["2"])
            self.assertEqual(result["counts"], {"equal": 1, "snort_only": 0, "rulec_only": 0})
            self.assertEqual(result["errors"], [])

    def test_replay_failures_identify_only_the_stage_and_target_sid(self):
        for fault, reason in [("crash", "Snort replay process failed"), ("missing", "Snort alert output missing"), ("invalid", "Snort alert output invalid"), ("identity", "Snort alert rule identity mismatch")]:
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as name:
                work, output, provenance = self.fixture(Path(name))
                engine = self.fake_engine(work, provenance, fault)
                def execute(command, **kwargs):
                    child = engine(command, **kwargs)
                    if "-r" in command and fault in ("invalid", "identity"):
                        sid = Path(command[command.index("-r") + 1]).stem
                        path = work / ("snort-" + sid) / "alert_json.txt"
                        path.write_text(source() if fault == "invalid" else json.dumps({"sid": 999, "rev": 1}))
                    return child
                result = snort.run(work, output, run.save, execute)
                self.assertEqual(result["reason"], reason)
                self.assertEqual(result["errors"], [reason])
                self.assertEqual(result["sid"], "1")
                self.assertNotIn("private fixture", (output / "snort-differential.json").read_text())

    def test_source_failure_skips_without_any_engine(self):
        with tempfile.TemporaryDirectory() as name:
            work, output, _ = self.fixture(Path(name))
            conversion = run.load(output / "conversion.json"); conversion[0]["error"] = "conversion failed"
            run.save(output / "conversion.json", conversion)
            result = snort.run(work, output, run.save, lambda *a, **k: self.fail("no process when conversion fails"))
            self.assertEqual(result["status"], "skipped")
            self.assertIn("conversion failed", result["reason"])

    def test_raw_cookie_does_not_hide_percent_difference_in_request_body(self):
        with tempfile.TemporaryDirectory() as name:
            work, output, provenance = self.fixture(Path(name), count=2)
            # The raw cookie is identical in both engines. Only the normalized
            # body differs, so its percent alignment must remain available.
            original = "\n".join(source(sid=sid, options=f'http_raw_cookie; content:"fixture-cookie"; http_client_body; content:"{body}";') for sid, body in [(1, "A"), (2, "%41")]).encode()
            with tarfile.open(work / "snort.tar.gz", "w:gz") as tar:
                member = tarfile.TarInfo(snort.RULE_PATH)
                member.size = len(original)
                tar.addfile(member, io.BytesIO(original))
            provenance["archive"] = snort.digest(work / "snort.tar.gz")
            run.save(work / "snort-provenance.json", provenance)
            conversion = run.load(output / "conversion.json")[0]
            _, _, filters, allowed_marks = snort.prepare(work, conversion, run.save)

            inputs = run.load(work / "snort-records.json")
            self.assertEqual(inputs["raw_cookie_rules"], ["1", "2"])
            records = inputs["probes"]
            data = records["2"]["record"]
            aligned = next(v for v in records["2"]["variants"] if v["marks"] == ["percent_encoding"])
            self.assertEqual(bytes(data["body"]), b"%41")
            self.assertEqual(bytes(aligned["fields"]["body.request"]), b"%41")
            self.assertEqual(bytes(aligned["fields"]["cookie"]), data["cookie"].encode())
            probes = {"1": {"hits": ["1"], "variants": []}, "2": {"hits": ["2"], "variants": [{"marks": aligned["marks"], "hits": ["1"]}]}}
            result = snort.classify(provenance["rules"], probes, {"1": {"1"}, "2": {"1"}}, [], filters, allowed_marks)
            pair = next(p for p in result["rules"][0]["pairs"] if p["sid"] == "2")
            self.assertEqual(pair["marks"], ["percent_encoding"])
            self.assertFalse(result["rules"][0]["candidate"])

    def test_file_data_percent_alignment_is_limited_to_other_buffers(self):
        with tempfile.TemporaryDirectory() as name:
            work, output, provenance = self.fixture(Path(name), count=2)
            original = "\n".join([
                source(sid=1, options='file_data; content:"%41";'),
                source(sid=2, options='http_header:field user-agent; content:"%41"; file_data; content:"%41";'),
            ]).encode()
            with tarfile.open(work / "snort.tar.gz", "w:gz") as tar:
                member = tarfile.TarInfo(snort.RULE_PATH)
                member.size = len(original)
                tar.addfile(member, io.BytesIO(original))
            provenance["archive"] = snort.digest(work / "snort.tar.gz")
            run.save(work / "snort-provenance.json", provenance)
            _, _, _, allowed = snort.prepare(work, run.load(output / "conversion.json")[0], run.save)
            self.assertNotIn("percent_encoding", allowed["1"])
            self.assertIn("percent_encoding", allowed["2"])
            self.assertEqual(run.load(work / "snort-records.json")["file_data_rules"], ["1", "2"])
            # Even a counterfactual wrong body verdict cannot label a file-only
            # rule, because its source buffer does not decode percent escapes.
            result = snort.classify(provenance["rules"], {"1": {"hits": ["1"], "variants": [{"marks": ["percent_encoding"], "hits": []}]}}, {"1": set()}, [], set(), allowed)
            self.assertEqual(result["rules"][0]["pairs"][0]["marks"], [])
            self.assertTrue(result["rules"][0]["candidate"])

    def test_et_failure_preserves_successful_snort_and_snort_failure_preserves_et(self):
        for et_error, snort_error in [(True, False), (False, True)]:
            with tempfile.TemporaryDirectory() as name:
                work, output, provenance = self.fixture(Path(name))
                run.save(output / "differential.json", {"status": "failed" if et_error else "completed", "errors": ["ET failed"] if et_error else [], "counts": {"equal": 10}})
                snort.run(work, output, run.save, self.fake_engine(work, provenance, "crash" if snort_error else None))
                self.assertTrue(run.finish(output))
                self.assertIn("Snort Community", (output / "summary.md").read_text())
                self.assertEqual(run.load(output / "snort-differential.json")["status"], "failed" if snort_error else "completed")

    def test_missing_suricata_records_et_failure_and_keeps_snort_results(self):
        with tempfile.TemporaryDirectory() as name:
            work, output, provenance = self.fixture(Path(name))
            conversion = run.load(output / "conversion.json")
            conversion.append(report("et_open"))
            run.save(output / "conversion.json", conversion)
            missing = mock.Mock(side_effect=FileNotFoundError("suricata unavailable"))
            replay = run.run_suricata
            args = SimpleNamespace(command="suricata", work=work, output=output)
            with mock.patch.object(run.argparse.ArgumentParser, "parse_args", return_value=args), mock.patch.object(run, "run_suricata", side_effect=lambda w, o: replay(w, o, execute=missing)):
                run.main()
            self.assertEqual(run.load(output / "differential.json")["status"], "failed")
            self.assertEqual(snort.run(work, output, run.save, self.fake_engine(work, provenance))["status"], "completed")
            self.assertTrue(run.finish(output))
            self.assertEqual(run.load(output / "snort-differential.json")["own_hits"], 2)

    def test_unsigned_download_clock_and_retry_redaction(self):
        calls = []
        def fetch(url):
            calls.append(url)
            if "www.snort.org" in url:
                return b"bundle bytes"
            raise ValueError("other source")
        with tempfile.TemporaryDirectory() as name:
            items = run.download_sources(Path(name), fetch)
            community = next(r for r in items if r["source"] == "snort_community")
            self.assertIsNone(community["error"])
            self.assertIsNotNone(community["now"])
            self.assertEqual(community["path"], "snort.tar.gz")
        with mock.patch.object(run, "fetch_once", side_effect=[run.urllib.error.URLError("https://signed.invalid/?signature=PRIVATE"), b"ok"]), contextlib.redirect_stdout(io.StringIO()) as console:
            # This lasting failure is never retried and never logged.
            with self.assertRaises(run.urllib.error.URLError):
                run.fetch("https://www.snort.org/downloads/community/snort3-community-rules.tar.gz")
            self.assertNotIn("PRIVATE", console.getvalue())

    def test_generation_failure_still_loads_full_rule_set(self):
        with tempfile.TemporaryDirectory() as name:
            work, output, provenance = self.fixture(Path(name))
            with mock.patch.object(snort, "synthesize", side_effect=ValueError("private source text")):
                result = snort.run(work, output, run.save, self.fake_engine(work, provenance))
            self.assertEqual(result["accepted_count"], 2)
            self.assertEqual(result["generated_count"], 0)
            self.assertEqual(result["generation_failed"], ["1", "2"])
            self.assertEqual(result["untested_count"], 2)
            self.assertTrue(result["errors"])
            self.assertEqual(len((work / "snort.rules").read_text().splitlines()), 2)

    def test_unrepresentable_duplicate_header_counts_as_generation_failure(self):
        with tempfile.TemporaryDirectory() as name:
            work, output, provenance = self.fixture(Path(name))
            probe = snort.synthesize(source())
            probe["headers"].extend([(b"User-Agent", b"first"), (b"user-agent", b"second")])
            with mock.patch.object(snort, "synthesize", return_value=probe):
                result = snort.run(work, output, run.save, self.fake_engine(work, provenance))
            self.assertEqual(result["generation_failed"], ["1", "2"])
            self.assertEqual(result["generated_count"], 0)
            self.assertEqual(result["untested_count"], 2)
            self.assertFalse(list(work.glob("*.pcap")))
            self.assertNotIn("first", json.dumps(result))


class AlignmentTests(unittest.TestCase):
    def test_percent_body_alignment_defers_decoding_to_the_event_projection(self):
        probe = snort.synthesize(source(options='http_client_body; content:"3|0d 0a|%41|0d 0a|0|0d 0a 0d 0a|";'))
        data = snort.record(probe)
        aligned = next(v for v in snort.variants(probe, data) if v["marks"] == ["percent_encoding"])
        self.assertEqual(bytes(aligned["fields"]["body.request"]), b"3\r\n%41\r\n0\r\n\r\n")
        probe["method"] = b"PUT"
        data = snort.record(probe)
        aligned = next(v for v in snort.variants(probe, data) if set(v["marks"]) == {"percent_encoding", "missing_record_body"})
        self.assertEqual(bytes(aligned["fields"]["body.request"]), b"3\r\n%41\r\n0\r\n\r\n")
        probe["method"] = b"POST"
        probe["request_body"] = gzip.compress(b"%41", mtime=0)
        self.assertNotIn(b"%", probe["request_body"])
        data = snort.record(probe)
        aligned = next(v for v in snort.variants(probe, data) if v["marks"] == ["percent_encoding"])
        self.assertEqual(bytes(aligned["fields"]["body.request"]), probe["request_body"])

    def test_connection_header_and_each_supported_value_match_wire(self):
        opts = 'http_header; content:"Connection|3a 20|keep-alive";'
        for name in snort.HEADERS:
            if name != "connection":
                opts += f' http_header:field {name}; content:"fixture-{name}";'
        probe = snort.synthesize(source(options=opts))
        data = snort.record(probe)
        wire = b"".join(ProbeTests.wire(snort.pcap(probe)))
        self.assertEqual(data["connection"], "keep-alive")
        self.assertEqual(probe["request"].lower().count(b"connection:"), 1)
        for name, value in probe["headers"]:
            field = snort.HEADERS.get(name.decode().lower())
            if field:
                self.assertEqual(data[field].encode(), value)
                self.assertIn(name + b": " + data[field].encode() + b"\r\n", wire)
        aligned = next(v for v in snort.variants(probe, data) if v["marks"] == ["trailing_header_crlf"])
        self.assertIn(b"Connection: keep-alive", bytes(aligned["fields"]["header_block"]))
        self.assertFalse(bytes(aligned["fields"]["header_block"]).endswith(b"\r\n"))

    def test_duplicate_headers_cannot_silently_discard_values(self):
        for opts in [
            'http_header; content:"Connection|3a 20|keep-alive|0d 0a|connection|3a 20|close";',
            'http_cookie; content:"first"; http_raw_cookie; content:"second";',
        ]:
            with self.subTest(opts=opts), self.assertRaisesRegex(ValueError, "duplicate HTTP header"):
                snort.record(snort.synthesize(source(options=opts)))

    def test_double_percent_header_alignment_is_bounded_and_combines_unknown_values(self):
        probe = snort.synthesize(source(options='http_header:field user-agent; content:"%2541%252541%4g+"; http_header; content:"X-Unknown|3a 20|%2542";'))
        data = snort.record(probe)
        variants = snort.variants(probe, data)
        percent = next(v for v in variants if v["marks"] == ["percent_encoding"])
        self.assertEqual(bytes(percent["fields"]["user_agent"]), b"A%41%4g+")
        self.assertNotIn(b"X-Unknown: B", bytes(percent["fields"]["header_block"]))
        combined = next(v for v in variants if v["marks"] == ["percent_encoding", "unknown_header_value"])
        self.assertIn(b"X-Unknown: B\r\n", bytes(combined["fields"]["header_block"]))

    def test_newline_alignment_preserves_record_header_value(self):
        probe = snort.synthesize(source(options='http_header; content:"Connection|3a 20|keep-alive";'))
        data = snort.record(probe)
        self.assertEqual(data["connection"], "keep-alive")
        aligned = next(v for v in snort.variants(probe, data) if v["marks"] == ["trailing_header_crlf"])
        block = bytes(aligned["fields"]["header_block"])
        self.assertEqual(block.count(b"Connection: keep-alive"), 1)
        self.assertFalse(block.endswith(b"\r\n"))

    def test_actual_multipart_and_hidden_body_projections(self):
        probe = snort.synthesize(source(options='http_header:field content-type; content:"multipart/form-data"; file_data; content:"uploaded-fixture";'))
        self.assertEqual(snort.multipart_file(probe), b"uploaded-fixture")
        data = snort.record(probe)
        aligned = next(v for v in snort.variants(probe, data) if v["marks"] == ["multipart_file"])
        self.assertEqual(bytes(aligned["fields"]["body.request"]), b"uploaded-fixture")
        self.assertIn(b"Content-Disposition", bytes(data["body"]))
        probe = snort.synthesize(source(options='http_method; content:"PUT"; http_client_body; content:"fixture-body";'))
        data = snort.record(probe)
        aligned = next(v for v in snort.variants(probe, data) if v["marks"] == ["missing_record_body"])
        self.assertEqual(bytes(aligned["fields"]["body.request"]), b"fixture-body")
        self.assertIsNone(aligned["fields"]["body.response"])

    def test_unknown_header_and_final_newline_align_only_the_named_difference(self):
        probe = snort.synthesize(source(options='http_header; content:"X-Unknown|3a 20|fixture%41";'))
        data = snort.record(probe)
        variants = snort.variants(probe, data)
        unknown = next(v for v in variants if v["marks"] == ["unknown_header_value"])
        self.assertIn(b"X-Unknown: fixture%41\r\n", bytes(unknown["fields"]["header_block"]))
        percent = next(v for v in variants if v["marks"] == ["percent_encoding"])
        self.assertNotIn(b"fixture", bytes(percent["fields"]["header_block"]))
        combined = next(v for v in variants if v["marks"] == ["percent_encoding", "unknown_header_value"])
        self.assertIn(b"X-Unknown: fixtureA\r\n", bytes(combined["fields"]["header_block"]))
        final = next(v for v in variants if v["marks"] == ["trailing_header_crlf"])
        self.assertFalse(bytes(final["fields"]["header_block"]).endswith(b"\r\n"))

    def test_source_buffer_restricts_marks_and_unmarked_pair_controls_issue_eligibility(self):
        rules = [{"sid": "1", "rev": 1}]
        probes = {"1": {"hits": [], "variants": [{"marks": ["multipart_file"], "hits": ["1"]}]}}
        result = snort.classify(rules, probes, {"1": {"1"}}, [], set(), {"1": {"percent_encoding"}})
        self.assertEqual(result["rules"][0]["pairs"][0]["marks"], [])
        self.assertTrue(result["rules"][0]["candidate"])
        marked = snort_rule()
        marked["pairs"][0]["marks"] = ["uri_plus"]
        self.assertEqual(run.issue_plan([marked], []), ([], []))
        for state in ("open", "closed"):
            item = snort_rule()
            self.assertEqual(run.issue_plan([item], [{"state": state, "body": run.marker(item)}]), ([], []))
