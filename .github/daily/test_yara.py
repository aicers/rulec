"""Synthetic audit fixtures; no network or containers."""
import hashlib
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest

import run
import yara
from test_run import rule, report


class YaraTests(unittest.TestCase):
    def test_download_digest_and_missing_asset(self):
        data = b'synthetic zip bytes'
        for digest, good in [(None, True), ('sha256:' + hashlib.sha256(data).hexdigest(), True), ('sha256:' + '0' * 64, False)]:
            def get(url):
                return json.dumps({'assets': [{'name': 'yara-forge-rules-core.zip', 'browser_download_url': 'asset', 'digest': digest}]}).encode() if url != 'asset' else data
            if good:
                self.assertEqual(yara.download(get), data)
            else:
                with self.assertRaises(ValueError):
                    yara.download(get)
        with self.assertRaises(yara.DownloadFailure):
            yara.download(lambda _: b'{"assets":[]}')

    def test_extract_regular_files_only_and_prefix(self):
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode='w') as archive:
            for name, data in [('../../escape.dll', b'x' * (128 * 1024) + b'PRIVATE'), ('opt/a.ps1', b'\xef\xbb\xbfhello'), ('other.txt', b'ignored')]:
                entry = tarfile.TarInfo(name)
                entry.size = len(data)
                archive.addfile(entry, io.BytesIO(data))
            link = tarfile.TarInfo('link.dll')
            link.type = tarfile.SYMTYPE
            link.linkname = '../../escape.dll'
            archive.addfile(link)
        buffer.seek(0)
        with tempfile.TemporaryDirectory() as directory, tarfile.open(fileobj=buffer) as archive:
            files = yara.extract(archive, Path(directory))
            self.assertEqual([f['kind'] for f in files], ['dll', 'powershell', 'dll'])
            self.assertEqual(len((Path(directory) / files[0]['local']).read_bytes()), 128 * 1024)
            self.assertTrue(all(f['local'].startswith('corpus/') for f in files))

    def test_extract_retains_enough_encoded_powershell(self):
        text = 'a' * (128 * 1024 // 2 + 10) + 'SYNTHETIC_ONLY_104'
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode='w') as archive:
            for encoding in ('utf-16', 'utf-32'):
                data = text.encode(encoding)
                entry = tarfile.TarInfo(encoding + '.ps1')
                entry.size = len(data)
                archive.addfile(entry, io.BytesIO(data))
        buffer.seek(0)
        with tempfile.TemporaryDirectory() as directory, tarfile.open(fileobj=buffer) as archive:
            for entry in yara.extract(archive, Path(directory)):
                encoding = entry['path'][:-4]
                self.assertEqual((Path(directory) / entry['local']).read_bytes().decode(encoding), text)

    def test_finish_bounds_all_finding_and_delta_lists_by_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            author = '@synthetic ' + '한' * 337
            entries = [{'id': str(i), 'author': author, 'logic_hash': str(i), 'repository': 'synthetic/' + str(i), 'license_hash': str(i), 'license_kind': 'unknown', 'license_url': 'L'} for i in range(3024)]
            source = {'source': 'yara_forge', 'error': None, 'input_count': 3024, 'private_count': 0, 'summary': {'source_version': {'version': 'synthetic'}, 'accepted': {'YaraSignature': 3024}, 'dropped': {}}, 'accepted_ids': [e['id'] for e in entries], 'licenses': {'unknown': 3024}, 'unknown_licenses': entries, 'unknown_license_rules': entries, 'match_cap': entries, 'conversion_time': 1, 'compile_time': 2}
            # Additional simultaneous lists force the whole-summary budget to shrink.
            source['synthetic_lists'] = {str(i): entries[:20] for i in range(100)}
            scanned = {'error': None, 'counts': {'dll': 1, 'powershell': 1}, 'matches': [{**e, 'paths': ['synthetic.dll'], 'count': 1} for e in entries]}
            run.save(output / 'conversion.json', [source])
            run.save(output / 'yara-scan.json', scanned)
            run.save(output / 'differential.json', {'status': 'completed', 'errors': []})
            previous = [{**source, 'summary': {**source['summary'], 'accepted': {'YaraSignature': 0}}, 'accepted_ids': [], 'licenses': {'unknown': 0}}]
            self.assertFalse(run.finish(output, previous=previous))
            summary = (output / 'summary.md').read_text()
            self.assertLessEqual(len(summary.encode()), run.SUMMARY_LIMIT)
            self.assertIn('3024', summary)
            self.assertIn('omitted_count', summary)
            self.assertIn(author, summary)
            blocks = [json.loads(block.split('\n```')[0]) for block in summary.split('```json\n')[1:]]
            changes = next(block for block in blocks if 'sources' in block)
            self.assertEqual(changes['sources'][0]['license_delta'], {'unknown': 3024})
            self.assertEqual(changes['sources'][0]['accepted_delta'], {'YaraSignature': 3024})
            self.assertEqual(run.load(output / 'conversion.json')[0], source)
            self.assertEqual(run.load(output / 'yara-scan.json'), scanned)

    def test_small_summary_matches_main_bytes(self):
        # Golden hashes of main (64fbca2)'s finish(), including one-line classification,
        # indicator tuples and a 3,000-ID delta well below the platform limit.
        for count, expected in [(1, "41e5225c1a44a63dcd09728f9305b99936163aca2df38255c70b37fdba39fda3"), (3000, "e3fb3eaa15c5f5f651de31a108a63f1440e4f77234b70c8afc75ca9e9d07f1a8")]:
            with tempfile.TemporaryDirectory() as directory:
                output = Path(directory)
                current = report('et_open')
                current['accepted_ids'] = [str(i) for i in range(count)]
                agentic = report('agentic_attack_detections')
                agentic['indicator_summary'] = {'accepted': {}, 'discarded': [['KindMismatch', 1]], 'source_sha256': 'synthetic'}
                run.save(output / 'conversion.json', [current, agentic])
                run.save(output / 'differential.json', {'status': 'completed', 'errors': [], 'counts': {'equal': 1}})
                self.assertFalse(run.finish(output, previous=[report('et_open'), agentic]))
                data = (output / 'summary.md').read_bytes()
                self.assertEqual(hashlib.sha256(data).hexdigest(), expected)
                self.assertNotIn(b'omitted_count', data)

    def test_under_limit_does_not_truncate_long_strings(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            error = 'synthetic error ' + '한' * 3000
            run.save(output / 'conversion.json', [report('et_open', error)])
            run.save(output / 'differential.json', {'status': 'failed', 'errors': [error]})
            self.assertTrue(run.finish(output))
            summary = (output / 'summary.md').read_text()
            self.assertIn(error, summary)
            self.assertNotIn('[truncated]', summary)

    def test_overflow_preserves_other_sources_artifacts_and_markers(self):
        for scenario in ('licenses', 'error', 'fallback'):
            with self.subTest(scenario=scenario), tempfile.TemporaryDirectory() as directory:
                output = Path(directory)
                self.fixture(output)
                source = report('yara_forge')
                source.update(licenses={'unknown': 20000}, unknown_licenses=[{'repository': 'synthetic/' + str(i), 'license_hash': str(i), 'license_kind': 'unknown'} for i in range(20000)] if scenario == 'licenses' else [], conversion_time=1, compile_time=2)
                source['match_cap'] = [{'id': 'synthetic-cap', 'author': '@synthetic', 'logic_hash': 'stable'}]
                other = report('et_open')
                other['accepted_ids'] = [str(i) for i in range(3000)]
                if scenario == 'error':
                    source['error'] = 'synthetic error ' + 'x' * (2 * 1024 * 1024)
                if scenario == 'fallback':
                    source['licenses'] = {str(i): 1 for i in range(80000)}
                reports = [other, source, report('sigma_hq', 'other source failure')]
                scan = {'image': 'sha256:synthetic-image', 'error': None, 'counts': {'dll': 1, 'powershell': 1}, 'matches': [{'id': 'synthetic', 'author': '@synthetic', 'logic_hash': 'a', 'paths': ['synthetic.dll'], 'count': 1}]}
                run.save(output / 'conversion.json', reports)
                run.save(output / 'yara_forge.json', source)
                run.save(output / 'yara-scan.json', scan)
                run.save(output / 'differential.json', {'status': 'completed', 'errors': []})
                markers = [c['marker'] for c in yara.candidates(output)]
                self.assertTrue(run.finish(output, previous=[report('et_open')]))
                text = (output / 'summary.md').read_text()
                self.assertLessEqual(len(text.encode()), run.SUMMARY_LIMIT)
                for value in ('v1', 'sha256:synthetic-image', 'other source failure'):
                    self.assertIn(value, text)
                if scenario == 'licenses':
                    self.assertIn('omitted_count', text)
                    conversion = json.loads(text.split('```json\n')[1].split('\n```')[0])['conversion']
                    self.assertEqual(conversion['match_cap'], source['match_cap'])
                    delta = json.loads(text.split('```json\n')[2].split('\n```')[0])
                    self.assertIsInstance(delta['sources'][0]['newly_accepted_ids'], list)
                    self.assertEqual(len(delta['sources'][0]['newly_accepted_ids']), 2999)
                if scenario == 'error':
                    self.assertIn('[truncated]', text)
                if scenario == 'fallback':
                    self.assertIn('전체 결과는 daily-results', text)
                self.assertEqual(run.load(output / 'conversion.json'), reports)
                self.assertEqual(run.load(output / 'yara-scan.json'), scan)
                self.assertEqual([c['marker'] for c in yara.candidates(output)], markers)

    def fixture(self, output, logic='a', author=None):
        rule = {'id': 'synthetic', 'logic_hash': logic, 'author': author or '@synthetic'}
        run.save(output / 'yara_forge.json', {'summary': {'source_version': {'version': '1'}}, 'match_cap': [rule], 'unknown_licenses': [{'repository': 'synthetic', 'license_hash': 'b', 'license_kind': 'unknown', 'license_url': 'L'}]})
        run.save(output / 'yara-scan.json', {'matches': [{**rule, 'paths': ['opt/a.dll'], 'count': 1}]})
        return yara.candidates(output)

    def test_identity_dedup_all_states_fallback_and_full_author(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            author = '@synthetic ' + 'a' * 500 + '```'
            candidates = self.fixture(output, author=author)
            self.assertEqual(len(candidates), 3)
            for state in ('open', 'closed'):
                existing = [{'state': state, 'body': c['marker']} for c in candidates]
                self.assertEqual(run.issue_plan(candidates, existing), ([], []))
            same = self.fixture(output, author='changed attribution')
            self.assertEqual([c['marker'] for c in same], [c['marker'] for c in candidates])
            changed = self.fixture(output, logic='changed')
            self.assertNotEqual(changed[0]['marker'], candidates[0]['marker'])
            body = yara.body(candidates[0], {'run_url': 'run'})
            parsed = json.loads(body.split('```json\n')[1].split('\n```')[0])
            self.assertEqual(parsed['author'], author)
            self.assertEqual(body.count('```'), 2)
            # The fallback is supplied by the Rust metadata projection as a text digest.
            fallback = self.fixture(output, logic=hashlib.sha256(b'synthetic').hexdigest())
            self.assertNotEqual(fallback[0]['marker'], changed[0]['marker'])

    def test_license_candidates_follow_unknown_groups(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            source = {'summary': {'source_version': {'version': '1'}}, 'match_cap': [], 'licenses': {'MIT': 2, 'unknown': 0}, 'unknown_licenses': []}
            run.save(output / 'yara_forge.json', source)
            self.assertEqual(yara.candidates(output), [])
            groups = [('synthetic/custom', 'a'), ('synthetic/custom', 'b'), ('unknown', 'a')]
            source['unknown_licenses'] = [{'repository': repository, 'license_hash': digest, 'license_kind': 'unknown', 'license_url': 'L'} for repository, digest in groups]
            run.save(output / 'yara_forge.json', source)
            candidates = yara.candidates(output)
            self.assertEqual([(c['details']['repository'], c['details']['license_hash']) for c in candidates], groups)
            self.assertEqual([c['marker'] for c in candidates], [f'<!-- rulec-yara:license:{hashlib.sha256(json.dumps(group).encode()).hexdigest()} -->' for group in groups])

    def test_corrected_inspection_reports_feed_deltas_and_candidates(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            # Synthetic public projection: private rules count in licenses too.
            kinds = ('DRL 1.1', 'BSD', 'Apache 2.0', 'GPL-3.0', 'MIT', 'unknown')
            licenses = {kind: 1 for kind in kinds}
            licenses['unknown'] = 3
            summary = {'source_version': {'version': '1'}, 'accepted': {'yara': 6}, 'dropped': {}}
            old = {'source': 'yara_forge', 'error': None, 'summary': summary, 'accepted_ids': [], 'private_count': 2, 'licenses': {kind: 0 for kind in kinds}}
            old['licenses']['unknown'] = 8
            license_hash = hashlib.sha256(b'synthetic permission').hexdigest()
            groups = [('synthetic/one', license_hash), ('synthetic/two', license_hash), ('synthetic/one', hashlib.sha256(b'').hexdigest())]
            fallback = hashlib.sha256(b'synthetic rule text').hexdigest()
            caps = [{'id': name, 'author': '@synthetic', 'logic_hash': logic} for name, logic in [('counted', 'stable'), ('other', 'stable'), ('fallback', fallback)]]
            new = {**old, 'licenses': licenses, 'match_cap': caps, 'unknown_licenses': [{'repository': repo, 'license_kind': 'unknown', 'license_hash': digest} for repo, digest in groups]}
            run.save(output / 'yara_forge.json', new)
            delta = run.delta([new], [old])['sources'][0]
            self.assertEqual(delta['license_delta'], {**{kind: 1 for kind in kinds}, 'unknown': -5})
            self.assertEqual(sum(licenses.values()), summary['accepted']['yara'] + new['private_count'])
            self.assertEqual(delta['private_delta'], 0)
            candidates = yara.candidates(output)
            keys = [('cap', [entry['id'], entry['logic_hash']]) for entry in caps] + [('license', list(group)) for group in groups]
            markers = [f'<!-- rulec-yara:{kind}:{hashlib.sha256(json.dumps(key).encode()).hexdigest()} -->' for kind, key in keys]
            self.assertEqual([c['marker'] for c in candidates], markers)
            self.assertEqual(len(set(markers)), 6)
            planned, deferred = run.issue_plan(candidates * 2, [])
            self.assertEqual(len(planned), 6)
            self.assertEqual(deferred, [])
            for state in ('open', 'closed'):
                self.assertEqual(run.issue_plan(candidates, [{'state': state, 'body': marker} for marker in markers]), ([], []))
            for candidate in candidates:
                body = yara.body(candidate, {'run_url': 'synthetic-run'})
                self.assertNotIn('synthetic permission', body)
                self.assertNotIn('synthetic rule text', body)
            new['match_cap'][0]['logic_hash'] = 'changed'
            run.save(output / 'yara_forge.json', new)
            changed = yara.candidates(output)
            self.assertNotEqual(changed[0]['marker'], markers[0])
            self.assertEqual([c['marker'] for c in changed[1:]], markers[1:])

    def test_shared_quota_and_independent_candidates_on_et_failure(self):
        class Api:
            def issues(self): return []
            def create(self, *args): raise AssertionError('preview cannot write')
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            candidates = self.fixture(output)
            combined, delayed = run.issue_plan([rule(n) for n in range(19)] + candidates, [])
            self.assertEqual((len(combined), len(delayed)), (20, 2))
            planned, deferred = run.issue_plan(candidates * 10, [], limit=2)
            self.assertEqual((len(planned), len(deferred)), (2, 1))
            run.save(output / 'differential.json', {'errors': ['ET failed'], 'rules': []})
            result = run.publish(output, Api(), 'pull_request', 'branch', 'main', {'run_url': 'run'})
            self.assertEqual(len(result['planned']), 3)
            self.assertEqual(result['candidate_counts']['yara_forge'], 3)

    def test_image_failure_and_source_skip_do_not_invoke_alternative(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            run.save(root / 'yara_forge.json', {'error': 'failed'})
            yara.scan(root, root, run.save, lambda *a, **k: self.fail('source failure must skip Docker'))
            self.assertIn('skipped', run.load(root / 'yara-scan.json'))
            run.save(root / 'yara_forge.json', {'error': None})
            calls = []
            def fail(args, **kwargs):
                calls.append(args)
                raise OSError('PRIVATE compiler source')
            yara.scan(root, root, run.save, fail)
            self.assertEqual(len(calls), 1)
            self.assertIn('@sha256:', calls[0][-1])
            self.assertNotIn('PRIVATE', (root / 'yara-scan.json').read_text())

    def test_license_delta(self):
        summary = {'source_version': {'version': '1'}, 'accepted': {'yara': 2}, 'dropped': {}}
        old = {'source': 'yara_forge', 'error': None, 'summary': summary, 'accepted_ids': [], 'licenses': {'MIT': 2}}
        new = {**old, 'licenses': {'MIT': 1, 'unknown': 1}}
        self.assertEqual(run.delta([new], [old])['sources'][0]['license_delta'], {'MIT': -1, 'unknown': 1})

    def test_export_never_starts_container_and_removes_private_files(self):
        self.check_export_cleanup(False)

    def test_cleanup_failure_preserves_scan_report_and_removes_private_files(self):
        self.check_export_cleanup(True)

    def check_export_cleanup(self, cleanup_fails):
        import subprocess
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode='w') as archive:
            for name in ('a.dll', 'a.ps1'):
                info = tarfile.TarInfo(name)
                info.size = 7
                archive.addfile(info, io.BytesIO(b'PRIVATE'))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            run.save(root / 'yara_forge.json', {'error': None})
            (root / 'yara.bundle').write_bytes(b'PRIVATE')
            calls = []
            def invoke(args, **kwargs):
                calls.append(args)
                if args[:2] == ['docker', 'create']:
                    return subprocess.CompletedProcess(args, 0, stdout=b'a' * 64)
                if args[:2] == ['docker', 'export']:
                    kwargs['stdout'].write(buffer.getvalue())
                if args[:2] == ['docker', 'rm'] and cleanup_fails:
                    raise OSError('PRIVATE cleanup diagnostics')
                if args[0] == 'target/release/examples/daily':
                    run.save(root / 'yara-scan.json', {'error': None, 'counts': {'dll': 1, 'powershell': 1}, 'matches': []})
                return subprocess.CompletedProcess(args, 0, stdout=b'')
            yara.scan(root, root, run.save, invoke)
            self.assertFalse(any('start' in args or 'run' in args for args in calls))
            self.assertEqual(calls[-1], ['docker', 'rm', '-fv', 'a' * 64])
            self.assertFalse((root / 'corpus').exists())
            self.assertFalse((root / 'yara.bundle').exists())
            self.assertFalse((root / 'corpus.json').exists())
            result = run.load(root / 'yara-scan.json')
            if cleanup_fails:
                self.assertEqual(result['error'], 'pinned image cleanup failed')
            else:
                self.assertIsNone(result['error'])
            self.assertNotIn('PRIVATE', json.dumps(result))

    def test_summary_preserves_yara_when_et_fails(self):
        from test_run import report
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            self.fixture(output, author='@fixture ' + 'a' * 500)
            source = run.load(output / 'yara_forge.json')
            source.update(source='yara_forge', error=None, input_count=1, accepted_ids=['synthetic'], licenses={'unknown': 1}, conversion_time=0.1, compile_time=0.2)
            source['summary'].update(accepted={'YaraSignature': 1}, dropped={})
            run.save(output / 'conversion.json', [report('et_open', 'ET failed'), source])
            run.save(output / 'differential.json', {'status': 'failed', 'errors': ['ET failed'], 'rules': []})
            self.assertTrue(run.finish(output))
            summary = (output / 'summary.md').read_text()
            for value in ('conversion_time', 'compile_time', 'unknown', '@fixture ' + 'a' * 500):
                self.assertIn(value, summary)
            self.assertEqual(len(yara.candidates(output)), 3)

    def test_identified_tls_refusal_is_not_retried(self):
        import ssl
        from unittest import mock
        cause = run.urllib.error.URLError(ssl.SSLError('handshake_failure PRIVATE'))
        with mock.patch.object(run, 'fetch_once', side_effect=cause) as fetch, mock.patch.object(run.time, 'sleep') as sleep:
            with self.assertRaises(run.urllib.error.URLError):
                run.fetch('https://github.com/YARAHQ/yara-forge/releases/download/tag/core.zip')
            self.assertEqual(fetch.call_count, 1)
            sleep.assert_not_called()

    def test_image_connection_failures_have_safe_causes(self):
        import subprocess
        for message, expected in [(b'x509 certificate PRIVATE', 'certificate verification failed'), (b'dial tcp connection refused PRIVATE', 'TCP connection failed'), (b'handshake_failure PRIVATE', 'TLS handshake failed')]:
            with self.subTest(expected=expected), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                run.save(root / 'yara_forge.json', {'error': None})
                def fail(args, **kwargs):
                    raise subprocess.CalledProcessError(1, args, stderr=message)
                yara.scan(root, root, run.save, fail)
                result = run.load(root / 'yara-scan.json')
                self.assertIn(expected, result['error'])
                self.assertNotIn('PRIVATE', json.dumps(result))

    def test_large_path_lists_are_sampled_without_losing_authors_or_artifacts(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            self.fixture(output, author='@fixture ' + 'a' * 500)
            scanned = run.load(output / 'yara-scan.json')
            paths = ['usr/share/dotnet/' + 'x' * 70 + str(i) + '.dll' for i in range(3449)]
            scanned['matches'][0].update(paths=paths, count=len(paths))
            run.save(output / 'yara-scan.json', scanned)
            candidate = yara.candidates(output)[0]
            body = yara.body(candidate, {'run_url': 'run'})
            data = json.loads(body.split('```json\n')[1].split('\n```')[0])
            self.assertLess(len(body), 65536)
            self.assertEqual(data['count'], 3449)
            self.assertEqual(data['paths_count'], 3449)
            self.assertEqual(len(data['paths']), 10)
            self.assertEqual(data['author'], candidate['details']['author'])
            self.assertEqual(len(yara.scan_summary(scanned)['matches'][0]['paths']), 10)
            self.assertEqual(run.load(output / 'yara-scan.json')['matches'][0]['paths'], paths)
            first = yara.candidates(output)
            other = self.fixture(output, logic='other')
            self.assertNotEqual(yara.title(first[0]), yara.title(other[0]))
            self.assertIn('synthetic', yara.title(first[1]))
            self.assertIn('synthetic', yara.title(first[2]))
            many = {**scanned, 'matches': scanned['matches'] * 20}
            self.assertLess(len(json.dumps(yara.scan_summary(many)).encode()), 1024 * 1024)

    def test_absolute_relative_hard_and_broken_image_links(self):
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode='w') as archive:
            info = tarfile.TarInfo('usr/share/real.dll')
            info.size = 3
            archive.addfile(info, io.BytesIO(b'DLL'))
            for name, target, kind in [('absolute.dll', '/usr/share/real.dll', tarfile.SYMTYPE), ('usr/relative.dll', 'share/real.dll', tarfile.SYMTYPE), ('hard.dll', 'usr/share/real.dll', tarfile.LNKTYPE)]:
                info = tarfile.TarInfo(name)
                info.type, info.linkname = kind, target
                archive.addfile(info)
        buffer.seek(0)
        with tempfile.TemporaryDirectory() as directory, tarfile.open(fileobj=buffer) as archive:
            files = yara.extract(archive, Path(directory))
            self.assertEqual(len(files), 4)
            self.assertTrue(all((Path(directory) / f['local']).read_bytes() == b'DLL' for f in files))
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode='w') as archive:
            info = tarfile.TarInfo('broken.dll')
            info.type, info.linkname = tarfile.SYMTYPE, '/missing.dll'
            archive.addfile(info)
        buffer.seek(0)
        with tempfile.TemporaryDirectory() as directory, tarfile.open(fileobj=buffer) as archive:
            with self.assertRaises(yara.LinkFailure) as failure:
                yara.extract(archive, Path(directory))
            self.assertEqual(failure.exception.path, 'broken.dll')

    def test_download_failure_categories_do_not_expose_diagnostics(self):
        import ssl
        import urllib.error
        for error, kind in [(yara.DownloadFailure('digest'), 'digest'), (yara.DownloadFailure('asset'), 'asset'), (urllib.error.HTTPError('PRIVATE', 403, 'PRIVATE', None, None), 'http'), (urllib.error.URLError(ssl.SSLCertVerificationError('PRIVATE')), 'certificate'), (ConnectionRefusedError('PRIVATE'), 'tcp'), (urllib.error.URLError(ssl.SSLError('PRIVATE handshake_failure')), 'tls')]:
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as directory:
                def fail(_): raise error
                source = next(s for s in run.download_sources(Path(directory), fail) if s['source'] == 'yara_forge')
                self.assertEqual(source['yara_download_failure'], kind)
                self.assertNotIn('PRIVATE', json.dumps(source))

    def test_one_failed_yara_publication_preserves_other_candidates(self):
        class Api:
            def __init__(self): self.calls = 0
            def issues(self): return []
            def create(self, title, body):
                self.calls += 1
                if self.calls == 1: raise OSError('PRIVATE')
                return 'created'
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            self.fixture(output)
            api = Api()
            run.save(output / "differential.json", {"rules": []})
            with self.assertRaises(RuntimeError):
                run.publish(output, api, 'schedule', 'main', 'main', {'run_url': 'run'})
            result = run.load(output / 'issues.json')
            self.assertEqual(api.calls, 3)
            self.assertEqual(len(result['created']), 2)
            self.assertEqual(len(result['publication_errors']), 1)
            self.assertNotIn('PRIVATE', json.dumps(result))
