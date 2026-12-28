"""YARA audit boundaries: only allowlisted metadata leaves temporary storage."""
import hashlib
import json
from pathlib import Path
import re
import posixpath
import shutil
import subprocess
import tarfile
import tempfile

IMAGE = 'mcr.microsoft.com/dotnet/sdk@sha256:18f02aea0d72255a99c7477c33cd4455edc1aa2bc610ac60278fe56d0880d9ca'
PATH_SAMPLE = 10
PATH_BUDGET = 4096
KEY_PATTERN = re.compile(r'<!-- rulec-yara:(?:benign|cap|license):[0-9a-f]{64} -->')


class DownloadFailure(ValueError):
    def __init__(self, kind):
        self.kind = kind
        super().__init__(kind)


class LinkFailure(ValueError):
    def __init__(self, path):
        self.path = path
        super().__init__("unresolved image link")


def download(get):
    release = json.loads(get('https://api.github.com/repos/YARAHQ/yara-forge/releases/latest'))
    asset = next((a for a in release['assets'] if a['name'] == 'yara-forge-rules-core.zip'), None)
    if asset is None:
        raise DownloadFailure('asset')
    data = get(asset['browser_download_url'])
    digest = asset.get('digest')
    if digest is not None and digest != 'sha256:' + hashlib.sha256(data).hexdigest():
        raise DownloadFailure('digest')
    return data


def extract(archive, work):
    files = []
    members = {posixpath.normpath('/' + e.name.lstrip('/')): e for e in archive.getmembers()}
    for entry in archive.getmembers():
        if not (entry.isfile() or entry.issym() or entry.islnk()):
            continue
        path = entry.name
        suffix = Path(path).suffix.lower()
        kind = 'dll' if suffix == '.dll' else 'powershell' if suffix in ('.ps1', '.psm1', '.psd1') else None
        if kind is None:
            continue
        local = 'corpus/' + str(len(files))
        target = work / local
        target.parent.mkdir(exist_ok=True)
        # Resolve links only within the seekable tar; never read host paths,
        # unpack archive paths or execute image content.
        resolved, seen = entry, set()
        while resolved.issym() or resolved.islnk():
            if resolved.name in seen:
                raise LinkFailure(path)
            seen.add(resolved.name)
            base = posixpath.dirname('/' + resolved.name.lstrip('/')) if resolved.issym() else '/'
            name = posixpath.normpath(posixpath.join(base, resolved.linkname))
            resolved = members.get(name)
            if resolved is None:
                raise LinkFailure(path)
        if not resolved.isfile():
            raise LinkFailure(path)
        with archive.extractfile(resolved) as source, target.open('wb') as dest:
            dest.write(source.read(128 * 1024 * 4 + 8 if kind == 'powershell' else 128 * 1024))
        files.append({'local': local, 'path': path, 'kind': kind})
    return files


def scan(work, output, save, invoke=subprocess.run):
    report = {'image': IMAGE, 'error': None, 'counts': {'dll': 0, 'powershell': 0}, 'matches': []}
    container = None
    stage = 'pinned image acquisition'
    try:
        conversion = json.loads((output / 'yara_forge.json').read_text())
        if conversion['error']:
            report['skipped'] = 'YARA-Forge source failed'
            return
        def run(args, **kwargs):
            return invoke(args, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **kwargs)
        run(['docker', 'pull', '--platform', 'linux/amd64', IMAGE])
        container = run(['docker', 'create', '--platform', 'linux/amd64', '--rm', IMAGE]).stdout.decode().strip()
        if not re.fullmatch('[0-9a-f]{64}', container):
            raise ValueError('invalid container id')
        stage = 'pinned image export'
        with tempfile.TemporaryFile() as exported:
            invoke(['docker', 'export', container], check=True, stdout=exported, stderr=subprocess.PIPE)
            exported.seek(0)
            with tarfile.open(fileobj=exported, mode='r:') as archive:
                files = extract(archive, work)
        save(work / 'corpus.json', files)
        stage = 'benign scan'
        run(['target/release/examples/daily', 'yara-scan', str(work), str(output)])
        report.update(json.loads((output / 'yara-scan.json').read_text()))
    except Exception as error:
        report['error'] = stage + ' failed'
        if isinstance(error, LinkFailure):
            report['failed_paths'] = [error.path]
        if stage == 'pinned image acquisition' and isinstance(error, subprocess.CalledProcessError):
            message = (error.stderr or b'').decode(errors='replace').lower()
            if any(word in message for word in ('certificate', 'x509')):
                report['error'] = 'pinned image certificate verification failed'
            elif any(word in message for word in ('connection refused', 'no such host', 'dial tcp', 'timeout', 'timed out')):
                report['error'] = 'pinned image TCP connection failed'
            elif not any(word in message for word in ('manifest unknown', 'not found', 'denied', 'unauthorized')):
                report['error'] = 'TLS handshake failed: the peer may not accept TLS 1.3 and the post-quantum key exchange X25519MLKEM768'
    finally:
        if container and re.fullmatch('[0-9a-f]{64}', container):
            try:
                invoke(['docker', 'rm', '-fv', container], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            except Exception:
                report['error'] = report['error'] or 'pinned image cleanup failed'
        shutil.rmtree(work / 'corpus', ignore_errors=True)
        (work / 'corpus.json').unlink(missing_ok=True)
        (work / 'yara.bundle').unlink(missing_ok=True)
        save(output / 'yara-scan.json', report)


def candidates(output):
    source_path = output / 'yara_forge.json'
    if not source_path.exists():
        return []
    source = json.loads(source_path.read_text())
    scan_path = output / 'yara-scan.json'
    scanned = json.loads(scan_path.read_text()) if scan_path.exists() else {}
    result = []
    for kind, entries in [('benign', scanned.get('matches', [])), ('cap', source.get('match_cap', [])), ('license', source.get('unknown_licenses', []))]:
        for entry in entries:
            fields = ('repository', 'license_hash', 'license_kind', 'license_url') if kind == 'license' else ('id', 'author', 'logic_hash', 'paths', 'count')
            entry = {field: entry[field] for field in fields if field in entry}
            key = [entry['repository'], entry['license_hash']] if kind == 'license' else [entry['id'], entry['logic_hash']]
            digest = hashlib.sha256(json.dumps(key, ensure_ascii=False).encode()).hexdigest()
            result.append({'source': 'yara_forge', 'kind': kind, 'marker': f'<!-- rulec-yara:{kind}:{digest} -->', 'details': {**entry, **({'image': scanned.get('image')} if kind == 'benign' else {})}, 'version': (source.get('summary') or {}).get('source_version')})
    return result


def title(candidate):
    kind = candidate['kind']
    label = {'benign': 'YARA-Forge 정상 파일 일치 규칙', 'cap': 'YARA-Forge 문자열 일치 수 상한 규칙', 'license': 'YARA-Forge 모르는 허락 종류'}[kind]
    identity = candidate['marker'].split(':')[-1][:12] if kind == 'benign' else candidate['details']['id' if kind == 'cap' else 'repository']
    return label + ' ' + identity[:150]


def compact_paths(entry):
    result = dict(entry)
    for field in ('paths', 'failed_paths'):
        if field in result:
            sample, size = [], 0
            for path in result[field][:PATH_SAMPLE]:
                size += len(json.dumps(path, ensure_ascii=False))
                if size > PATH_BUDGET:
                    break
                sample.append(path)
            result[field + '_count'] = len(result[field])
            result[field] = sample
    return result


def scan_summary(report):
    result = compact_paths(report)
    result['matches'] = [compact_paths(entry) for entry in report.get('matches', [])]
    return result


def body(candidate, context):
    details = {**compact_paths(candidate['details']), 'version': candidate['version'], 'run_url': context['run_url']}
    # Escape fences, retaining complete authors and preventing @mentions.
    data = json.dumps(details, ensure_ascii=False, indent=2).replace('`', '\\u0060')
    message = {'benign': '정상 파일에 맞은 YARA-Forge 규칙입니다.', 'cap': '문자열 일치 수를 훑기의 상한 이상의 상수와 비교하는 규칙입니다.', 'license': '모르는 허락의 종류를 사용하는 규칙 저장소입니다.'}[candidate['kind']]
    return candidate['marker'] + '\n\n' + message + '\n\n```json\n' + data + '\n```\n'
