"""Build an unsigned, separate Linux STCP owner/helper cohort from one clean checkout.

Run in a fresh checkout with local dependencies, no web/dist and an output path
outside the checkout. No package installation or changes to default releases.
The amd64/ and arm64/ folders are separate review inputs. Their respective
managed-stcp.json digests are listed in cohort.json for independent review.
This report is not a signature, approval or permission to run the programs.
"""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import sys
import tempfile
import tarfile

ROOT = Path(__file__).resolve().parents[1]
pair = runpy.run_path(str(ROOT / 'scripts/build-managed-stcp.py'))
build_pair = pair['build_pair']
supplement = runpy.run_path(str(ROOT / 'scripts/frp-native-supplement.py'))
sbom = runpy.run_path(str(ROOT / 'scripts/web_build_sbom.py'))
ARCHES = ('amd64', 'arm64')


def need(ok, message):
    if not ok:
        raise ValueError(message)


def source(expected):
    def git(*args):
        return subprocess.check_output(['git', '--no-optional-locks', *args], cwd=ROOT)
    need(not git('status', '--porcelain', '--untracked-files=normal'), 'clean checkout required')
    commit, tree = git('rev-parse', 'HEAD', 'HEAD^{tree}').decode('ascii').splitlines()
    need(re.fullmatch('[0-9a-f]{40}', commit) and expected == commit and
         re.fullmatch('[0-9a-f]{40}', tree), 'reviewed commit required')
    return tree


def digest(path):
    need(not path.is_symlink() and path.is_file(), 'expected a regular build output')
    h = sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1 << 20), b''):
            h.update(block)
    return h.hexdigest()


def web_digest(dist):
    need(dist.is_dir() and not dist.is_symlink() and (dist / 'index.html').is_file(),
         'missing frontend build')
    files = {}
    for path in sorted(dist.rglob('*')):
        need(not path.is_symlink(), 'linked frontend output')
        if not path.is_dir():
            files[path.relative_to(dist).as_posix()] = digest(path)
    need(any(name.endswith('.js') for name in files), 'missing frontend scripts')
    return sha256(json.dumps(files, sort_keys=True).encode()).hexdigest()


# For both Linux targets, Go 1.27.4 links the same dependency set.
# Pin the sorted [Path,Version,Sum] rows from go version -m -json, checked
# against the pinned upstream go.sum. The local FRP replacement has no Sum:
# stage() verifies its exact archive, patch and projected bytes separately.
HELPER_DEPS_SHA256 = '979e6b6eed2d3321b159a57ac7ed85668a76cb43d94050361e85dbff7cd65c6e'


def inspect_helper_modules(info):
    module, version = pair['MODULE'], pair['VERSION']
    local = {'Path': module, 'Version': version,
             'Replace': {'Path': f'../{module}@{version}', 'Version': '(devel)'}}
    deps = info.get('Deps')
    need(info.get('Main') == {'Path': 'happy.local/happy', 'Version': '(devel)'} and
         isinstance(deps, list) and deps.count(local) == 1, 'wrong managed FRP source')
    rows = []
    for dep in deps:
        if dep == local:
            continue
        need(isinstance(dep, dict) and set(dep) == {'Path', 'Version', 'Sum'} and
             all(isinstance(v, str) for v in dep.values()), 'unexpected helper module')
        rows.append((dep['Path'], dep['Version'], dep['Sum']))
    raw = json.dumps(sorted(rows), separators=(',', ':')).encode()
    need(sha256(raw).hexdigest() == HELPER_DEPS_SHA256, 'wrong managed helper dependencies')


def inspect(program, arch, commit):
    env = dict(os.environ, GOENV='off', GOFLAGS='', GOWORK='off', GOTOOLCHAIN='local',
               GOTELEMETRY='off', GOPROXY='off')
    info = json.loads(subprocess.check_output(
        ['go', 'version', '-m', '-json', str(program)], cwd=ROOT, env=env))
    owner = program.name == 'happy'
    need(info.get('GoVersion') == 'go1.27.4' and
         info.get('Path') == 'happy.local/happy/cmd/' + program.name, 'wrong binary role or compiler')
    rows = info.get('Settings', [])
    settings = {row['Key']: row.get('Value') for row in rows}
    expected = {'GOOS': 'linux', 'GOARCH': arch, 'CGO_ENABLED': '0', '-trimpath': 'true',
                '-tags': 'happy_managed_stcp_' + ('owner' if owner else 'helper')}
    expected.update({'GOAMD64': 'v1'} if arch == 'amd64' else {'GOARM64': 'v8.0'})
    if owner:
        expected.update({'vcs': 'git', 'vcs.revision': commit, 'vcs.modified': 'false'})
    else:
        inspect_helper_modules(info)
    need(len(settings) == len(rows) and expected.items() <= settings.items(),
         'unverified build settings or source revision')


def bundle_pin(path, arch):
    manifest = path / 'managed-stcp.json'
    pin = digest(manifest)
    pair['checked_bundle'](path, arch, pin)
    return pin


def installed(web, lock):
    # Use the release gate for root/direct dependencies. Also verify transitive
    # manifests present on this platform, not the hidden npm installation lock.
    sbom['checked_install'](web, lock)
    packages = sbom['read_json'](lock)['packages']
    present = set()

    def visit(modules):
        need(modules.is_dir() and not modules.is_symlink(), 'invalid node_modules tree')
        for entry in modules.iterdir():
            if entry.name.startswith('.'):
                continue
            need(entry.is_dir() and not entry.is_symlink(), 'invalid installed package')
            for folder in entry.iterdir() if entry.name.startswith('@') else [entry]:
                key = folder.relative_to(web).as_posix()
                manifest = folder / 'package.json'
                need(key in packages and manifest.is_file() and manifest.resolve() == manifest,
                     'unlocked or linked frontend package: ' + key)
                row = sbom['read_json'](manifest.read_bytes())
                need(row.get('name') == key.split('node_modules/')[-1]
                     and row.get('version') == packages[key]['version'],
                     'Installed frontend package differs from lock: ' + key)
                present.add(key)
                nested = folder / 'node_modules'
                if nested.exists() or nested.is_symlink():
                    visit(nested)

    modules = web / 'node_modules'
    visit(modules)
    need(all(not key or key in present or row.get('optional') is True
             for key, row in packages.items()), 'missing required frontend lock entry')
    vite = modules / 'vite' / packages['node_modules/vite']['bin']['vite']
    need(vite.is_file() and vite.resolve() == vite and
         (modules / '.bin/vite').resolve() == vite, 'wrong installed vite entrypoint')


def frontend(web):
    lockfile = web / 'package-lock.json'
    lock = lockfile.read_bytes()
    installed(web, lock)
    node = (ROOT / '.node-version').read_text(encoding='ascii').strip()
    npm = sbom['PINNED_NPM']
    need(re.fullmatch(r'[0-9]+[.][0-9]+[.][0-9]+', node) and
         subprocess.check_output(['node', '--version'], cwd=web).strip() == ('v'+node).encode(),
         'unexpected node version')
    need(subprocess.check_output(['npm', '--offline', '--version'], cwd=web).strip() == npm.encode(),
         'unexpected npm version')
    subprocess.run(['npm', '--offline', 'run', 'build'], cwd=web, check=True)
    need(lockfile.read_bytes() == lock, 'frontend lock changed during build')
    installed(web, lock)
    return {'node': node, 'npm': npm, 'lockSHA256': sha256(lock).hexdigest()}


class PayloadDigest:
    def __init__(self):
        self.hash = sha256()

    def write(self, data):
        self.hash.update(data)
        return len(data)


def client_receipt(arch, archive, approved):
    # The external archive pin and the project's locked upstream verification
    # are both mandatory. Recreate only the canonical client tar's digest.
    raw = supplement['read_archive'](archive)
    need(sha256(raw).hexdigest() == pair['reviewed_pin'](approved), 'wrong release archive')
    files = supplement['checked_members'](arch, raw)
    output = PayloadDigest()
    supplement['emit_payload'](output, files, client_only=True)
    return {'file': 'frpc-' + arch + '.tar', 'sha256': output.hash.hexdigest(),
            'version': supplement['VERSION'], 'frpcSHA256': sha256(files['frpc']).hexdigest()}


def verify_service(directory, commit, receipt, clients=None, pins=None):
    # Read only local delivery bytes. The pinned statement, not embedded
    # Git metadata or a live service, is the authority for the source commit.
    with pair['reviewed_directory'](directory) as fd:
        report = pair['check_file'](fd, 'cohort.json', receipt, None)
        fields = {'format', 'sourceCommit', 'sourceTree', 'frontend', 'webSHA256',
                  'bundles', 'systemdChecker'}
        names = {'cohort.json', 'build-managed-stcp.py', *ARCHES}
        extras = 'clientSupplements' in report
        if extras:
            fields.add('clientSupplements')
            names.update('frpc-' + arch + '.tar' for arch in ARCHES)
        need(set(report) == fields and set(os.listdir(fd)) == names and
             report['format'] == 'happy-managed-stcp-cohort-v3' and
             re.fullmatch('[0-9a-f]{40}', commit) and commit != '0'*40 and
             report['sourceCommit'] == commit and re.fullmatch('[0-9a-f]{40}', report['sourceTree']) and
             isinstance(report['bundles'], dict) and set(report['bundles']) == set(ARCHES),
             'wrong dedicated service cohort')
        web = report['frontend']
        need(report['sourceTree'] != '0'*40 and isinstance(web, dict) and
             set(web) == {'node', 'npm', 'lockSHA256'} and web['npm'] == sbom['PINNED_NPM'] and
             re.fullmatch(r'[0-9]+[.][0-9]+[.][0-9]+', web['node']), 'invalid source receipt')
        pair['reviewed_pin'](report['webSHA256'])
        pair['reviewed_pin'](web['lockSHA256'])
        if not extras:
            need(clients is None and pins is None, 'unexpected client inputs')
        else:
            rows = report['clientSupplements']
            need(isinstance(rows, dict) and set(rows) == set(ARCHES) and clients and pins and
                 len(clients) == len(pins) == len(ARCHES) and 'v'+supplement['VERSION'] == pair['VERSION'],
                 'both client releases and pins required')
            for arch, archive, pin in zip(ARCHES, clients, pins):
                expected = client_receipt(arch, archive, pin)
                need(rows[arch] == expected, 'unexpected client supplement')
                pair['check_file'](fd, expected['file'], expected['sha256'], None)
        for arch in ARCHES:
            pair['checked_bundle'](directory/arch, arch, report['bundles'][arch])
        pair['check_systemd_export'](fd, report['systemdChecker'])


def verify_cli(argv):
    parser = argparse.ArgumentParser(allow_abbrev=False,
        description='Check a dedicated v3 cohort against an approved receipt and commit. '
                    'For included clients also provide the release archives and their separate SHA-256 pins.')
    parser.add_argument('--directory', type=Path, required=True)
    parser.add_argument('--source-commit', required=True)
    parser.add_argument('--cohort-sha256', required=True)
    parser.add_argument('--frpc-archives', nargs=2, type=Path, metavar=('AMD64','ARM64'))
    parser.add_argument('--frpc-archive-sha256', nargs=2, metavar=('AMD64','ARM64'))
    options = [arg.partition('=')[0] for arg in argv if arg.startswith('--')]
    if len(set(options)) != len(options):
        parser.error('supply each option once')
    args = parser.parse_args(argv)
    try:
        verify_service(args.directory, args.source_commit, args.cohort_sha256,
                       args.frpc_archives, args.frpc_archive_sha256)
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, OverflowError, tarfile.TarError):
        parser.error('dedicated cohort verification failed')
    print('Dedicated service delivery matches the approved receipt; nothing installed or started.')


def client_payloads(stage, clients, *, private=False):
    # Separate installation payloads: never place an extra binary or digest
    # inside an approved owner directory. Both upstream archives are pinned.
    need(len(clients) == len(ARCHES) and 'v' + supplement['VERSION'] == pair['VERSION'],
         'matching amd64 and arm64 FRP release archives required')
    receipts = {}
    for arch, path in zip(ARCHES, clients):
        files = supplement['checked_members'](arch, supplement['read_archive'](path))
        output = stage / ('frpc-' + arch + '.tar')
        with output.open('xb') as stream:
            supplement['emit_payload'](stream, files, client_only=True)
            if private:
                os.fchmod(stream.fileno(), 0o600)
        receipts[arch] = {'file': output.name, 'sha256': digest(output),
                          'version': supplement['VERSION'], 'frpcSHA256': sha256(files['frpc']).hexdigest()}
    return receipts


def stage_checker(stage, commit):
    name = 'build-managed-stcp.py'
    source_file = ROOT / 'scripts' / name
    raw = subprocess.check_output(['git', '--no-optional-locks', 'cat-file', 'blob',
                                   commit + ':scripts/' + name], cwd=ROOT)
    pin = sha256(raw).hexdigest()
    need(0 < len(raw) <= 256 << 10 and digest(source_file) == pin, 'unreviewed service checker')
    with (stage / name).open('xb') as stream:
        stream.write(raw)
        os.fchmod(stream.fileno(), 0o644)
    return {'file': name, 'sha256': pin}


def assemble(archive, commit, dest, *, clients=None, systemd_checker=False):
    dest = dest.absolute()
    need(dest.parent.resolve(strict=True) == dest.parent and not dest.is_relative_to(ROOT)
         and not dest.exists() and not dest.is_symlink(), 'fresh output outside checkout required')
    publish = pair['native_publisher'](require_exclusive=systemd_checker)
    tree = source(commit)
    dist = ROOT / 'web/dist'
    need(not dist.exists() and not dist.is_symlink(), 'use a fresh checkout without web/dist')
    pins = {}
    with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
        stage = Path(tmp) / 'cohort'
        stage.mkdir(mode=0o700)
        checker = stage_checker(stage, commit) if systemd_checker else None
        extras = client_payloads(stage, clients, private=systemd_checker) if clients is not None else {}
        inputs = frontend(ROOT / 'web')
        web = web_digest(dist)
        for arch in ARCHES:
            need(source(commit) == tree and web_digest(dist) == web, 'build inputs changed')
            bundle = stage / arch
            build_pair(archive, arch, bundle, stamp_owner=True, source_commit=commit)
            pins[arch] = bundle_pin(bundle, arch)
            for name in ('happy', 'happy-frp-managed-helper'):
                inspect(bundle / name, arch, commit)
            need(bundle_pin(bundle, arch) == pins[arch], 'bundle changed during inspection')
        need(source(commit) == tree and web_digest(dist) == web, 'build inputs changed')
        need(pins == {arch: bundle_pin(stage / arch, arch) for arch in ARCHES}, 'bundle drift')
        report = {'format': 'happy-managed-stcp-cohort-v1', 'sourceCommit': commit,
                  'sourceTree': tree, 'frontend': inputs, 'webSHA256': web, 'bundles': pins}
        if extras:
            need(all(digest(stage / entry['file']) == entry['sha256'] for entry in extras.values()),
                 'client supplement changed during build')
            report.update(format='happy-managed-stcp-cohort-v2', clientSupplements=extras)
        if checker:
            report.update(format='happy-managed-stcp-cohort-v3', systemdChecker=checker)
        raw = (json.dumps(report, sort_keys=True) + '\n').encode('utf-8')
        with (stage / 'cohort.json').open('xb') as output:
            output.write(raw)
            os.fchmod(output.fileno(), 0o600)
        with pair['reviewed_directory'](stage, private=True) as fd:
            need(pair['check_file'](fd, 'cohort.json', sha256(raw).hexdigest(), None) == report,
                 'cohort receipt changed')
            if checker:
                pair['check_systemd_export'](fd, checker)
        need(not dest.exists() and not dest.is_symlink(), 'output no longer fresh')
        publish(stage, dest)


def build_cli(argv):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--frp-zip', type=Path, action='append', required=True)
    parser.add_argument('--source-commit', action='append', required=True)
    parser.add_argument('--output', type=Path, action='append', required=True)
    parser.add_argument('--systemd-checker', action='store_true',
                        help='include the same-source dedicated service checker outside both program kits')
    parser.add_argument('--frpc-archives', nargs=2, type=Path, action='append', metavar=('AMD64','ARM64'),
                        help='stage client-only supplements from both pinned Linux release archives')
    args = parser.parse_args(argv)
    for name in ('frp_zip', 'source_commit', 'output', 'frpc_archives'):
        values = getattr(args, name)
        if values is not None and len(values) != 1:
            parser.error('--' + name.replace('_', '-') + ' may only be supplied once')
    try:
        assemble(args.frp_zip[0], args.source_commit[0], args.output[0],
                 clients=args.frpc_archives[0] if args.frpc_archives else None,
                 systemd_checker=args.systemd_checker)
    except (OSError, ValueError, KeyError, TypeError, tarfile.TarError, subprocess.CalledProcessError) as e:
        parser.error(str(e))


if __name__ == '__main__':
    if sys.argv[1:2] == ['verify-service']:
        sys.exit(verify_cli(sys.argv[2:]))
    build_cli(sys.argv[1:])
