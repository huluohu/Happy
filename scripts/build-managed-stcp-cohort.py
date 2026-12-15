"""Build an unsigned, separate Linux STCP owner/helper cohort from one clean checkout.

Run in a fresh checkout with local dependencies, no web/dist and an output path
outside the checkout. No package installation or changes to default releases.
The amd64/ and arm64/ folders are separate review inputs. Their respective
managed-stcp.json digests are listed in cohort.json for independent review.
Use build-single / verify-single / plan-single for a manual one-architecture kit only.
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
import stat
import secrets
import shutil
from contextlib import ExitStack, contextmanager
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
        # Use the same object view as the helper projection and owner module pins.
        return subprocess.check_output(['git', '--no-optional-locks', '--no-replace-objects', *args],
                                       cwd=ROOT, env={**os.environ, 'GIT_NO_LAZY_FETCH': '1'})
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


# Require the reviewed linked dependency set independently of the compiler patch.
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


def inspect_owner_modules(info, commit):
    # Compare linked records only. A local replacement has no Go checksum;
    # this checks its identity, not the contents of the replacement directory.
    need(re.fullmatch('[0-9a-f]{40}', commit), 'invalid owner source commit')

    def tracked(name):
        return subprocess.check_output(
            ['git', '--no-optional-locks', '--no-replace-objects', 'cat-file', 'blob', commit + ':' + name],
            cwd=ROOT, env={**os.environ, 'GIT_NO_LAZY_FETCH': '1'}).decode('utf-8').splitlines()

    # Read Happy's checked-in require blocks and single-line replacements.
    required, replaces = {}, {}
    block = False
    for line in tracked('go.mod'):
        words = line.partition('//')[0].split()
        if not words:
            continue
        if words == ['require', '(']:
            block = True
        elif block and words == [')']:
            block = False
        elif block or words[0] == 'require':
            fields = words if block else words[1:]
            need(len(fields) == 2 and fields[0] not in required, 'ambiguous owner requirement')
            required[fields[0]] = fields[1]
        elif words[0] == 'replace':
            need(len(words) in (4, 5) and words[-2] == '=>' and words[1] not in replaces,
                 'unexpected owner replacement')
            replaces[words[1]] = (words[2] if len(words) == 5 else None, words[-1])
    need(not block and replaces == {
        'github.com/fclairamb/ftpserverlib': (None, './third_party/ftpserverlib'),
        'github.com/go-filesystems/smb': ('v0.22.0', './third_party/smb'),
    }, 'unreviewed owner replacement policy')
    sums = {tuple(line.split()) for line in tracked('go.sum')}
    deps = info.get('Deps')
    need(isinstance(deps, list) and deps, 'missing owner dependencies')
    seen = set()
    for dep in deps:
        need(isinstance(dep, dict) and isinstance(dep.get('Path'), str), 'invalid owner dependency')
        path = dep['Path']
        version = required.get(path)
        need(path not in seen and version and dep.get('Version') == version, 'wrong owner dependency')
        seen.add(path)
        if path in replaces:
            pinned, local = replaces[path]
            need((pinned is None or pinned == version) and set(dep) == {'Path', 'Version', 'Replace'} and
                 dep['Replace'] == {'Path': local, 'Version': '(devel)'}, 'wrong local owner dependency')
        else:
            need(set(dep) == {'Path', 'Version', 'Sum'} and isinstance(dep['Sum'], str) and
                 (path, version, dep['Sum']) in sums, 'wrong owner dependency checksum')


def inspect(program, arch, commit):
    env = dict(os.environ, GOENV='off', GOFLAGS='', GOWORK='off', GOTOOLCHAIN='local',
               GOTELEMETRY='off', GOPROXY='off')
    info = json.loads(subprocess.check_output(
        ['go', 'version', '-m', '-json', str(program)], cwd=ROOT, env=env))
    owner = program.name == 'happy'
    need(info.get('GoVersion') == 'go1.27.5' and
         info.get('Path') == 'happy.local/happy/cmd/' + program.name, 'wrong binary role or compiler')
    rows = info.get('Settings', [])
    settings = {row['Key']: row.get('Value') for row in rows}
    expected = {'GOOS': 'linux', 'GOARCH': arch, 'CGO_ENABLED': '0', '-trimpath': 'true',
                '-tags': 'happy_managed_stcp_' + ('owner' if owner else 'helper')}
    expected.update({'GOAMD64': 'v1'} if arch == 'amd64' else {'GOARM64': 'v8.0'})
    if owner:
        inspect_owner_modules(info, commit)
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
    approved_service(directory, commit, receipt, clients, pins)


def approved_service(directory, commit, receipt, clients, pins):
    return checked_delivery(directory, commit, receipt, clients, pins, single=None)


def targets(single):
    need(single is None or single in ARCHES, 'unsupported target')
    return ARCHES if single is None else (single,)


def receipt_shape(report, commit, single):
    arches = targets(single)
    expected_format = 'happy-managed-stcp-cohort-v3' if single is None else 'happy-managed-stcp-single-v1'
    fields = {'format', 'sourceCommit', 'sourceTree', 'frontend', 'webSHA256',
              'bundles', 'systemdChecker'}
    extras = 'clientSupplements' in report
    if extras:
        fields.add('clientSupplements')
    need(set(report) == fields and
         report['format'] == expected_format and
         re.fullmatch('[0-9a-f]{40}', commit) and commit != '0'*40 and
         report['sourceCommit'] == commit and re.fullmatch('[0-9a-f]{40}', report['sourceTree']) and
         isinstance(report['bundles'], dict) and set(report['bundles']) == set(arches),
         'wrong dedicated service cohort')
    web = report['frontend']
    need(report['sourceTree'] != '0'*40 and isinstance(web, dict) and
         set(web) == {'node', 'npm', 'lockSHA256'} and web['npm'] == sbom['PINNED_NPM'] and
         re.fullmatch(r'[0-9]+[.][0-9]+[.][0-9]+', web['node']), 'invalid source receipt')
    pair['reviewed_pin'](report['webSHA256'])
    pair['reviewed_pin'](web['lockSHA256'])
    for arch in arches:
        pair['reviewed_pin'](report['bundles'][arch])
    if extras:
        rows = report['clientSupplements']
        need(isinstance(rows, dict) and set(rows) == set(arches) and
             'v'+supplement['VERSION'] == pair['VERSION'], 'wrong client targets')
        for arch in arches:
            row = rows[arch]
            need(isinstance(row, dict) and set(row) == {'file', 'sha256', 'version', 'frpcSHA256'}
                 and row['file'] == 'frpc-' + arch + '.tar' and row['version'] == supplement['VERSION'],
                 'invalid client receipt')
            pair['reviewed_pin'](row['sha256'])
            pair['reviewed_pin'](row['frpcSHA256'])
    return extras


def checked_delivery(directory, commit, receipt, clients, pins, *, single):
    arches = targets(single)
    # Read only local delivery bytes. The pinned statement, not embedded
    # Git metadata or a live service, is the authority for the source commit.
    with pair['reviewed_directory'](directory) as fd:
        report = pair['check_file'](fd, 'cohort.json', receipt, None)
        names = {'cohort.json', 'build-managed-stcp.py', *arches}
        extras = receipt_shape(report, commit, single)
        if extras:
            names.update('frpc-' + arch + '.tar' for arch in arches)
        need(set(os.listdir(fd)) == names, 'wrong dedicated service contents')
        if not extras:
            need(clients is None and pins is None, 'unexpected client inputs')
        else:
            rows = report['clientSupplements']
            need(clients and pins and len(clients) == len(pins) == len(arches),
                 'specified client releases and pins required')
            for arch, archive, pin in zip(arches, clients, pins):
                expected = client_receipt(arch, archive, pin)
                need(rows[arch] == expected, 'unexpected client supplement')
                pair['check_file'](fd, expected['file'], expected['sha256'], None)
        for arch in arches:
            pair['checked_bundle'](directory/arch, arch, report['bundles'][arch])
        pair['check_systemd_export'](fd, report['systemdChecker'])
        return report


def copy_role(directory, name, target, mode, before):
    # Copy one regular file of the exact size just admitted by v3. Bound
    # every read; never execute a supplied checker or expand a client tar.
    limits = {'happy': 128 << 20, pair['HELPER']: 96 << 20, 'FRP-LICENSE': 1 << 20,
              'managed-stcp.json': 4096, 'build-managed-stcp.py': 256 << 10,
              'frpc-amd64.tar': 34 << 20, 'frpc-arm64.tar': 34 << 20}
    need(0 < before.st_size <= limits.get(name, 0), 'invalid role size')
    def unchanged(info):
        return (os.path.samestat(info, before) and info.st_ctime_ns == before.st_ctime_ns
                and info.st_size == before.st_size and stat.S_ISREG(info.st_mode))
    src = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    with os.fdopen(src, 'rb') as source, open_output(target, name) as output:
        need(unchanged(os.fstat(src)), 'source role replaced')
        left = before.st_size
        while left:
            chunk = source.read(min(left, 65536))
            need(chunk, 'short source role')
            output.write(chunk)
            left -= len(chunk)
        os.fchmod(output.fileno(), mode)
        need(not source.read(1) and unchanged(os.fstat(src)) and
             unchanged(os.stat(name, dir_fd=directory, follow_symlinks=False)), 'source role changed')


def open_output(directory, name):
    fd = os.open(name, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory)
    return os.fdopen(fd, 'w+b')


def require_directory(parent, name, fd, mode):
    current = os.stat(name, dir_fd=parent, follow_symlinks=False)
    need(os.path.samestat(current, os.fstat(fd)) and stat.S_ISDIR(current.st_mode) and
         current.st_uid == os.geteuid() and stat.S_IMODE(current.st_mode) == mode, 'handoff directory changed')


@contextmanager
def handoff_dirs(output, arch):
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    with ExitStack() as stack:
        def hold(parent, name):
            fd = os.open(name, flags, dir_fd=parent)
            stack.callback(os.close, fd)
            require_directory(parent, name, fd, 0o700)
            return fd
        parent = hold(None, output.parent)
        name = '.happy-handoff-' + secrets.token_hex(16)
        os.mkdir(name, mode=0o700, dir_fd=parent)
        stage = hold(parent, name)
        try:
            os.mkdir('happy-managed-stcp', mode=0o700, dir_fd=stage)
            kit = hold(stage, 'happy-managed-stcp')
            os.mkdir(arch, mode=0o700, dir_fd=kit)
            selected = hold(kit, arch)
            yield parent, name, stage, kit, selected
        except BaseException:
            # Only clean our own still-linked stage, never resolve the
            # original output path for cleanup after a parent replacement.
            if shutil.rmtree.avoids_symlink_attacks and sys.version_info >= (3, 11):
                require_directory(parent, name, stage, 0o700)
                shutil.rmtree(name, dir_fd=parent)
            raise


def handoff_entry(report, commit, receipt, arch, client):
    entry = {'format': 'happy-managed-stcp-handoff-v1', 'sourceCommit': commit, 'linux': arch,
             'cohortSHA256': receipt, 'bundleSHA256': report['bundles'][arch],
             'scriptSHA256': report['systemdChecker']['sha256']}
    if client is not None:
        extra = report.get('clientSupplements', {}).get(arch)
        need(extra and pair['reviewed_pin'](client) == extra['frpcSHA256'] == pair['CLIENT_PINS'][arch],
             'independent matching client approval required')
        entry['clientSupplement'] = extra
    return entry


def handoff_bytes(entry):
    return (json.dumps(entry, sort_keys=True) + '\n').encode('ascii')


def stage_service(directory, commit, receipt, clients, pins, arch, output, client):
    need(arch in ARCHES and output.is_absolute() and output.parent.resolve(strict=True) == output.parent
         and not any(output.is_relative_to(root) for root in (ROOT, directory, pair['KIT'], pair['STATE']))
         and not output.exists() and not output.is_symlink(), 'fresh private staging output required')
    publish = pair['native_publisher'](require_exclusive=True)
    with handoff_dirs(output, arch) as (parent, temporary, stage, kit, selected):
        checker = 'build-managed-stcp.py'
        archive = 'frpc-' + arch + '.tar'
        with pair['reviewed_directory'](directory) as src, pair['reviewed_directory'](directory/arch) as programs:
            roles = [(src, checker, kit, 0o644)]
            for role in (*pair['FILES'], 'managed-stcp.json'):
                mode = 0o755 if role in ('happy', pair['HELPER']) else 0o644
                roles.append((programs, role, selected, mode))
            if client is not None:
                roles.append((src, archive, stage, 0o600))
            # A complete v3 cohort and both original release inputs when
            # present are still mandatory, even if staging only one kit.
            observed = [os.stat(name, dir_fd=fd, follow_symlinks=False) for fd, name, _, _ in roles]
            report = approved_service(directory, commit, receipt, clients, pins)
            entry = handoff_entry(report, commit, receipt, arch, client)
            for role, before in zip(roles, observed):
                copy_role(*role, before)

        os.fchmod(selected, 0o755)
        os.fchmod(kit, 0o755)
        raw = handoff_bytes(entry)
        note = 'handoff.json'
        with open_output(stage, note) as f:
            f.write(raw)
            os.fchmod(f.fileno(), 0o600)
            f.seek(0)
            need(f.read(len(raw) + 1) == raw, 'handoff readback failed')
            saved = os.fstat(f.fileno())
        # The manifest itself was checked in the full v3 review. Reopen
        # the staged roles on the held directory using only its pinned bytes.
        need(set(os.listdir(selected)) == {*pair['FILES'], 'managed-stcp.json'}, 'unexpected program file')
        manifest = pair['check_file'](selected, 'managed-stcp.json', entry['bundleSHA256'], arch)
        for role in pair['FILES']:
            pair['check_file'](selected, role, manifest['files'][role], arch)
        need(set(os.listdir(kit)) == {arch, checker}, 'unexpected kit file')
        pair['check_systemd_export'](kit, report['systemdChecker'])
        names = {note, 'happy-managed-stcp'}
        if client is not None:
            names.add(archive)
            pair['check_file'](stage, archive, entry['clientSupplement']['sha256'], None)
        current = os.stat(note, dir_fd=stage, follow_symlinks=False)
        need(set(os.listdir(stage)) == names and os.path.samestat(saved, current) and
             current.st_ctime_ns == saved.st_ctime_ns, 'incomplete handoff')
        require_directory(kit, arch, selected, 0o755)
        require_directory(stage, 'happy-managed-stcp', kit, 0o755)
        require_directory(parent, temporary, stage, 0o700)
        need(output.parent.resolve(strict=True) == output.parent, 'output parent changed')
        require_directory(None, output.parent, parent, 0o700)
        publish(temporary, output.name, source_fd=parent, dest_fd=parent)


def verify_handoff(args):
    # Only the detached, independently pinned v3 cohort is an input to
    # reconstruction. Never use any field of the received note as a pin.
    directory, arch, original = args.directory, args.arch, args.cohort
    client = args.frpc_sha256
    need(original.name == 'cohort.json' and not original.is_relative_to(directory),
         'separate original cohort required')
    kit = directory/'happy-managed-stcp'
    programs = kit/arch
    with ExitStack() as stack:
        def opened(path, private=False):
            return stack.enter_context(pair['reviewed_directory'](path, private=private))
        src = opened(original.parent)
        root = opened(directory, True)
        kfd = opened(kit)
        pfd = opened(programs)
        names = {'happy-managed-stcp', 'handoff.json'}
        if client is not None:
            names.add('frpc-' + arch + '.tar')
        need(set(os.listdir(root)) == names and set(os.listdir(kfd)) == {arch, 'build-managed-stcp.py'},
             'unexpected handoff roles')
        # Recheck every name, including in-place changes to earlier rows.
        def snapshot():
            rows = []
            for fd, name, mode in [(src, original.name, None), (kfd, 'build-managed-stcp.py', 0o644),
                                   *((root, n, 0o600) for n in sorted(names - {'happy-managed-stcp'})),
                                   *((pfd, n, 0o755 if n in ('happy', pair['HELPER']) else 0o644)
                                     for n in (*pair['FILES'], 'managed-stcp.json'))]:
                info = os.stat(name, dir_fd=fd, follow_symlinks=False)
                need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and
                     (mode is None or (info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == mode)),
                     'invalid handoff file')
                rows.append((info.st_dev, info.st_ino, info.st_ctime_ns))
            return rows
        before = snapshot()
        report = pair['check_file'](src, original.name, args.cohort_sha256, None)
        receipt_shape(report, args.source_commit, None)
        entry = handoff_entry(report, args.source_commit, args.cohort_sha256, arch, client)
        if client is not None:
            extra = entry['clientSupplement']
            need(extra == client_receipt(arch, args.frpc_archive, args.frpc_archive_sha256),
                 'client release mismatch')
        expected = handoff_bytes(entry)
        fd = os.open('handoff.json', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=root)
        with os.fdopen(fd, 'rb') as note:
            need(stat.S_ISREG(os.fstat(fd).st_mode) and note.read(len(expected)+1) == expected,
                 'wrong handoff')
        if client is not None:
            pair['check_file'](root, extra['file'], extra['sha256'], None)
        pair['check_systemd_export'](kfd, report['systemdChecker'])
        pair['checked_bundle'](programs, arch, entry['bundleSHA256'])
        require_directory(kfd, arch, pfd, 0o755)
        require_directory(root, kit.name, kfd, 0o755)
        need(snapshot() == before, 'handoff changed')


def verify_handoff_cli(argv):
    parser = argparse.ArgumentParser(allow_abbrev=False,
        description='Compare one received service handoff to a separately approved v3 cohort.')
    parser.add_argument('--directory', type=Path, required=True)
    parser.add_argument('--arch', choices=ARCHES, required=True)
    parser.add_argument('--source-commit', required=True)
    parser.add_argument('--cohort', type=Path, required=True, help='separate absolute path to cohort.json')
    parser.add_argument('--cohort-sha256', required=True)
    parser.add_argument('--frpc-archive', type=Path)
    parser.add_argument('--frpc-archive-sha256')
    parser.add_argument('--frpc-sha256')
    options = [arg.partition('=')[0] for arg in argv if arg.startswith('--')]
    if len(set(options)) != len(options):
        parser.error('supply each option once')
    args = parser.parse_args(argv)
    if len({a is None for a in (args.frpc_archive, args.frpc_archive_sha256, args.frpc_sha256)}) != 1:
        parser.error('all three client inputs required together')
    try:
        verify_handoff(args)
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, OverflowError, tarfile.TarError):
        parser.error('dedicated handoff verification failed')
    print('Selected handoff matches the approved cohort. Nothing installed or started.')


def verify_cli(argv, *, staging=False):
    parser = argparse.ArgumentParser(allow_abbrev=False,
        description='Check a dedicated v3 cohort against an approved receipt and commit. '
                    'For included clients also provide the release archives and their separate SHA-256 pins.')
    parser.add_argument('--directory', type=Path, required=True)
    parser.add_argument('--source-commit', required=True)
    parser.add_argument('--cohort-sha256', required=True)
    parser.add_argument('--frpc-archives', nargs=2, type=Path, metavar=('AMD64','ARM64'))
    parser.add_argument('--frpc-archive-sha256', nargs=2, metavar=('AMD64','ARM64'))
    if staging:
        parser.add_argument('--arch', choices=ARCHES, required=True)
        parser.add_argument('--output', type=Path, required=True, help='fresh absolute path under a private 0700 folder')
        parser.add_argument('--frpc-sha256', help='explicitly include this approved native client as a separate tar')
    options = [arg.partition('=')[0] for arg in argv if arg.startswith('--')]
    if len(set(options)) != len(options):
        parser.error('supply each option once')
    args = parser.parse_args(argv)
    try:
        inputs = (args.directory, args.source_commit, args.cohort_sha256, args.frpc_archives, args.frpc_archive_sha256)
        if staging:
            stage_service(*inputs, args.arch, args.output, args.frpc_sha256)
            print('Dedicated handoff staged; verify against independent pins before installation. Nothing started.')
            return
        verify_service(*inputs)
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, OverflowError, tarfile.TarError):
        parser.error('dedicated cohort verification failed')
    print('Dedicated service delivery matches the approved receipt; nothing installed or started.')


def client_payloads(stage, clients, *, private=False, single=None):
    arches = targets(single)
    # Separate installation payloads: never place an extra binary or digest
    # inside an approved owner directory. Verify every requested archive.
    need(len(clients) == len(arches) and 'v' + supplement['VERSION'] == pair['VERSION'],
         'matching FRP release archives required')
    receipts = {}
    for arch, path in zip(arches, clients):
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
    raw = subprocess.check_output(
        ['git', '--no-optional-locks', '--no-replace-objects', 'cat-file', 'blob', commit + ':scripts/' + name],
        cwd=ROOT, env={**os.environ, 'GIT_NO_LAZY_FETCH': '1'})
    pin = sha256(raw).hexdigest()
    need(0 < len(raw) <= 256 << 10 and digest(source_file) == pin, 'unreviewed service checker')
    with (stage / name).open('xb') as stream:
        stream.write(raw)
        os.fchmod(stream.fileno(), 0o644)
    return {'file': name, 'sha256': pin}


def assemble(archive, commit, dest, *, clients=None, systemd_checker=False, single=None, existing_web=None):
    arches = targets(single)
    need(single is None or systemd_checker, 'manual kit requires the same source checker')
    dest = dest.absolute()
    need(dest.parent.resolve(strict=True) == dest.parent and not dest.is_relative_to(ROOT)
         and not dest.exists() and not dest.is_symlink(), 'fresh output outside checkout required')
    publish = pair['native_publisher'](require_exclusive=systemd_checker)
    tree = source(commit)
    dist = ROOT / 'web/dist'
    if existing_web is None:
        need(not dist.exists() and not dist.is_symlink(), 'use a fresh checkout without web/dist')
    else:
        # Only the paired producer supplies this option, after checking the
        # stock products and their exact V2 frontend and desktop receipts.
        need(systemd_checker and single is None and web_digest(dist) == existing_web[1],
             'dedicated build needs the retained desktop frontend')
    pins = {}
    with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
        stage = Path(tmp) / 'cohort'
        stage.mkdir(mode=0o700)
        checker = stage_checker(stage, commit) if systemd_checker else None
        extras = client_payloads(stage, clients, private=systemd_checker, single=single) if clients is not None else {}
        inputs = frontend(ROOT / 'web') if existing_web is None else existing_web[0]
        web = web_digest(dist)
        need(existing_web is None or web == existing_web[1], 'desktop frontend changed')
        for arch in arches:
            need(source(commit) == tree and web_digest(dist) == web, 'build inputs changed')
            bundle = stage / arch
            build_pair(archive, arch, bundle, stamp_owner=True, source_commit=commit)
            pins[arch] = bundle_pin(bundle, arch)
            for name in ('happy', 'happy-frp-managed-helper'):
                inspect(bundle / name, arch, commit)
            need(bundle_pin(bundle, arch) == pins[arch], 'bundle changed during inspection')
        need(source(commit) == tree and web_digest(dist) == web, 'build inputs changed')
        need(pins == {arch: bundle_pin(stage / arch, arch) for arch in arches}, 'bundle drift')
        report = {'format': 'happy-managed-stcp-cohort-v1', 'sourceCommit': commit,
                  'sourceTree': tree, 'frontend': inputs, 'webSHA256': web, 'bundles': pins}
        if extras:
            need(all(digest(stage / entry['file']) == entry['sha256'] for entry in extras.values()),
                 'client supplement changed during build')
            report.update(format='happy-managed-stcp-cohort-v2', clientSupplements=extras)
        if checker:
            report.update(format='happy-managed-stcp-cohort-v3' if single is None else
                          'happy-managed-stcp-single-v1', systemdChecker=checker)
        raw = (json.dumps(report, sort_keys=True) + '\n').encode('utf-8')
        with (stage / 'cohort.json').open('xb') as output:
            output.write(raw)
            os.fchmod(output.fileno(), 0o600)
        with pair['reviewed_directory'](stage, private=True) as fd:
            need(pair['check_file'](fd, 'cohort.json', sha256(raw).hexdigest(), None) == report,
                 'cohort receipt changed')
            if checker:
                pair['check_systemd_export'](fd, checker)
        if single is not None:
            # Re-read exactly what verify-single accepts before atomic publication.
            checked_delivery(stage, commit, sha256(raw).hexdigest(), clients,
                             [supplement['PINS'][single][0]] if clients else None, single=single)
        need(not dest.exists() and not dest.is_symlink(), 'output no longer fresh')
        publish(stage, dest)


def manual_arguments(args, report):
    # This is a projection of pinned inputs, not an installation/identity
    # check. Only activation reads the pinned private approval; never dump
    # it, inspect the account contents, probe a port, or execute the kit.
    pair['require_manual_host']()
    arch, _, _ = pair['service_account']()
    need(arch == args.arch, 'wrong host')
    kit, data, profile = args.directory / arch, args.data, args.profile
    with pair['reviewed_directory'](args.directory) as source, \
         pair['reviewed_directory'](kit) as programs, \
         pair['reviewed_directory'](data, private=True) as state, \
         pair['reviewed_directory'](profile, private=True) as policy:
        files = pair['checked_bundle'](kit, arch, report['bundles'][arch])
        paths = (args.directory, data, profile)
        for path in paths:
            need(path != Path('/') and str(path).isprintable() and
                 sum(path.is_relative_to(parent) for parent in paths) == 1, 'overlapping inputs')
        held = [os.fstat(fd) for fd in (source, programs, state, policy)]
        need(len({(st.st_dev, st.st_ino) for st in held}) == len(held), 'aliased directories')

        def private(fd, name, limit=None):
            info = os.stat(name, dir_fd=fd, follow_symlinks=False)
            need(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600 and
                 info.st_uid == os.geteuid() and info.st_nlink == 1 and info.st_size > 0 and
                 (limit is None or info.st_size <= limit), 'invalid private input')

        need('state.json.identity-pending' not in os.listdir(state), 'pending identity')
        pair['check_file'](state, pair['IDENTITY_FILE'], sha256(pair['IDENTITY_MARKER']).hexdigest(), arch)
        for name in ('state.json', 'password-policy.json', 'management-tls.json', 'management-ca.pem'):
            private(state, name)
        material = {'ca.crt', 'server.crt', 'a.crt', 'b.crt', 'server.key', 'token'}
        if args.certificate_pins is not None:
            need(args.client_plan is None, 'unexpected client plan')
            mode = 'prepare'
            need(set(os.listdir(policy)) == material, 'not a fresh preparation')
            for name in material:
                private(policy, name, 16384)
            flag = pair['preparation_argument'](files, args.certificate_pins)
        else:
            # Require the native preparation derivation and original A/B order.
            # Neither a used v2 ledger nor an interrupted initialization is new.
            mode = 'initial'
            need(args.client_plan and args.approved_sha256 and
                 set(os.listdir(policy)) <= material | {'approved.json'}, 'initial approval required')
            port, client_plan = pair['activation'](profile, arch, args.approved_sha256, files, args.client_plan)
            need(port != 16666 and client_plan['format'] == 'happy-managed-stcp-client-plan-v1',
                 'invalid initial profile')
            flag = '--frp-managed-stcp-sha256=' + args.approved_sha256
        pair['require_manual_host']()
    common = ['--listen=127.0.0.1:16666', '--data=' + str(data)]
    owner = str(kit / 'happy')
    return {'status': 'review-only', 'mode': mode,
            'tlsCheck': [owner, 'management-tls-check', *common],
            'owner': [owner, *common, '--password-policy=' + str(data / 'password-policy.json'),
                      '--management-origin=https://127.0.0.1:16666',
                      '--management-tls-input=' + str(data / 'management-tls.json'),
                      '--management-trust-ca', '--frp-managed-stcp-dir=' + str(profile), flag]}


def single_cli(argv, *, verify=False, plan=False):
    verify = verify or plan
    parser = argparse.ArgumentParser(allow_abbrev=False,
        description='Check an independently pinned single kit.' if verify else
                    'Build one unsigned manual Linux kit from a fresh checkout; never install or start.')
    parser.add_argument('--arch', choices=ARCHES, required=True)
    parser.add_argument('--source-commit', required=True)
    parser.add_argument('--frpc-archive', type=Path)
    if verify:
        parser.add_argument('--directory', type=Path, required=True)
        parser.add_argument('--cohort-sha256', required=True)
        parser.add_argument('--frpc-archive-sha256')
        if plan:
            parser.description = ('Print review-only manual arguments. Does not check live ownership, '
                                  'TLS validity, existing processes or port availability. Never executes.')
            parser.add_argument('--data', type=Path, required=True)
            parser.add_argument('--profile', type=Path, required=True)
            mode = parser.add_mutually_exclusive_group(required=True)
            mode.add_argument('--certificate-pins', metavar='CA,SERVER,A,B')
            mode.add_argument('--approved-sha256')
            parser.add_argument('--client-plan', metavar='A_SHA,B_SHA')
    else:
        parser.add_argument('--frp-zip', type=Path, required=True)
        parser.add_argument('--output', type=Path, required=True)
    options = [arg.partition('=')[0] for arg in argv if arg.startswith('--')]
    if len(set(options)) != len(options):
        parser.error('supply each option once')
    args = parser.parse_args(argv)
    clients = [args.frpc_archive] if args.frpc_archive is not None else None
    try:
        if verify:
            pins = [args.frpc_archive_sha256] if args.frpc_archive_sha256 is not None else None
            report = checked_delivery(args.directory, args.source_commit, args.cohort_sha256,
                                      clients, pins, single=args.arch)
            if plan:
                print(json.dumps(manual_arguments(args, report), sort_keys=True))
                return
            print('Manual kit matches the approved receipt; nothing installed or started.')
        else:
            assemble(args.frp_zip, args.source_commit, args.output,
                     clients=clients, systemd_checker=True, single=args.arch)
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, OverflowError,
            tarfile.TarError, subprocess.CalledProcessError):
        if plan:
            parser.error('manual plan refused; preserve the existing installation and approvals')
        parser.error('single kit verification failed' if verify else 'single kit build failed')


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
    if sys.argv[1:2] == ['verify-handoff']:
        sys.exit(verify_handoff_cli(sys.argv[2:]))
    if sys.argv[1:2] == ['plan-single']:
        sys.exit(single_cli(sys.argv[2:], plan=True))
    if sys.argv[1:2] in (['build-single'], ['verify-single']):
        sys.exit(single_cli(sys.argv[2:], verify=sys.argv[1] == 'verify-single'))
    if sys.argv[1:2] == ['stage-service']:
        sys.exit(verify_cli(sys.argv[2:], staging=True))
    if sys.argv[1:2] == ['verify-service']:
        sys.exit(verify_cli(sys.argv[2:]))
    build_cli(sys.argv[1:])
