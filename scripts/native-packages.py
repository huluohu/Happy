#!/usr/bin/env python3
"""Build-time native bundle wiring. No input program or native host is executed.

If publication stopped after amd64 and before arm64, retain the same clean
checkout and both complete sets of build evidence. With independent approval
of the original amd64 archive digest, run:
  python3 -IB scripts/native-packages.py native-complete VERSION --amd64-sha256 APPROVED_SHA256
Do not derive approval from leftovers. Rebuild checksums and run the usual
package verification separately; these two release names are not atomic.
"""
import hashlib
import json
import os
import pathlib
import re
import stat
import struct
import shutil
import subprocess
import sys
import tempfile
from contextlib import ExitStack

ROOT = pathlib.Path(__file__).resolve().parent.parent
TARGETS = [('linux', 'amd64'), ('linux', 'arm64'), ('darwin', 'amd64'), ('darwin', 'arm64')]
ADAPTER = 'packaging/native/linux-systemd'
HASH = re.compile(r'[0-9a-f]{64}\Z')
RUNTIME_NOTICE_ROOT = pathlib.PurePosixPath('docs/reference/licenses/runtime')
RUNTIME_NOTICE_PREFIX = 'licenses/runtime/'
# Preserve the repository paths so the canonical offline help links also work
# after the archive is unpacked, including the matrix's OpenWrt guidance.
NATIVE_OFFLINE_HELP = (
    'docs/native-linux-systemd.md',
    'docs/platform-installation-matrix.md',
    'docs/files/owned-folders.md',
    'scripts/check-native-storage-layout.py',
    'scripts/acme-public-leaf.py',
    'scripts/import-linux-first-policy.py',
    'packaging/native/openwrt-procd/README.md',
    'packaging/native/openwrt-procd/prepare-feed-client.py',
    'packaging/native/openwrt-procd/check-apk-feed-candidate.py',
    'packaging/native/openwrt-procd/feed-client-contract.py',
    'packaging/native/openwrt-procd/check-first-install.sh',
    'packaging/native/openwrt-procd/check-upgrade-space.sh',
    'packaging/native/openwrt-procd/check-boot-registration.sh',
    'packaging/native/openwrt-procd/check-installed-ipk.sh',
    'packaging/native/openwrt-procd/prepare-split-uci.py',
    'packaging/native/openwrt-procd/prepare-disabled-restore.py',
    'packaging/native/openwrt-procd/verify-mounted-procd-registration.py',
)
MODULE_PATH = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]*(?:/[A-Za-z0-9][A-Za-z0-9._-]*)*')
MODULE_VERSION = re.compile(r'v[0-9][A-Za-z0-9.+_-]{0,126}')
NOTICE_NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,99}')
MAX_NOTICE = 1 << 20



def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(path):
    require(path.is_file() and not path.is_symlink(), 'Expected regular build input: ' + str(path))
    h = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def json_bytes(value):
    return (json.dumps(value, ensure_ascii=True, separators=(',', ':')) + '\n').encode()


def parse_closed_json(data):
    def pairs(values):
        result = {}
        for key, value in values:
            require(key not in result, 'Duplicate JSON key')
            result[key] = value
        return result
    return json.loads(data, object_pairs_hook=pairs)


def read_build_metadata(path, *, allow_empty=False):
    flags = ('O_NOFOLLOW', 'O_NONBLOCK', 'O_CLOEXEC')
    require(os.name == 'posix' and all(hasattr(os, name) for name in flags),
            'Native build metadata requires a supported POSIX build host')
    limit = 16 << 20
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, 'rb') as source:
        before = os.fstat(source.fileno())
        require(stat.S_ISREG(before.st_mode) and (0 if allow_empty else 1) <= before.st_size <= limit,
                'Expected bounded regular build metadata')
        raw = source.read(limit + 1)
        after = os.fstat(source.fileno())
        require(len(raw) == before.st_size and
                (before.st_size, before.st_mtime_ns, before.st_ctime_ns) ==
                (after.st_size, after.st_mtime_ns, after.st_ctime_ns),
                'Build metadata changed during read')
    return raw


def closed_json(path):
    return parse_closed_json(read_build_metadata(path))


def package_request(args):
    linux_only = len(args) == 2 and args[0] == '--linux-only'
    require((linux_only or len(args) == 1) and not args[-1].startswith('-'),
            'Expected [--linux-only] VERSION')
    version = args[-1]
    archive_names(version, linux_only=linux_only)
    return version, linux_only


def package_selection(args):
    if len(args) == 2 and args[0] == '--linux-arm64':
        version, _ = package_request(args[1:])
        return version, {'linux_only': False, 'amd64_only': False, 'arm64_only': True}
    if len(args) == 2 and args[0] == '--linux-amd64':
        version, _ = package_request(args[1:])
        return version, {'linux_only': False, 'amd64_only': True}
    version, linux_only = package_request(args)
    return version, {'linux_only': linux_only, 'amd64_only': False}


def check_mode(linux_only, amd64_only, arm64_only=False):
    modes = (linux_only, amd64_only, arm64_only)
    require(all(type(flag) is bool for flag in modes) and sum(modes) <= 1,
            'Invalid package mode')


def checksum_name(linux_only=False, *, amd64_only=False, arm64_only=False):
    check_mode(linux_only, amd64_only, arm64_only)
    if arm64_only:
        return 'SHA256SUMS.linux-arm64'
    if amd64_only:
        return 'SHA256SUMS.linux-amd64'
    return 'SHA256SUMS.linux' if linux_only else 'SHA256SUMS'


def archive_names(version, *, linux_only=False, amd64_only=False, arm64_only=False):
    check_mode(linux_only, amd64_only, arm64_only)
    require(bool(re.fullmatch(r'[A-Za-z0-9._-]+', version)), 'Invalid package version')
    single = 'arm64' if arm64_only else 'amd64' if amd64_only else None
    legacy = ['happy-' + version + '-' + system + '-' + arch + '.tar.gz' for system, arch in TARGETS
              if (not linux_only or system == 'linux') and
              (single is None or (system, arch) == ('linux', single))]
    native = ['happy-native-' + version + '-linux-' + arch + '.tar.gz' for arch in ['amd64', 'arm64']
              if single is None or arch == single]
    return legacy, native


# The standalone restart commands suppress private tool diagnostics.
# Never forward private checkout/temporary paths from their tool diagnostics.
PRIVATE_METADATA = False


def metadata_output(*args, **kwargs):
    if PRIVATE_METADATA:
        kwargs['stderr'] = subprocess.DEVNULL
    return subprocess.check_output(*args, **kwargs)


def source_identity(root=ROOT):
    def git(*args):
        return metadata_output(['git', '--no-optional-locks', *args], cwd=root, text=True).strip()
    require(not git('status', '--porcelain=v1', '--untracked-files=normal'), 'Freeze a clean source commit before candidate packaging')
    commit, tree = git('rev-parse', 'HEAD'), git('rev-parse', 'HEAD^{tree}')
    require(bool(re.fullmatch(r'[0-9a-f]{40}', commit)) and bool(re.fullmatch(r'[0-9a-f]{40}', tree)), 'Expected exact SHA1 Git source identities')
    epoch = int(git('show', '-s', '--format=%ct', 'HEAD'))
    require(0 <= epoch <= (1 << 33) - 1, 'Source epoch outside USTAR range')
    return {'sourceCommit': commit, 'sourceTree': tree, 'sourceDateEpoch': epoch}


def target_environment(system, arch):
    return {'GOOS': system, 'GOARCH': arch, 'CGO_ENABLED': '0', 'GOAMD64': 'v1', 'GOARM64': 'v8.0'}


def offline_go_metadata(program):
    # scripts/go.sh selects a named Go toolchain, which may trigger a
    # download. A transfer receiver must use an already installed reader.
    pin = ROOT / '.go-version'
    version = read_build_metadata(pin)
    require(re.fullmatch(rb'1\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\n', version),
            'Expected one exact Go version')
    path = shutil.which('go')
    require(path is not None, 'Install the pinned Go toolchain before Docker transfer')
    go = pathlib.Path(path).resolve(strict=True)
    def stamp():
        info = go.lstat()
        require(stat.S_ISREG(info.st_mode) and go.resolve(strict=True) == go, 'Expected regular local Go')
        return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns
    reader = stamp()
    env = dict(GOTOOLCHAIN='local', GOPROXY='off', GONOPROXY='none', GOENV='off',
               GOFLAGS='', GOWORK='off', GOTELEMETRY='off')
    actual = metadata_output([str(go), 'env', 'GOVERSION'], cwd=ROOT, env=env)
    require(actual == b'go' + version and stamp() == reader, 'Wrong local Go version or reader changed')
    output = metadata_output([str(go), 'version', '-m', str(program)], cwd=ROOT, env=env, text=True)
    require(stamp() == reader and read_build_metadata(pin) == version, 'Local Go reader or version changed')
    return output


def read_go_metadata(program, system, arch, *, offline_metadata=False):
    if offline_metadata:
        output = offline_go_metadata(program)
    else:
        output = metadata_output(['sh', 'scripts/go.sh', 'version', '-m', str(program)], cwd=ROOT, text=True)
    lines = output.splitlines()
    require(bool(lines) and ': ' in lines[0], 'Missing Go build information')
    compiler = lines[0].rsplit(': ', 1)[1]
    require(compiler == 'go' + (ROOT / '.go-version').read_text().strip(), 'Wrong actual compiler')
    settings = {}
    for line in lines[1:]:
        if line.startswith('\tbuild\t'):
            key, value = line[len('\tbuild\t'):].split('=', 1)
            require(key not in settings, 'Duplicate build setting')
            settings[key] = value
    expected = {'GOOS': system, 'GOARCH': arch, 'CGO_ENABLED': '0', 'GOAMD64' if arch == 'amd64' else 'GOARM64': 'v1' if arch == 'amd64' else 'v8.0'}
    require(all(settings.get(k) == v for k, v in expected.items()), 'Actual binary target/ISA/CGO differs')
    if system == 'linux':
        with program.open('rb') as f:
            header = f.read(64)
        require(len(header) == 64 and header[:6] == b'\x7fELF\x02\x01', 'Expected Linux ELF64 little-endian')
        require(struct.unpack_from('<H', header, 18)[0] == (62 if arch == 'amd64' else 183), 'Actual ELF machine differs')
    paths = [line.split('\t', 2)[2] for line in lines[1:] if line.startswith('\tpath\t')]
    return compiler, settings, paths


# Roles are fixed Go main package identities. A renamed same-source product
# cannot serve as the controller, and missing stamps are not trusted evidence.
PROGRAM_PATHS = {
    'product': 'happy.local/happy/cmd/happy',
    'helper': 'happy.local/happy/packaging/native/linux-systemd/cmd/happy-native',
}


def verify_native_build_tags(settings):
    # A tagged owner has the same main package and Git identity as happy.
    # The opt-in owner/helper pair has its own builder and manifest.
    require(isinstance(settings, dict) and '-tags' not in settings,
            'Ordinary native releases must not use custom build tags')


def verify_go_provenance(settings, paths, source, kind):
    verify_native_build_tags(settings)
    require(kind in PROGRAM_PATHS and paths == [PROGRAM_PATHS[kind]], 'Actual binary role differs')
    require(settings.get('vcs') == 'git' and settings.get('vcs.modified') == 'false' and
            settings.get('vcs.revision') == source['sourceCommit'], 'Missing or mismatched clean Git provenance')


def build_metadata(program, system, arch, source, kind, *, offline_metadata=False):
    compiler, settings, paths = read_go_metadata(program, system, arch, offline_metadata=offline_metadata)
    verify_go_provenance(settings, paths, source, kind)
    return compiler, settings


def evidence_dir(root, version):
    archive_names(version)
    return root / 'bin/packages/native-evidence' / ('happy-' + version)


def record_path(root, version, arch, kind):
    return evidence_dir(root, version) / (arch + '-' + kind + '.json')


def web_entry_snapshot(root):
    """Check the direct Vite roles and snapshot //go:embed dist inputs, not runtime behavior."""
    from html.parser import HTMLParser

    dist = root / 'web/dist'
    def read(name, *, allow_empty=False):
        path = dist / name
        try:
            require(path.resolve(strict=True) == path, 'Expected regular UI entry files')
            return read_build_metadata(path, allow_empty=allow_empty)
        except (OSError, ValueError, RuntimeError) as error:
            raise ValueError('Missing or invalid web/dist entry; run the locked frontend build') from error

    # Mirror web/build/startup-build-proof.ts's generated index roles. Resolve
    # the actual tags, not an arbitrary JS/CSS file left over in assets/.
    class Entry(HTMLParser):
        def handle_starttag(self, tag, attrs):
            fields = dict(attrs)
            if tag == 'div' and fields.get('id') == 'app':
                roles.add('app')
            if tag not in ('script', 'link'):
                return
            require(len(attrs) == len(fields), 'Duplicate Vite entry attribute')
            if tag == 'script':
                require(fields.get('type') == 'module', 'Expected module entry')
                role, ref = 'module', fields.get('src')
            else:
                role, ref = fields.get('rel'), fields.get('href')
                if role not in ('stylesheet', 'modulepreload'):
                    return
            name = (ref or '').removeprefix('/')
            # Go ignores files starting with a dot or underscore under dist.
            require(re.fullmatch(r'assets/[A-Za-z0-9-][A-Za-z0-9_.-]*\.(js|css)', name)
                    and name.endswith('.css' if role == 'stylesheet' else '.js'),
                    'Expected an embeddable local Vite asset')
            roles.add(role)
            assets.add(name)

    roles, assets = set(), set()
    index = read('index.html')
    require(len(index) <= 65536, 'Oversized Vite index')
    parser = Entry()
    parser.feed(index.decode('utf-8'))
    parser.close()
    require({'module', 'stylesheet', 'app'} <= roles, 'Incomplete Vite entry')
    # Same canonical relative-name -> hex SHA-256 encoding as managed STCP.
    # This is an input observation on either side of go build, not extraction.
    files = {}
    remaining, budget = 4096, 128 << 20

    def visit(directory, depth):
        nonlocal remaining, budget
        require(depth <= 32 and directory.resolve(strict=True) == directory,
                'Invalid web/dist directory')
        with os.scandir(directory) as entries:
            for item in entries:
                remaining -= 1
                require(remaining >= 0 and not item.is_symlink(), 'Oversized or linked web/dist')
                if item.name.startswith(('.', '_')):
                    continue
                path = pathlib.Path(item.path)
                if item.is_dir(follow_symlinks=False):
                    visit(path, depth + 1)
                    continue
                require(item.is_file(follow_symlinks=False) and item.name != 'go.mod',
                        'Invalid web/dist member or nested module')
                name = path.relative_to(dist).as_posix()
                content = read(name, allow_empty=name not in assets and name != 'index.html')
                budget -= len(content)
                require(budget >= 0, 'Oversized web/dist')
                files[name] = hashlib.sha256(content).hexdigest()

    visit(dist, 0)
    require(assets <= files.keys() and files.get('index.html') == hashlib.sha256(index).hexdigest(),
            'Missing or changed web/dist entry; run the locked frontend build')
    return hashlib.sha256(json.dumps(files, sort_keys=True).encode()).hexdigest()


def console_entry_snapshot(root):
    """The same evidence for the new console's //go:embed all:dist build.

    Mirrors web_entry_snapshot for the console's own Vite output: base /app/,
    the same entry roles, and — because the embed is all:dist — names that
    start with a dot or underscore are embedded here and are part of the
    snapshot rather than skipped.
    """
    from html.parser import HTMLParser

    dist = root / 'console/dist'
    def read(name, *, allow_empty=False):
        path = dist / name
        try:
            require(path.resolve(strict=True) == path, 'Expected regular UI entry files')
            return read_build_metadata(path, allow_empty=allow_empty)
        except (OSError, ValueError, RuntimeError) as error:
            raise ValueError('Missing or invalid console/dist entry; run the locked console build') from error

    class Entry(HTMLParser):
        def handle_starttag(self, tag, attrs):
            fields = dict(attrs)
            if tag == 'div' and fields.get('id') == 'app':
                roles.add('app')
            if tag not in ('script', 'link'):
                return
            require(len(attrs) == len(fields), 'Duplicate Vite entry attribute')
            if tag == 'script':
                require(fields.get('type') == 'module', 'Expected module entry')
                role, ref = 'module', fields.get('src')
            else:
                role, ref = fields.get('rel'), fields.get('href')
                if role not in ('stylesheet', 'modulepreload'):
                    return
            name = (ref or '').removeprefix('/')
            # The console serves its own files under /app/ (base '/app/').
            require(name.startswith('app/')
                    and re.fullmatch(r'assets/[A-Za-z0-9-][A-Za-z0-9_.-]*\.(js|css)', name.removeprefix('app/'))
                    and name.endswith('.css' if role == 'stylesheet' else '.js'),
                    'Expected an embeddable local Vite asset')
            roles.add(role)
            assets.add(name.removeprefix('app/'))

    roles, assets = set(), set()
    index = read('index.html')
    require(len(index) <= 65536, 'Oversized Vite index')
    parser = Entry()
    parser.feed(index.decode('utf-8'))
    parser.close()
    require({'module', 'stylesheet', 'app'} <= roles, 'Incomplete Vite entry')
    files = {}
    remaining, budget = 4096, 128 << 20

    def visit(directory, depth):
        nonlocal remaining, budget
        require(depth <= 32 and directory.resolve(strict=True) == directory,
                'Invalid console/dist directory')
        with os.scandir(directory) as entries:
            for item in entries:
                remaining -= 1
                require(remaining >= 0 and not item.is_symlink(), 'Oversized or linked console/dist')
                path = pathlib.Path(item.path)
                if item.is_dir(follow_symlinks=False):
                    visit(path, depth + 1)
                    continue
                require(item.is_file(follow_symlinks=False) and item.name != 'go.mod',
                        'Invalid console/dist member or nested module')
                name = path.relative_to(dist).as_posix()
                content = read(name, allow_empty=name not in assets and name != 'index.html')
                budget -= len(content)
                require(budget >= 0, 'Oversized console/dist')
                files[name] = hashlib.sha256(content).hexdigest()

    visit(dist, 0)
    require(assets <= files.keys() and files.get('index.html') == hashlib.sha256(index).hexdigest(),
            'Missing or changed console/dist entry; run the locked console build')
    return hashlib.sha256(json.dumps(files, sort_keys=True).encode()).hexdigest()


def console_record_path(root, version, arch):
    return evidence_dir(root, version) / (arch + '-console.json')


def console_build_pin(root, version, arch):
    """The console embed input digest observed at product compile time."""
    raw = read_build_metadata(console_record_path(root, version, arch))
    record = parse_closed_json(raw)
    fields = {'format', 'kind', 'scope', 'sourceCommit', 'sourceTree', 'sourceDateEpoch', 'consoleDistSHA256'}
    require(record.get('format') == 'happy-console-build-verification-v1'
            and record.get('kind') == 'console'
            and set(record) == fields
            and isinstance(record.get('consoleDistSHA256'), str)
            and HASH.fullmatch(record['consoleDistSHA256'])
            and record['consoleDistSHA256'] != '0'*64, 'Invalid console build evidence')
    return record['consoleDistSHA256']


def build_program(program, system, arch, kind, version):
    # Early diagnostic only for simple unquoted overrides. Leave other flags
    # to Go; the actual binary settings below are authoritative in all cases.
    flags = os.environ.get('GOFLAGS', '')
    if '"' not in flags and "'" not in flags:
        require(not any(re.fullmatch(r'--?tags=.+', flag) for flag in flags.split()),
                'Ordinary native releases must not use custom build tags')
    before = source_identity()
    require((system, arch) in TARGETS and kind in ['product', 'helper'], 'Unsupported build target')
    package = './cmd/happy' if kind == 'product' else './' + ADAPTER + '/cmd/happy-native'
    command = ['sh', 'scripts/go.sh', 'build', '-trimpath', '-buildvcs=true', '-ldflags', '-s -w', '-o', str(program), package]
    environment = target_environment(system, arch)
    entry = web_entry_snapshot(ROOT) if kind == 'product' else None
    console_entry = console_entry_snapshot(ROOT) if kind == 'product' else None
    subprocess.run(command, cwd=ROOT, env={**os.environ, **environment}, check=True)
    if entry is not None:
        require(web_entry_snapshot(ROOT) == entry, 'Web entry assets changed during compilation')
    if console_entry is not None:
        require(console_entry_snapshot(ROOT) == console_entry, 'Console entry assets changed during compilation')
    compiler, settings = build_metadata(program, system, arch, before, kind)
    require(source_identity() == before, 'Source changed during build')
    if system == 'linux':
        record = {'format': 'happy-native-build-verification-v1', 'kind': kind,
                  'scope': 'compile-and-metadata-only', **before,
                  'command': command, 'environment': environment, 'exit': 0,
                  'path': str(program.resolve()), 'sha256': digest(program), 'size': program.stat().st_size,
                  'goVersion': compiler, 'buildSettings': settings}
        if kind == 'product':
            record.update(format='happy-native-build-verification-v2', webDistSHA256=entry)
        path = record_path(ROOT, version, arch, kind)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(json_bytes(record))
        if kind == 'product' and console_entry is not None:
            console_record = {'format': 'happy-console-build-verification-v1', 'kind': 'console',
                              'scope': 'embed-input-observation', **before,
                              'consoleDistSHA256': console_entry}
            console_record_path(ROOT, version, arch).write_bytes(json_bytes(console_record))
    return before


class OpenWrtProducts:
    """Keep the two copied programs and their unchanged producer records together."""
    def __init__(self, root, version, source, pins):
        self.root, self.version, self.source = root, version, source
        self.pins, self.stamps = {}, {}
        self.web_pins = set()
        if pins is None:
            return
        archive_names(version)
        values = pins.split(',')
        require(len(values) == 2 and len(set(values)) == 2 and
                all(HASH.fullmatch(v) and v != '0'*64 for v in values),
                'Expected distinct approved amd64,arm64 product record hashes')
        for arch, pin in zip(('amd64', 'arm64'), values):
            self.pins[arch] = pin
            for path in (record_path(root, version, arch, 'product'),
                         root / f'bin/packages/happy-{version}-linux-{arch}/happy'):
                self.stamps[path] = self.stamp(path)

    @staticmethod
    def stamp(path):
        info = path.lstat()
        require(path.resolve(strict=True) == path and stat.S_ISREG(info.st_mode) and info.st_nlink == 1,
                'Expected a canonical single-link transferred input')
        return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns

    def check(self):
        require(all(self.stamp(path) == prior for path, prior in self.stamps.items()),
                'Transferred input changed')

    def product(self, arch, *, offline_metadata=False):
        self.check()
        if self.pins:
            result = _verified_program(self.root, self.version, arch, 'product', self.source, self.pins[arch],
                                       offline_metadata=offline_metadata)
        else:
            result = verified_program(self.root, self.version, arch, 'product', self.source)
        self.web_pins.add(product_web_pin(self.root, self.version, arch, result))
        require(len(self.web_pins) == 1, 'OpenWrt product web input evidence differs')
        self.check()
        return result


def build_web_pin(record, kind):
    """None means historical v1: no evidence about UI parity. Helpers stay v1."""
    fields = {'format', 'kind', 'scope', 'sourceCommit', 'sourceTree', 'sourceDateEpoch', 'command', 'environment', 'exit', 'path', 'sha256', 'size', 'goVersion', 'buildSettings'}
    require(isinstance(record, dict) and record.get('kind') == kind, 'Wrong build evidence role')
    if record.get('format') == 'happy-native-build-verification-v1':
        require(set(record) == fields, 'Closed build evidence required')
        return None
    pin = record.get('webDistSHA256')
    require(kind == 'product' and record.get('format') == 'happy-native-build-verification-v2'
            and set(record) == fields | {'webDistSHA256'} and isinstance(pin, str)
            and HASH.fullmatch(pin) and pin != '0'*64, 'Invalid product web input evidence')
    return pin


def product_web_pin(root, version, arch, product):
    # Never resolve a path from a transferred record. Tie the pin to the
    # exact record checked by verified_program and kept in the inventory.
    raw = read_build_metadata(record_path(root, version, arch, 'product'))
    require(hashlib.sha256(raw).hexdigest() == product['verificationSHA256'],
            'Product evidence changed before comparison')
    return build_web_pin(parse_closed_json(raw), 'product')


def verified_program(root, version, arch, kind, source):
    return _verified_program(root, version, arch, kind, source, None)


def _verified_program(root, version, arch, kind, source, transfer_pin, *, offline_metadata=False):
    path = record_path(root, version, arch, kind)
    raw = read_build_metadata(path)
    if transfer_pin is not None:
        require(kind == 'product' and hashlib.sha256(raw).hexdigest() == transfer_pin,
                'Transferred product record differs')
    record = parse_closed_json(raw)
    if transfer_pin is not None:
        require(isinstance(record, dict) and isinstance(record.get('path'), str) and
                type(record.get('sourceDateEpoch')) is int, 'Malformed transferred product record')
    build_web_pin(record, kind)
    require(record['kind'] == kind and record['scope'] == 'compile-and-metadata-only' and type(record['exit']) is int and record['exit'] == 0, 'Build evidence does not record compile/metadata success')
    require(all(record.get(k) == value for k, value in source.items()), 'Build evidence source/epoch differs')
    program = pathlib.Path(record['path'])
    expected = root / ('bin/packages/happy-' + version + '-linux-' + arch + '/happy' if kind == 'product' else 'bin/native-helper/happy-native-' + version + '-linux-' + arch)
    if transfer_pin is None:
        require(program == expected.resolve(), 'Build evidence points at another artifact')
    else:
        # Never stat, resolve or execute the historical absolute path or command.
        require(program.is_absolute() and program.anchor == '/' and '..' not in program.parts and
                str(program) == record['path'] and '\x00' not in record['path'] and
                program.parts[-4:] == expected.relative_to(root).parts and
                record['command'] == ['sh', 'scripts/go.sh', 'build', '-trimpath', '-buildvcs=true',
                                      '-ldflags', '-s -w', '-o', record['path'], './cmd/happy'],
                'Transferred product origin or build command differs')
        program = expected
    require(record['sha256'] == digest(program) and type(record['size']) is int and record['size'] == program.stat().st_size, 'Build evidence binary hash/size differs')
    options = {'offline_metadata': True} if offline_metadata else {}
    compiler, settings = build_metadata(program, 'linux', arch, source, kind, **options)
    require(record['goVersion'] == compiler and record['buildSettings'] == settings, 'Build evidence metadata differs')
    require(record['environment'] == target_environment('linux', arch), 'Build evidence environment differs')
    require(isinstance(record['command'], list) and all(isinstance(v, str) for v in record['command']) and record['command'], 'Build command record required')
    # Metadata inspection can outlast an independent build. Never attach
    # another writer's receipt digest to the program verified above.
    require(read_build_metadata(path) == raw, 'Build evidence changed during verification')
    return {'path': str(program), 'sha256': record['sha256'], 'sourceCommit': source['sourceCommit'], 'sourceTree': source['sourceTree'],
            'goVersion': compiler, 'os': 'linux', 'arch': arch, 'isa': 'v1' if arch == 'amd64' else 'v8.0', 'cgoEnabled': False, 'verificationSHA256': hashlib.sha256(raw).hexdigest()}


# Pack only these exact maintained documents, not the entire repo docs tree.
OPERATOR_GUIDES = ('docs/native-operator-guide.md', 'docs/mcp/external-management.md',
                   'docs/webdav/native-files-source.md', 'docs/acme/native-renewal-preflight.md',
                   'docs/smb-local-serve.md', 'docs/ftp-management.md', 'docs/acme/native-resumed-controller.md', 'docs/grpc-operator.md', 'docs/onedrive-personal-readonly.md', 'docs/onedrive-personal-create-only.md', 'docs/cloud-storage/onedrive-one-way-fill.md', 'docs/cloud-storage/provider-scope.md',
                   'docs/cloud-storage/baidu-native-profile.md', 'docs/cloud-storage/baidu-directory-oauth.md',
                   'docs/cloud-storage/baidu-directory-compare.md', 'docs/cloud-storage/baidu-manual-upload.md',
                   'docs/cloud-storage/baidu-one-way-fill.md', 'docs/cloud-storage/baidu-two-way-fill.md', 'docs/cloud-storage/baidu-scheduled-import.md',
                   'docs/cloud-storage/alipan-native-read.md', 'docs/cloud-storage/alipan-native-write.md',
                   'docs/cloud-storage/alipan-official-qualification.md')


MCP_CHECKER = 'happy-mcp-read-check.py'
STORAGE_CHECKER = 'check-native-storage-layout.py'
LEAF_CHECKER = 'acme-public-leaf.py'
POLICY_IMPORTER = 'import-linux-first-policy.py'


def tracked_mcp_checker(commit='HEAD'):
    return tracked_linux_checker(MCP_CHECKER, commit)


def tracked_linux_checker(name, commit):
    # Read the reviewed source blob, not an independently editable helper
    # in the product directory. Do not download missing objects.
    require(name in (MCP_CHECKER, STORAGE_CHECKER, LEAF_CHECKER, POLICY_IMPORTER) and
            (commit == 'HEAD' or re.fullmatch(r'[0-9a-f]{40}', commit)), 'Invalid Linux checker source')
    git = ['git', '--no-optional-locks', '--no-replace-objects']
    env = {**os.environ, 'GIT_NO_LAZY_FETCH': '1'}
    ref = commit + ':scripts/' + name
    size = int(metadata_output(git + ['cat-file', '-s', ref], cwd=ROOT, env=env))
    require(0 < size <= 64 << 10, 'Unsupported Linux checker size')
    raw = metadata_output(git + ['cat-file', 'blob', ref], cwd=ROOT, env=env)
    require(len(raw) == size, 'Linux checker source changed')
    return raw


def copy_operator_guides(directory):
    require(directory.is_dir() and not directory.is_symlink() and
            directory.resolve().parent == (ROOT / 'bin/packages').resolve(), 'Invalid package directory')
    for name in OPERATOR_GUIDES:
        source, destination = ROOT / name, directory / name
        require(source.is_file() and not source.is_symlink() and
                not destination.is_symlink(), 'Invalid operator guide path')
        destination.parent.mkdir(parents=True, exist_ok=True)
        require(destination.parent.resolve().is_relative_to(directory.resolve()), 'Invalid operator guide directory')
        with tempfile.TemporaryDirectory(prefix='.operator-guide-', dir=destination.parent) as temporary:
            staged = pathlib.Path(temporary) / 'guide.md'
            shutil.copyfile(source, staged)
            os.replace(staged, destination)
    if directory.name.endswith(('-linux-amd64', '-linux-arm64')):
        mcp = tracked_mcp_checker()
        layout = tracked_linux_checker(STORAGE_CHECKER, 'HEAD')
        leaf = tracked_linux_checker(LEAF_CHECKER, 'HEAD')
        policy = tracked_linux_checker(POLICY_IMPORTER, 'HEAD')
        # Match native member paths. Do not run tools or import optional
        # operator dependencies during packaging or service startup.
        scripts = directory / 'scripts'
        scripts.mkdir(mode=0o755)
        for path, raw in ((directory / MCP_CHECKER, mcp), (scripts / STORAGE_CHECKER, layout),
                          (scripts / LEAF_CHECKER, leaf), (scripts / POLICY_IMPORTER, policy)):
            with path.open('xb') as file:
                file.write(raw)
                os.fchmod(file.fileno(), 0o644)


def linked_modules(program):
    # Hold the same binary while Go reads its build info without execution.
    # A mutable pathname cannot supply another input to the metadata reader.
    path = pathlib.Path(program['path'])
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    with os.fdopen(os.open(path, flags), 'rb') as binary:
        fd = binary.fileno()
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= 256 << 20,
                'Expected bounded regular runtime binary')
        require(hashlib.file_digest(binary, 'sha256').hexdigest() == program['sha256'],
                'Linked runtime binary differs from verified input')
        descriptor_path = '/dev/fd/' + str(fd)
        output = metadata_output(['sh', 'scripts/go.sh', 'version', '-m', descriptor_path],
                                 cwd=ROOT, text=True, pass_fds=(fd,))
        after = os.fstat(fd)
        require(os.path.samestat(before, path.lstat()) and
                (before.st_size, before.st_mtime_ns, before.st_ctime_ns) ==
                (after.st_size, after.st_mtime_ns, after.st_ctime_ns),
                'Linked runtime binary changed while reading metadata')
    lines = output.splitlines()
    require(lines and lines[0] == descriptor_path + ': ' + program['goVersion'] and
            sum(line.startswith('\tpath\t') for line in lines) == 1, 'Missing descriptor-bound Go runtime build information')
    linked = {}
    previous = None
    for line in lines[1:]:
        row = line.strip().split('\t')
        if row[0] == 'dep':
            require(len(row) in (3, 4) and MODULE_PATH.fullmatch(row[1]) and
                    MODULE_VERSION.fullmatch(row[2]) and row[1] not in linked, 'Invalid linked runtime module')
            previous = row[1]
            linked[previous] = row[2]
        elif row[0] == '=>':
            reviewed = {
                'github.com/fclairamb/ftpserverlib': './third_party/ftpserverlib',
                'github.com/go-filesystems/smb': './third_party/smb',
            }
            require(previous in reviewed and
                    (previous != 'github.com/go-filesystems/smb' or linked[previous] == 'v0.22.0') and
                    row == ['=>', reviewed[previous], '(devel)'], 'Unreviewed runtime module replacement')
            previous = None
        else:
            previous = None
    return linked


def tracked_runtime_index(root, source, size):
    require(bool(re.fullmatch(r'[0-9a-f]{40}', source['sourceCommit'])), 'Invalid runtime notice source commit')
    git = ['git', '--no-optional-locks', '--no-replace-objects']
    ref = source['sourceCommit'] + ':' + str(RUNTIME_NOTICE_ROOT / 'inventory.json')
    env = {**os.environ, 'GIT_NO_LAZY_FETCH': '1'}
    require(metadata_output(git + ['cat-file', '-s', ref], cwd=root, env=env) == f'{size}\n'.encode(),
            'Tracked runtime notice inventory size differs')
    return metadata_output(git + ['show', ref], cwd=root, env=env)


def runtime_notice_bytes(root, relative):
    # Traverse only exact retained components, holding directory descriptors.
    # No symlinks (including intermediate ones), FIFOs or multiple hard links.
    flags = ('O_NOFOLLOW', 'O_NONBLOCK', 'O_CLOEXEC', 'O_DIRECTORY')
    require(os.name == 'posix' and all(hasattr(os, name) for name in flags),
            'Runtime notice inputs require POSIX descriptor checks')
    directory_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_DIRECTORY
    file_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    parts = (RUNTIME_NOTICE_ROOT / relative).parts
    with ExitStack() as opened:
        base = os.open(root, directory_flags)
        opened.callback(os.close, base)
        links = []
        for component in parts[:-1]:
            child = os.open(component, directory_flags, dir_fd=base)
            opened.callback(os.close, child)
            links.append((base, component, child))
            base = child
        fd = os.open(parts[-1], file_flags, dir_fd=base)
        with os.fdopen(fd, 'rb') as notice:
            before = os.fstat(notice.fileno())
            require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and
                    0 < before.st_size <= MAX_NOTICE, 'Invalid bounded runtime notice file')
            raw = notice.read(MAX_NOTICE + 1)
            after = os.fstat(notice.fileno())
            named = os.stat(parts[-1], dir_fd=base, follow_symlinks=False)
            def stamp(s):
                return (s.st_dev, s.st_ino, s.st_mode, s.st_nlink, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
            require(len(raw) == before.st_size and stamp(before) == stamp(after) == stamp(named) and
                    all(os.path.samestat(os.fstat(child), os.stat(component, dir_fd=parent, follow_symlinks=False))
                        for parent, component, child in links), 'Runtime notice input changed')
    return raw


def native_runtime_notices(root, source, product, helper):
    root = root.resolve(strict=True)
    index = 'inventory.json'
    raw = runtime_notice_bytes(root, index)
    require(raw == tracked_runtime_index(root, source, len(raw)), 'Runtime notice inventory differs from exact source commit')
    index_data = parse_closed_json(raw)
    require(isinstance(index_data, dict) and set(index_data) == {'qualification', 'modules'} and
            isinstance(index_data['qualification'], str) and index_data['qualification'].strip() and
            isinstance(index_data['modules'], dict) and index_data['modules'], 'Invalid runtime notice inventory')
    modules = index_data['modules']

    def record(name, contents):
        return {'path': RUNTIME_NOTICE_PREFIX + name, 'sourcePath': str(root / RUNTIME_NOTICE_ROOT / name),
                'sha256': hashlib.sha256(contents).hexdigest(), 'size': len(contents), 'mode': 0o644}

    selected = {index: record(index, raw)}
    for module, value in modules.items():
        require(MODULE_PATH.fullmatch(module) and isinstance(value, dict) and set(value) == {'version', 'source', 'files'} and
                isinstance(value['version'], str) and MODULE_VERSION.fullmatch(value['version']) and
                isinstance(value['source'], str) and value['source'].strip() and isinstance(value['files'], dict) and
                value['files'], 'Invalid retained runtime module')
        base = module.replace('/', '__') + '@' + value['version'] + '/'
        for name, expected in value['files'].items():
            require(name.startswith(base) and NOTICE_NAME.fullmatch(name[len(base):]) and
                    name not in selected and isinstance(expected, str) and HASH.fullmatch(expected),
                    'Invalid or duplicate runtime notice path')
            item = record(name, runtime_notice_bytes(root, name))
            require(item['sha256'] == expected, 'Retained runtime notice digest differs: ' + name)
            selected[name] = item
    for binary in (product, helper):
        for module, version in linked_modules(binary).items():
            require(module in modules and modules[module]['version'] == version,
                    'Missing or stale notice for linked runtime module: ' + module)
    return list(selected.values())


def require_tracked_native_unit_template(root, source, record, *, https=False):
    # This is a same-source build gate, not a runtime ABI or historical
    # bundle parser rule. The embedded renderer and archive's operator-visible
    # ABI1 template must be brought from the same reviewed source.
    commit, tree = source['sourceCommit'], source['sourceTree']
    require(bool(re.fullmatch(r'[0-9a-f]{40}', commit)) and
            bool(re.fullmatch(r'[0-9a-f]{40}', tree)), 'Invalid native unit source identity')
    git = ['git', '--no-optional-locks', '--no-replace-objects']
    env = {**os.environ, 'GIT_NO_LAZY_FETCH': '1'}
    require(metadata_output(git + ['rev-parse', commit + '^{tree}'], cwd=root, env=env) ==
            (tree + '\n').encode(), 'Native unit source tree differs')
    template = 'happy-https.service.in' if https else 'happy.service.in'
    ref = commit + ':' + ADAPTER + '/internal/native/assets/' + template
    size = int(metadata_output(git + ['cat-file', '-s', ref], cwd=root, env=env))
    require(0 < size <= 16 << 10, 'Tracked native unit template size unsupported')
    raw = metadata_output(git + ['show', ref], cwd=root, env=env)
    require(len(raw) == size and record.get('path') == 'happy.service.in' and
            record.get('mode') == 0o644 and record.get('size') == size and
            record.get('sha256') == hashlib.sha256(raw).hexdigest(),
            'Native unit template differs from exact source commit')
    return raw


def inventory(root, version, arch, source):
    product = verified_program(root, version, arch, 'product', source)
    helper = verified_program(root, version, arch, 'helper', source)
    package = root / ('bin/packages/happy-' + version + '-linux-' + arch)
    files = [(name, package / name) for name in ['README.md', 'THIRD_PARTY_NOTICES.md', 'docs/rollback.md', 'docs/local-identity.md', 'docs/password-policy.md', 'core.cdx.json', 'web.cdx.json']]
    files += [(name, package / name) for name in OPERATOR_GUIDES]
    checker = package / MCP_CHECKER
    require(checker.is_file() and not checker.is_symlink() and checker.stat().st_nlink == 1
            and stat.S_IMODE(checker.stat().st_mode) == 0o644, 'Invalid staged Linux MCP checker')
    files.append((MCP_CHECKER, checker))
    files += [('licenses/' + p.name, p) for p in sorted((package / 'licenses').iterdir())]
    files += [('happy.service.in', ROOT / ADAPTER / 'internal/native/assets/happy.service.in')]
    files += [(name, ROOT / name) for name in NATIVE_OFFLINE_HELP]
    require(all(name != RUNTIME_NOTICE_PREFIX.rstrip('/') and not name.startswith(RUNTIME_NOTICE_PREFIX)
                for name, _ in files), 'Native runtime notice namespace collides with legacy payload')
    payload = [{'path': name, 'sourcePath': str(path.resolve()), 'sha256': digest(path), 'size': path.stat().st_size, 'mode': 0o644} for name, path in files]
    template, = (item for item in payload if item['path'] == 'happy.service.in')
    require_tracked_native_unit_template(ROOT, source, template)
    checked, = (item for item in payload if item['path'] == MCP_CHECKER)
    raw = tracked_mcp_checker(source['sourceCommit'])
    require(checked['size'] == len(raw) and checked['sha256'] == hashlib.sha256(raw).hexdigest(),
            'Linux MCP checker differs from exact source commit')
    layout, = (item for item in payload if item['path'] == 'scripts/' + STORAGE_CHECKER)
    raw = tracked_linux_checker(STORAGE_CHECKER, source['sourceCommit'])
    require(layout['size'] == len(raw) and layout['sha256'] == hashlib.sha256(raw).hexdigest(),
            'Linux storage checker differs from exact source commit')
    leaf, = (item for item in payload if item['path'] == 'scripts/' + LEAF_CHECKER)
    raw = tracked_linux_checker(LEAF_CHECKER, source['sourceCommit'])
    require(leaf['size'] == len(raw) and leaf['sha256'] == hashlib.sha256(raw).hexdigest(),
            'Linux ACME public leaf checker differs from exact source commit')
    policy, = (item for item in payload if item['path'] == 'scripts/' + POLICY_IMPORTER)
    raw = tracked_linux_checker(POLICY_IMPORTER, source['sourceCommit'])
    require(policy['size'] == len(raw) and policy['sha256'] == hashlib.sha256(raw).hexdigest(),
            'Linux policy importer differs from exact source commit')
    payload.extend(native_runtime_notices(root, source, product, helper))
    require(len({item['path'] for item in payload}) == len(payload), 'Duplicate native payload path')
    payload.sort(key=lambda item: item['path'])
    return {'format': 'happy-native-inventory-v1', 'product': product, 'helper': helper, 'payloadFiles': payload,
            'compatibilityFiles': [], 'sourceDateEpoch': source['sourceDateEpoch'], 'predecessors': []}


def https_restart_inventory(root, source, inventory):
    """Replace only the pinned template. No profile, certificate or secret is a build input."""
    require(inventory['format'] == 'happy-native-inventory-v1' and not inventory['predecessors']
            and not inventory['compatibilityFiles'], 'Expected a fresh-only native inventory')
    template, = (row for row in inventory['payloadFiles'] if row['path'] == 'happy.service.in')
    require_tracked_native_unit_template(root, source, template)
    asset = root / ADAPTER / 'internal/native/assets/happy-https.service.in'
    require(asset.is_file() and not asset.is_symlink() and asset.resolve() == asset and
            0 < asset.stat().st_size <= 16 << 10, 'Invalid HTTPS unit template')
    replacement = dict(template, sourcePath=str(asset), size=asset.stat().st_size, sha256=digest(asset))
    require_tracked_native_unit_template(root, source, replacement, https=True)
    return dict(inventory, format='happy-native-restart-https-inventory-v2',
                payloadFiles=[replacement if row is template else row for row in inventory['payloadFiles']])


def build_bundle(inventory_path, source, output, *, restart_v2=False, quiet_stdout=False, https=False):
    require(not https or restart_v2, 'HTTPS requires the dedicated ABI2 profile')
    prefix = 'candidate-https-v2-' if https else 'candidate-v2-' if restart_v2 else 'candidate-'
    # This is the build-only entrypoint. Foreign Linux input binaries are read,
    # never run. The command independently strict-verifies its completed bytes.
    command = ['sh', 'scripts/go.sh', 'run', './' + ADAPTER + '/cmd/happy-native', 'bundle', '--inventory', str(inventory_path),
               '--release-id', prefix + source['sourceCommit'], '--release-sequence', '1', '--out', str(output)]
    # A successful Go bundle emits its own JSON, before the final archive
    # is published or checked. It is not the caller's verified receipt.
    streams = dict(stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) if restart_v2 else {}
    if quiet_stdout:
        streams["stdout"] = subprocess.DEVNULL
    subprocess.run(command, cwd=ROOT, check=True, **streams)


def publish_native_bundle(built, output):
    """Publish one verified archive without replacing an occupied name."""
    require(built.is_file() and not built.is_symlink(), 'Invalid staged native artifact')
    require(not output.exists() and not output.is_symlink(), 'Native artifact name already occupied')
    try:
        # Built is on the output filesystem. link atomically fails on both a
        # concurrent destination and a dangling symlink.
        os.link(built, output, follow_symlinks=False)
    except FileExistsError as error:
        raise ValueError('Native artifact name already occupied') from error


def restart_bundle_v2(args, *, https=False):
    """Build a separate, restart-only first-install candidate from existing verified programs."""
    require(len(args) == 2 and args[1] in ('amd64', 'arm64'), 'Expected VERSION amd64|arm64')
    version, arch = args
    package_request([version])
    before = source_identity()
    label = 'happy-native-restart-https-v2' if https else 'happy-native-restart-v2'
    output = ROOT / 'bin/packages' / f'{label}-{version}-linux-{arch}.tar.gz'
    require(not output.exists() and not output.is_symlink(), 'Native artifact name already occupied')
    data = inventory(ROOT, version, arch, before)
    if https:
        retained = evidence_dir(ROOT, version) / (arch+'-inventory.json')
        require(closed_json(retained) == data, 'Default native build evidence differs')
        data = https_restart_inventory(ROOT, before, data)
    else:
        data['format'] = 'happy-native-restart-inventory-v2'
    with tempfile.TemporaryDirectory(prefix='.restart-v2-', dir=output.parent) as temporary:
        path = pathlib.Path(temporary) / 'inventory.json'
        path.write_bytes(json_bytes(data))
        built = path.with_name(output.name)
        if https:
            build_bundle(path, before, built, restart_v2=True, https=True)
        else:
            build_bundle(path, before, built, restart_v2=True)
        require(source_identity() == before, 'Source changed during native packaging')
        fingerprint = digest(built)
        publish_native_bundle(built, output)
    print(fingerprint + '  ' + output.name)


def archive_observation(path):
    def stamp(info):
        return (info.st_dev, info.st_ino, info.st_size, info.st_mode, info.st_mtime_ns, info.st_ctime_ns)

    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.geteuid()
            and 0 < info.st_size <= 1 << 30, 'Expected a single owned native archive')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        require(stamp(os.fstat(fd)) == stamp(info), 'Native archive changed before readback')
        remaining = info.st_size
        h = hashlib.sha256()
        while remaining:
            chunk = stream.read(min(1 << 20, remaining))
            require(chunk, 'Native archive shortened during readback')
            h.update(chunk)
            remaining -= len(chunk)
        require(stamp(os.fstat(fd)) == stamp(info) == stamp(path.lstat()), 'Native archive changed during readback')
        return stamp(info), h.hexdigest()


def native_bundles(version, *, approved_amd64=None, amd64_only=False, arm64_only=False):
    completing = approved_amd64 is not None
    require(not ((amd64_only or arm64_only) and completing), 'Recovery requires a dual-architecture release')
    _, native = archive_names(version, amd64_only=amd64_only, arm64_only=arm64_only)
    arches = ('arm64',) if arm64_only else ('amd64',) if amd64_only else ('amd64', 'arm64')
    before = source_identity()
    packages = ROOT / 'bin/packages'
    outputs = tuple(packages / name for name in native)
    if completing:
        first, second = outputs
        outputs = (second,)
        require(re.fullmatch('[a-f0-9]{64}', approved_amd64), 'Expected independent amd64 archive SHA-256')
        original = archive_observation(first)
        require(original[1] == approved_amd64, 'Existing amd64 archive differs from approval')
    for output in outputs:
        require(not os.path.lexists(output), 'Native artifact name already occupied')
    # All selected product builds must exist and be tied to this exact clean source
    # before compiling any helper or leaving the first archive behind.
    products = {}
    for arch in arches:
        try:
            products[arch] = verified_program(ROOT, version, arch, 'product', before)
        except (OSError, ValueError, subprocess.CalledProcessError) as error:
            raise ValueError(f'Native linux/{arch} product is not ready; rebuild that product '
                             f'from this exact commit before packaging: {error}') from error
    require(len({product_web_pin(ROOT, version, a, p) for a, p in products.items()}) == 1,
            'Native product web input evidence differs')
    with tempfile.TemporaryDirectory(prefix='.native-build-', dir=packages) as temporary:
        ready = {}
        for arch, name in zip(arches, native, strict=True):
            if not completing:
                helper = ROOT / 'bin/native-helper' / ('happy-native-' + version + '-linux-' + arch)
                helper.parent.mkdir(parents=True, exist_ok=True)
                build_program(helper, 'linux', arch, 'helper', version)
            data = inventory(ROOT, version, arch, before)
            require(data['product'] == products[arch], 'Native product changed after pair review')
            path = evidence_dir(ROOT, version) / (arch + '-inventory.json')
            if completing:
                # Recovery must neither replace nor synthesize prior build evidence.
                require(json_bytes(closed_json(path)) == json_bytes(data), 'Retained native inventory differs')
                path = pathlib.Path(temporary) / path.name
            path.write_bytes(json_bytes(data))
            built = pathlib.Path(temporary) / name
            build_bundle(path, before, built)
            ready[packages / name] = (built, archive_observation(built))
        for built, observation in ready.values():
            require(archive_observation(built) == observation, 'Staged native archive changed')
        if completing:
            _, (_, rebuilt_digest) = ready[first]
            require(rebuilt_digest == approved_amd64, 'Retained amd64 archive does not match the exact rebuild')
        require(source_identity() == before, 'Source changed during native packaging')
        if completing:
            require(archive_observation(first) == original, 'Retained amd64 archive changed')
        require(not any(os.path.lexists(output) for output in outputs), 'Native artifact name already occupied')
        # Two fixed release names are not one transaction. Never unlink a
        # winner: use explicit native-complete if the second link failed.
        for output in outputs:
            publish_native_bundle(ready[output][0], output)
    require(source_identity() == before, 'Source changed during native packaging')


def write_checksums(root, version, *, linux_only=False, amd64_only=False, arm64_only=False):
    legacy, native = archive_names(version, linux_only=linux_only, amd64_only=amd64_only, arm64_only=arm64_only)
    packages = root / 'bin/packages'
    out = packages / checksum_name(linux_only, amd64_only=amd64_only, arm64_only=arm64_only)
    text = ''.join(digest(packages / name) + '  ' + name + '\n' for name in sorted(legacy + native))
    # Keep the manifests independent even if the old name is a link.
    with tempfile.TemporaryDirectory(prefix='.checksums-', dir=packages) as temp:
        staged = pathlib.Path(temp) / out.name
        staged.write_text(text)
        os.replace(staged, out)


def main():
    operation = sys.argv[1]
    if operation == 'product':
        version, binary, system, arch = sys.argv[2:]
        build_program(pathlib.Path(binary).resolve(), system, arch, 'product', version)
    elif operation == 'operator-guides':
        copy_operator_guides(pathlib.Path(sys.argv[2]))
    elif operation == 'native':
        version, mode = package_selection(sys.argv[2:])
        require(not mode['linux_only'], 'Expected native [--linux-amd64 | --linux-arm64] VERSION')
        if mode.get('arm64_only'):
            native_bundles(version, arm64_only=True)
        else:
            native_bundles(version, amd64_only=mode['amd64_only'])
    elif operation == 'native-complete':
        require(len(sys.argv) == 5 and sys.argv[3] == '--amd64-sha256',
                'Expected native-complete VERSION --amd64-sha256 APPROVED_SHA256')
        version, _ = package_request([sys.argv[2]])
        native_bundles(version, approved_amd64=sys.argv[4])
    elif operation == 'native-restart-https-v2':
        restart_bundle_v2(sys.argv[2:], https=True)
    elif operation == 'native-restart-v2':
        restart_bundle_v2(sys.argv[2:])
    elif operation == 'checksums':
        version, mode = package_selection(sys.argv[2:])
        write_checksums(ROOT, version, **mode)
    else:
        raise ValueError('Unknown build operation')


if __name__ == '__main__':
    PRIVATE_METADATA = sys.argv[1:2] in (['native-restart-v2'], ['native-restart-https-v2'])
    try:
        main()
    except (ValueError, OSError, subprocess.CalledProcessError, KeyError, TypeError,
            IndexError, RecursionError) as error:
        if PRIVATE_METADATA:
            raise SystemExit('Restart build refused: check the source, build evidence and output name') from None
        if isinstance(error, (ValueError, OSError, subprocess.CalledProcessError)):
            raise SystemExit(str(error))
        raise
