"""Build the opt-in native Happy/managed-STCP pair from a pinned FRP module zip.

No download, global go.mod edits, default frps override, deployment or signing.
Use --check-inputs to resolve only the patched helper dependency graph.
Use the review subcommand for offline bundle/owner argument checks (no Go needed).
"""
import argparse
from contextlib import contextmanager
import hashlib
import json
import os
import re
from pathlib import Path
import runpy
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import zlib
import zipfile

ROOT = Path(__file__).resolve().parents[1]
VERSION = 'v0.72.0'
MODULE = 'github.com/fatedier/frp'
ZIP = '52aa3a04666234b1b9f09f98e34be9c5ee6e3b1d4ce5cc40425ef5d2d2df9e43'
PATCH = '6d0fbe05e7e81aeb366ad71eb407920da262fa23869dbb1796882899b2308be0'


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def stage(archive, work):
    patch = ROOT / 'scripts/frp-v0.72.0-managed-stcp.patch'
    if digest(patch) != PATCH or digest(archive) != ZIP:
        raise ValueError('unreviewed managed STCP source inputs')
    with zipfile.ZipFile(archive) as z:
        z.extractall(work)
    vendor = work / (MODULE + '@' + VERSION)
    subprocess.run(['git', 'apply', '--unidiff-zero', '--whitespace=error', str(patch)], cwd=vendor, check=True)
    post = hashlib.sha256()
    for line in patch.read_text().splitlines():
        if line.startswith('+++ b/'):
            path = line[6:]
            post.update(path.encode() + b'\x00' + hashlib.sha256((vendor / path).read_bytes()).digest())
    if post.hexdigest() != "40e162e8e88a65b15a35daa6d07dc2ca9831acb412dc13a1342b427cdb6e63a3":
        raise ValueError('managed STCP source projection failed')
    # Build the helper against FRP's locked graph. Happy itself only sees
    # its own go.mod and does not import the modified upstream server.
    src = work / 'helper'
    for rel in HELPER_DIRS:
        (src / rel).mkdir(parents=True)
        for path in (ROOT / rel).glob('*.go'):
            shutil.copyfile(path, src / rel / path.name)
    mod = (vendor / 'go.mod').read_text().replace(
        'module ' + MODULE + '\n', 'module happy.local/happy\n', 1)
    mod += f'\nrequire {MODULE} {VERSION}\nreplace {MODULE} => ../{MODULE}@{VERSION}\n'
    (src / 'go.mod').write_text(mod)
    shutil.copyfile(vendor / 'go.sum', src / 'go.sum')
    return src, vendor


HELPER = 'happy-frp-managed-helper'
FILES = ('happy', HELPER, 'FRP-LICENSE')


def reviewed_pin(value):
    if (not isinstance(value, str) or len(value) != 64 or
            any(c not in '0123456789abcdef' for c in value) or value == '0' * 64):
        raise ValueError
    return value


def unique_fields(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError
    return result


@contextmanager
def reviewed_directory(path, private=False):
    if not path.is_absolute() or path.resolve(strict=True) != path:
        raise ValueError
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if (info.st_uid not in (0, os.geteuid()) or info.st_mode & 0o7022 or
                private and (info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700)):
            raise ValueError
        yield fd
        current = os.stat(path, follow_symlinks=False)
        if not os.path.samestat(info, current) or info.st_ctime_ns != current.st_ctime_ns:
            raise ValueError
    finally:
        os.close(fd)


IDENTITY_FILE = 'state.json.identity-required'
IDENTITY_MARKER = b'happy-identity-required-v1\n'

LEDGER_BASE = 'frp-ordinary-stcp-retirement-v1'
LEDGER = LEDGER_BASE + '.json'
LEDGER_LOCK = LEDGER_BASE + '.lock'


def check_file(directory, name, pin, arch):
    # Only fixed names relative to a held directory. Never launch a binary.
    private = name in ('approved.json', IDENTITY_FILE, LEDGER, LEDGER_LOCK)
    binary = name in ('happy', HELPER, 'frpc')
    limit = {LEDGER: 4096, LEDGER_LOCK: 0, IDENTITY_FILE: len(IDENTITY_MARKER),
             'frpc': 32 << 20, 'happy': 128 << 20, HELPER: 96 << 20, 'FRP-LICENSE': 1 << 20,
             'managed-stcp.json': 4096, 'approved.json': 96 << 10,
             'frpc-amd64.tar': 34 << 20, 'frpc-arm64.tar': 34 << 20,
             'build-managed-stcp.py': 256 << 10, 'cohort.json': 8192, 'docker-pair.json': 64 << 10}[name]
    original = os.stat(name, dir_fd=directory, follow_symlinks=False)
    if not stat.S_ISREG(original.st_mode):
        raise ValueError
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    with os.fdopen(fd, 'rb') as f:
        before = os.fstat(fd)
        if (not os.path.samestat(original, before) or before.st_nlink != 1 or
                before.st_uid not in (0, os.geteuid()) or before.st_mode & 0o7022 or
                not (0 if name == LEDGER_LOCK else 1) <= before.st_size <= limit or
                private and (before.st_uid != os.geteuid() or stat.S_IMODE(before.st_mode) != 0o600) or
                name == 'build-managed-stcp.py' and stat.S_IMODE(before.st_mode) != 0o644 or
                binary and stat.S_IMODE(before.st_mode) != 0o755):
            raise ValueError
        if binary:
            head = f.read(64)
            machine = 62 if arch == 'amd64' else 183
            if (len(head) != 64 or head[:7] != b'\x7fELF\x02\x01\x01' or
                    head[16:18] not in (b'\x02\x00', b'\x03\x00') or
                    int.from_bytes(head[18:20], 'little') != machine):
                raise ValueError
            f.seek(0)
        h = hashlib.sha256()
        remaining = before.st_size
        data = bytearray()
        while remaining:
            chunk = f.read(min(remaining, 65536))
            if not chunk:
                raise ValueError
            remaining -= len(chunk)
            h.update(chunk)
            if name.endswith('.json'):
                data.extend(chunk)
        after = os.stat(name, dir_fd=directory, follow_symlinks=False)
        if (f.read(1) or h.hexdigest() != reviewed_pin(pin) or
                not os.path.samestat(before, after) or before.st_ctime_ns != after.st_ctime_ns):
            raise ValueError
    if data:
        parsed = json.loads(data.decode('utf-8'), object_pairs_hook=unique_fields)
        if not isinstance(parsed, dict):
            raise ValueError
        return parsed


def checked_bundle(bundle, arch, pin):
    # One contract for the native pair, the dual-arch producer and offline
    # review. The manifest pin is mandatory; a matching hash alone cannot
    # make a different upstream release or a copy of the owner a helper.
    with reviewed_directory(bundle) as fd:
        if arch not in ('amd64', 'arm64') or set(os.listdir(fd)) != {*FILES, 'managed-stcp.json'}:
            raise ValueError
        manifest = check_file(fd, 'managed-stcp.json', pin, arch)
        files = manifest.get('files')
        if (not isinstance(files, dict) or set(files) != set(FILES) or
                manifest != {'linux': arch, 'frp': VERSION, 'sourceSHA256': ZIP,
                             'patchSHA256': PATCH, 'files': files} or
                files['happy'] == files[HELPER]):
            raise ValueError
        for name in FILES:
            check_file(fd, name, files[name], arch)
        return files


def retirement_digest(approved, services, version, retired):
    binding = hashlib.sha256(b'happy:frp:ordinary-stcp-retirement:v1\x00' +
                             bytes(approved['Owner']) + bytes(approved['Manifest']) +
                             bytes(approved['Helper']) + b''.join(services)).hexdigest()
    exact = json.dumps({'format': 1, 'binding': binding, 'version': version, 'retired': retired},
                       separators=(',', ':')).encode('ascii')
    return hashlib.sha256(exact).hexdigest()


def reviewed_routes(approved, leaf_pins, resume_pin=None):
    # Activation accepts the native v1 roster, including manual names and opaque
    # IDs. Only a client plan needs the stricter prepare() derivation and pins.
    def field(raw):
        if not isinstance(raw, list) or len(raw) != 32 or any(type(b) is not int for b in raw) or not any(raw):
            raise ValueError
        return bytes(raw)

    def record(raw, keys):
        if not isinstance(raw, dict) or len(raw) != len(keys):
            raise ValueError
        if set(raw) == set(keys):
            return raw
        # Native decoding matches struct keys case-insensitively. Do not
        # broaden the existing client-plan input format for manual profiles.
        keyed = {k.lower(): v for k, v in raw.items()}
        if leaf_pins is not None or set(keyed) != {k.lower() for k in keys}:
            raise ValueError
        return {k: keyed[k.lower()] for k in keys}

    rows, port = approved['Routes'], approved['Port']
    retire = record(approved['Retire'], ('Service', 'Request', 'Version'))
    if (type(port) is not int or not 1024 <= port <= 65535 or
            not isinstance(rows, list) or len(rows) != 2 or type(retire['Version']) is not int or
            not 0 < retire['Version'] < 1 << 64):
        raise ValueError
    field(approved['Owner'])
    field(approved['Boot'])
    field(retire['Request'])
    target = field(retire['Service'])
    installation = field(approved['Installation'])
    leaves = None
    if leaf_pins is not None:
        leaves = [reviewed_pin(pin) for pin in leaf_pins.split(',')]
        if len(leaves) != 2 or retire['Version'] != 1:
            raise ValueError
    # Mirror ordinaryAuthorityRoutesSeal and ordinaryHelperManifest.seal.
    roster = hashlib.sha256(b'happy:frp:ordinary-authority-roster:v1\x00')
    names = bytearray()
    clients = []
    ordered_services = []
    services = set()
    seen = (set(), set(), services, set())
    for i, raw in enumerate(rows):
        row = record(raw, ('Name', 'Route', 'Service', 'Leaf'))
        name = row['Name']
        if not isinstance(name, str) or not 0 < len(name.encode('utf-8')) <= 128:
            raise ValueError
        route, service, leaf = (field(row[k]) for k in ('Route', 'Service', 'Leaf'))
        for column, value in zip(seen, (name, route, service, leaf)):
            if value in column:
                raise ValueError
            column.add(value)
        ordered_services.append(service)
        roster.update(route + service + leaf)
        encoded = name.encode('utf-8')
        names.extend(len(encoded).to_bytes(2, 'big'))
        names.extend(encoded)
        if leaves is None:
            continue
        if (not re.fullmatch('[a-z][a-z0-9-]{0,31}', name) or
                name in ('happy-peer-stcp', 'happy-peer-xtcp', 'happy-peer-access') or
                route != hashlib.sha256(installation + bytes([1, i])).digest() or
                service != hashlib.sha256(installation + bytes([2, i])).digest() or leaf.hex() != leaves[i]):
            raise ValueError
        suffix = '-secondary' if i else ''
        clients.append({'slot': 'ab'[i], 'roles': ['connector' + suffix, 'visitor' + suffix],
                        'serviceName': name, 'certificateSHA256': leaves[i], 'retirementTarget': service == target})
    prefix = b'happy:frp:ordinary-helper-manifest:v1\x00'
    if (target not in services or
            hashlib.sha256(prefix + roster.digest() + names).digest() != field(approved['Manifest'])):
        raise ValueError
    if resume_pin is not None:
        # Narrow projection of ordinaryProfile.binding and ordinaryRecord:
        # one original v1 approval, exactly its requested retirement at v2.
        # Never derive a trusted pin from a restored ledger or emit its content.
        if retire['Version'] != 1:
            raise ValueError
        retired = [field(retire['Request']).hex() if service == target else ''
                   for service in ordered_services]
        if retirement_digest(approved, ordered_services, 2, retired) != reviewed_pin(resume_pin):
            raise ValueError
    if leaves is not None and resume_pin is not None:
        # Keep the original slot. Never remap the survivor into the retired role.
        remaining = [client for client in clients if not client['retirementTarget']]
        if len(remaining) != 1:
            raise ValueError
        return {'format': 'happy-managed-stcp-client-plan-v2', 'relayIP': '127.0.0.1', 'relayPort': port,
                'namedTLSHost': '', 'clients': remaining}
    if leaves is not None:
        return {'format': 'happy-managed-stcp-client-plan-v1', 'relayIP': '127.0.0.1', 'relayPort': port,
                'namedTLSHost': '', 'clients': clients}


def check_systemd_export(fd, entry):
    # Never execute the supplied script. The reviewing copy is independently
    # trusted; require that exact file as a sibling, not inside either kit.
    name = 'build-managed-stcp.py'
    pin = digest(Path(__file__))
    if entry != {'file': name, 'sha256': pin}:
        raise ValueError
    check_file(fd, name, pin, None)


def select_bundle(args):
    # Compare the reviewed receipts, not VCS stamps inside the native
    # binaries. No Docker payload is loaded or used as a native owner/helper.
    options = (args.cohort_sha256, args.docker_pair, args.docker_pair_sha256, args.repository)
    if all(value is None for value in options):
        return checked_bundle(args.bundle, args.arch, args.bundle_sha256)
    if (not all(options) or args.bundle.name != args.arch or
            args.docker_pair.name != 'docker-pair.json'):
        raise ValueError
    docker = runpy.run_path(str(ROOT / 'scripts/pin-docker-native.py'))
    kits = args.bundle.parent
    with reviewed_directory(kits) as fd, reviewed_directory(args.docker_pair.parent) as release:
        report = check_file(fd, 'cohort.json', args.cohort_sha256, args.arch)
        pair = check_file(release, 'docker-pair.json', args.docker_pair_sha256, args.arch)
        fields = {'format', 'sourceCommit', 'sourceTree', 'frontend', 'webSHA256', 'bundles'}
        if report['format'] == 'happy-managed-stcp-cohort-v3':
            fields.add('systemdChecker')
            if 'clientSupplements' in report:
                fields.add('clientSupplements')
            check_systemd_export(fd, report['systemdChecker'])
        elif report['format'] == 'happy-managed-stcp-cohort-v2':
            # Client supplements are not selected by this review.
            fields.add('clientSupplements')
        elif report['format'] != 'happy-managed-stcp-cohort-v1':
            raise ValueError
        pins = report['bundles']
        if (set(report) != fields or not isinstance(pins, dict) or set(pins) != set(docker['ARCHES']) or
                pins[args.arch] != args.bundle_sha256 or report['sourceTree'] != pair['tree'] or
                report['sourceCommit'] != pair['source']):
            raise ValueError
        # The existing importer checks the revision, repository, both binary
        # hashes and both untagged archives using fixed local sibling paths.
        donor = argparse.Namespace(pair=args.docker_pair, pair_sha256=args.docker_pair_sha256,
                                   revision=report['sourceCommit'], repository=args.repository, arch=args.arch)
        docker['verified_pair'](donor, before_load=True)
        ordinary = set(pair['binaries'].values())
        # Read the requested native kit last; keep its separate manifest pin.
        bundles = {}
        for arch in sorted(docker['ARCHES'], key=lambda a: a == args.arch):
            files = checked_bundle(kits / arch, arch, pins[arch])
            if ordinary.intersection((files['happy'], files[HELPER])):
                raise ValueError
            bundles[arch] = files
        return bundles[args.arch]


def initial_clients(fd, arch, approved, before):
    # A reviewed, not-yet-initialized profile has neither file. Once initialized,
    # export both slots only against the exact empty v1 ledger of this approval.
    present = set()
    for name in (LEDGER, LEDGER_LOCK, LEDGER_BASE + '.pending'):
        try:
            os.stat(name, dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            continue
        present.add(name)
    if present:
        if present != {LEDGER, LEDGER_LOCK}:
            raise ValueError
        services = [bytes(row['Service']) for row in approved['Routes']]
        check_file(fd, LEDGER_LOCK, hashlib.sha256(b'').hexdigest(), arch)
        check_file(fd, LEDGER, retirement_digest(approved, services, 1, ['', '']), arch)
    if os.fstat(fd).st_ctime_ns != before:
        raise ValueError


def activation(profile, arch, pin, files, client_plan=None, resume_pin=None):
    reviewed_pin(pin)
    with reviewed_directory(profile, private=True) as fd:
        if client_plan is not None and resume_pin is None:
            before = os.fstat(fd).st_ctime_ns
        approved = check_file(fd, 'approved.json', pin, arch)
        # Runtime still verifies the live owner, credentials and ledger under lock.
        helper = approved.get('Helper')
        if (set(approved) != {'Version', 'Owner', 'Boot', 'Installation', 'Manifest', 'Helper',
                              'Port', 'Token', 'Cert', 'Key', 'CA', 'Routes', 'Retire'} or
                type(approved['Version']) is not int or approved['Version'] != 1 or
                not isinstance(helper, list) or len(helper) != 32 or
                any(type(b) is not int for b in helper) or bytes(helper).hex() != files[HELPER]):
            raise ValueError
        plan = reviewed_routes(approved, client_plan, resume_pin)
        if client_plan is not None and resume_pin is None:
            initial_clients(fd, arch, approved, before)
        if resume_pin is not None:
            check_file(fd, LEDGER, resume_pin, arch)
            check_file(fd, LEDGER_LOCK, hashlib.sha256(b'').hexdigest(), arch)
            try:
                os.stat(LEDGER_BASE + '.pending', dir_fd=fd, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                raise ValueError
    return approved['Port'], plan


def preparation_argument(files, certificates):
    pins = [reviewed_pin(files[HELPER]), *(reviewed_pin(p) for p in certificates.split(','))]
    if len(pins) != 5 or len(set(pins)) != 5:
        raise ValueError
    return '--frp-managed-stcp-prepare-pins=' + ','.join(pins)


def review(argv):
    parser = argparse.ArgumentParser(
        prog='build-managed-stcp.py review', allow_abbrev=False,
        description='Check local pins; print owner arguments or a client plan. Never start Happy.',
        epilog='Optional Docker comparison: match the commit and tree stated in both independently '
               'approved receipts, verify both native kits against pinned manifests, and check both '
               'Docker archives. This does not inspect native binary VCS metadata. The manifest '
               'sourceSHA256 identifies the FRP zip, not the Happy commit. No Docker image is loaded.')
    parser.add_argument('--arch', choices=('amd64', 'arm64'), required=True)
    parser.add_argument('--bundle', type=Path, required=True)
    parser.add_argument('--bundle-sha256', required=True, help='trusted SHA-256 of managed-stcp.json')
    parser.add_argument('--cohort-sha256', help='independently approved cohort.json pin above both native kits')
    parser.add_argument('--docker-pair', type=Path, help='match docker-pair.json and both adjacent archives to the approved cohort receipt')
    parser.add_argument('--docker-pair-sha256', help='independent Docker pair receipt pin')
    parser.add_argument('--repository', help='expected Docker source owner/repository; use all four options together')
    parser.add_argument('--profile', type=Path, help='private directory containing the reviewed approved.json')
    parser.add_argument('--resume-ledger-sha256', help='independent original v2 ledger pin; emit both owner arguments')
    parser.add_argument('--client-plan', metavar='A_SHA,B_SHA',
                        help='with approved SHA only: show client roles instead of a startup argument')
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--certificate-pins', help='approved DER SHA-256 values: CA,server,A,B')
    mode.add_argument('--approved-sha256', help='approved.json SHA-256 from the owner review')
    options = [word.partition('=')[0] for word in argv if word.startswith('--')]
    if len(options) != len(set(options)):
        parser.error('each review option must appear only once')
    args = parser.parse_args(argv)
    try:
        files = select_bundle(args)
        if args.certificate_pins is not None:
            if args.client_plan is not None or args.profile is not None or args.resume_ledger_sha256 is not None:
                raise ValueError
            argument = preparation_argument(files, args.certificate_pins)
        else:
            if args.profile is None or (args.client_plan is not None and args.resume_ledger_sha256 is not None):
                raise ValueError
            _, plan = activation(args.profile, args.arch, args.approved_sha256, files,
                                 args.client_plan, args.resume_ledger_sha256)
            if args.client_plan is not None:
                print(json.dumps(plan, sort_keys=True))
                return
            argument = '--frp-managed-stcp-sha256=' + args.approved_sha256
    except (ValueError, OSError, RuntimeError, OverflowError, KeyError, IndexError, TypeError,
            AttributeError, EOFError, tarfile.TarError, zlib.error):
        if args.client_plan is not None:
            parser.error('cannot verify both initial roles; check the original profile. For a reviewed '
                         'dedicated cold resume use service-client-plan instead. Do not delete the ledger.')
        parser.error('local managed STCP review failed; no argument generated')
    if args.resume_ledger_sha256 is not None:
        print(json.dumps({'arguments': [argument, '--frp-managed-stcp-resume-sha256=' + args.resume_ledger_sha256]}))
    else:
        print(json.dumps({'argument': argument}, sort_keys=True))


# Separate from happy-native ABI1/2. The operator installs the reviewed
# files; neither rendering nor checking this unit installs or starts it.
KIT = Path('/opt/happy-managed-stcp')
STATE = Path('/var/lib/happy-managed-stcp')
UNIT = Path('/etc/systemd/system/happy-managed-stcp.service')


# Installed checker runs standalone, without the source scripts directory.
# These are frpc binary pins (not archive or frps pins) from the native supplement.
CLIENT = Path('/usr/local/libexec/happy/frpc')
CLIENT_PINS = {
    'amd64': '522352244a4872beaa0ad6fa136c8cc8d2e993e72bcf49f9c8a1d9683770d80e',
    'arm64': 'b92f35651f25c45a414542d72150474688b6320af03192febcb418e0b4cf2644',
}


def root_directory(path):
    for part in (*reversed(path.parents), path):
        info = part.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o7022:
            raise ValueError


def root_path(path):
    root_directory(path.parent)
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o7022 or info.st_nlink != 1:
        raise ValueError
    return info


def root_file(path, limit):
    info = root_path(path)
    if not 0 < info.st_size <= limit:
        raise ValueError
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as f:
        raw = f.read(limit + 1)
        after = root_path(path)
        if (not os.path.samestat(info, os.fstat(fd)) or not os.path.samestat(info, after) or
                info.st_ctime_ns != after.st_ctime_ns or len(raw) != info.st_size):
            raise ValueError
        return raw


def service_client(arch, pin):
    if reviewed_pin(pin) != CLIENT_PINS[arch]:
        raise ValueError
    root_path(CLIENT)
    with reviewed_directory(CLIENT.parent) as fd:
        check_file(fd, CLIENT.name, pin, arch)
        if root_file(CLIENT.with_suffix('.sha256'), 80) != (pin + '\n').encode('ascii'):
            raise ValueError


def service_installation(arch, script_pin, bundle_pin, *, first_owner=False):
    checker = KIT / 'build-managed-stcp.py'
    if (Path(__file__).absolute() != checker or
            hashlib.sha256(root_file(checker, 256 << 10)).hexdigest() != script_pin):
        raise ValueError
    bundle = KIT / arch
    for name in (*FILES, 'managed-stcp.json'):
        root_path(bundle / name)
    files = checked_bundle(bundle, arch, bundle_pin)
    root_directory(STATE)
    with reviewed_directory(STATE / 'data', private=True) as fd:
        # Do not parse accounts, policy, or TLS here. Only Happy can approve
        # a new identity or validate an existing one against its marker.
        required = ('password-policy.json', 'management-tls.json', 'management-ca.pem')
        if first_owner:
            # A partial recovery, existing unit or old profile is not a
            # new installation, even when the identity marker is missing.
            if set(os.listdir(fd)) != set(required):
                raise ValueError
            with reviewed_directory(STATE / 'profile', private=True) as profile:
                if os.listdir(profile):
                    raise ValueError
            absent = UNIT
        else:
            required += ('state.json',)
            check_file(fd, IDENTITY_FILE, hashlib.sha256(IDENTITY_MARKER).hexdigest(), arch)
            absent = 'state.json.identity-pending'
        try:
            os.stat(absent, dir_fd=None if first_owner else fd, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise ValueError
        for name in required:
            info = os.stat(name, dir_fd=fd, follow_symlinks=False)
            if (not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600 or
                    info.st_uid != os.geteuid() or info.st_nlink != 1 or not info.st_size):
                raise ValueError
        if os.path.samestat(os.fstat(fd), (STATE / 'profile').lstat()):
            raise ValueError
    return files


def preparation_profile():
    # No credential read here. Happy checks the actual material at both
    # owner review and confirmation. A saved profile is never re-prepared.
    with reviewed_directory(STATE / 'profile', private=True) as fd:
        for name in ('approved.json', LEDGER, LEDGER_LOCK, LEDGER_BASE + '.pending'):
            try:
                os.stat(name, dir_fd=fd, follow_symlinks=False)
            except FileNotFoundError:
                continue
            raise ValueError
        for name in ('ca.crt', 'server.crt', 'a.crt', 'b.crt', 'server.key', 'token'):
            info = os.stat(name, dir_fd=fd, follow_symlinks=False)
            if (not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600 or
                    info.st_uid != os.geteuid() or info.st_nlink != 1 or not 1 <= info.st_size <= 16384):
                raise ValueError


def service_inputs(arch, script_pin, bundle_pin, approval_pin, resume_pin=None, *, client_plan=None):
    files = service_installation(arch, script_pin, bundle_pin)
    port, plan = activation(STATE / 'profile', arch, approval_pin, files, client_plan, resume_pin)
    if port == 16666:
        raise ValueError
    return plan


def service_account():
    uid, gid = os.geteuid(), os.getegid()
    host = os.uname()
    arch = {'x86_64': 'amd64', 'aarch64': 'arm64'}[host.machine]
    if host.sysname != 'Linux' or not (0 < uid < 65534 and 0 < gid < 65534):
        raise ValueError
    return arch, uid, gid


def owner_init_command(argv):
    parser = argparse.ArgumentParser(allow_abbrev=False,
        description='Print the local interactive command for a new dedicated owner; never run it.')
    for role in ('script', 'bundle'):
        parser.add_argument('--' + role + '-sha256', required=True)
    args = parser.parse_args(argv)
    try:
        if sum(word.startswith('--') for word in argv) != 2:
            raise ValueError
        arch, _, _ = service_account()
        service_installation(arch, reviewed_pin(args.script_sha256), reviewed_pin(args.bundle_sha256),
                             first_owner=True)
    except (ValueError, OSError, RuntimeError, OverflowError, KeyError, IndexError, TypeError, AttributeError):
        parser.error('not a fresh dedicated installation; preserve the existing identity and check recovery')
    data = STATE / 'data'
    print(json.dumps({'argv': [str(KIT / arch / 'happy'), '--identity-action=initialize-interactive',
                              '--data=' + str(data), '--password-policy=' + str(data / 'password-policy.json')]}))


def print_initial_clients(arch, script, bundle, approved, client, leaves, unit):
    # Unlike the generic offline review, require an initialized installation.
    # Share the original lock until the plan has actually been written; the
    # active helper and retirement writer both require an exclusive flock.
    import fcntl
    root_directory(STATE)
    profile, data = STATE / 'profile', STATE / 'data'
    with reviewed_directory(profile, private=True) as fd, reviewed_directory(data, private=True) as state:
        check_file(fd, LEDGER_LOCK, hashlib.sha256(b'').hexdigest(), arch)
        lock = os.open(LEDGER_LOCK, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        with os.fdopen(lock, 'rb'):
            fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
            paths = (UNIT, CLIENT, CLIENT.with_suffix('.sha256'), KIT / 'build-managed-stcp.py',
                     *(KIT / arch / name for name in (*FILES, 'managed-stcp.json')),
                     profile, profile / 'approved.json', profile / LEDGER, profile / LEDGER_LOCK,
                     data, *(data / name for name in (IDENTITY_FILE, 'state.json', 'password-policy.json',
                                                      'management-tls.json', 'management-ca.pem')))

            def snapshot():
                if (not os.path.samestat(os.fstat(fd), profile.lstat()) or
                        not os.path.samestat(os.fstat(state), data.lstat()) or
                        not os.path.samestat(os.fstat(lock), (profile / LEDGER_LOCK).lstat())):
                    raise ValueError
                return [(st.st_dev, st.st_ino, st.st_ctime_ns) for st in (p.lstat() for p in paths)]

            before = snapshot()
            plan = service_inputs(arch, script, bundle, approved, client_plan=leaves)
            service_client(arch, client)
            if (not plan or plan['format'] != 'happy-managed-stcp-client-plan-v1' or
                    root_file(UNIT, 8192) != unit.encode('ascii') or snapshot() != before):
                raise ValueError
            print(json.dumps(plan, sort_keys=True), flush=True)


def service(argv, *, check, export_client=False, initial=False):
    parser = argparse.ArgumentParser(
        allow_abbrev=False, description='Check the installed dedicated STCP profile as its service user. '
        'service prints a unit; service-check also requires its exact root-owned copy. Neither starts it.')
    for name in ('script', 'bundle'):
        parser.add_argument('--' + name + '-sha256', required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--approved-sha256', help='reviewed SHA-256 of approved.json')
    mode.add_argument('--certificate-pins', help='first preparation only: four reviewed DER hashes CA,server,A,B')
    parser.add_argument('--frpc-sha256', help='also require the reviewed native client at every service start')
    parser.add_argument('--resume-ledger-sha256', help='require original post-retirement ledger at owner startup and resume')
    if export_client:
        parser.description = ('Check the installed unit after owner initialization and before listening; '
                              'print only the two original client roles.' if initial else
                              'Check the exact installed cold-resume unit and print only its surviving local client roles.')
        parser.add_argument('--client-plan', metavar='A_SHA,B_SHA', required=True,
                            help='independently approved DER certificate SHA-256 pins in original slot order')
    args = parser.parse_args(argv)
    try:
        if initial and (not export_client or args.resume_ledger_sha256 is not None):
            raise ValueError
        if export_client and (not check or not args.approved_sha256 or
                              not args.frpc_sha256 or (not initial and not args.resume_ledger_sha256)):
            raise ValueError
        count = 3 + int(export_client) + (args.frpc_sha256 is not None) + (args.resume_ledger_sha256 is not None)
        if sum(word.startswith('--') for word in argv) != count:
            raise ValueError
        script, bundle = map(reviewed_pin, (args.script_sha256, args.bundle_sha256))
        arch, uid, gid = service_account()
        if args.certificate_pins is not None:
            if args.frpc_sha256 is not None or args.resume_ledger_sha256 is not None:
                raise ValueError
            files = service_installation(arch, script, bundle)
            owner_mode = preparation_argument(files, args.certificate_pins)
            preparation_profile()
            check_mode = '--certificate-pins ' + args.certificate_pins
        else:
            approved = reviewed_pin(args.approved_sha256)
            # The initial plan checks all inputs together under the ledger lock below.
            if export_client and not initial:
                plan = service_inputs(arch, script, bundle, approved, reviewed_pin(args.resume_ledger_sha256),
                                      client_plan=args.client_plan)
                if not plan or plan['format'] != 'happy-managed-stcp-client-plan-v2':
                    raise ValueError
            elif args.resume_ledger_sha256 is not None:
                service_inputs(arch, script, bundle, approved, reviewed_pin(args.resume_ledger_sha256))
            elif not initial:
                service_inputs(arch, script, bundle, approved)
            check_mode = '--approved-sha256 ' + approved
            owner_mode = '--frp-managed-stcp-sha256=' + approved
        client_check = ''
        if args.frpc_sha256 is not None:
            if not initial:
                service_client(arch, args.frpc_sha256)
            client_check = ' --frpc-sha256 ' + args.frpc_sha256
        resume = ''
        if args.resume_ledger_sha256 is not None:
            # The reviewed pin must come from outside the restored directory.
            # Happy itself checks the live owner's canonical ledger.
            ledger = reviewed_pin(args.resume_ledger_sha256)
            client_check += ' --resume-ledger-sha256 ' + ledger
            resume = ' --frp-managed-stcp-resume-sha256=' + ledger
        owner = KIT / arch / 'happy'
        data = STATE / 'data'
        common = f'--listen=127.0.0.1:16666 --data={data}'
        unit = f"""[Unit]
Description=Happy dedicated local STCP management
After=local-fs.target
RequiresMountsFor={KIT} {data} {STATE}/profile
[Service]
Type=exec
User={uid}
Group={gid}
UMask=0077
WorkingDirectory={data}
NoNewPrivileges=yes
ExecStartPre=/usr/bin/python3 -I -B -S {KIT}/build-managed-stcp.py service-check --script-sha256 {script} --bundle-sha256 {bundle} {check_mode}{client_check}
ExecStartPre={owner} management-tls-check {common}
ExecStart={owner} {common} --password-policy={data}/password-policy.json --management-origin=https://127.0.0.1:16666 --management-tls-input={data}/management-tls.json --management-trust-ca --frp-managed-stcp-dir={STATE}/profile {owner_mode}{resume}
Restart=no
KillMode=control-group
KillSignal=SIGTERM
SendSIGKILL=no
TimeoutStopSec=30s
LimitCORE=0
"""
        if initial:
            return print_initial_clients(arch, script, bundle, approved, args.frpc_sha256, args.client_plan, unit)
        if check:
            if root_file(UNIT, 8192) != unit.encode('ascii'):
                raise ValueError
            if export_client:
                print(json.dumps(plan, sort_keys=True))
        else:
            print(unit, end='')
    except (ValueError, OSError, RuntimeError, OverflowError, KeyError, IndexError, TypeError, AttributeError):
        parser.error('dedicated managed STCP service inputs refused')


def require_manual_host():
    # A dedicated installation has its own root-owned unit check. Never
    # offer this manual-only projection there, even on a partial installation.
    for path in (UNIT, STATE, KIT):
        try:
            path.lstat()
        except FileNotFoundError:
            continue
        raise ValueError


def manual_client_plan(argv):
    parser = argparse.ArgumentParser(prog='build-managed-stcp.py manual-client-plan', allow_abbrev=False,
        description='Read a manual cold-resume profile and print only the retained local client roles.')
    parser.add_argument('--arch', choices=('amd64', 'arm64'), required=True)
    for name in ('bundle', 'profile'):
        parser.add_argument('--' + name, type=Path, required=True)
    for name in ('bundle', 'approved', 'resume-ledger', 'frpc'):
        parser.add_argument('--' + name + '-sha256', required=True)
    parser.add_argument('--client-plan', metavar='A_SHA,B_SHA', required=True)
    args = parser.parse_args(argv)
    try:
        if sum(word.startswith('--') for word in argv) != 8:
            raise ValueError
        require_manual_host()
        arch, _, _ = service_account()
        if arch != args.arch:
            raise ValueError
        files = checked_bundle(args.bundle, arch, args.bundle_sha256)
        service_client(arch, args.frpc_sha256)
        _, plan = activation(args.profile, arch, args.approved_sha256, files,
                             args.client_plan, reviewed_pin(args.resume_ledger_sha256))
        if not plan or plan['format'] != 'happy-managed-stcp-client-plan-v2':
            raise ValueError
        require_manual_host()
    except (ValueError, OSError, RuntimeError, OverflowError, KeyError, IndexError, TypeError, AttributeError):
        parser.error('manual cold-resume client inputs refused; dedicated installations require service-client-plan')
    print(json.dumps(plan, sort_keys=True))


def main():
    if sys.argv[1:2] == ['manual-client-plan']:
        return manual_client_plan(sys.argv[2:])
    if sys.argv[1:2] == ['service-initial-client-plan']:
        return service(sys.argv[2:], check=True, export_client=True, initial=True)
    if sys.argv[1:2] == ['service-client-plan']:
        return service(sys.argv[2:], check=True, export_client=True)
    if sys.argv[1:2] == ['owner-init-command']:
        return owner_init_command(sys.argv[2:])
    if sys.argv[1:2] in (['service'], ['service-check']):
        return service(sys.argv[2:], check=sys.argv[1] == 'service-check')
    if sys.argv[1:2] == ['review']:
        return review(sys.argv[2:])
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--frp-zip', type=Path, required=True)
    parser.add_argument('--arch', choices=('amd64', 'arm64'), required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--check-inputs', action='store_true')
    mode.add_argument('--output', type=Path)
    args = parser.parse_args()
    try:
        build_pair(args.frp_zip, args.arch, args.output, check_inputs=args.check_inputs)
    except (ValueError, OSError) as error:
        parser.error(str(error))


def native_publisher(*, require_exclusive=False):
    # As for the Linux Docker archive publisher, a final existence check
    # alone cannot protect another writer's newly created empty directory.
    if sys.platform != 'linux':
        if require_exclusive:
            raise ValueError('dedicated service export requires Linux renameat2')
        return Path.rename  # existing non-Linux kit and v1/v2 behaviour
    try:
        import ctypes
        rename = ctypes.CDLL(None, use_errno=True).renameat2
    except (ImportError, AttributeError, OSError):
        raise ValueError('native kit export requires libc renameat2') from None
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int

    def publish(stage, output, *, source_fd=-100, dest_fd=-100):
        # Both defaults are AT_FDCWD. An isolated handoff can anchor both
        # names to a retained parent without reopening its original path.
        no_replace = 1
        if rename(source_fd, os.fsencode(stage), dest_fd, os.fsencode(output), no_replace):
            error = ctypes.get_errno()
            raise OSError(error, 'native kit renameat2(RENAME_NOREPLACE) failed: ' + os.strerror(error))
    return publish


HELPER_DIRS = ('internal/frpingress', 'cmd/happy-frp-managed-helper')


def tracked_helper(commit):
    if not re.fullmatch('[0-9a-f]{40}', commit):
        raise ValueError('invalid helper source commit')
    tree = subprocess.check_output(['git', '--no-optional-locks', '--no-replace-objects',
                                    'ls-tree', '-rz', commit, '--', *HELPER_DIRS], cwd=ROOT)
    expected = {}
    for row in tree.split(b'\0'):
        if not row:
            continue
        fields, name = row.split(b'\t', 1)
        path = Path(os.fsdecode(name))
        if str(path.parent) not in HELPER_DIRS or not path.name.endswith('.go'):
            continue
        mode, kind, oid = fields.split()
        if mode not in (b'100644', b'100755') or kind != b'blob' or path in expected:
            raise ValueError('invalid tracked helper source')
        expected[path] = oid.decode('ascii')
    if {str(path.parent) for path in expected} != set(HELPER_DIRS):
        raise ValueError('missing tracked helper source')
    return expected


def verify_helper_source(root, expected):
    # git status alone does not report ignored .go files. The helper is
    # built from a separate, non-VCS projection, so check both file sets.
    actual = {}
    for folder in HELPER_DIRS:
        directory = root / folder
        if directory.resolve() != directory or not directory.is_dir():
            raise ValueError('invalid helper source directory')
        for path in directory.glob('*.go'):
            rel = path.relative_to(root)
            if rel not in expected or path.is_symlink() or not path.is_file():
                raise ValueError('unexpected helper source file')
            raw = path.read_bytes()
            actual[rel] = hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()
    if actual != expected:
        raise ValueError('helper source differs from reviewed commit')


def build_pair(archive, arch, output, *, check_inputs=False, stamp_owner=False, source_commit=None):
    if not check_inputs:
        publish = native_publisher()
    env = dict(os.environ, GOENV='off', GOWORK='off', GOFLAGS='', GOTOOLCHAIN='local',
               GOOS='linux', GOARCH=arch, CGO_ENABLED='0', GOPROXY='off',
               # Go tries inherited GONOPROXY (default GOPRIVATE) before
               # GOPROXY=off. A sumdb cache miss also falls back to direct
               # access unless an explicit endpoint is set. Keep the public
               # verification key and cached proofs; fail local misses closed.
               GOPRIVATE='', GONOPROXY='', GONOSUMDB='', GOINSECURE='',
               GOVCS='*:off', GOAUTH='off', GOSUMDB='sum.golang.org file:///dev/null',
               GOTELEMETRY='off')
    # The CPU baseline is a target property, independent of owner VCS stamping.
    env.update(GOAMD64='v1', GOARM64='v8.0')
    if stamp_owner:
        # Go obtains its VCS stamp through Git subprocesses.
        env.update(GIT_NO_REPLACE_OBJECTS='1', GIT_NO_LAZY_FETCH='1')
    if subprocess.check_output(['go', 'env', 'GOVERSION'], env=env).strip() != b'go1.27.5':
        raise ValueError('requires Go 1.27.5')
    dest = output.absolute() if output else None
    if dest and (dest.exists() or dest.is_symlink() or not dest.parent.is_dir()):
        raise ValueError('output must be a fresh directory under an existing directory')
    with tempfile.TemporaryDirectory(dir=dest.parent if dest else None) as tmp:
        if source_commit is not None:
            expected = tracked_helper(source_commit)
            verify_helper_source(ROOT, expected)
        src, vendor = stage(archive, Path(tmp))
        if source_commit is not None:
            verify_helper_source(src, expected)
            verify_helper_source(ROOT, expected)
        helper = './cmd/happy-frp-managed-helper'
        tag = '-tags=happy_managed_stcp_helper'
        subprocess.run(['go', 'list', '-buildvcs=false', '-mod=readonly', '-deps', tag, helper],
                       env=env, cwd=src, stdout=subprocess.DEVNULL, check=True)
        if check_inputs:
            print('managed helper dependencies resolved; no binary built')
            return
        bundle = Path(tmp) / 'bundle'
        bundle.mkdir(mode=0o700)
        for cwd, tags, target, name in (
                (src, tag, helper, 'happy-frp-managed-helper'),
                (ROOT, '-tags=happy_managed_stcp_owner', './cmd/happy', 'happy')):
            # The helper is a temporary patched projection, not a Git checkout.
            vcs = '-buildvcs=true' if stamp_owner and name == 'happy' else '-buildvcs=false'
            subprocess.run(['go', 'build', '-mod=readonly', '-trimpath', vcs,
                            tags, '-o', str(bundle / name), target], cwd=cwd, env=env, check=True)
            (bundle / name).chmod(0o755)
        # Only newly created staging entries get normalized permissions.
        # Never relax the review gate or change the supplied source or destination.
        with (vendor / 'LICENSE').open('rb') as upstream, (bundle / 'FRP-LICENSE').open('xb') as copied:
            shutil.copyfileobj(upstream, copied)
            os.fchmod(copied.fileno(), 0o644)
        manifest = {'linux': arch, 'frp': VERSION, 'sourceSHA256': ZIP,
                    'patchSHA256': PATCH, 'files': {p.name: digest(p) for p in bundle.iterdir()}}
        raw = (json.dumps(manifest, sort_keys=True) + '\n').encode('utf-8')
        with (bundle / 'managed-stcp.json').open('xb') as created:
            created.write(raw)
            os.fchmod(created.fileno(), 0o644)
        bundle.chmod(0o755)
        checked_bundle(bundle, arch, hashlib.sha256(raw).hexdigest())
        publish(bundle, dest)


if __name__ == '__main__':
    main()
