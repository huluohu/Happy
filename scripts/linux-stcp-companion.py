"""Export/receive an optional pinned helper for a standard Linux portable Happy.
No install, activation, credential handling, download or signing.
"""
import argparse
from contextlib import contextmanager
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import runpy
import stat
import sys
import tarfile
import secrets
import shutil

HERE = Path(__file__).resolve().parent
cohort = runpy.run_path(str(HERE/'build-managed-stcp-cohort.py'))
pair = cohort['pair']
need, pin = cohort['need'], pair['reviewed_pin']
HELPER = pair['HELPER']
ROLES = {'pairing.json': 16384, 'cohort.json': 8192, 'managed-stcp.json': 4096,
         HELPER: 96 << 20, 'FRP-LICENSE': 1 << 20}


def stamp(s):
    return s.st_dev, s.st_ino, s.st_size, s.st_ctime_ns


@contextmanager
def source(path, limit):
    need(path.is_absolute() and path.resolve(strict=True) == path, 'noncanonical input')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as f:
        st = os.fstat(fd)
        need(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and not st.st_mode & 0o7022
             and st.st_uid in (0, os.geteuid()) and 0 < st.st_size <= limit, 'unsafe input')
        yield f, st.st_size
        need(stamp(st) == stamp(os.fstat(fd)) == stamp(path.lstat()), 'input changed')


def parsed(raw, digest):
    need(sha256(raw).hexdigest() == pin(digest), 'receipt mismatch')
    return json.loads(raw, object_pairs_hook=pair['unique_fields'])


def pairing(args, raw):
    row = parsed(raw, args.pair_sha256)
    need(set(row) == {'format', 'approved', 'version', 'sourceCommit', 'sourceTree', 'sourceDateEpoch',
                      'frontend', 'webDistSHA256', 'cohortSHA256', 'products', 'archives'}
         and row['format'] == 'happy-linux-stcp-pair-v1' and row['approved'] is False
         and row['version'] == args.version and row['sourceCommit'] == args.source_commit
         and row['sourceTree'] == args.source_tree and type(row['sourceDateEpoch']) is int
         and 0 <= row['sourceDateEpoch'] < 1 << 33, 'wrong Linux pairing')
    pin(row['webDistSHA256'])
    pin(row['cohortSHA256'])
    need(set(row['products']) == set(cohort['ARCHES']) and
         set(row['archives']) == {f'{prefix}-{args.version}-linux-{arch}.tar.gz'
                                 for prefix in ('happy', 'happy-native') for arch in cohort['ARCHES']},
         'incorrect Linux roster')
    for product in row['products'].values():
        need(set(product) == {'sha256','verificationSHA256'}, 'invalid product')
        pin(product['sha256'])
        pin(product['verificationSHA256'])
    need(len({p['sha256'] for p in row['products'].values()}) == 2, 'duplicate products')
    for digest in row['archives'].values():
        pin(digest)
    return row


def selection(args, raw, desktop=None):
    row = pairing(args, raw['pairing.json'])
    if desktop is not None:
        need(row['webDistSHA256'] == desktop['webDistSHA256'] and
             all(desktop['files'][n] == d for n,d in row['archives'].items()) and
             all(desktop['products'][a] == p['sha256'] for a,p in row['products'].items()),
             'different desktop build')
    report = parsed(raw['cohort.json'], row['cohortSHA256'])
    cohort['receipt_shape'](report, args.source_commit, None)
    checker = 'build-managed-stcp.py'
    need(report['systemdChecker'] == dict(file=checker, sha256=cohort['digest'](HERE/checker))
         and report['frontend'] == row['frontend'] and report['webSHA256'] == row['webDistSHA256']
         and report['sourceTree'] == args.source_tree, 'different STCP cohort')
    manifest = parsed(raw['managed-stcp.json'], report['bundles'][args.arch])
    files = manifest['files']
    owner = row['products'][args.arch]['sha256']
    need(manifest == dict(linux=args.arch, files=files, frp=pair['VERSION'], sourceSHA256=pair['ZIP'],
                          patchSHA256=pair['PATCH']) and set(files) == set(pair['FILES'])
         and len({pin(files['happy']), pin(files[HELPER]), owner}) == 3, 'invalid dedicated bundle')
    pin(files['FRP-LICENSE'])
    return dict(format='happy-linux-stcp-companion-v1', approved=False, version=args.version,
                arch=args.arch, sourceCommit=args.source_commit, sourceTree=args.source_tree,
                pairingSHA256=args.pair_sha256, cohortSHA256=row['cohortSHA256'],
                bundleSHA256=report['bundles'][args.arch], programSHA256=owner,
                portableSHA256=row['archives'][f'happy-{args.version}-linux-{args.arch}.tar.gz'],
                helperSHA256=files[HELPER], licenseSHA256=files['FRP-LICENSE'])


def header(name, size):
    need(0 < size <= ROLES[name], 'invalid role size')
    info = tarfile.TarInfo(name)
    info.size = size
    info.mode = 0o500 if name == HELPER else 0o600
    return info.tobuf(tarfile.USTAR_FORMAT)


def stream(src, size, out=None, *, arch=None):
    h = sha256()
    while size:
        data = src.read(min(size, 65536))
        need(data, 'truncated file')
        if arch is not None:
            need(len(data) >= 64 and data[:7] == b'\x7fELF\x02\x01\x01' and
                 int.from_bytes(data[16:18], 'little') in (2,3) and
                 int.from_bytes(data[18:20], 'little') == (62 if arch == 'amd64' else 183),
                 'wrong helper architecture')
            arch = None
        h.update(data)
        if out is not None:
            need(out.write(data) == len(data), 'short write')
        size -= len(data)
    return h.hexdigest()


def inspect(args, src, stage=None, *, desktop=None):
    # Parse only five canonical USTAR headers. No extraction of input paths,
    # extension headers, link resolution or traversal of compressed streams.
    raw = {}
    for name in ROLES:
        block = src.read(512)
        need(len(block) == 512 and block == header(name, int(block[124:136].rstrip(b'\0'), 8)),
             'unexpected tar role')
        size = int(block[124:136].rstrip(b'\0'), 8)
        if name.endswith('.json'):
            raw[name] = src.read(size)
            if name == 'managed-stcp.json':
                entry = selection(args, raw, desktop)
        else:
            target = stage/name if stage else None
            arch = args.arch if name == HELPER else None
            if target:
                with target.open('xb') as out:
                    actual = stream(src, size, out, arch=arch)
                    os.fchmod(out.fileno(), 0o500 if arch else 0o600)
            else:
                actual = stream(src, size, arch=arch)
            need(actual == entry['helperSHA256' if arch else 'licenseSHA256'], 'wrong companion file')
        padding = -size % 512
        need(src.read(padding) == bytes(padding), 'noncanonical padding')
    need(src.read(1025) == bytes(1024), 'wrong tar ending')
    return entry


def export(args, stage):
    root, service = args.pair, args.pair/'service'
    kit = service/args.arch
    with source(root/'pairing.json', ROLES['pairing.json']) as (f, n):
        row = pairing(args, f.read(n))
    clients = args.frpc_archives
    pins = [cohort['supplement']['PINS'][a][0] for a in cohort['ARCHES']] if clients else None
    def review():
        return cohort['approved_service'](service, args.source_commit, row['cohortSHA256'], clients, pins)
    before = review()
    target = stage/'payload'
    with target.open('x+b') as out:
        os.fchmod(out.fileno(), 0o600)
        for name, limit in ROLES.items():
            directory = root if name == 'pairing.json' else service if name == 'cohort.json' else kit
            with source(directory/name, limit) as (f, size):
                out.write(header(name, size))
                stream(f, size, out)
                out.write(bytes(-size % 512))
        out.write(bytes(1024))
        out.seek(0)
        entry = inspect(args, out)
        out.seek(0)
        entry['archiveSHA256'] = stream(out, os.fstat(out.fileno()).st_size)
    need(review() == before, 'service was replaced')
    return target, entry


def receive(args, stage):
    need(args.program.name == 'happy', 'expected ordinary Linux Happy')
    with source(args.archive, 98 << 20) as (src, size):
        need(stream(src, size) == pin(args.archive_sha256), 'wrong companion archive')
        src.seek(0)
        target = stage/'payload'
        target.mkdir(mode=0o700)
        entry = inspect(args, src, target)
    need(entry['portableSHA256'] == pin(args.portable_sha256), 'wrong portable package')
    with pair['reviewed_directory'](args.program.parent) as fd:
        pair['check_file'](fd, 'happy', entry['programSHA256'], args.arch)
    entry['archiveSHA256'] = args.archive_sha256
    raw = cohort['handoff_bytes'](entry)
    with (target/'companion.json').open('xb') as out:
        out.write(raw)
        os.fchmod(out.fileno(), 0o600)
    need(set(os.listdir(target)) == {HELPER,'FRP-LICENSE','companion.json'} and
         cohort['digest'](target/HELPER) == entry['helperSHA256'] and
         cohort['digest'](target/'FRP-LICENSE') == entry['licenseSHA256'] and
         (target/'companion.json').read_bytes() == raw, 'companion readback failed')
    return target, entry


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    action = parser.add_subparsers(dest='action', required=True)
    for op in ('export','receive'):
        p = action.add_parser(op, allow_abbrev=False)
        p.add_argument('--arch', choices=cohort['ARCHES'], required=True)
        p.add_argument('--output', type=Path, required=True)
        for field in ('version','source-commit','source-tree','pair-sha256'):
            p.add_argument('--'+field, required=True)
        if op == 'export':
            p.add_argument('--pair', type=Path, required=True)
            p.add_argument('--frpc-archives', nargs=2, type=Path)
        else:
            for field in ('archive','program'):
                p.add_argument('--'+field, type=Path, required=True)
            for field in ('archive-sha256','portable-sha256'):
                p.add_argument('--'+field, required=True)
    keys = [x.partition('=')[0] for x in argv if x.startswith('--')]
    if len(keys) != len(set(keys)):
        parser.error('each option may appear only once')
    args = parser.parse_args(argv)
    dest = args.output
    try:
        need(all(re.fullmatch('[0-9a-f]{40}', v) and v != '0'*40 for v in (args.source_commit,args.source_tree))
             and re.fullmatch(r'v(?:0|[1-9][0-9]{0,3})(?:\.(?:0|[1-9][0-9]{0,3})){2}',args.version)
             and args.version != 'v0.0.0' and len(args.version) <= 11, 'invalid release identity')
        need(dest.is_absolute() and dest.parent.resolve(strict=True) == dest.parent and
             dest.name not in ('','..') and not os.path.lexists(dest) and
             not dest.is_relative_to(HERE.parent), 'fresh absolute destination outside checkout required')
        archive = f'happy-frp-{args.version}-linux-{args.arch}.tar'
        if args.action == 'export':
            need(dest.name == archive and not dest.is_relative_to(args.pair), 'wrong output name')
        else:
            need(args.archive.name == archive and not dest.is_relative_to(args.program.parent), 'separate output required')
        publish = pair['native_publisher'](require_exclusive=True)
        parent = os.open(dest.parent, os.O_NOFOLLOW|os.O_DIRECTORY|os.O_RDONLY)
        try:
            require = cohort['require_directory']
            require(None, dest.parent, parent, 0o700)
            name = '.happy-companion-' + secrets.token_hex(16)
            os.mkdir(name, mode=0o700, dir_fd=parent)
            stage = os.open(name, os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW, dir_fd=parent)
            try:
                require(parent, name, stage, 0o700)
                if args.action == 'receive':
                    originals = [args.program, args.archive]
                else:
                    originals = [args.pair/'pairing.json', args.pair/'service/cohort.json',
                                 *(args.pair/'service'/args.arch/n for n in (*pair['FILES'], 'managed-stcp.json'))]
                def inputs():
                    return [stamp(x.lstat()) for x in originals]
                before = inputs()
                target, result = (export if args.action == 'export' else receive)(args, dest.parent/name)
                require(parent, name, stage, 0o700)
                need(dest.parent.resolve(strict=True) == dest.parent and
                     os.path.samestat(target.lstat(), os.stat('payload', dir_fd=stage, follow_symlinks=False)),
                     'output changed')
                require(None, dest.parent, parent, 0o700)
                need(before == inputs(), 'reviewed input changed')
                publish('payload', dest.name, source_fd=stage, dest_fd=parent)
            finally:
                try:
                    require(parent, name, stage, 0o700)
                    if shutil.rmtree.avoids_symlink_attacks and sys.version_info >= (3,11):
                        shutil.rmtree(name, dir_fd=parent)
                finally:
                    os.close(stage)
        finally:
            os.close(parent)
    except (ValueError, TypeError, OSError, KeyError, RuntimeError, OverflowError):
        parser.error('companion inputs or publication refused; inspect existing files before any retry')
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main(sys.argv[1:])
