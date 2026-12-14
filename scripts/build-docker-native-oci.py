#!/usr/bin/env python3
"""Build a private dual Linux native-frp-product OCI layout offline (not Docker-save).

Use a trusted local clean source checkout, original native build records, and
the pinned local Go reader on PATH. Input directories contain debian-index.json
plus debian-{arch}-{config,manifest}.json, SHA256-named Debian blobs (hex),
ca-certificates.crt/LICENSE/copyright and frp_0.72.0_linux_{arch}.tar.gz.
No engine, registry, source build, signature or installation is involved.
"""
import argparse
from contextlib import contextmanager
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import secrets
import shutil
import stat
import subprocess
import sys
import tarfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from native_oci_config import image_config
from native_oci_inputs import OCI, Once, checked_inputs, read_metadata
from native_oci_layer_reader import Overlay, _blocks, _Reader, scan_layer
from native_oci_product_layer import write_product_layer
from native_oci_runtime import BASE_DIRS, FILES, TOOLCHAIN, TREES, runtime_entries
from native_oci_runtime_layer import write_runtime_layer
from native_oci_verify import verify_layout

NATIVE = runpy.run_path(str(HERE / 'native-packages.py'))
ARCHES = ('amd64', 'arm64')


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def encode(obj):
    return json.dumps(obj, separators=(',', ':'), sort_keys=True).encode('ascii')


def stamp(s):
    return s.st_dev, s.st_ino, s.st_mode, s.st_nlink, s.st_size, s.st_mtime_ns, s.st_ctime_ns


@contextmanager
def opened(path, limit):
    need(path.is_absolute() and path.resolve(strict=True) == path, 'expected canonical input')
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), 'rb') as f:
        s = os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and 0 < s.st_size <= limit, 'bad input type or size')
        yield f
        need(stamp(s) == stamp(os.fstat(f.fileno())) == stamp(path.lstat())
             and path.resolve(strict=True) == path, 'input changed')


def read(path, limit):
    with opened(path, limit) as f:
        raw = f.read(limit+1)
        need(len(raw) == os.fstat(f.fileno()).st_size, 'short input')
        return raw


def git(a, *args):
    return subprocess.check_output(['git', '--no-optional-locks', '--no-replace-objects',
                                    '-c', 'core.fsmonitor=false', *args], cwd=a.source,
                                   env=dict(PATH=os.environ['PATH'], GIT_NO_LAZY_FETCH='1',
                                            GIT_ALLOW_PROTOCOL='', GIT_TERMINAL_PROMPT='0',
                                            GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL=os.devnull))


def identity(a):
    need(git(a, 'rev-parse', '--show-toplevel') == os.fsencode(a.source)+b'\n'
         and git(a, 'rev-parse', 'HEAD', 'HEAD^{tree}') == (a.revision+'\n'+a.tree+'\n').encode()
         and not git(a, 'status', '--porcelain=v1', '--untracked-files=normal'), 'expected clean exact source')
    return dict(sourceCommit=a.revision, sourceTree=a.tree,
                sourceDateEpoch=int(git(a, 'show', '-s', '--format=%ct', 'HEAD')))


def sources(a):
    def blob(name):
        ref = a.revision + ':' + name
        need(0 < int(git(a, 'cat-file', '-s', ref)) <= 1 << 20, 'oversized source input')
        return git(a, 'cat-file', 'blob', ref)
    notices = {}
    for row in git(a, 'ls-tree', '-rz', a.revision, '--', *FILES, *TREES).split(b'\0'):
        if row:
            mode, name = row.decode().split('\t')
            need(mode.startswith('100644 blob ') and len(notices) < 128, 'bad source roster')
            notices[name] = blob(name)
    return blob('Dockerfile'), blob('docker/install-pinned-frp.sh'), notices


def product(a, arch, origin):
    pin = getattr(a, arch+'_product_sha256')
    record = getattr(a, arch+'_record_sha256')
    version = a.native_version
    path = a.source/'bin/packages'/('happy-'+version+'-linux-'+arch)/'happy'
    meta = NATIVE['record_path'](a.source, version, arch, 'product')
    raw = read(meta, 1 << 20)
    need(hashlib.sha256(raw).hexdigest() == record, 'record digest differs')
    row = NATIVE['parse_closed_json'](raw)
    need(isinstance(row, dict) and row.get('format') == 'happy-native-build-verification-v2',
         'product web evidence required')
    need(row.get('path') == str(path) and path.resolve(strict=True) == path, 'not original build path')
    before = stamp(path.lstat()), stamp(meta.lstat())
    need(stat.S_ISREG(path.lstat().st_mode) and path.lstat().st_nlink == 1
         and 64 <= path.lstat().st_size <= 128 << 20, 'expected original bounded executable')
    checked = NATIVE['_verified_program'](a.source, version, arch, 'product', origin, record,
                                          offline_metadata=True)
    need(checked['sha256'] == pin and checked['verificationSHA256'] == record
         and hashlib.sha256(read(meta, 1 << 20)).hexdigest() == record, 'wrong product or record')
    need(before == (stamp(path.lstat()), stamp(meta.lstat())), 'native inputs changed')
    return path, pin, row['webDistSHA256'], before


def check_runtime(stream, layer, entries):
    reader = _Reader(_blocks(stream, layer))
    for row in entries:
        item = tarfile.TarInfo.frombuf(reader.take(512), 'utf-8', 'strict')
        directory = row.data is None
        need((item.name, item.mode, item.uid, item.gid, item.mtime, item.type, item.size)
             == (row.path, row.mode, row.uid, row.gid, 0,
                 tarfile.DIRTYPE if directory else tarfile.REGTYPE, 0 if directory else len(row.data))
             and not (item.linkname or item.uname or item.gname), 'runtime row differs')
        if not directory:
            need(reader.payload(item.size, True) == row.data, 'runtime bytes differ')
    need(reader.take(512) == bytes(512), 'extra runtime entry')
    reader.finish()


def write(path, data):
    with path.open('xb') as f:
        need(f.write(data) == len(data), 'short layout write')
        f.flush()
        os.fsync(f.fileno())


def metadata(blobs, kind, raw):
    digest = hashlib.sha256(raw).hexdigest()
    write(blobs/digest, raw)
    return dict(mediaType=OCI+kind+'.v1+json', digest='sha256:'+digest, size=len(raw))


def upper(blobs, writer, *args, **kwargs):
    path = blobs/'.writing'
    with path.open('x+b') as f:
        layer = writer(*args, f.fileno(), **kwargs)
        os.fsync(f.fileno())
        need(os.fstat(f.fileno()).st_size == layer.size, 'written layer size differs')
        f.seek(0)
        need('sha256:'+hashlib.file_digest(f, 'sha256').hexdigest() == layer.digest, 'layer digest differs')
    os.link(path, blobs/layer.digest[7:], follow_symlinks=False)
    path.unlink()
    return layer


def assemble(a, layout, origin, products):
    recipe, installer, notices = sources(a)
    assets = {name: read(a.toolchain_assets/Path(name).name, 2 << 20) for name in TOOLCHAIN}
    index = read_metadata(a.base_metadata/'debian-index.json')
    blobs = layout/'blobs/sha256'
    blobs.mkdir(parents=True)
    bases, diffs, targets = {}, {}, []
    for arch in ARCHES:
        bases[arch] = (index, *(read_metadata(a.base_metadata/f'debian-{arch}-{name}.json')
                                for name in ('manifest', 'config')))
        base, = checked_inputs(recipe, 'debian', arch, *bases[arch]).layers
        name = base.digest[7:]
        with opened(a.base_blobs/name, base.size) as src, (blobs/name).open('x+b') as dst:
            remaining = base.size
            while remaining:
                block = src.read(min(remaining, 1 << 20))
                need(block and dst.write(block) == len(block), 'short Debian layer')
                remaining -= len(block)
            need(not src.read(1), 'oversized Debian layer')
            dst.flush()
            os.fsync(dst.fileno())
            dst.seek(0)
            scan_layer(dst, base, Overlay(), role='debian')
        frp = read(a.frp_archives/f'frp_0.72.0_linux_{arch}.tar.gz', 64 << 20)
        rows = runtime_entries(recipe, installer, arch, assets, frp, notices, base_dirs=BASE_DIRS)
        runtime = upper(blobs, write_runtime_layer, rows)
        with opened(blobs/runtime.digest[7:], runtime.size) as stream:
            check_runtime(stream, runtime, rows)
        diffs[arch] = runtime.diff_id
        path, pin, _, _ = products[arch]
        with opened(path, 128 << 20) as f:
            final = upper(blobs, write_product_layer, f.fileno(), arch=arch,
                          size=os.fstat(f.fileno()).st_size, sha256=pin)
        raw = image_config(recipe, arch, *bases[arch], assets_diff_id=runtime.diff_id,
                           happy_diff_id=final.diff_id, revision=a.revision, tree=a.tree)
        config = metadata(blobs, 'config', raw)
        layers = [dict(mediaType=OCI+'layer.v1.tar+gzip', digest=b.digest, size=b.size)
                  for b in (base, runtime, final)]
        manifest = encode(dict(schemaVersion=2, mediaType=OCI+'manifest.v1+json', config=config, layers=layers))
        targets.append(dict(metadata(blobs, 'manifest', manifest), platform=dict(os='linux', architecture=arch)))
    write(layout/'oci-layout', encode(dict(imageLayoutVersion='1.0.0')))
    raw = encode(dict(schemaVersion=2, mediaType=OCI+'index.v1+json', manifests=targets))
    write(layout/'index.json', raw)
    for path in (blobs, blobs.parent, layout):
        fd = os.open(path, os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    need(identity(a) == origin and products == {arch: product(a, arch, origin) for arch in ARCHES},
         'source or native product changed')
    def snapshot():
        return {p: stamp(p.lstat()) for p in (layout, blobs.parent, blobs, layout/'index.json',
                                              layout/'oci-layout', *blobs.iterdir())}
    before = snapshot()
    receipt = verify_layout(layout, recipe=recipe, revision=a.revision, tree=a.tree,
                            products={arch: products[arch][1] for arch in ARCHES},
                            bases=bases, runtime_diff_ids=diffs)
    need(receipt['indexDigest'] == 'sha256:'+hashlib.sha256(raw).hexdigest(), 'index changed')
    need(identity(a) == origin and before == snapshot(), 'source or layout changed during readback')
    return receipt


def publish(output, produce):
    parent = output.parent
    need(output.is_absolute() and output.name not in ('', '.', '..')
         and parent.resolve(strict=True) == parent, 'expected new canonical absolute output')
    for folder in (parent, *parent.parents):
        s = folder.lstat()
        need(s.st_uid in (0, os.geteuid()) and (not s.st_mode & 0o022 or
             (s.st_uid == 0 and s.st_mode & stat.S_ISVTX)), 'unsafe output ancestry')
    fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    name = '.native-oci-'+secrets.token_hex(16)
    stage = parent/name
    def held():
        current = os.fstat(fd)
        need(current.st_uid == os.geteuid() and stat.S_IMODE(current.st_mode) == 0o700
             and parent.resolve(strict=True) == parent and os.path.samestat(parent.lstat(), current),
             'private output parent changed')
    try:
        held()
        need(not os.path.lexists(output), 'output already exists')
        os.mkdir(name, 0o700, dir_fd=fd)
        original = os.stat(name, dir_fd=fd, follow_symlinks=False)
        try:
            held()
            need(os.path.samestat(original, stage.lstat()), 'staging changed')
            result = produce(stage)
            held()
            need(os.path.samestat(original, stage.lstat()), 'staging replaced')
            rename = ctypes.CDLL(None, use_errno=True).renameat2
            if rename(fd, os.fsencode(name), fd, os.fsencode(output.name), 1) != 0:
                raise OSError(ctypes.get_errno(), 'atomic no-replace publication failed')
        except BaseException:
            try:
                if os.path.samestat(original, os.stat(name, dir_fd=fd, follow_symlinks=False)):
                    shutil.rmtree(name, dir_fd=fd)
            except FileNotFoundError:
                pass
            raise
        os.fsync(fd)
        held()
        need(os.path.samestat(original, output.lstat()), 'published directory changed')
        return result
    finally:
        os.close(fd)


def build(a):
    for folder in (a.source, a.base_metadata, a.base_blobs, a.toolchain_assets, a.frp_archives):
        need(folder.is_absolute() and folder.resolve(strict=True) == folder and folder.is_dir()
             and not a.output.is_relative_to(folder) and not folder.is_relative_to(a.output),
             'expected canonical inputs separate from output')
    need(all(re.fullmatch('[0-9a-f]{40}', key) for key in (a.revision, a.tree)), 'bad Git identities')
    NATIVE['package_request']([a.native_version])
    origin = identity(a)
    products = {arch: product(a, arch, origin) for arch in ARCHES}
    need(products['amd64'][2] == products['arm64'][2], 'different product web inputs')
    return publish(a.output, lambda stage: assemble(a, stage, origin, products))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ('source', 'base-metadata', 'base-blobs', 'toolchain-assets', 'frp-archives', 'output'):
        parser.add_argument('--'+name, type=Path, action=Once, required=True)
    for name in ('native-version', 'revision', 'tree'):
        parser.add_argument('--'+name, action=Once, required=True)
    for arch in ARCHES:
        for role in ('product', 'record'):
            parser.add_argument(f'--{arch}-{role}-sha256', action=Once, required=True)
    try:
        result = build(parser.parse_args(argv))
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.CalledProcessError,
            tarfile.TarError, EOFError, RecursionError) as error:
        parser.exit(1, f'Offline OCI build not confirmed; check destination before retry: {error}\n')
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
