#!/usr/bin/env python3
"""Export a private untagged Linux transfer pair from a reviewed native OCI layout.

Supply independent product/index pins (lowercase hex), runtime tar diff IDs
(sha256:hex), original Dockerfile and the builder's locked Debian metadata.
Use an absolute new destination under a private 0700 directory on Linux.
Not Docker or BuildKit output. Recipients must still pin and check both files
before import, and verify local image IDs and platform after actual import.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import stat
import sys
import tarfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from native_oci_inputs import Once, read_metadata
from native_oci_transfer import write_transfer
from native_oci_verify import verify_layout

builder = runpy.run_path(str(HERE/'build-docker-native-oci.py'))
verified_pair = runpy.run_path(str(HERE/'pin-docker-native.py'))['verified_pair']
need, encode, stamp = builder['need'], builder['encode'], builder['stamp']
ARCHES = ('amd64', 'arm64')


def _snapshot(layout, pins):
    blobs = layout/'blobs'/'sha256'
    paths = [layout, layout/'index.json', layout/'oci-layout', blobs.parent, blobs, *pins]
    for path in paths:
        need(path.resolve(strict=True) == path, 'noncanonical input')
    with os.scandir(blobs) as entries:
        for count, entry in enumerate(entries):
            need(count < 10, 'extra OCI blobs')
            paths.append(blobs/entry.name)
    return {path: stamp(path.lstat()) for path in paths}


def _write(path, raw):
    with path.open('xb') as stream:
        os.fchmod(stream.fileno(), 0o600)
        need(stream.write(raw) == len(raw), 'short metadata write')
        stream.flush()
        os.fsync(stream.fileno())


def export(a):
    for path in (a.layout, a.base_metadata, a.recipe):
        need(path.is_absolute() and path.resolve(strict=True) == path
             and not a.output.is_relative_to(path) and not path.is_relative_to(a.output),
             'canonical inputs separate from output required')
    need(a.layout.is_dir() and a.base_metadata.is_dir() and a.recipe.is_file(), 'invalid inputs')
    index = a.base_metadata/'debian-index.json'
    pairs = {arch: tuple(a.base_metadata/f'debian-{arch}-{kind}.json'
                         for kind in ('manifest', 'config')) for arch in ARCHES}
    pins = [a.recipe, index, *(p for pair in pairs.values() for p in pair)]
    before = _snapshot(a.layout, pins)
    upstream = read_metadata(index)
    bases = {arch: (upstream, *map(read_metadata, pair)) for arch, pair in pairs.items()}
    products = {arch: getattr(a, arch+'_product_sha256') for arch in ARCHES}
    diffs = {arch: getattr(a, arch+'_runtime_diff_id') for arch in ARCHES}
    verified = verify_layout(a.layout, recipe=read_metadata(a.recipe), revision=a.revision,
                             tree=a.tree, products=products, bases=bases, runtime_diff_ids=diffs)
    need(verified['indexDigest'] == 'sha256:'+a.index_sha256, 'OCI index pin differs')
    need(before == _snapshot(a.layout, pins), 'input changed during verification')

    def produce(stage):
        rows, images, files = [], {}, {}
        for arch in ARCHES:
            path = stage/f'happy-linux-{arch}.tar'
            pin = verified['targets'][arch]['manifest']
            with path.open('x+b') as f:
                os.fchmod(f.fileno(), 0o600)
                result = write_transfer(a.layout, f.fileno(), arch=arch, manifest_digest=pin)
                os.fsync(f.fileno())
                files[path] = stamp(os.fstat(f.fileno()))
            images[arch] = result['imageID']
            rows.append(dict(platform='docker', architecture=arch, path=path.name,
                             sha256=result['sha256']))

        pair = stage/'docker-pair.json'
        raw = encode(dict(source=a.revision, tree=a.tree, binaries=products, artifacts=rows))
        _write(pair, raw)
        files[pair] = stamp(pair.lstat())
        pair_hash = hashlib.sha256(raw).hexdigest()
        for arch in ARCHES:
            args = argparse.Namespace(pair=pair, pair_sha256=pair_hash, revision=a.revision,
                                      repository='huluohu/Happy', arch=arch)
            proof = verified_pair(args, before_load=True)
            need(proof['imageID'] == images[arch], 'saved config identity differs')
        need(len(set(images.values())) == 2, 'reused platform config')
        provenance = dict(format='happy-engine-free-transfer-v1', pairSHA256=pair_hash,
                          source=a.revision, tree=a.tree, indexDigest=verified['indexDigest'],
                          targets=verified['targets'], imageIDs=images, stockPreloadVerified=True,
                          dockerProduced=False, buildkitVerified=False, engineLoaded=False,
                          runtimeVerified=False, published=False)
        side = stage/'engine-free-provenance.json'
        _write(side, encode(provenance))
        files[side] = stamp(side.lstat())
        fd = os.open(stage, os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        need(before == _snapshot(a.layout, pins), 'input changed during export')
        need(set(stage.iterdir()) == set(files) and all(stamp(p.lstat()) == s and
             stat.S_IMODE(p.lstat().st_mode) == 0o600 for p, s in files.items()),
             'staging changed')
        return provenance

    return builder['publish'](a.output, produce)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for key in ('layout', 'base-metadata', 'recipe', 'output'):
        parser.add_argument('--'+key, action=Once, type=Path, required=True)
    for key in ('revision', 'tree', 'index-sha256'):
        parser.add_argument('--'+key, action=Once, required=True)
    for arch in ARCHES:
        for key in ('product-sha256', 'runtime-diff-id'):
            parser.add_argument(f'--{arch}-{key}', action=Once, required=True)
    try:
        result = export(parser.parse_args(argv))
    except (OSError, ValueError, KeyError, TypeError, AttributeError,
            tarfile.TarError, EOFError, RecursionError) as error:
        parser.exit(1, f'Transfer not confirmed; inspect destination before retry: {error}\n')
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
