"""Offline readback of a native Happy OCI layout; no extraction or engine.

Callers supply independently approved source, products, and runtime diff IDs.
The runtime roster review, build provenance and publication are separate.
"""
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import tarfile

from native_oci_config import image_config
from native_oci_inputs import DIGEST, META_LIMIT, OCI, Layer, checked_inputs
from native_oci_layer_reader import Overlay, _Reader, _blocks, _members, _path, scan_layer

MACHINES = {'amd64': 62, 'arm64': 183}
GZIP = OCI + 'layer.v1.tar+gzip'


def _need(ok, why):
    if not ok:
        raise ValueError(why)


def _sha(raw):
    return 'sha256:' + hashlib.sha256(raw).hexdigest()


def _invalid(_):
    raise ValueError('invalid JSON number')


def _unique(items):
    obj = dict(items)
    _need(len(items) == len(obj), 'duplicate field')
    return obj


def _parse(raw, keys):
    try:
        obj = json.loads(raw.decode('utf-8'), object_pairs_hook=_unique,
                         parse_float=_invalid, parse_constant=_invalid)
    except RecursionError as exc:
        raise ValueError('metadata nesting limit') from exc
    _need(type(obj) is dict and obj.keys() == set(keys.split()), 'unexpected metadata fields')
    return obj


def _stamp(s):
    return s.st_dev, s.st_ino, s.st_mode, s.st_size, s.st_mtime_ns, s.st_ctime_ns, s.st_nlink


class _Layout:
    def __init__(self, path):
        self.root = Path(path)
        self.blobs = self.root / 'blobs' / 'sha256'
        self.observed = {}
        self.used = set()
        _need(self.names(self.root, 3) == {'index.json', 'oci-layout', 'blobs'}
              and self.names(self.blobs.parent, 1) == {'sha256'}, 'unexpected layout files')
        self.inventory = self.names(self.blobs, 10)
        _need(_parse(self.read(self.root / 'oci-layout'), 'imageLayoutVersion')
              == {'imageLayoutVersion': '1.0.0'}, 'invalid layout')

    def observe(self, path):
        s = path.lstat()
        _need(path.is_absolute() and path.resolve(strict=True) == path
              and self.observed.setdefault(path, _stamp(s)) == _stamp(s), 'layout changed')
        return s

    def names(self, directory, limit):
        _need(stat.S_ISDIR(self.observe(directory).st_mode), 'directory required')
        with os.scandir(directory) as entries:
            names = set()
            for entry in entries:
                _need(len(names) < limit, 'too many layout entries')
                names.add(entry.name)
        return names

    @contextmanager
    def opened(self, path, size):
        start = self.observe(path)
        _need(stat.S_ISREG(start.st_mode) and start.st_size == size, 'blob type or size differs')
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as stream:
            _need(_stamp(os.fstat(fd)) == _stamp(start), 'blob changed before read')
            yield stream
            _need(_stamp(os.fstat(fd)) == _stamp(start) == _stamp(self.observe(path)),
                  'blob changed while reading')

    def read(self, path, size=None):
        if size is None:
            size = self.observe(path).st_size
        _need(0 < size <= META_LIMIT, 'metadata size')
        with self.opened(path, size) as stream:
            value = stream.read(size + 1)
            _need(len(value) == size, 'metadata length differs')
            return value

    def descriptor(self, desc, media, platform=None):
        keys = {'mediaType', 'digest', 'size'}
        if platform:
            keys.add('platform')
        _need(type(desc) is dict and desc.keys() == keys and desc['mediaType'] == media
              and type(desc['size']) is int and 0 < desc['size'] <= 384 << 20
              and type(desc['digest']) is str and DIGEST.fullmatch(desc['digest']),
              'unexpected descriptor')
        if platform:
            _need(desc['platform'] == dict(os='linux', architecture=platform), 'unexpected platform')
        name = desc['digest'][7:]
        self.used.add(name)
        return self.blobs / name

    def metadata(self, desc, kind, platform=None):
        path = self.descriptor(desc, OCI + kind + '.v1+json', platform)
        raw = self.read(path, desc['size'])
        _need(_sha(raw) == desc['digest'], 'metadata digest differs')
        return raw

    def finish(self):
        _need(self.used == self.inventory, 'unreferenced blob')
        for path in self.observed:
            self.observe(path)


def _product(reader, arch, expected):
    header = reader.take(512)
    try:
        member = tarfile.TarInfo.frombuf(header, 'utf-8', 'strict')
    except tarfile.HeaderError as exc:
        raise ValueError('invalid final product header') from exc
    canonical = tarfile.TarInfo('usr/local/bin/happy')
    canonical.size, canonical.mode = member.size, 0o755
    _need(64 <= member.size <= 256 << 20 and header == canonical.tobuf(format=tarfile.USTAR_FORMAT),
          'unexpected product member')
    elf = reader.take(64)
    kind, machine, version = struct.unpack_from('<HHI', elf, 16)
    _need(elf[:7] == b'\x7fELF\x02\x01\x01' and elf[7] in (0, 3) and elf[52:54] == b'\x40\x00'
          and kind in (2, 3) and machine == MACHINES[arch] and version == 1, 'product ELF differs')
    digest = hashlib.sha256(elf)
    left = member.size - len(elf)
    while left:
        chunk = reader.take(min(left, 65536))
        digest.update(chunk)
        left -= len(chunk)
    _need(digest.hexdigest() == expected, 'product pin differs')
    _need(not any(reader.take(-member.size % 512 + 512)), 'unexpected product padding or member')
    reader.finish()


def _runtime(reader):
    # The independent runtime diff pin authenticates the entire tar, not its
    # compressed encoding. Consume all records to check boundaries and EOF.
    seen = set()
    for item in _members(reader):
        name = _path(item)
        _need(name and name not in seen and len(seen) < 512 and len(name) <= 512
              and not name.rsplit('/', 1)[-1].startswith('.wh.')
              and name != 'usr/local/bin/happy' and item.type in (b'0', b'5'),
              'unexpected runtime member')
        seen.add(name)
        reader.payload(item.size, False)
    _need(seen, 'missing runtime assets')


def _document(raw, kind, fields):
    obj = _parse(raw, 'schemaVersion mediaType ' + fields)
    _need(obj['schemaVersion'] == 2 and obj['mediaType'] == OCI + kind + '.v1+json',
          'invalid image document')
    return obj


def _platform(layout, desc, arch, recipe, bases, revision, tree, product, runtime_diff):
    _need(type(bases) is tuple and len(bases) == 3, 'expected upstream metadata triple')
    base = checked_inputs(recipe, 'debian', arch, *bases)
    _need(len(base.layers) == 1, 'unexpected Debian layer count')
    manifest = _document(layout.metadata(desc, 'manifest', arch), 'manifest', 'config layers')
    layers = manifest['layers']
    _need(type(layers) is list and len(layers) == 3, 'expected three layers')
    raw = layout.metadata(manifest['config'], 'config')
    cfg = _parse(raw, 'os architecture config rootfs' + (' variant' if arch == 'arm64' else ''))
    root = cfg['rootfs']
    _need(type(root) is dict and type(root.get('diff_ids')) is list
          and len(root['diff_ids']) == 3, 'invalid diff chain')
    diffs = root['diff_ids']
    # The final tar diff is not an input pin. Its authenticated contents
    # must be the single member wrapping the independently supplied ELF.
    _need(type(diffs[-1]) is str and DIGEST.fullmatch(diffs[-1]), 'invalid product diff')
    expected = image_config(recipe, arch, *bases, assets_diff_id=runtime_diff,
                            happy_diff_id=diffs[-1], revision=revision, tree=tree)
    _need(raw == expected, 'runtime configuration or input identity differs')
    for position, layer in enumerate(layers):
        path = layout.descriptor(layer, GZIP)
        binding = Layer(layer['digest'], layer['size'], diffs[position])
        with layout.opened(path, binding.size) as stream:
            if position == 0:
                _need(binding == base.layers[0], 'Debian layer differs')
                scan_layer(stream, binding, Overlay(), role='debian')
            elif position == 1:
                _runtime(_Reader(_blocks(stream, binding)))
            else:
                _product(_Reader(_blocks(stream, binding)), arch, product)
    return dict(manifest=desc['digest'], productSHA256=product, runtimeDiffID=runtime_diff)


def verify_layout(layout, *, recipe, revision, tree, products, bases, runtime_diff_ids):
    """Check a local dual architecture layout, never install, execute or write.

    recipe is Dockerfile bytes; revision/tree are Git IDs. Both architecture
    keys must appear in each mapping. products holds raw approved SHA-256 hex,
    bases holds (index, manifest, config) byte tuples for Debian, and
    runtime_diff_ids holds independently verified sha256:... tar digests.
    """
    for mapping in (products, bases, runtime_diff_ids):
        _need(type(mapping) is dict and mapping.keys() == MACHINES.keys(), 'expected two targets')
    products, bases, runtime_diff_ids = products.copy(), bases.copy(), runtime_diff_ids.copy()
    _need(all(type(value) is str and re.fullmatch('[a-f0-9]{64}', value)
              and value != '0' * 64 for value in products.values())
          and len(set(products.values())) == 2, 'invalid product pins')
    _need(all(type(value) is str and DIGEST.fullmatch(value) for value in runtime_diff_ids.values())
          and len(set(runtime_diff_ids.values())) == 2, 'invalid runtime pins')
    source = _Layout(layout)
    raw = source.read(source.root / 'index.json')
    manifests = _document(raw, 'index', 'manifests')['manifests']
    _need(type(manifests) is list and len(manifests) == 2, 'unexpected platform count')
    targets = {arch: _platform(source, desc, arch, recipe, bases[arch], revision, tree,
                               products[arch], runtime_diff_ids[arch])
               for arch, desc in zip(MACHINES, manifests)}
    source.finish()
    return dict(status='offline-native-oci-content-only', revision=revision, tree=tree,
                indexDigest=_sha(raw), targets=targets, buildkitVerified=False,
                runtimeVerified=False, published=False)
