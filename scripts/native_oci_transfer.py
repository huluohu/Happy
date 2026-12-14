"""One untagged, dual-view transfer tar from an independently verified platform.

A format conversion, NOT Docker output, a BuildKit receipt, or permission to
load. Keep the stock pinned pair pre-load gate and verify the local image ID
after import before any Compose selection.
"""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import stat
import tarfile

from native_oci_inputs import DIGEST, Layer, META_LIMIT, OCI, _metadata, _need
from native_oci_layer_reader import _blocks
from native_oci_product_layer import _Wire, _stamp


def _encode(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode()


def _name(pin):
    _need(type(pin) is str and DIGEST.fullmatch(pin), 'invalid blob pin')
    return 'blobs/sha256/' + pin[7:]


def _descriptor(row, kind):
    _need(type(row) is dict and row.keys() == {'digest', 'size', 'mediaType'}
          and row['mediaType'] == OCI + kind and type(row['size']) is int
          and 0 < row['size'] <= 384 << 20, 'unexpected descriptor')
    return _name(row['digest'])


@contextmanager
def _blob(root, pin, size=None):
    path = root / _name(pin)
    info = path.lstat()
    _need(path.is_absolute() and path.resolve(strict=True) == path
          and stat.S_ISREG(info.st_mode) and info.st_size > 0
          and (info.st_size <= META_LIMIT if size is None else info.st_size == size),
          'invalid blob path or size')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        _need(_stamp(info) == _stamp(os.fstat(fd)), 'blob replaced')
        yield stream
        _need(_stamp(info) == _stamp(os.fstat(fd)) == _stamp(path.lstat()), 'blob changed')


class _Copy:
    def __init__(self, source, wire):
        self.source, self.wire = source, wire

    def read(self, size):
        data = self.source.read(size)
        self.wire.write(data)
        return data


def write_transfer(layout, output_fd, *, arch, manifest_digest):
    """Use the trusted platform manifest digest, NEVER a self-selected layout pin.

    Caller owns an empty, private, exclusive O_RDWR staging FD outside the
    layout. Discard on any exception. Publication and pair review are separate.
    """
    dest = os.fstat(output_fd)
    _need(stat.S_ISREG(dest.st_mode) and dest.st_size == 0, 'empty regular output required')
    _need(arch in ('amd64', 'arm64'), 'unexpected architecture')
    root = Path(layout)
    with _blob(root, manifest_digest) as src:
        raw = src.read(META_LIMIT + 1)
    manifest = _metadata(raw, manifest_digest, 'platform manifest')
    _need(manifest.keys() == {'schemaVersion', 'mediaType', 'config', 'layers'}
          and type(manifest['schemaVersion']) is int and manifest['schemaVersion'] == 2
          and manifest['mediaType'] == OCI + 'manifest.v1+json'
          and type(manifest['layers']) is list and len(manifest['layers']) == 3,
          'unexpected native platform manifest')
    cfg, layers = manifest['config'], manifest['layers']
    config_name = _descriptor(cfg, 'config.v1+json')
    names = [_descriptor(row, 'layer.v1.tar+gzip') for row in layers]
    _need(len(set(names + [config_name, _name(manifest_digest)])) == 5
          and cfg['size'] <= META_LIMIT and layers[-1]['size'] <= 128 << 20, 'invalid blob roster')
    with _blob(root, cfg['digest'], cfg['size']) as src:
        data = src.read(cfg['size'] + 1)
    config = _metadata(data, cfg['digest'], 'configuration', cfg['size'])
    fs = config.get('rootfs')
    _need(config.get('os') == 'linux' and config.get('architecture') == arch
          and type(fs) is dict and fs.get('type') == 'layers'
          and type(fs.get('diff_ids')) is list and len(fs['diff_ids']) == 3,
          'configuration platform or rootfs differs')
    ids = fs['diff_ids']
    _need(all(type(item) is str and DIGEST.fullmatch(item) for item in ids)
          and len(set(ids)) == 3, 'invalid diff chain')

    # Project only this descriptor. Do not inherit index aliases or other platforms.
    selected = dict(digest=manifest_digest, size=len(raw), mediaType=manifest['mediaType'],
                    platform=dict(os='linux', architecture=arch))
    index = dict(schemaVersion=2, mediaType=OCI + 'index.v1+json', manifests=[selected])
    legacy = [dict(Config=config_name, RepoTags=[], Layers=names)]
    metadata = [('oci-layout', _encode(dict(imageLayoutVersion='1.0.0'))),
                ('index.json', _encode(index)), ('manifest.json', _encode(legacy)),
                (_name(manifest_digest), raw), (config_name, data)]
    sizes = [len(value) for _, value in metadata] + [row['size'] for row in layers]
    total = 1024 + sum(512 + size + (-size % 512) for size in sizes)
    _need(total <= 384 << 20, 'transfer exceeds cohort bound')
    wire = _Wire(output_fd)

    def header(name, size):
        item = tarfile.TarInfo(name)
        item.mode, item.size = 0o644, size
        wire.write(item.tobuf(format=tarfile.USTAR_FORMAT))

    for name, value in metadata:
        header(name, len(value))
        wire.write(value)
        wire.write(bytes(-len(value) % 512))
    for name, row, diff in zip(names, layers, ids):
        desc = Layer(row['digest'], row['size'], diff)
        header(name, desc.size)
        with _blob(root, desc.digest, desc.size) as src:
            for _ in _blocks(_Copy(src, wire), desc):
                pass  # Hash the original gzip bytes and verify the unpacked diff ID.
        wire.write(bytes(-desc.size % 512))
    wire.write(bytes(1024))
    _need(wire.size == total, 'wrong archive size')
    wire.verify()
    return dict(sha256=wire.digest.hexdigest(), size=wire.size, imageID=cfg['digest'])
