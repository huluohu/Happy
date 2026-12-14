"""Offline metadata gate for the native-frp-product Dockerfile profile only.

No fetching, extraction, artifact production or build receipts. Layer payloads
remain unverified: consumers must check both wire digest/size and unpacked
diff ID, in order, before trusting any bytes from a layer.
"""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import stat
from typing import NamedTuple

RECIPE = 'a3e12dca64aa9263402ff2c8ee12962b767b9783513763cafe35ca7714c0ae53'
PINS = {
    'debian': 'sha256:f6b08b09a05725f9431502d3b5714f5c4576e82c1a84fa1debe0c24a7e0c3ec4',
    'golang': 'sha256:4fa7c968ba93f1635670522dbb01a2c78150443e1385746924566079f36570ea',
}
OCI = 'application/vnd.oci.image.'
META_LIMIT = 1 << 20
DIGEST = re.compile(r'sha256:[0-9a-f]{64}')


class Layer(NamedTuple):
    digest: str
    size: int
    diff_id: str


class Inputs(NamedTuple):
    manifest: str
    config: str
    layers: tuple[Layer, ...]


def _need(ok, message):
    if not ok:
        raise ValueError(message)


def _object(pairs):
    result = dict(pairs)
    _need(len(result) == len(pairs), 'duplicate metadata key')
    return result


def _invalid(_):
    raise ValueError('nonfinite JSON number')


def _metadata(raw, digest, label, size=None):
    _need(type(raw) is bytes and 0 < len(raw) <= META_LIMIT
          and (size is None or len(raw) == size), label + ' size differs')
    _need('sha256:' + hashlib.sha256(raw).hexdigest() == digest, label + ' digest differs')
    try:
        doc = json.loads(raw.decode('utf-8'), object_pairs_hook=_object, parse_constant=_invalid)
    except RecursionError:
        raise ValueError('metadata too deep') from None
    _need(isinstance(doc, dict), 'invalid metadata object')
    return doc


def _image(doc, kind):
    _need(type(doc.get('schemaVersion')) is int and doc['schemaVersion'] == 2
          and doc.get('mediaType') == OCI + kind + '.v1+json'
          and not {'artifactType', 'subject'} & doc.keys(), 'unexpected OCI image metadata')


def _descriptor(row, kind, limit, *, platform=False):
    allowed = {'mediaType', 'digest', 'size', 'annotations'}
    if kind == 'config.v1+json':
        allowed.add('data')
    if platform:
        allowed.add('platform')
    _need(isinstance(row, dict) and row.keys() <= allowed
          and row.get('mediaType') == OCI + kind
          and isinstance(row.get('digest'), str) and DIGEST.fullmatch(row['digest'])
          and type(row.get('size')) is int and 0 < row['size'] <= limit,
          'invalid ' + kind + ' descriptor')
    return row['digest'], row['size']


def _platform(row, arch):
    return (isinstance(row, dict) and row.get('os') == 'linux'
            and row.get('architecture') == arch
            and ('variant' not in row or (arch == 'arm64' and row['variant'] == 'v8'))
            and not {'os.version', 'os.features', 'features'} & row.keys())


def checked_inputs(recipe, role, arch, index_bytes, manifest_bytes, config_bytes):
    """Bind raw bytes to the reviewed recipe, never to a caller-supplied pin."""
    _need(type(recipe) is bytes and hashlib.sha256(recipe).hexdigest() == RECIPE,
          'unreviewed native Dockerfile recipe')
    # The Go assets come from BUILDPLATFORM, not TARGETARCH.
    _need((role, arch) in (('golang', 'amd64'), ('debian', 'amd64'), ('debian', 'arm64')),
          'unsupported build or target platform')
    index = _metadata(index_bytes, PINS[role], 'index')
    _image(index, 'index')
    entries = index.get('manifests')
    _need(isinstance(entries, list) and 0 < len(entries) <= 128, 'invalid index roster')
    selected = [entry for entry in entries if isinstance(entry, dict)
                and _platform(entry.get('platform'), arch)]
    _need(len(selected) == 1, 'missing or duplicate platform')
    manifest, size = _descriptor(selected[0], 'manifest.v1+json', META_LIMIT, platform=True)
    image = _metadata(manifest_bytes, manifest, 'manifest', size)
    _image(image, 'manifest')
    config, size = _descriptor(image.get('config'), 'config.v1+json', META_LIMIT)
    cfg = _metadata(config_bytes, config, 'config', size)
    # Debian embeds the config as descriptor.data as well. Never allow a
    # consumer reading the inline bytes to see a different image config.
    if 'data' in image['config']:
        _need(image['config']['data'] == base64.b64encode(config_bytes).decode('ascii'),
              'inline config differs')
    _need(_platform(cfg, arch), 'config platform differs')
    root = cfg.get('rootfs')
    layers = image.get('layers')
    _need(isinstance(layers, list) and 0 < len(layers) <= 64
          and isinstance(root, dict) and root.get('type') == 'layers'
          and isinstance(root.get('diff_ids'), list) and len(root['diff_ids']) == len(layers),
          'rootfs chain differs')
    result = []
    for row, diff in zip(layers, root['diff_ids']):
        _need(isinstance(diff, str) and DIGEST.fullmatch(diff), 'invalid layer diff ID')
        digest, size = _descriptor(row, 'layer.v1.tar+gzip', 384 << 20)
        result.append(Layer(digest, size, diff))
    return Inputs(manifest, config, tuple(result))

def read_metadata(path):
    _need(path.is_absolute() and path.resolve(strict=True) == path,
          'expected a canonical metadata file')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        def stamp(s):
            return s.st_dev, s.st_ino, s.st_mode, s.st_size, s.st_mtime_ns, s.st_ctime_ns

        first = os.fstat(stream.fileno())
        _need(stat.S_ISREG(first.st_mode) and 0 < first.st_size <= META_LIMIT,
              'expected bounded regular metadata')
        raw = stream.read(META_LIMIT + 1)
        _need(len(raw) == first.st_size
              and stamp(first) == stamp(os.fstat(stream.fileno())) == stamp(path.lstat())
              and path.resolve(strict=True) == path, 'metadata input changed')
        return raw


class Once(argparse.Action):
    def __call__(self, parser, namespace, value, option_string=None):
        if getattr(namespace, self.dest) is not None:
            raise argparse.ArgumentError(self, 'provide each input only once')
        setattr(namespace, self.dest, value)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--role', choices=tuple(PINS), required=True, action=Once)
    parser.add_argument('--arch', choices=('amd64', 'arm64'), required=True, action=Once)
    for name in ('recipe', 'index', 'manifest', 'config'):
        parser.add_argument('--' + name, type=Path, required=True, action=Once)
    a = parser.parse_args(argv)
    try:
        result = checked_inputs(read_metadata(a.recipe), a.role, a.arch,
                                read_metadata(a.index), read_metadata(a.manifest),
                                read_metadata(a.config))
    except (ValueError, OSError, RuntimeError):
        parser.exit(1, 'OCI input metadata refused.\n')
    print(json.dumps(dict(status='upstream-metadata-only', role=a.role, architecture=a.arch,
                          manifest=result.manifest, config=result.config,
                          layers=[layer._asdict() for layer in result.layers],
                          layerContentsVerified=False, imageBuilt=False, runtimeVerified=False),
                     sort_keys=True))


if __name__ == '__main__':
    main()
