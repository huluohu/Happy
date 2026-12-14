"""Closed runtime asset plan for the reviewed native-frp-product Dockerfile.

This is a byte mapper only. Callers must first check the OCI metadata and
layer chain, the Debian directory/absence inventory and the source snapshot.
No Docker image is written; the Happy ELF belongs in a separate final layer.
"""
import hashlib
import io
import json
import tarfile
from typing import NamedTuple

from native_oci_inputs import RECIPE
from native_oci_layer_reader import ASSETS, BUNDLE


INSTALLER = '5a570b54f6ab18e3b03c2c80e9c0f0d38dd29d17ad66b6bf0894555245988d32'
# Exact files from the pinned linux/amd64 build-platform toolchain.
TOOLCHAIN = {
    BUNDLE: 'e9c7b63ee2623386e9b0a3ee32f499d01a8ea23dc83b8383ddff9f8e749543b7',
    'usr/local/go/LICENSE': '911f8f5782931320f5b8d1160a76365b83aea6447ee6c04fa6d5591467db9dad',
    'usr/share/doc/ca-certificates/copyright': 'e85e1bcad3a915dc7e6f41412bc5bdeba275cadd817896ea0451f2140a93967c',
}
FRP = {
    'amd64': 'daf719b32ca2778770bb92955e231a07414d754378b9af328aa2642862479804',
    'arm64': '02180b857480302fd934e9ddbd50fe2f73229f99062f88756abc6de9df5e95cf',
}
# Sorted compact JSON of all 55 source-path -> lowercase SHA-256 pairs.
NOTICES = '115f33b7c9d6b98a287601c0b225129b3bdb629a7fb1db298ac8855cbc7c105a'
BASE_DIRS = frozenset(('etc', 'usr', 'usr/local', 'usr/local/bin', 'usr/local/libexec',
                       'usr/share', 'usr/share/doc', 'var', 'var/lib'))
DOC = 'usr/share/doc/happy/'
LICENSES = DOC + 'licenses/'
HELPERS = 'usr/local/libexec/happy/'
FILES = {
    'THIRD_PARTY_NOTICES.md': DOC + 'THIRD_PARTY_NOTICES.md',
    'docs/terminal/xterm-LICENSE.txt': LICENSES + 'xterm-MIT.txt',
    'web/public/licenses/ip2region-MIT.md': LICENSES + 'ip2region-MIT.md',
    'web/public/licenses/Vue-MIT.txt': LICENSES + 'Vue-MIT.txt',
}
TREES = {'web/public/brand/licenses/': LICENSES + 'brand/',
         'docs/reference/licenses/': LICENSES + 'go/'}


class Entry(NamedTuple):
    path: str
    mode: int
    uid: int
    gid: int
    data: bytes | None


def _need(ok, message):
    if not ok:
        raise ValueError(message)


def _hash(raw):
    return hashlib.sha256(raw).hexdigest()


def _helpers(arch, raw):
    _need(type(arch) is str and arch in FRP and type(raw) is bytes and 0 < len(raw) <= 64 << 20
          and _hash(raw) == FRP[arch], 'unexpected FRP archive')
    prefix = 'frp_0.72.0_linux_' + arch
    expected = {prefix, *(prefix + '/' + name for name in
                          ('frpc', 'frps', 'LICENSE', 'frpc.toml', 'frps.toml'))}
    result = {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode='r:gz') as archive:
        for member in archive:
            _need(member.name in expected, 'unexpected FRP member')
            expected.remove(member.name)
            if member.name == prefix:
                _need(member.isdir() and member.size == 0, 'invalid FRP root')
                continue
            _need(member.type in (b'0', b'\0') and not member.sparse and 0 < member.size <= 32 << 20,
                  'invalid FRP file')
            leaf = member.name.rsplit('/', 1)[1]
            if leaf in ('frpc', 'frps', 'LICENSE'):
                with archive.extractfile(member) as stream:
                    data = stream.read(member.size + 1)
                _need(len(data) == member.size, 'short FRP member')
                result[leaf] = data
    _need(not expected, 'incomplete FRP archive')
    return result


def runtime_entries(recipe, installer, arch, assets, frp_archive, notices, *, base_dirs):
    """Map immutable inputs to ordered relative paths; data=None denotes a directory."""
    _need(type(recipe) is bytes and _hash(recipe) == RECIPE and
          type(installer) is bytes and _hash(installer) == INSTALLER, 'unexpected runtime recipe')
    _need(type(base_dirs) is frozenset and base_dirs == BASE_DIRS, 'unexpected Debian directory inventory')
    _need(type(assets) is dict and type(notices) is dict, 'expected verified asset dictionaries')
    assets, notices = assets.copy(), notices.copy()
    _need(assets.keys() == ASSETS and all(type(b) is bytes and 0 < len(b) <= 2 << 20
                                         for b in assets.values()), 'unexpected toolchain assets')
    _need({name: _hash(data) for name, data in assets.items()} == TOOLCHAIN, 'toolchain file changed')
    _need(0 < len(notices) <= 128 and all(type(k) is str and 0 < len(k) <= 240 and type(b) is bytes
          and 0 < len(b) <= 1 << 20 for k, b in notices.items()), 'invalid repository notices')
    pins = {path: _hash(data) for path, data in notices.items()}
    _need(_hash(json.dumps(pins, sort_keys=True, separators=(',', ':')).encode()) == NOTICES,
          'repository notice set changed')
    entries = {}

    def put(path, data=None, mode=0o755, owner=0):
        _need(path not in base_dirs and path not in entries and
              all(part not in ('', '.', '..') and not part.startswith('.wh.') for part in path.split('/')),
              'unexpected runtime destination')
        parent = path.rpartition('/')[0]
        if parent not in base_dirs:
            if parent not in entries:
                put(parent)
            _need(entries[parent].data is None, 'runtime path conflict')
        entries[path] = Entry(path, mode, owner, owner, data)

    put(BUNDLE, assets[BUNDLE], 0o644)
    put(LICENSES + 'ca-certificates-copyright.txt', assets['usr/share/doc/ca-certificates/copyright'], 0o644)
    put(LICENSES + 'Go-BSD.txt', assets['usr/local/go/LICENSE'], 0o644)
    for name, data in notices.items():
        destination = FILES.get(name)
        for source, target in TREES.items():
            if name.startswith(source):
                destination = target + name[len(source):]
        _need(destination, 'unknown repository notice')
        put(destination, data, 0o644)
    helpers = _helpers(arch, frp_archive)
    put(LICENSES + 'frp-Apache-2.0.txt', helpers['LICENSE'], 0o644)
    for tool in ('frpc', 'frps'):
        put(HELPERS + tool, helpers[tool], 0o755)
        put(HELPERS + tool + '.sha256', (_hash(helpers[tool]) + '\n').encode('ascii'), 0o644)
    for name in ('happy', 'happy-storage'):
        put('var/lib/' + name, mode=0o700, owner=10001)
    return tuple(entries[name] for name in sorted(entries))
