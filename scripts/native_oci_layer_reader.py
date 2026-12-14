"""Read one pinned OCI gzip layer, without extracting it or emitting a receipt.

Only feed Layer values from native_oci_inputs.checked_inputs in manifest order.
The caller owns the stream, the roster and any downstream re-read verification.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tarfile
from typing import NamedTuple
import zlib

from native_oci_inputs import Layer, Once, checked_inputs, read_metadata

ASSETS = frozenset(('etc/ssl/certs/ca-certificates.crt',
                    'usr/share/doc/ca-certificates/copyright', 'usr/local/go/LICENSE'))
# Final-image additions must not merge with pre-existing application content.
NEW = frozenset(('usr/local/bin/happy', 'usr/share/doc/happy', 'usr/local/libexec/happy',
                 'var/lib/happy', 'var/lib/happy-storage'))
BUNDLE = 'etc/ssl/certs/ca-certificates.crt'
BLOCK = 65536
MAX_RAW = 768 << 20
ZERO = bytes(512)


class Overlay(NamedTuple):
    role: str = ''
    assets: tuple[tuple[str, bytes], ...] = ()
    layers: int = 0


def _need(ok, why):
    if not ok:
        raise ValueError(why)


def _blocks(stream, desc):
    _need(isinstance(desc, Layer) and type(desc.size) is int and 0 < desc.size <= 384 << 20,
          'unexpected layer descriptor')
    wire = hashlib.sha256()
    plain = hashlib.sha256()
    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
    remaining = desc.size
    total = 0
    while remaining:
        limit = min(BLOCK, remaining)
        part = stream.read(limit)
        _need(type(part) is bytes and 0 < len(part) <= limit, 'short or invalid blob read')
        wire.update(part)
        remaining -= len(part)
        while part:
            _need(not decoder.eof, 'extra gzip stream or trailer')
            try:
                raw = decoder.decompress(part, BLOCK)
            except zlib.error as exc:
                raise ValueError('invalid gzip') from exc
            _need(not decoder.unused_data, 'extra gzip stream or trailer')
            part = decoder.unconsumed_tail
            total += len(raw)
            _need(total <= MAX_RAW, 'oversized unpacked layer')
            plain.update(raw)
            if raw:
                yield raw
    _need(decoder.eof and stream.read(1) == b'', 'truncated or trailing layer data')
    _need('sha256:' + wire.hexdigest() == desc.digest, 'wire digest differs')
    _need('sha256:' + plain.hexdigest() == desc.diff_id, 'uncompressed digest differs')


class _Reader:
    def __init__(self, blocks):
        self.blocks = blocks
        self.rest = memoryview(b'')

    def take(self, size, keep=True):
        result = bytearray()
        while size:
            if not self.rest:
                self.rest = memoryview(next(self.blocks, b''))
                _need(self.rest, 'truncated tar')
            n = min(size, len(self.rest))
            if keep:
                result.extend(self.rest[:n])
            size -= n
            self.rest = self.rest[n:]
        return bytes(result)

    def payload(self, size, keep):
        data = self.take(size, keep)
        _need(not any(self.take(-size % 512)), 'nonzero tar padding')
        return data

    def finish(self):
        _need(self.take(512) == ZERO, 'missing second tar end block')
        tail = len(self.rest)
        _need(not any(self.rest), 'data after tar end')
        for raw in self.blocks:
            tail += len(raw)
            _need(not any(raw), 'data after tar end')
        _need(tail % 512 == 0, 'unaligned tar end')


def _pax(raw):
    # Support names and inert timestamps, never PAX sizes, sparse maps or
    # global/inherited overrides. No extension can redefine a second header.
    fields = {}
    while raw:
        count, sep, _ = raw.partition(b' ')
        _need(sep and re.fullmatch(rb'[1-9][0-9]{0,5}', count), 'invalid PAX length')
        n = int(count)
        _need(len(count) + 3 < n <= len(raw) and raw[n-1] == 10, 'invalid PAX record')
        key, sep, value = raw[len(count)+1:n-1].partition(b'=')
        _need(sep and key not in fields and key in
              (b'path', b'linkpath', b'atime', b'mtime', b'ctime'), 'unsupported PAX field')
        fields[key] = value.decode('utf-8')
        raw = raw[n:]
    return fields


def _members(reader):
    pending = None
    for _ in range(200000):
        block = reader.take(512)
        if block == ZERO:
            _need(pending is None, 'orphan tar extension')
            reader.finish()
            return
        try:
            member = tarfile.TarInfo.frombuf(block, 'utf-8', 'strict')
        except tarfile.HeaderError as exc:
            raise ValueError('bad tar header') from exc
        _need(0 <= member.size <= MAX_RAW, 'invalid tar member size')
        if member.type in (tarfile.XHDTYPE, tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK):
            _need(pending is None and 0 < member.size <= 16384, 'ambiguous tar extension')
            data = reader.payload(member.size, True)
            if member.type == tarfile.XHDTYPE:
                pending = _pax(data)
            else:
                _need(data.endswith(b'\0'), 'unterminated GNU extension')
                key = b'path' if member.type == tarfile.GNUTYPE_LONGNAME else b'linkpath'
                pending = {key: data[:-1].decode('utf-8')}
            continue
        _need(member.type in (b'0', b'\0', b'1', b'2', b'5'), 'unsupported tar member')
        if pending is not None:
            _need(b'linkpath' not in pending or member.type in (b'1', b'2'), 'unexpected linkpath')
            member.name = pending.get(b'path', member.name)
            pending = None
        _need(member.type in (b'0', b'\0') or member.size == 0, 'data on non-file')
        yield member
    raise ValueError('too many tar entries')


def _path(member):
    name = member.name.removeprefix('./')
    if member.isdir():
        name = name.removesuffix('/')
        if name in ('', '.') and member.name in ('.', './'):
            return ''
    parts = name.split('/')
    _need(len(name) <= 4096 and '\0' not in name and '\\' not in name
          and not {'', '.', '..'}.intersection(parts)
          and not any(p.startswith('.wh.') for p in parts[:-1]), 'ambiguous tar path')
    return name


def scan_layer(stream, descriptor: Layer, state: Overlay, *, role: str) -> Overlay:
    """Return a new immutable snapshot only after verifying the complete wire."""
    _need(role in ('golang', 'debian') and state.role in ('', role) and state.layers < 64,
          'invalid overlay role or count')
    leaves = ASSETS if role == 'golang' else NEW | {BUNDLE}
    parents = {''}
    for leaf in leaves:
        name = leaf
        while '/' in name:
            name = name.rsplit('/', 1)[0]
            parents.add(name)
    reader = _Reader(_blocks(stream, descriptor))
    lower = dict(state.assets)
    upper = {}
    seen = set()
    whiteout_bytes = 0
    for member in _members(reader):
        name = _path(member)
        parent, _, base = name.rpartition('/')
        regular = member.type in (b'0', b'\0')
        _need(not any(name.startswith(k + '/') for k in leaves), 'unexpected child of output path')
        if base.startswith('.wh.'):
            target = base[4:]
            whiteout_bytes += len(name.encode('utf-8'))
            _need(whiteout_bytes <= 1 << 20 and regular and not member.size
                  and (base == '.wh..wh..opq' or not target.startswith('.wh.'))
                  and target not in ('', '.', '..')
                  and name not in seen, 'ambiguous whiteout')
            seen.add(name)
            prefix = parent + '/' if parent else ''
            if base != '.wh..wh..opq':
                prefix += target
                lower.pop(prefix, None)
                prefix += '/'
            lower = {k: v for k, v in lower.items() if not k.startswith(prefix)}
            continue
        if name in parents or name in leaves:
            _need(name not in seen, 'duplicate tracked entry')
            seen.add(name)
            if name in parents:
                _need(member.isdir() and (role != 'debian' or member.mode & 1),
                      'invalid application ancestor')
            else:
                _need(regular and 0 < member.size <= 2 << 20 and member.uid == member.gid == 0
                      and not member.mode & 0o7022 and member.mode & 4, 'unsafe asset')
                _need(role == 'golang' or name == BUNDLE, 'base already contains application content')
                if role == 'golang':
                    upper[name] = reader.payload(member.size, True)
                    continue
        reader.payload(member.size, False)
    # OCI whiteouts act only on earlier layers regardless of record order.
    lower.update(upper)
    return Overlay(role, tuple(sorted(lower.items())), state.layers + 1)


def final_assets(state: Overlay) -> dict[str, bytes]:
    assets = dict(state.assets)
    _need(state.role == 'golang' and assets.keys() == ASSETS, 'missing toolchain assets')
    return assets

def verify_directory(directory, role, layers):
    _need(directory.is_absolute() and directory.resolve(strict=True) == directory,
          'expected a canonical blob directory')
    parent = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        def stamp(st):
            return st.st_dev, st.st_ino, st.st_mode, st.st_size, st.st_mtime_ns, st.st_ctime_ns

        def directory_unchanged():
            _need(stamp(os.fstat(parent)) == initial == stamp(directory.lstat())
                  and directory.resolve(strict=True) == directory, 'blob directory changed')

        initial = stamp(os.fstat(parent))
        directory_unchanged()
        state = Overlay()
        for desc in layers:
            directory_unchanged()
            _need(re.fullmatch(r'sha256:[0-9a-f]{64}', desc.digest), 'invalid blob name')
            name = desc.digest.removeprefix('sha256:')
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
            with os.fdopen(fd, 'rb') as src:
                first = os.fstat(src.fileno())
                _need(stat.S_ISREG(first.st_mode) and first.st_size == desc.size,
                      'not the expected regular blob')
                state = scan_layer(src, desc, state, role=role)
                _need(stamp(first) == stamp(os.fstat(src.fileno()))
                      == stamp(os.stat(name, dir_fd=parent, follow_symlinks=False)),
                      'blob changed during verification')
        directory_unchanged()
    finally:
        os.close(parent)
    return state


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--role', choices=('debian', 'golang'), required=True, action=Once)
    parser.add_argument('--arch', choices=('amd64', 'arm64'), required=True, action=Once)
    for name in ('recipe', 'index', 'manifest', 'config', 'blob-dir'):
        parser.add_argument('--' + name, type=Path, required=True, action=Once)
    a = parser.parse_args(argv)
    try:
        sealed = checked_inputs(read_metadata(a.recipe), a.role, a.arch, read_metadata(a.index),
                                read_metadata(a.manifest), read_metadata(a.config))
        state = verify_directory(a.blob_dir, a.role, sealed.layers)
        assets = final_assets(state) if a.role == 'golang' else {}
    except (OSError, ValueError, TypeError, RuntimeError):
        parser.exit(1, 'OCI layer inputs refused.\n')
    print(json.dumps(dict(status='upstream-layers-only', role=a.role, architecture=a.arch,
                          manifest=sealed.manifest, verifiedLayers=state.layers,
                          assets={name: dict(sha256=hashlib.sha256(raw).hexdigest(), size=len(raw))
                                  for name, raw in assets.items()},
                          imageBuilt=False, runtimeVerified=False), sort_keys=True))


if __name__ == '__main__':
    main()
