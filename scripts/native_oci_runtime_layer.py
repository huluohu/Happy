"""Serialize the checked native runtime entries, not an image or build receipt."""
import fcntl
import gzip
import hashlib
import io
import json
import os
import re
import stat
import tarfile

from native_oci_inputs import Layer
from native_oci_product_layer import _Wire
import native_oci_runtime as plan
from native_oci_runtime import BUNDLE, Entry, HELPERS, LICENSES

PRIVATE = frozenset(('var/lib/happy', 'var/lib/happy-storage'))
PROGRAMS = frozenset((HELPERS+'frpc', HELPERS+'frps'))
TOOL_FILES = {BUNDLE: BUNDLE, LICENSES+'Go-BSD.txt': 'usr/local/go/LICENSE',
              LICENSES+'ca-certificates-copyright.txt': 'usr/share/doc/ca-certificates/copyright'}
FRP_LICENSE = LICENSES + 'frp-Apache-2.0.txt'


def _need(ok, message):
    if not ok:
        raise ValueError(message)


def _checked(entries):
    _need(type(entries) is tuple and 0 < len(entries) <= 512, 'expected a bounded runtime plan')
    previous, files, directories, total = '', {}, set(), 0
    for e in entries:
        _need(type(e) is Entry and type(e.path) is str and 0 < len(e.path) <= 255
              and e.path > previous and re.fullmatch(r'[a-zA-Z0-9_./@+-]+', e.path)
              and all(p not in ('', '.', '..') and not p.startswith('.wh.') for p in e.path.split('/'))
              and e.path not in plan.BASE_DIRS, 'unexpected runtime path or order')
        previous = e.path
        directory = e.data is None
        owner = 10001 if e.path in PRIVATE else 0
        mode = 0o700 if owner else (0o755 if directory or e.path in PROGRAMS else 0o644)
        _need(all(type(n) is int for n in (e.uid, e.gid, e.mode))
              and (e.uid, e.gid, e.mode) == (owner, owner, mode), 'unexpected runtime ownership or mode')
        if directory:
            directories.add(e.path)
        else:
            _need(type(e.data) is bytes and 0 < len(e.data) <= 32 << 20, 'invalid runtime payload')
            total += len(e.data)
            _need(total <= 96 << 20, 'runtime plan too large')
            files[e.path] = e.data
    parents = set(PRIVATE)
    for name in files:
        parent = name.rpartition('/')[0]
        while parent and parent not in plan.BASE_DIRS:
            parents.add(parent)
            parent = parent.rpartition('/')[0]
    _need(directories == parents, 'incorrect runtime directory roster')
    for name, src in TOOL_FILES.items():
        _need(name in files and hashlib.sha256(files.pop(name)).hexdigest() == plan.TOOLCHAIN[src],
              'toolchain file missing or changed')
    _need(FRP_LICENSE in files, 'missing FRP copyright')
    files.pop(FRP_LICENSE)
    for name in PROGRAMS:
        _need(name in files and files.pop(name+'.sha256', None) ==
              (hashlib.sha256(files.pop(name)).hexdigest()+'\n').encode('ascii'), 'FRP checksum differs')

    # Reverse the reviewed COPY rules without pinning a second list of licenses.
    lookup = {target: src for src, target in plan.FILES.items()}
    notices = {}
    for name, data in files.items():
        src = lookup.get(name)
        for prefix, dest in plan.TREES.items():
            if name.startswith(dest):
                src = prefix + name[len(dest):]
        _need(src and src not in notices, 'unexpected runtime file')
        notices[src] = hashlib.sha256(data).hexdigest()
    raw = json.dumps(notices, sort_keys=True, separators=(',', ':')).encode('ascii')
    _need(hashlib.sha256(raw).hexdigest() == plan.NOTICES, 'runtime notices differ')


def write_runtime_layer(entries, output_fd) -> Layer:
    """Consume the immutable tuple returned by runtime_entries, without seeking.

    The caller owns the verified FRP archive and plan, and exclusively holds
    an empty, readable/writable regular FD. Discard any partial output on error.
    Publication and checking the final plan against source remain with the caller.
    """
    _checked(entries)
    before = os.fstat(output_fd)
    flags = fcntl.fcntl(output_fd, fcntl.F_GETFL)
    _need(stat.S_ISREG(before.st_mode) and before.st_size == 0 and before.st_nlink <= 1
          and flags & os.O_ACCMODE == os.O_RDWR and not flags & os.O_APPEND, 'invalid runtime output')
    plain = hashlib.sha256()
    wire = _Wire(output_fd)
    with gzip.GzipFile(filename='', mode='wb', compresslevel=6, fileobj=wire, mtime=0) as gz:
        class Plain:
            def write(self, data):
                plain.update(data)
                return gz.write(data)

        with tarfile.open(fileobj=Plain(), mode='w|', format=tarfile.USTAR_FORMAT) as tar:
            for entry in entries:
                member = tarfile.TarInfo(entry.path)
                member.uid, member.gid, member.mode = entry.uid, entry.gid, entry.mode
                member.mtime = 0
                if entry.data is None:
                    member.type = tarfile.DIRTYPE
                    tar.addfile(member)
                else:
                    member.size = len(entry.data)
                    tar.addfile(member, io.BytesIO(entry.data))
    wire.verify()
    after = os.fstat(output_fd)
    _need(os.path.samestat(before, after) and before.st_nlink == after.st_nlink, 'runtime output changed')
    return Layer('sha256:' + wire.digest.hexdigest(), wire.size, 'sha256:' + plain.hexdigest())
