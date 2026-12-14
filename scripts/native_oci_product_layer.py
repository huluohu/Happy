"""Stream just the last native Happy COPY into one OCI gzip layer.

Not a build, image or release receipt. The caller independently authenticates
the Linux product and its build record before passing the same open FD here.
"""
import gzip
import hashlib
import os
import re
import stat
import struct
import tarfile

from native_oci_inputs import Layer


BLOCK = 65536
MAX_PRODUCT = 256 << 20


def _need(condition, reason):
    if not condition:
        raise ValueError(reason)


def _stamp(st):
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns


def _blocks(fd, length):
    offset = 0
    while offset < length:
        part = os.pread(fd, min(BLOCK, length - offset), offset)
        _need(part, 'short layer input')
        offset += len(part)
        yield part
    _need(not os.pread(fd, 1, length), 'trailing layer input')


class _Wire:
    def __init__(self, fd):
        self.fd = fd
        self.size = 0
        self.digest = hashlib.sha256()

    def write(self, data):
        view = memoryview(data)
        while view:
            written = os.pwrite(self.fd, view, self.size)
            _need(written > 0, 'short layer write')
            self.size += written
            view = view[written:]
        self.digest.update(data)
        return len(data)

    def verify(self):
        written = os.fstat(self.fd)
        _need(written.st_size == self.size, 'layer output size differs')
        check = hashlib.sha256()
        for chunk in _blocks(self.fd, self.size):
            check.update(chunk)
        _need(check.digest() == self.digest.digest()
              and _stamp(os.fstat(self.fd)) == _stamp(written), 'layer output changed')


def write_product_layer(product_fd, output_fd, *, arch, size, sha256):
    """Return Layer(wire digest, wire size, diff ID); neither FD is closed or sought.

    Both FDs are exclusively held regular files. Output must be empty, readable
    and writable. Discard the private staging file on ANY exception; publication,
    durability and rechecking the descriptor at consumption belong to the caller.
    """
    _need(arch in ('amd64', 'arm64') and type(size) is int and 64 <= size <= MAX_PRODUCT
          and type(sha256) is str and re.fullmatch('[0-9a-f]{64}', sha256), 'invalid product pin')
    before, dest = os.fstat(product_fd), os.fstat(output_fd)
    _need(stat.S_ISREG(before.st_mode) and before.st_size == size
          and stat.S_ISREG(dest.st_mode) and dest.st_size == 0
          and not os.path.samestat(before, dest), 'invalid layer files')

    # Check the pinned executable's ELF64 LE identity, not general Linux ABI or runnability.
    header = os.pread(product_fd, 64, 0)
    _need(len(header) == 64 and header[:7] == b'\x7fELF\x02\x01\x01'
          and header[7] in (0, 3) and header[52:54] == b'\x40\x00', 'invalid product ELF')
    kind, machine, version = struct.unpack_from('<HHI', header, 16)
    _need(kind in (2, 3) and version == 1 and machine == {'amd64': 62, 'arm64': 183}[arch],
          'wrong product architecture or type')

    member = tarfile.TarInfo('usr/local/bin/happy')
    member.mode, member.size = 0o755, size
    member.uid = member.gid = member.mtime = 0
    product, plain = hashlib.sha256(), hashlib.sha256()
    wire = _Wire(output_fd)
    with gzip.GzipFile(filename='', mode='wb', fileobj=wire, compresslevel=6, mtime=0) as gz:
        def emit(data):
            plain.update(data)
            gz.write(data)

        emit(member.tobuf(format=tarfile.USTAR_FORMAT))
        for chunk in _blocks(product_fd, size):
            product.update(chunk)
            emit(chunk)
        _need(product.hexdigest() == sha256, 'product digest differs')
        emit(bytes(-size % 512 + 1024))  # member alignment and exactly two tar EOF blocks
    wire.verify()
    _need(_stamp(before) == _stamp(os.fstat(product_fd)), 'product changed')
    return Layer('sha256:' + wire.digest.hexdigest(), wire.size, 'sha256:' + plain.hexdigest())
