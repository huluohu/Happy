"""Only tiny synthetic headers and disposable FDs; no image or native build."""
import hashlib
import io
import os
import struct
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import zlib

from native_oci_inputs import Layer
from native_oci_product_layer import write_product_layer


def product(machine=62, length=73):
    header = struct.pack('<16sHHIQQQIHHHHHH', b'\x7fELF\x02\x01\x01', 2, machine, 1,
                         0, 0, 0, 0, 64, 0, 0, 0, 0, 0)
    return header + bytes(length - len(header))


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


class TestProductLayer(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def fd(self, body=b''):
        f = tempfile.TemporaryFile(dir=self.tmp.name)
        self.addCleanup(f.close)
        f.write(body)
        f.flush()
        return f.fileno()

    def emit(self, body, arch):
        src, dst = self.fd(body), self.fd()
        result = write_product_layer(src, dst, arch=arch, size=len(body), sha256=sha(body))
        self.assertEqual(os.lseek(src, 0, os.SEEK_CUR), len(body))
        self.assertEqual(os.lseek(dst, 0, os.SEEK_CUR), 0)
        return result, os.read(dst, 1 << 20)

    def test_checked_single_file(self):
        for arch, machine, size in [('amd64', 62, 73), ('arm64', 183, 512),
                                    ('amd64', 62, 65537)]:
            with self.subTest(arch=arch, size=size):
                body = product(machine, size)
                desc, wire = self.emit(body, arch)
                self.assertEqual((desc, wire), self.emit(body, arch))
                self.assertEqual(wire[:8], b'\x1f\x8b\x08\0\0\0\0\0')
                decoder = zlib.decompressobj(31)
                raw = decoder.decompress(wire)
                self.assertTrue(decoder.eof and not decoder.unused_data)
                self.assertEqual(desc, Layer('sha256:' + sha(wire), len(wire), 'sha256:' + sha(raw)))
                self.assertEqual(raw[257:265], b'ustar\x0000')
                with tarfile.open(fileobj=io.BytesIO(raw), mode='r:') as stream:
                    member, = stream.getmembers()
                    self.assertEqual(member.name, 'usr/local/bin/happy')
                    self.assertEqual((member.mode, member.uid, member.gid, member.mtime, member.size),
                                     (0o755, 0, 0, 0, size))
                    self.assertEqual((member.type, member.linkname, member.uname, member.gname),
                                     (tarfile.REGTYPE, '', '', ''))
                    self.assertEqual(stream.extractfile(member).read(), body)
                self.assertEqual(raw[512 + size:], bytes(-size % 512 + 1024))

    def test_bad_inputs(self):
        body = product()
        for value, arch, size, digest in [
            (body, 'arm64', len(body), sha(body)), (body, 'x86', len(body), sha(body)),
            (body, 'amd64', len(body), '0' * 64), (body, 'amd64', len(body), sha(body).upper()),
            (body, 'amd64', len(body) - 1, sha(body)), (body, 'amd64', len(body) + 1, sha(body)),
            (body, 'amd64', 1 << 40, sha(body)), (body, 'amd64', True, sha(body)),
            (body[:63], 'amd64', 63, sha(body[:63])),
        ]:
            with self.assertRaises(ValueError):
                write_product_layer(self.fd(value), self.fd(), arch=arch, size=size, sha256=digest)
        for index in (0, 4, 5, 6, 7, 16, 20, 52):
            changed = bytearray(body)
            changed[index] = 99
            with self.assertRaises(ValueError):
                self.emit(changed, 'amd64')
        src = self.fd(body)
        for dst in (src, self.fd(b'prefix')):
            with self.assertRaises(ValueError):
                write_product_layer(src, dst, arch='amd64', size=len(body), sha256=sha(body))

    def test_changed_while_writing(self):
        body = product()
        for event in ('rewrite', 'truncate', 'append', 'output-tail', 'output-edit'):
            src, dst = self.fd(body), self.fd()
            write = os.pwrite

            def change(fd, data, pos):
                count = write(fd, data, pos)
                if pos == 0:
                    if event == 'rewrite':
                        write(src, b'X', 64)
                    elif event == 'truncate':
                        os.ftruncate(src, 64)
                    elif event == 'append':
                        write(src, b'X', len(body))
                    elif event == 'output-tail':
                        write(dst, b'X', 4096)
                    else:
                        write(dst, b'X', 0)
                return count

            with self.subTest(event=event), patch('os.pwrite', change), self.assertRaises(ValueError):
                write_product_layer(src, dst, arch='amd64', size=len(body), sha256=sha(body))

    def test_short_writes(self):
        body = product()
        expected = self.emit(body, 'amd64')
        write = os.pwrite
        with patch('os.pwrite', lambda fd, b, at: write(fd, b[:3], at)):
            self.assertEqual(self.emit(body, 'amd64'), expected)
        with patch('os.pwrite', return_value=0), self.assertRaises(ValueError):
            self.emit(body, 'amd64')


if __name__ == '__main__':
    unittest.main()
