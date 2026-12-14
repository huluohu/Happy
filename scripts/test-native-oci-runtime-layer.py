"""In-memory fixtures and private disposable FDs only, no registry or image."""
import hashlib
import io
import json
import os
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import zlib

from native_oci_inputs import Layer
import native_oci_runtime as plan
from native_oci_runtime import Entry, BUNDLE, LICENSES, HELPERS
from native_oci_runtime_layer import write_runtime_layer


def sha(b):
    return hashlib.sha256(b).hexdigest()


class RuntimeLayer(unittest.TestCase):
    def setUp(self):
        self.temp = self.enterContext(tempfile.TemporaryDirectory())
        assets = {BUNDLE: b'ca', 'usr/share/doc/ca-certificates/copyright': b'copyright',
                  'usr/local/go/LICENSE': b'license'}
        self.enterContext(patch.object(plan, 'TOOLCHAIN', {k: sha(v) for k, v in assets.items()}))
        mod = 'module__' + 'long' * 16 + '@v1.0.0'
        src = {'docs/reference/licenses/runtime/'+mod+'/LICENSE': b'terms',
               'web/public/brand/licenses/font.txt': b'font'}
        src.update({name: name.encode() for name in plan.FILES})
        pin = sha(json.dumps({k: sha(v) for k, v in src.items()}, sort_keys=True, separators=(',', ':')).encode())
        self.enterContext(patch.object(plan, 'NOTICES', pin))
        parts = {'frpc': bytes(65537), 'frps': b'S' * 512, 'LICENSE': b'terms'}
        with patch.object(plan, '_helpers', return_value=parts), patch.object(plan, 'RECIPE', sha(b'D')), \
                patch.object(plan, 'INSTALLER', sha(b'S')):
            self.entries = plan.runtime_entries(b'D', b'S', 'amd64', assets, b'', src, base_dirs=plan.BASE_DIRS)

    def fd(self):
        return self.enterContext(tempfile.TemporaryFile(dir=self.temp)).fileno()

    def emit(self):
        fd = self.fd()
        os.lseek(fd, 7, os.SEEK_SET)
        desc = write_runtime_layer(self.entries, fd)
        self.assertEqual(os.lseek(fd, 0, os.SEEK_CUR), 7)
        return desc, os.pread(fd, 1 << 20, 0)

    def test_stream(self):
        desc, wire = self.emit()
        self.assertEqual(self.emit(), (desc, wire))
        self.assertEqual(wire[:8], b'\x1f\x8b\x08\0\0\0\0\0')
        decoder = zlib.decompressobj(31)
        raw = decoder.decompress(wire)
        self.assertTrue(decoder.eof and not decoder.unused_data)
        self.assertEqual(desc, Layer('sha256:' + sha(wire), len(wire), 'sha256:' + sha(raw)))
        offset = 0
        with tarfile.open(fileobj=io.BytesIO(raw), mode='r:') as tar:
            for member, e in zip(tar, self.entries, strict=True):
                self.assertEqual((member.name, member.mode, member.uid, member.gid, member.mtime),
                                 (e.path, e.mode, e.uid, e.gid, 0))
                self.assertEqual((member.type, member.linkname, member.uname, member.gname),
                                 (tarfile.DIRTYPE if e.data is None else tarfile.REGTYPE, '', '', ''))
                self.assertEqual(member.offset, offset)
                self.assertEqual(raw[offset+257:offset+265], b'ustar\x0000')
                if e.data is not None:
                    self.assertEqual(tar.extractfile(member).read(), e.data)
                offset += 512 + ((member.size + 511) // 512) * 512
        self.assertEqual(raw[offset:], bytes(1024 + (-(offset + 1024) % tarfile.RECORDSIZE)))

    def test_reject_before_first_byte(self):
        seq = self.entries
        idx = {e.path: i for i, e in enumerate(seq)}
        def changed(name, **diff):
            pos = idx[name]
            return seq[:pos] + (seq[pos]._replace(**diff),) + seq[pos+1:]
        invalid = [(), seq[:-1], seq[1:], seq[::-1], seq + seq[-1:], seq + (Entry('zz', 0o644, 0, 0, b'X'),),
                   changed('var/lib/happy', uid=0), changed('var/lib/happy-storage', gid=0),
                   changed('var/lib/happy', data=b'X'), changed('etc/ssl', mode=0o777),
                   changed(HELPERS+'frps', mode=0o644), changed(HELPERS+'frpc.sha256', data=b'X'),
                   changed(HELPERS+'frpc', data=b'X'), changed(BUNDLE, uid=False),
                   changed(BUNDLE, data=b'X'), changed(LICENSES+'Vue-MIT.txt', data=b'X'),
                   changed(LICENSES+'frp-Apache-2.0.txt', mode=0o755)]
        for path in ('/etc/ssl', 'etc//ssl', 'etc/.wh.opaque', 'etc/../ssl', 'etc/ssl/', 'etc/ssl\0', 'etc'):
            invalid.append(changed('etc/ssl', path=path))
        for i, entries in enumerate(invalid):
            fd = self.fd()
            with self.subTest(i=i), self.assertRaises(ValueError):
                write_runtime_layer(entries, fd)
            self.assertEqual(os.fstat(fd).st_size, 0)

    def test_descriptor_and_readback(self):
        occupied = self.fd()
        os.write(occupied, b'keep')
        with self.assertRaises(ValueError):
            write_runtime_layer(self.entries, occupied)
        self.assertEqual(os.pread(occupied, 4, 0), b'keep')
        expected = self.emit()
        write = os.pwrite
        with patch('os.pwrite', lambda fd, b, off: write(fd, b[:5], off)):
            self.assertEqual(self.emit(), expected)
        with patch('os.pwrite', return_value=0), self.assertRaises(ValueError):
            self.emit()
        for fault in ('short', 'edit', 'tail'):
            read = os.pread
            def changed(fd, size, at):
                if at == 0:
                    if fault == 'short':
                        return b''
                    write(fd, b'X', os.fstat(fd).st_size if fault == 'tail' else 0)
                return read(fd, size, at)
            with self.subTest(fault=fault), patch('os.pread', changed), self.assertRaises(ValueError):
                self.emit()


if __name__ == '__main__':
    unittest.main()
