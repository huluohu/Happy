"""Synthetic in-memory layer fixtures; no provider, engine or real image."""
import gzip
import hashlib
from io import BytesIO
from pathlib import Path
import tempfile
import tarfile
import unittest

from native_oci_inputs import Layer
from native_oci_layer_reader import Overlay, final_assets, scan_layer, verify_directory

CA = 'etc/ssl/certs/ca-certificates.crt'
COPY = 'usr/share/doc/ca-certificates/copyright'
GO = 'usr/local/go/LICENSE'
ASSETS = [(CA, b'ca'), (COPY, b'notice'), (GO, b'license')]


def digest(raw):
    return 'sha256:' + hashlib.sha256(raw).hexdigest()


def archive(rows, fmt=tarfile.PAX_FORMAT):
    output = BytesIO()
    with tarfile.open(fileobj=output, mode='w', format=fmt) as tar:
        for name, content in rows:
            info = tarfile.TarInfo(name)
            if isinstance(content, str):
                info.type = content.encode()
                info.mode = 0o755
                if info.issym() or info.islnk():
                    info.linkname = 'unrelated'
                tar.addfile(info)
            else:
                info.size = len(content)
                tar.addfile(info, BytesIO(content))
    return output.getvalue()


def pack(raw):
    wire = gzip.compress(raw, mtime=0)
    return wire, Layer(digest(wire), len(wire), digest(raw))


def scan(rows, state=Overlay(), role='golang'):
    wire, desc = pack(archive(rows))
    return scan_layer(BytesIO(wire), desc, state, role=role)


class Chunked(BytesIO):
    def read(self, n=-1):
        if not 0 < n <= 65536:
            raise AssertionError('unbounded read')
        return super().read(min(n, 13))


class Reader(unittest.TestCase):
    def test_one_pass_and_immutable_snapshot(self):
        wire, desc = pack(archive([('./etc/', '5'), ('bin', '2')] + ASSETS))
        state = scan_layer(Chunked(wire), desc, Overlay(), role='golang')
        self.assertEqual(final_assets(state), dict(ASSETS))
        copy = final_assets(state)
        copy.clear()
        self.assertEqual(final_assets(state), dict(ASSETS))
        failed = bytearray(wire)
        failed[-1] ^= 1
        with self.assertRaises(ValueError):
            scan_layer(BytesIO(failed), desc, state, role='golang')
        self.assertEqual(final_assets(state), dict(ASSETS))

    def test_stream_bound_and_asset_metadata(self):
        from unittest.mock import patch
        rows = [('unrelated', b'z' * (1 << 18))] + ASSETS
        self.assertEqual(final_assets(scan(rows)), dict(ASSETS))
        with patch('native_oci_layer_reader.MAX_RAW', 1 << 17), self.assertRaises(ValueError):
            scan(rows)
        for key, value in [('mode', 0o666), ('uid', 42), ('gid', 42)]:
            output = BytesIO()
            with tarfile.open(fileobj=output, mode='w') as tar:
                info = tarfile.TarInfo(GO)
                setattr(info, key, value)
                info.size = 1
                tar.addfile(info, BytesIO(b'x'))
            wire, desc = pack(output.getvalue())
            with self.assertRaises(ValueError):
                scan_layer(BytesIO(wire), desc, Overlay(), role='golang')

    def test_changed_descriptor_or_readback(self):
        wire, desc = pack(archive(ASSETS))
        for wrong in (desc._replace(size=True), desc._replace(size=len(wire)+1),
                      desc._replace(size=len(wire)-1), desc._replace(digest=digest(b'bad')),
                      desc._replace(diff_id=digest(b'bad'))):
            with self.assertRaises(ValueError):
                scan_layer(BytesIO(wire), wrong, Overlay(), role='golang')
        with self.assertRaises(ValueError):
            scan_layer(BytesIO(wire + b'!'), desc, Overlay(), role='golang')

    def test_no_concatenation_truncation_or_junk_even_if_wire_matches(self):
        wire, desc = pack(archive(ASSETS))
        for bad in (wire[:-1], wire[1:], wire + b'\0', wire + b'!', wire + gzip.compress(b'')):
            with self.assertRaises(ValueError):
                scan_layer(BytesIO(bad), Layer(digest(bad), len(bad), desc.diff_id),
                           Overlay(), role='golang')

    def test_no_hidden_tar_or_broken_end(self):
        raw = archive(ASSETS)
        for bad in (raw + raw, raw + b'!', raw[:7*512], raw[:6*512], raw[:6*512] + b'x'*1024):
            wire, desc = pack(bad)
            with self.assertRaises(ValueError):
                scan_layer(BytesIO(wire), desc, Overlay(), role='golang')

    def test_whiteout_only_masks_lower_entries(self):
        prior = scan(ASSETS)
        for mask in ('usr/local/go/.wh.LICENSE', 'usr/.wh.local', 'usr/.wh..wh..opq',
                     '.wh.usr', '.wh..wh..opq'):
            with self.subTest(mask=mask):
                state = scan([(mask, b'')], prior)
                with self.assertRaises(ValueError):
                    final_assets(state)
                self.assertEqual(final_assets(prior), dict(ASSETS))
                for rows in [[(mask, b''), (GO, b'new')], [(GO, b'new'), (mask, b'')]]:
                    result = dict(scan(rows, prior).assets)
                    self.assertEqual(result[GO], b'new')
                    if mask in ('usr/.wh..wh..opq', '.wh.usr', '.wh..wh..opq'):
                        self.assertNotIn(COPY, result)
                    if mask == '.wh..wh..opq':
                        self.assertNotIn(CA, result)

    def test_opaque_sibling_and_replacement(self):
        prior = scan(ASSETS)
        state = scan([('usr/local/share/.wh..wh..opq', b''), (CA, b'new')], prior)
        self.assertEqual(final_assets(state), dict(ASSETS + [(CA, b'new')]))

    def test_reject_ambiguous_or_unsafe_members(self):
        cases = [[(GO, b'a'), ('./' + GO, b'b')], [(GO, b'')], [(GO, '1')], [(GO, '2')],
                 [('usr/local', '2')], [('etc/ssl', b'file')], [('etc/../' + GO, b'a')],
                 [('/' + GO, b'a')], [(GO + '/child', b'a')], [('usr/.wh.local', '2')],
                 [('usr/.wh.local', b'not empty')], [('usr/.wh.', b'')], [(GO + '/.wh.file', b'')],
                 [('usr/.wh..wh.fake', b'')]]
        for rows in cases:
            with self.subTest(member=rows[0][0]), self.assertRaises(ValueError):
                scan(rows)

    def test_debian_paths_and_roles(self):
        state = scan([('usr/local/bin/', '5'), ('var/lib/', '5'), ('bin', '2')], role='debian')
        with self.assertRaises(ValueError):
            final_assets(state)
        with self.assertRaises(ValueError):
            scan(ASSETS, state)
        for name in ('var/lib', 'var/lib/happy', 'usr/local/bin', 'usr/share/doc/happy',
                     'etc/ssl/certs', 'usr/local/libexec/happy', 'usr/local/bin/happy'):
            with self.assertRaises(ValueError):
                scan([(name, '2')], role='debian')

    def test_unrelated_extended_names(self):
        for fmt in (tarfile.GNU_FORMAT, tarfile.PAX_FORMAT):
            wire, desc = pack(archive([('x'*160, b'other')] + ASSETS, fmt))
            state = scan_layer(BytesIO(wire), desc, Overlay(), role='golang')
            self.assertEqual(final_assets(state), dict(ASSETS))


    def test_offline_blob_directory_binds_digest_name_and_regular_file(self):
        wire, desc = pack(archive([('usr/local/bin/', '5'), ('var/lib/', '5')]))
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp).resolve()
            local = directory / desc.digest.removeprefix('sha256:')
            local.write_bytes(wire)
            self.assertEqual(verify_directory(directory, 'debian', (desc,)).layers, 1)
            target = directory / 'alias-target'
            local.rename(target)
            local.symlink_to(target)
            with self.assertRaises(OSError):
                verify_directory(directory, 'debian', (desc,))
            local.unlink()
            local.write_bytes(wire[:-1])
            with self.assertRaises(ValueError):
                verify_directory(directory, 'debian', (desc,))


if __name__ == '__main__':
    unittest.main()
