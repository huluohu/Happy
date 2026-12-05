#!/usr/bin/env python3
"""Defensive format tests for the read-only Docker cp backup path."""
from importlib.util import spec_from_file_location, module_from_spec
from io import BytesIO
from pathlib import Path
import tarfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = spec_from_file_location("archive_data", ROOT / "docker/archive-regional-data.py")
driver = module_from_spec(spec)
spec.loader.exec_module(driver)
check_spec = spec_from_file_location("verify", ROOT / "docker/verify-cold-backup.py")
verifier = module_from_spec(check_spec)
check_spec.loader.exec_module(verifier)
FILE = ("happy/state.json", tarfile.REGTYPE, b"fixture state bytes")
DIR = ("happy", tarfile.DIRTYPE, b"")


def raw(entries, *, fmt=tarfile.USTAR_FORMAT):
    data = BytesIO()
    with tarfile.open(fileobj=data, mode="w", format=fmt) as t:
        for name, kind, payload in entries:
            h = tarfile.TarInfo(name)
            h.type, h.mode, h.uid, h.gid = kind, 0o700 if kind == tarfile.DIRTYPE else 0o600, 10001, 10001
            h.size = len(payload)
            if fmt == tarfile.PAX_FORMAT:
                h.pax_headers = {"mtime": "10.5"}
            t.addfile(h, BytesIO(payload) if kind == tarfile.REGTYPE else None)
    return data.getvalue()


class RegionalDataArchive(unittest.TestCase):
    def test_existing_restore_format(self):
        f = BytesIO()
        driver.normalized_cp_archive(BytesIO(raw([DIR, FILE])), f)
        f.seek(0)
        self.assertIn("state_entry=present", verifier.cold_volume_layout(f))
        f.seek(0)
        with tarfile.open(fileobj=f) as t:
            info = t.getmember("./state.json")
            self.assertEqual((info.uid, info.gid, info.mode), (10001, 10001, 0o600))
            self.assertEqual(t.extractfile(info).read(), FILE[2])

    def test_refuses_non_volume_shape(self):
        with_root = [DIR, FILE]
        for data in [
                raw([("elsewhere", tarfile.DIRTYPE, b""), FILE]),
                raw([DIR, ("external/config", tarfile.REGTYPE, b"secret")]),
                raw([DIR, ("happy/../secret", tarfile.REGTYPE, b"secret")]),
                raw([DIR, ("happy/config", tarfile.SYMTYPE, b"")]),
                raw([DIR, ("happy/config", tarfile.LNKTYPE, b"")]),
                raw(with_root + [FILE]),
                raw(with_root + [("happy/deep/note", tarfile.REGTYPE, b"missing parent")]),
                raw(with_root, fmt=tarfile.PAX_FORMAT),
                raw(with_root) + raw(with_root),
                raw(with_root)[:1024],
        ]:
            with self.subTest(size=len(data), tail=data[1024:1030]):
                with self.assertRaises((ValueError, OSError, tarfile.TarError)):
                    driver.normalized_cp_archive(BytesIO(data), BytesIO())


if __name__ == "__main__":
    unittest.main()
