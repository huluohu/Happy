"""Synthetic signing boundary; exercise the real feed on a private filesystem."""
import gzip
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from test_signed_ipk import executable, ipk


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


class FeedPublication(unittest.TestCase):
    def build(self, fault=None):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            host = root / "host"
            tool = host / "bin/usign"
            tool.parent.mkdir(parents=True)
            tool.write_bytes(b"never executed")
            tool.chmod(0o700)
            binary, public, out = (root / name for name in ("happy", "public", "feed"))
            binary.write_bytes(executable(62))
            public.write_bytes(b"fixture only")
            approved = digest(binary.read_bytes())
            version = "1.0.0-r1"
            package, index = ipk.make_ipk(binary, approved, version)
            filename = ipk.index_selection(index)[0]
            calls = []

            def usign(argv, **kwargs):
                calls.append(argv[1])
                self.assertEqual(argv[0], str(tool))
                self.assertEqual(Path(argv[argv.index("-m")+1]).read_bytes(), index)
                signature = Path(argv[argv.index("-x")+1])
                if argv[1] == "-S":
                    signature.write_bytes(b"test signature")
                    return
                self.assertEqual(argv[1], "-V")
                self.assertEqual(Path(argv[argv.index("-p")+1]).read_bytes(), public.read_bytes())
                self.assertEqual(signature.read_bytes(), b"test signature")
                if len(calls) == 3:
                    self.assertFalse(out.exists())
                    if fault == "refused":
                        raise subprocess.CalledProcessError(1, argv)
                    if fault == "race":
                        out.mkdir()
                    if fault == "changed":
                        manifest, = root.glob(".happy-opkg-*/feed/manifest.json")
                        manifest.write_bytes(b"changed")

            sync = os.fsync

            def fsync(fd):
                if fault == "partial":
                    self.assertFalse(out.exists(), "final feed visible before first file is durable")
                    raise OSError("fixture interruption")
                sync(fd)

            with patch.object(ipk.APK, "read_signing_key", return_value=b"not a signing key"), \
                    patch.object(ipk.subprocess, "run", side_effect=usign), patch.object(os, "fsync", side_effect=fsync):
                args = binary, approved, version, host, root/"unused", public, out
                if fault:
                    with self.assertRaises((OSError, ValueError, subprocess.CalledProcessError)):
                        ipk.build(*args)
                    if fault == "race":
                        self.assertEqual(list(out.iterdir()), [])
                    else:
                        self.assertFalse(out.exists())
                    return
                self.assertEqual(ipk.build(*args), digest(package))
            data = {path.name:path.read_bytes() for path in out.iterdir()}
            self.assertEqual(set(data), {filename, "Packages.gz", "Packages.sig", "manifest.json"})
            manifest = json.loads(data.pop("manifest.json"))
            self.assertEqual(manifest["artifacts"], {k:digest(v) for k,v in data.items()})
            self.assertEqual(data[filename], package)
            self.assertEqual(data["Packages.gz"][:10], bytes.fromhex("1f8b08000000000002ff"))
            self.assertEqual(gzip.decompress(data["Packages.gz"]), index)
            self.assertEqual(calls, ["-S", "-V", "-V"])

    def test_first_publication_has_stable_index_header_and_reverified_disk_feed(self):
        self.build()

    def test_no_partial_or_unconfirmed_feed_and_no_overwrite(self):
        for fault in ("partial", "refused", "race", "changed"):
            with self.subTest(fault=fault):
                self.build(fault)
