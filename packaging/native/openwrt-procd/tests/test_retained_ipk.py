"""Offline retained IPK command, with synthetic usign boundary only."""
import contextlib
import gzip
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from test_signed_ipk import ipk, executable


class RetainedIPK(unittest.TestCase):
    def check(self, fault=None):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            feed = root / "archive"
            feed.mkdir()
            host = root / "host"
            tool = host / "bin/usign"
            tool.parent.mkdir(parents=True)
            tool.write_bytes(b"mock, never launched")
            tool.chmod(0o700)
            program, public, retained = (root / name for name in ("happy", "operator.pub", "prior.ipk"))
            program.write_bytes(executable(62))
            public.write_bytes(b"non-key fixture")
            digest = lambda data: hashlib.sha256(data).hexdigest()
            native = digest(program.read_bytes())
            version = "1.0.0-r3"
            raw, index = ipk.make_ipk(program, native, version)
            (feed / "Packages.gz").write_bytes(gzip.compress(index))
            (feed / "Packages.sig").write_bytes(b"test signature")
            if fault == "different-copy":
                # Even a matching package next to the index must not substitute
                # for the specifically selected offline copy.
                (feed / ipk.index_selection(index)[0]).write_bytes(raw)
                raw += b"changed copy"
            retained.write_bytes(raw)
            retained.chmod(0o400)
            approved = digest(raw)

            def usign(argv, **kw):
                self.assertEqual(argv[0:2], [str(tool), "-V"])
                self.assertEqual(Path(argv[argv.index("-m") + 1]).read_bytes(), index)
                self.assertEqual(Path(argv[argv.index("-p") + 1]).read_bytes(), public.read_bytes())
                self.assertEqual(Path(argv[argv.index("-x") + 1]).read_bytes(), b"test signature")
                if fault == "signature":
                    raise subprocess.CalledProcessError(1, argv)
                if fault == "replaced-index":
                    (feed / "Packages.gz").rename(root / "prior.gz")
                    (feed / "Packages.gz").write_bytes(gzip.compress(index))

            argv = ["build-signed-ipk-feed.py", "--verify-retained-ipk", "--feed", str(feed),
                    "--imagebuilder-host", str(host), "--public-key", str(public),
                    "--public-key-sha256", "0" * 64 if fault == "key" else digest(public.read_bytes()),
                    "--ipk", str(retained), "--ipk-sha256", "0" * 64 if fault == "package" else approved,
                    "--version", "1.0.0-r4" if fault == "version" else version,
                    "--binary-sha256", "0" * 64 if fault == "native" else native]
            out = io.StringIO()
            with patch.object(sys, "argv", argv), patch.object(ipk.subprocess, "run", side_effect=usign) as run, \
                 patch.object(ipk.APK, "read_signing_key", side_effect=AssertionError("no signing")), \
                 contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                if fault:
                    with self.assertRaises(SystemExit) as error:
                        ipk.main()
                    self.assertEqual(error.exception.code, 1)
                    self.assertEqual(out.getvalue(), "")
                    return
                ipk.main()
                run.assert_called_once()
            receipt = json.loads(out.getvalue())
            self.assertEqual(receipt["package"], "happy_1.0.0-r3_x86_64.ipk")
            self.assertEqual(receipt["packageSha256"], approved)
            self.assertEqual(receipt["binarySha256"], native)
            self.assertEqual(receipt["signedIndexSha256"], digest(index))
            self.assertEqual(receipt["initSha256"], digest((ipk.ROOT / "files/happy.init").read_bytes()))
            self.assertNotIn("localFileQ1", receipt)
            self.assertEqual(retained.stat().st_mode & 0o777, 0o400)
            self.assertEqual(sorted(p.name for p in feed.iterdir()), ["Packages.gz", "Packages.sig"])

    def test_exact_copy_with_separate_signed_index(self):
        self.check()

    def test_mismatch_never_returns_an_install_identity(self):
        for fault in ("key", "package", "native", "version", "signature", "different-copy", "replaced-index"):
            with self.subTest(fault=fault):
                self.check(fault)
