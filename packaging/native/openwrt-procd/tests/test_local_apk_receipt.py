"""Read a retained APK through the CLI with a synthetic, offline tool boundary."""
import contextlib
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from test_current_apk_readback import apk, executable, shape


class LocalAPKReceipt(unittest.TestCase):
    def run_case(self, target, fault=None):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tool = root / "host/bin/apk"
            tool.parent.mkdir(parents=True)
            tool.write_bytes(b"never executed")
            tool.chmod(0o700)
            binary, public, package = (root / name for name in ("happy", "operator.pub", "old.apk"))
            binary.write_bytes(executable(62 if target == "linux-amd64" else 183))
            public.write_bytes(b"synthetic public input")
            package.write_bytes(b"retained package fixture")
            package.chmod(0o400)
            digest = lambda path: hashlib.sha256(path.read_bytes()).hexdigest()
            approved = digest(package)
            version = "1.1.2-r7"
            staged = root / "profile"
            apk.stage_payload(binary, digest(binary), staged, target)
            raw = shape(target, version, fault,
                        package_list=(staged / "lib/apk/packages/happy.list").read_bytes(),
                        staged_docs={p.relative_to(staged).as_posix(): p.read_bytes()
                                     for p in (staged / "usr/share/doc/happy").rglob("*") if p.is_file()})
            seen = []

            def verify(argv, **kwargs):
                self.assertEqual(argv[0], str(tool))
                self.assertEqual(argv[-2], "verify")
                self.assertIn("--no-network", argv)
                self.assertEqual(argv[argv.index("--repositories-file") + 1], "/dev/null")
                keys = Path(argv[argv.index("--keys-dir") + 1])
                self.assertEqual([x.read_bytes() for x in keys.iterdir()], [public.read_bytes()])
                fd, = kwargs["pass_fds"]
                self.assertEqual(argv[-1], f"/proc/self/fd/{fd}")
                self.assertEqual(digest(Path(argv[-1])), approved)
                seen.append(fd)
                if fault == "signature":
                    raise subprocess.CalledProcessError(1, argv)

            def dump(argv, env, fd):
                self.assertEqual(seen, [fd])
                self.assertEqual(argv[-4:], ["adbdump", "--format", "json", f"/proc/self/fd/{fd}"])
                self.assertIn("--no-network", argv)
                if fault == "replaced":
                    package.rename(root / "prior.apk")
                    package.write_bytes(b"retained package fixture")
                return raw

            argv = ["build-signed-apk.py", "--verify-local-apk", "--apk", str(package),
                    "--apk-sha256", "0" * 64 if fault == "package" else approved,
                    "--binary", str(binary), "--sha256", "0" * 64 if fault == "binary" else digest(binary),
                    "--public-key", str(public), "--public-key-sha256",
                    "0" * 64 if fault == "public" else digest(public),
                    "--version", version, "--target", target, "--imagebuilder-host", str(root / "host")]
            out = io.StringIO()
            with mock.patch.object(sys, "argv", argv), mock.patch.object(apk.subprocess, "run", side_effect=verify), \
                 mock.patch.object(apk, "bounded_adbdump", side_effect=dump), \
                 mock.patch.object(apk, "read_signing_key", side_effect=AssertionError("no signing")), \
                 contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                if fault:
                    with self.assertRaises(SystemExit) as result:
                        apk.main()
                    self.assertEqual(result.exception.code, 1)
                    self.assertEqual(out.getvalue(), "")
                    self.assertEqual(len(seen), 0 if fault in {"package", "binary", "public"} else 1)
                    return
                apk.main()
            receipt = json.loads(out.getvalue())
            self.assertEqual(receipt["localFileQ1"], "Q1qqqqqqqqqqqqqqqqqqqqqqqqqqo=")
            self.assertEqual(receipt["initSha256"], digest(apk.ROOT / "files/happy.init"))
            self.assertEqual(receipt["binarySha256"], digest(binary))
            self.assertEqual(receipt["packageSha256"], approved)
            self.assertEqual(receipt["target"], target)
            self.assertEqual(receipt["version"], version)
            self.assertEqual(package.stat().st_mode & 0o777, 0o400)

    def test_verified_local_package_both_targets(self):
        for target in apk.APK_ARCH:
            with self.subTest(target=target):
                self.run_case(target)

    def test_no_receipt_on_mismatch(self):
        for fault in ("package", "binary", "public", "signature", "wrong-arch", "wrong-version",
                      "wrong-init", "wrong-helper-hash", "wrong-config", "script", "replaced"):
            with self.subTest(fault=fault):
                self.run_case("linux-amd64", fault)
