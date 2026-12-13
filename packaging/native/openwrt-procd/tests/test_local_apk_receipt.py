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
    def run_case(self, target, fault=None, *, retain=False):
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
            destination = root/"retained"
            if fault == "occupied":
                destination.mkdir()
            if fault == "unsafe":
                root.chmod(0o755)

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
                self.assertEqual(seen[-1], fd)
                if retain and len(seen) == 2:
                    self.assertFalse(destination.exists())
                    if fault == "second":
                        raise ValueError("staged signature metadata refused")
                    if fault == "raced":
                        destination.mkdir()
                    if fault == "source":
                        binary.rename(root/"previous")
                        binary.write_bytes((root/"previous").read_bytes())
                    if fault == "late":
                        copied, = root.glob(".happy-retain-*/pair/happy")
                        copied.write_bytes(b"late replacement")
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
            if retain:
                argv[1] = "--retain-local-apk"
                argv.extend(["--output", str(destination)])
                if fault == "repeat":
                    argv.extend(["--target", target])
            out = io.StringIO()
            with mock.patch.object(sys, "argv", argv), mock.patch.object(apk.subprocess, "run", side_effect=verify), \
                 mock.patch.object(apk, "bounded_adbdump", side_effect=dump), \
                 mock.patch.object(apk, "read_signing_key", side_effect=AssertionError("no signing")), \
                 contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                if fault:
                    with self.assertRaises(SystemExit) as result:
                        apk.main()
                    self.assertEqual(result.exception.code, 2 if fault == "repeat" else 1)
                    self.assertEqual(out.getvalue(), "")
                    count = 0 if fault in {"package", "binary", "public", "occupied", "unsafe", "repeat"} else 1
                    self.assertEqual(len(seen), 2 if fault in {"second", "raced", "late", "source"} else count)
                    if fault in {"occupied", "raced"}:
                        self.assertEqual(list(destination.iterdir()), [])
                    else:
                        self.assertFalse(destination.exists())
                    return
                apk.main()
            if retain:
                self.assertEqual(len(seen), 2)
                self.assertEqual(destination.stat().st_mode & 0o777, 0o700)
                self.assertEqual({p.name:p.read_bytes() for p in destination.iterdir()},
                                 {"happy.apk":package.read_bytes(), "happy":binary.read_bytes()})
                for p in destination.iterdir():
                    self.assertEqual(p.stat().st_mode & 0o777, 0o600)
                    self.assertEqual(p.stat().st_nlink, 1)
            receipt = json.loads(out.getvalue())
            self.assertEqual(receipt["localFileQ1"], "Q1qqqqqqqqqqqqqqqqqqqqqqqqqqo=")
            self.assertEqual(receipt["initSha256"], digest(apk.ROOT / "files/happy.init"))
            self.assertEqual(receipt["binarySha256"], digest(binary))
            self.assertEqual(receipt["packageSha256"], approved)
            self.assertEqual(receipt["target"], target)
            self.assertEqual(receipt["version"], version)
            self.assertEqual(package.stat().st_mode & 0o777, 0o400)
            if retain:
                # The retained pair alone can be reviewed once the original
                # product paths are offline. Public trust stays external.
                package.rename(root/"offline.apk")
                binary.rename(root/"offline-elf")
                replay = argv[:-2]
                replay[1] = "--verify-local-apk"
                replay[replay.index("--apk")+1] = str(destination/"happy.apk")
                replay[replay.index("--binary")+1] = str(destination/"happy")
                recorded = io.StringIO()
                with mock.patch.object(sys, "argv", replay), mock.patch.object(apk.subprocess, "run", side_effect=verify), \
                     mock.patch.object(apk, "bounded_adbdump", side_effect=dump), \
                     mock.patch.object(apk, "read_signing_key", side_effect=AssertionError("no signing")), \
                     contextlib.redirect_stdout(recorded):
                    apk.main()
                self.assertEqual(json.loads(recorded.getvalue()), receipt)
                self.assertEqual(len(seen), 3)

    def test_verified_local_package_both_targets(self):
        for target in apk.APK_ARCH:
            with self.subTest(target=target):
                self.run_case(target)

    def test_no_receipt_on_mismatch(self):
        for fault in ("package", "binary", "public", "signature", "wrong-arch", "wrong-version",
                      "wrong-init", "wrong-helper-hash", "wrong-config", "script", "replaced"):
            with self.subTest(fault=fault):
                self.run_case("linux-amd64", fault)

    def test_retain_local_pair_without_a_private_key(self):
        for target in apk.APK_ARCH:
            with self.subTest(target=target):
                self.run_case(target, retain=True)

    def test_no_partial_or_ambiguous_retention(self):
        for fault in ("occupied", "unsafe", "public", "binary", "package", "signature", "wrong-version",
                      "replaced", "second", "raced", "source", "late", "repeat"):
            with self.subTest(fault=fault):
                self.run_case("linux-arm64", fault, retain=True)
