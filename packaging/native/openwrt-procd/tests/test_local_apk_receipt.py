"""Read a retained APK through the CLI with a synthetic, offline tool boundary."""
import base64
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
    def run_case(self, target, fault=None, *, retain=False, repository=False):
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
            index, repo_key = root / "packages.adb", root / "repo.pub"
            index.write_bytes(b"signed repository fixture")
            repo_key.write_bytes(b"independent synthetic index public key")
            row = dict(json.loads(raw)["info"], hashes="1" * 64, **{"file-size": package.stat().st_size})
            calls = []
            seen = []
            destination = root/"retained"
            if fault == "occupied":
                destination.mkdir()
            if fault == "unsafe":
                root.chmod(0o755)

            def verify(argv, **kwargs):
                self.assertEqual(argv[0], str(tool))
                if repository and ("mkndx" in argv or Path(argv[-1]).read_bytes() == index.read_bytes()):
                    self.assertIn("--no-network", argv)
                    self.assertEqual(argv[argv.index("--repositories-file") + 1], "/dev/null")
                    self.assertEqual(argv[-1], f"/proc/self/fd/{kwargs['pass_fds'][0]}")
                    keys = Path(argv[argv.index("--keys-dir") + 1])
                    if "mkndx" in argv:
                        self.assertEqual(argv[-6:-2], ["mkndx", "--hash", "sha256", "--output"])
                        self.assertEqual([x.read_bytes() for x in keys.iterdir()], [public.read_bytes()])
                        self.assertEqual(digest(Path(argv[-1])), approved)
                        Path(argv[-2]).write_bytes(b"private comparison")
                        if fault == "late-package":
                            package.rename(root / "previous.apk")
                            package.write_bytes((root / "previous.apk").read_bytes())
                        calls.append("regenerate")
                        return
                    self.assertEqual(argv[-2], "verify")
                    self.assertEqual([x.read_bytes() for x in keys.iterdir()], [repo_key.read_bytes()])
                    calls.append("index")
                    if fault == "index-signature" or (fault == "second-index" and len(seen) == 2):
                        raise subprocess.CalledProcessError(1, argv)
                    return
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

            def dump(argv, env, fd, **kwargs):
                if repository and Path(argv[-1]).read_bytes() != package.read_bytes():
                    self.assertIn("--no-network", argv)
                    self.assertEqual(argv[-4:], ["adbdump", "--format", "json", f"/proc/self/fd/{fd}"])
                    if Path(argv[-1]).read_bytes() == b"private comparison":
                        calls.append("compare")
                        return json.dumps({"packages": [row]}).encode()
                    self.assertEqual(calls, ["index", "regenerate", "compare"] * (len(seen)-1) + ["index"])
                    if retain and len(seen) == 2:
                        if fault == "raced":
                            self.assertEqual(list(destination.iterdir()), [])
                        else:
                            self.assertFalse(destination.exists())
                        copied, = root.glob(".happy-retain-*/pair/packages.adb")
                        self.assertTrue(Path(argv[-1]).samefile(copied))
                        if fault == "late-index":
                            copied.write_bytes(b"changed")
                        if fault == "late-original":
                            index.rename(root / "old-index")
                            index.write_bytes((root / "old-index").read_bytes())
                        if fault == "late-index-key":
                            repo_key.rename(root / "old-key")
                            repo_key.write_bytes((root / "old-key").read_bytes())
                    if fault != "late-index":
                        self.assertEqual(Path(argv[-1]).read_bytes(), index.read_bytes())
                    if fault == "index-swap":
                        index.rename(root / "saved")
                        index.write_bytes((root / "saved").read_bytes())
                    changes = {"other": {"name": "other"}, "local-only": {"hashes": "a" * 40},
                               "suffix": {"hashes": "1" * 63 + "2"}, "size": {"file-size": 7},
                               "arch": {"arch": "other"}, "version": {"version": "1.1.2-r8"},
                               "scope": {"provides": ["other"]}, "origin": {"origin": "other"}}
                    rows = [dict(row, **changes.get(fault, {}))]
                    if fault == "duplicate":
                        rows.append(row)
                    if fault == "duplicate-json":
                        return b'{"packages": [], "packages": []}'
                    return json.dumps({"packages": rows, "description": "fixture"}).encode()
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
            if repository:
                argv[1] = "--verify-repository-apk"
                argv.extend(["--index", str(index), "--index-sha256",
                             "f"*64 if fault == "index-pin" else digest(index),
                             "--index-public-key", str(repo_key), "--index-public-key-sha256",
                             "f"*64 if fault == "key-pin" else digest(repo_key)])
                if fault == "repeat":
                    argv.extend(["--index", str(index)])
            if retain:
                argv[1] = "--retain-repository-apk" if repository else "--retain-local-apk"
                argv.extend(["--output", str(destination)])
                if fault == "repeat":
                    argv.extend(["--target", target])
            def readback_command(retained):
                replay = argv[:-2]
                replay[1] = "--verify-retained-repository-apk" if repository else "--verify-retained-local-apk"
                for flag in ("--apk", "--binary") + (("--index",) if repository else ()):
                    pos = replay.index(flag)
                    del replay[pos:pos+2]
                return replay + ["--retained-directory", str(retained)]

            def verify_readback(receipt):
                # Original APK/ELF/index are now offline. Only the fixed
                # closed directory and separately pinned public trust remain.
                before = {p.name:(p.lstat(), p.read_bytes()) for p in destination.iterdir()}
                expected = dict(receipt, retainedDirectoryVerified=True, originalInvocationVerified=False)
                with mock.patch.object(sys, "argv", readback_command(destination)), \
                     mock.patch.object(apk.subprocess, "run", side_effect=verify), \
                     mock.patch.object(apk, "bounded_adbdump", side_effect=dump), \
                     mock.patch.object(apk, "read_signing_key", side_effect=AssertionError("no signing")), \
                     contextlib.redirect_stdout(io.StringIO()) as report:
                    apk.main()
                    self.assertEqual(json.loads(report.getvalue()), expected)
                self.assertEqual({p.name:(p.lstat()[1:7], p.read_bytes()) for p in destination.iterdir()},
                                 {n:(st[1:7], body) for n, (st, body) in before.items()})
                extra = destination/"unexpected"
                extra.touch(mode=0o600)
                with mock.patch.object(sys, "argv", readback_command(destination)), \
                     mock.patch.object(apk.subprocess, "run", side_effect=AssertionError("unexpected verification")), \
                     contextlib.redirect_stdout(io.StringIO()) as report, \
                     contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as denied:
                    apk.main()
                self.assertEqual((denied.exception.code, report.getvalue()), (1, ""))
                self.assertTrue(extra.is_file())
                extra.unlink()
                if not repository:
                    def replace_after_proof(args, *, scratch_dir):
                        proof = original(args, scratch_dir=scratch_dir)
                        retired = root/"same-bytes-original"
                        (destination/"happy").rename(retired)
                        copy = destination/"happy"
                        copy.write_bytes(retired.read_bytes())
                        copy.chmod(0o600)
                        return proof

                    original = apk.verify_local_apk
                    with mock.patch.object(sys, "argv", readback_command(destination)), \
                         mock.patch.object(apk, "verify_local_apk", side_effect=replace_after_proof), \
                         mock.patch.object(apk.subprocess, "run", side_effect=verify), \
                         mock.patch.object(apk, "bounded_adbdump", side_effect=dump), \
                         contextlib.redirect_stdout(io.StringIO()) as report, \
                         contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as denied:
                        apk.main()
                    self.assertEqual((denied.exception.code, report.getvalue()), (1, ""))
                    self.assertEqual((destination/"happy").read_bytes(), before["happy"][1])
                    self.assertEqual(len(seen), 4)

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
                    if repository:
                        if retain:
                            if fault in {"occupied", "raced"}:
                                self.assertEqual(list(destination.iterdir()), [])
                            else:
                                self.assertFalse(destination.exists())
                            if fault in {"late-original", "late-index", "late-index-key", "second-index"}:
                                self.assertEqual(len(seen), 2)
                                self.assertEqual(calls.count("index"), 2)
                        if fault in ("index-pin", "key-pin", "index-signature", "signature", "repeat"):
                            self.assertNotIn("regenerate", calls)
                        if fault in ("suffix", "scope", "origin"):
                            self.assertEqual(calls, ["index", "regenerate", "compare"])
                        return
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
                expected = {"happy.apk":package.read_bytes(), "happy":binary.read_bytes()}
                if repository:
                    expected["packages.adb"] = index.read_bytes()
                self.assertEqual({p.name:p.read_bytes() for p in destination.iterdir()}, expected)
                for p in destination.iterdir():
                    self.assertEqual(p.stat().st_mode & 0o777, 0o600)
                    self.assertEqual(p.stat().st_nlink, 1)
            receipt = json.loads(out.getvalue())
            if repository:
                self.assertNotIn("localFileQ1", receipt)
                self.assertEqual(receipt["repositoryQ1"], "Q1" + base64.b64encode(bytes.fromhex("1"*40)).decode())
                self.assertEqual(receipt["indexSha256"], digest(index))
                self.assertEqual(receipt["packageSha256"], approved)
                self.assertEqual(receipt["indexPublicKeySha256"], digest(repo_key))
                self.assertEqual(calls, ["index", "regenerate", "compare"] * (2 if retain else 1))
                if retain:
                    for p in (index, package, binary):
                        p.rename(root / ("old-" + p.name))
                    index, package, binary = (destination / name for name in ("packages.adb", "happy.apk", "happy"))
                    verify_readback(receipt)
                    self.assertEqual(calls, ["index", "regenerate", "compare"] * 3)
                return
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
                package, binary = destination/"happy.apk", destination/"happy"
                verify_readback(receipt)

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

    def test_repository_index_is_bound_to_the_exact_retained_package(self):
        for target in apk.APK_ARCH:
            with self.subTest(target=target):
                self.run_case(target, repository=True)

    def test_retain_repository_before_maintenance(self):
        for target in apk.APK_ARCH:
            with self.subTest(target=target):
                self.run_case(target, retain=True, repository=True)

    def test_retention_requires_stable_original_and_staged_repository(self):
        for fault in ("repeat", "index-pin", "key-pin", "signature", "index-signature", "suffix", "second-index",
                      "late-index", "late-original", "late-index-key", "occupied", "unsafe", "raced", "second", "source"):
            with self.subTest(fault=fault):
                self.run_case("linux-arm64", fault, retain=True, repository=True)

    def test_repository_mismatch_never_returns_local_identity(self):
        for fault in ("repeat", "index-pin", "key-pin", "signature", "index-signature", "index-swap", "late-package",
                      "other", "local-only", "suffix", "size", "arch", "version", "scope", "origin",
                      "duplicate", "duplicate-json"):
            with self.subTest(fault=fault):
                self.run_case("linux-arm64", fault, repository=True)
