"""Offline retained IPK command, with synthetic usign boundary only."""
import contextlib
import gzip
import hashlib
import io
import json
import runpy
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from test_signed_ipk import ipk, executable, members


class RetainedIPK(unittest.TestCase):
    def check(self, fault=None, restore=False, target='linux-amd64', manifest=False):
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
            arm = target == "linux-arm64"
            program.write_bytes(executable(183 if arm else 62))
            public.write_bytes(b"non-key fixture")
            digest = lambda data: hashlib.sha256(data).hexdigest()
            native = digest(program.read_bytes())
            version = "1.0.0-r3"
            raw, index = ipk.make_ipk(program, native, version, target)
            (feed / "Packages.gz").write_bytes(gzip.compress(index))
            (feed / "Packages.sig").write_bytes(b"test signature")
            if fault == "different-copy":
                # Even a matching package next to the index must not substitute
                # for the specifically selected offline copy.
                (feed / ipk.index_selection(index, target)[0]).write_bytes(raw)
                raw += b"changed copy"
            retained.write_bytes(raw)
            retained.chmod(0o400)
            approved = digest(raw)

            if manifest:
                # Canonical original producer document, not a second receipt derived on restore.
                name = ipk.index_selection(index, target)[0]
                artifacts = {name: approved, "Packages.gz": digest((feed/"Packages.gz").read_bytes()),
                             "Packages.sig": digest((feed/"Packages.sig").read_bytes())}
                original = dict(format="happy-openwrt-24.10-signed-opkg-feed-v1",
                                architecture=ipk.opkg_arch(target), version=version,
                                binarySha256=native, operatorPublicKeySha256=digest(public.read_bytes()),
                                deviceQualification="not-run", artifacts=artifacts)
                if fault == "foreign":
                    original["binarySha256"] = "f"*64
                if fault == "compressed":
                    artifacts["Packages.gz"] = "a"*64
                raw_manifest = (json.dumps(original, sort_keys=True, indent=2)+"\n").encode()
                if fault != "missing":
                    (feed/"manifest.json").write_bytes(raw_manifest)
                manifest_pin = digest(raw_manifest)

            output = root / "restored"
            if fault == "occupied":
                output.mkdir()
            if fault == "in-feed":
                feed.chmod(0o700)
                output = feed / "restored"
            if fault == "public-parent":
                root.chmod(0o755)
            if fault == "alias":
                output.symlink_to(feed)

            def usign(argv, **kw):
                self.assertEqual(argv[0:2], [str(tool), "-V"])
                self.assertEqual(Path(argv[argv.index("-m") + 1]).read_bytes(), index)
                self.assertEqual(Path(argv[argv.index("-p") + 1]).read_bytes(), public.read_bytes())
                self.assertEqual(Path(argv[argv.index("-x") + 1]).read_bytes(), b"test signature")
                if restore and run.call_count == 2:
                    self.assertFalse(output.exists())
                    if fault == "raced":
                        output.mkdir()
                    if fault == "late-material":
                        retained.rename(root / "moved.ipk")
                    if fault == "replaced-manifest":
                        (feed/"manifest.json").rename(root/"moved.json")
                        (feed/"manifest.json").write_bytes(raw_manifest)
                    if fault == "readback":
                        raise subprocess.CalledProcessError(1, argv)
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
            if restore:
                argv[1] = "--restore-retained-feed"
                argv.extend(("--output", str(output)))
                if manifest:
                    argv.extend(("--manifest-sha256","f"*64 if fault == "wrong-pin" else manifest_pin))
                    if fault == "repeat-pin":
                        argv.append("--manifest-sha256="+manifest_pin)
                if fault == "repeat":
                    argv.append("--version=" + version)
            targets = ["--target", target] if arm else []
            if fault == "wrong-target":
                targets = ["--target", "linux-amd64" if arm else "linux-arm64"]
            if fault == "repeat-target":
                targets = ["--target", target] * 2
            argv.extend(targets)
            out = io.StringIO()
            with patch.object(sys, "argv", argv), patch.object(ipk.subprocess, "run", side_effect=usign) as run, \
                 patch.object(ipk.APK, "read_signing_key", side_effect=AssertionError("no signing")), \
                 contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                if fault:
                    with self.assertRaises(SystemExit) as error:
                        ipk.main()
                    self.assertEqual(error.exception.code, 2 if fault in ('repeat', 'repeat-target', 'repeat-pin') else 1)
                    self.assertEqual(out.getvalue(), "")
                    if restore:
                        if fault in ("occupied", "raced"):
                            self.assertEqual(list(output.iterdir()), [])
                        elif fault == "alias":
                            self.assertTrue(output.is_symlink())
                        else:
                            self.assertFalse(output.exists())
                    return
                ipk.main()
                self.assertEqual(run.call_count, 2 if restore else 1)
                if restore:
                    expected = {"Packages.gz": (feed / "Packages.gz").read_bytes(),
                                "Packages.sig": b"test signature", ipk.index_selection(index, target)[0]: raw}
                    if manifest:
                        expected["manifest.json"] = raw_manifest
                    self.assertEqual({p.name: p.read_bytes() for p in output.iterdir()}, expected)
                    self.assertEqual(output.stat().st_mode & 0o777, 0o700)
                    for path in output.iterdir():
                        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
                        self.assertEqual(path.stat().st_nlink, 1)
                    replay = io.StringIO()
                    with patch.object(sys, "argv", [argv[0], "--verify", "--feed", str(output), *argv[4:10], *targets]), \
                         contextlib.redirect_stdout(replay):
                        ipk.main()
                    self.assertEqual(json.loads(replay.getvalue())["packageSha256"], approved)
                    self.assertEqual(run.call_count, 3)
                    if manifest:
                        read = runpy.run_path(str(ipk.ROOT/"build-native-ipks.py"))["checked_feed"]
                        checked = read(output, host, public, digest(public.read_bytes()), target,
                                       version, native, approved, [])
                        self.assertEqual(checked["manifestSha256"], manifest_pin)
                        self.assertEqual(run.call_count, 4)
            receipt = json.loads(out.getvalue())
            arch = "aarch64_generic" if arm else "x86_64"
            self.assertEqual(receipt["target"], target)
            self.assertEqual(receipt["package"], f"happy_1.0.0-r3_{arch}.ipk")
            self.assertEqual(receipt["packageSha256"], approved)
            self.assertEqual(receipt["binarySha256"], native)
            self.assertEqual(receipt["signedIndexSha256"], digest(index))
            self.assertEqual(receipt["initSha256"], digest((ipk.ROOT / "files/happy.init").read_bytes()))
            data = members(members(raw)["data.tar.gz"][0])
            self.assertEqual(receipt["readerSha256"], digest(data[ipk.STAGE.UCI_HELPER][0]))
            self.assertEqual(receipt["installedManifestSha256"],
                             digest(data["usr/share/doc/happy/manifest.json"][0]))
            self.assertNotIn("localFileQ1", receipt)
            self.assertEqual(retained.stat().st_mode & 0o777, 0o400)
            self.assertEqual(sorted(p.name for p in feed.iterdir()),
                             ["Packages.gz", "Packages.sig"] + (["manifest.json"] if manifest else []))

    def test_retained_manifest_matches_native_pair_reader(self):
        for target in ("linux-amd64", "linux-arm64"):
            with self.subTest(target=target):
                self.check(restore=True, target=target, manifest=True)

    def test_retained_manifest_requires_pinned_unchanged_original(self):
        for fault in ("wrong-pin", "foreign", "missing", "compressed", "replaced-manifest", "repeat-pin"):
            with self.subTest(fault=fault):
                self.check(fault, restore=True, manifest=True)

    def test_reassemble_for_normal_opkg_feed_verification(self):
        self.check(restore=True)

    def test_no_feed_on_refusal_or_output_conflict(self):
        for fault in ("key", "version", "signature", "package", "native", "different-copy",
                      "replaced-index", "occupied", "alias", "raced", "readback", "late-material",
                      "in-feed", "public-parent", "repeat"):
            with self.subTest(fault=fault):
                self.check(fault, restore=True)

    def test_exact_copy_with_separate_signed_index(self):
        self.check()

    def test_mismatch_never_returns_an_install_identity(self):
        for fault in ("key", "package", "native", "version", "signature", "different-copy", "replaced-index"):
            with self.subTest(fault=fault):
                self.check(fault)

    def test_arm64_retained_feed_and_target_refusals(self):
        for restore in (False, True):
            self.check(target="linux-arm64", restore=restore)
            for target in ("linux-amd64", "linux-arm64"):
                for fault in ("wrong-target", "repeat-target", "native", "package", "key"):
                    with self.subTest(restore=restore, target=target, fault=fault):
                        self.check(fault, restore=restore, target=target)
