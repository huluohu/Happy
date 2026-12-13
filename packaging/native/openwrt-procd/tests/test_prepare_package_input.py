"""Exercise the actual stage and package consumers, with small inert ELF bytes only."""
import gzip
import hashlib
import importlib.util
import os
from types import SimpleNamespace
from unittest import mock
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from test_stage import executable, stage

ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "prepare-package-input.py"
spec = importlib.util.spec_from_file_location("opkg", ROOT / "build-signed-ipk-feed.py")
ipk = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ipk)


def digest(data):
    return hashlib.sha256(data).hexdigest()


class Handoff(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name).resolve()
        self.output = self.root / "package-input"
        self.archive = self.root / "approved.tar.gz"
        self.elf = self.root / "source"

    def prepare(self, target="linux-amd64", prior=None):
        self.elf.write_bytes(executable(stage.MACHINES[target]))
        self.approved = digest(self.elf.read_bytes())
        stage.build(self.elf, self.approved, target, self.archive, upgrade_from=prior)
        self.packed = self.archive.read_bytes()

    def invoke(self, target="linux-amd64", approved=None, package=None, extra=()):
        return subprocess.run(
            [sys.executable, "-IB", str(CLI), "--archive", str(self.archive),
             "--archive-sha256", package or digest(self.archive.read_bytes()),
             "--target", target, "--sha256", approved or self.approved,
             "--output", str(self.output), *extra], capture_output=True, timeout=10)

    def consume(self, target):
        self.prepare(target)
        result = self.invoke(target)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(set(self.root.iterdir()), {self.archive, self.output, self.elf})
        self.assertEqual(self.output.read_bytes(), self.elf.read_bytes())
        self.assertEqual(self.output.stat().st_mode & 0o7777, 0o400)
        self.assertEqual(self.output.stat().st_nlink, 1)
        apkroot = self.root / "apk"
        ipk.APK.stage_payload(self.output, self.approved, apkroot, target)
        self.assertEqual((apkroot / "usr/sbin/happy").read_bytes(), self.elf.read_bytes())
        self.assertEqual((apkroot / "etc/config/happy").read_bytes(), (ROOT / "files/happy.config").read_bytes())
        package, index = ipk.make_ipk(self.output, self.approved, "1.0.0-r0", target)
        arch = "x86_64" if target == "linux-amd64" else "aarch64_generic"
        self.assertIn(f"Architecture: {arch}\n".encode(), index)
        self.assertEqual(ipk.index_selection(index, target)[0], f"happy_1.0.0-r0_{arch}.ipk")
        self.assertEqual(ipk.verified_payload(package, index, target)["usr/sbin/happy"][2], self.approved)
        other = "linux-arm64" if target == "linux-amd64" else "linux-amd64"
        with self.assertRaises(ValueError):
            ipk.make_ipk(self.output, self.approved, "1.0.0-r0", other)
        with self.assertRaises(ValueError):
            ipk.index_selection(index, other)
        with self.assertRaises(ValueError):
            ipk.verified_payload(package, index, other)

    def test_amd64_to_apk_and_ipk_inputs(self):
        self.consume("linux-amd64")

    def test_arm64_to_apk_and_ipk_inputs(self):
        self.consume("linux-arm64")

    def reject(self, **args):
        self.assertNotEqual(self.invoke(**args).returncode, 0)
        self.assertFalse(self.output.exists())

    def test_prior_binary_upgrade_is_not_installation(self):
        self.prepare(prior="a" * 64)
        self.reject()

    def test_mismatched_pins_and_architecture(self):
        self.prepare()
        self.reject(approved="a" * 64)
        self.reject(package="b" * 64)
        self.reject(target="linux-arm64")
        self.reject(extra=("--sha256", self.approved))

    def test_directory_changed_before_publication(self):
        self.prepare()
        spec = importlib.util.spec_from_file_location("handoff", CLI)
        handoff = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(handoff)
        args = SimpleNamespace(archive=self.archive, output=self.output, sha256=self.approved,
                               target="linux-amd64", archive_sha256=digest(self.packed))
        sync = os.fsync

        def change(fd):
            sync(fd)
            self.root.chmod(0o755)

        with mock.patch.object(os, "fsync", change), self.assertRaises(ValueError):
            handoff.prepare(args)
        self.assertEqual(set(self.root.iterdir()), {self.archive, self.elf})

    def test_even_approved_archive_must_match_current_complete_stage(self):
        self.prepare()
        raw = gzip.decompress(self.packed)
        for old, new in [(b"enabled '0'", b"enabled '1'"), (b"#!/bin/sh", b"#!/bad/sh"),
                         (b"import { cursor }", b"import { handle }"),
                         (b"not-run", b"changed")]:
            self.assertIn(old, raw)
            self.archive.write_bytes(gzip.compress(raw.replace(old, new, 1)))
            self.reject()
        for packed in [gzip.compress(raw[:-512]), gzip.compress(raw + bytes(512)),
                       self.packed + gzip.compress(b""), self.packed[:-1]]:
            self.archive.write_bytes(packed)
            self.reject()

    def test_no_replace_and_private_destination(self):
        self.prepare()
        self.root.chmod(0o755)
        self.reject()
        self.root.chmod(0o700)
        self.output.write_bytes(b"keep")
        self.assertNotEqual(self.invoke().returncode, 0)
        self.assertEqual(self.output.read_bytes(), b"keep")
        self.output = self.root / "alias"
        self.output.symlink_to(self.archive)
        self.assertNotEqual(self.invoke().returncode, 0)
        self.assertTrue(self.output.is_symlink())
        self.assertEqual(self.archive.read_bytes(), self.packed)
        self.assertEqual(len(list(self.root.iterdir())), 4)


if __name__ == "__main__":
    unittest.main()
