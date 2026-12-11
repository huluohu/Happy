#!/usr/bin/env python3
"""Packaging entry-point checks; no compiler, tar writer or installer runs."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


ENTRY = Path(__file__).with_name("package.sh")
TARGETS = (
    "happy-fixture-linux-amd64.tar.gz",
    "happy-fixture-linux-arm64.tar.gz",
    "happy-fixture-darwin-amd64.tar.gz",
    "happy-fixture-darwin-arm64.tar.gz",
    "happy-native-fixture-linux-amd64.tar.gz",
    "happy-native-fixture-linux-arm64.tar.gz",
)


class PackageOutputPreflight(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.tools = self.root / "tools"
        self.tools.mkdir()
        self.packages = self.root / "bin/packages"
        self.packages.mkdir(parents=True)
        self.sums = self.packages / "SHA256SUMS"
        self.sums.write_bytes(b"previous candidate manifest\n")
        self.marker = self.root / "build-entered"
        fake = self.tools / "python3"
        fake.write_text('#!/bin/sh\n: > "$MARKER"\nexit 17\n')
        fake.chmod(0o700)
        self.env = {**os.environ, "PATH": str(self.tools) + os.pathsep + os.environ["PATH"],
                    "MARKER": str(self.marker), "TMPDIR": str(self.root)}

    def invoke(self):
        return subprocess.run(["sh", str(ENTRY.resolve()), "fixture"], cwd=self.root,
                              env=self.env, capture_output=True, text=True, timeout=4)

    def assert_refusal(self):
        result = self.invoke()
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("Package artifact name already occupied", result.stderr)
        self.assertFalse(self.marker.exists())
        self.assertEqual(self.sums.read_bytes(), b"previous candidate manifest\n")

    def test_all_existing_candidate_outputs_are_preserved_before_build(self):
        for name in TARGETS:
            with self.subTest(name=name):
                path = self.packages / name
                path.write_bytes(b"prior verified candidate")
                self.assert_refusal()
                self.assertEqual(path.read_bytes(), b"prior verified candidate")
                path.unlink()

    def test_dangling_name_is_preserved(self):
        path = self.packages / TARGETS[-1]
        path.symlink_to(self.root / "not-created")
        self.assert_refusal()
        self.assertTrue(path.is_symlink())
        self.assertFalse(path.exists())

    def test_unused_version_reaches_standard_builder(self):
        other = self.packages / "happy-previous-linux-amd64.tar.gz"
        other.write_bytes(b"untouched")
        self.assertEqual(self.invoke().returncode, 17)
        self.assertTrue(self.marker.is_file())
        self.assertEqual(other.read_bytes(), b"untouched")
        self.assertEqual(self.sums.read_bytes(), b"previous candidate manifest\n")


if __name__ == "__main__":
    unittest.main()
