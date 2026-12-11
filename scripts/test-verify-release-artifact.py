#!/usr/bin/env python3
import hashlib
import importlib.util
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = pathlib.Path(__file__).resolve().parent
VERIFIER = ROOT / "verify-release-artifact.py"
SPEC = importlib.util.spec_from_file_location("native_packages", ROOT / "native-packages.py")
PACKAGES = importlib.util.module_from_spec(SPEC)
sys.dont_write_bytecode = True
SPEC.loader.exec_module(PACKAGES)
EXPECTED = "happy-v0.0.0-linux-amd64.tar.gz"
DATA = b"opaque synthetic package bytes"


@unittest.skipUnless(sys.platform == "linux", "Linux safe-open adapter")
class ReleaseArtifactTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = pathlib.Path(tmp.name)
        self.artifact = self.root / EXPECTED
        self.manifest = self.root / "SHA256SUMS"
        self.artifact.write_bytes(DATA)
        self.good = "".join(
            f"{hashlib.sha256(DATA if name == EXPECTED else b'other absent artifact').hexdigest()}  {name}\n"
            for name in sorted(sum(PACKAGES.archive_names("v0.0.0"), []))
        )
        self.manifest.write_text(self.good)

    def run_tool(self, wanted=EXPECTED, artifact=None, manifest=None):
        return subprocess.run(
            [sys.executable, "-B", str(VERIFIER), str(manifest or self.manifest),
             "--name", wanted, "--file", str(artifact or self.artifact)],
            capture_output=True, text=True, timeout=4, check=False,
        )

    def test_one_selected_opaque_artifact_passes_without_other_members(self):
        result = self.run_tool()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "candidate_checksum_match_unsigned\n")
        self.assertEqual(sorted(p.name for p in self.root.iterdir()), sorted(["SHA256SUMS", EXPECTED]))

    def test_native_and_version_prefixed_native_are_unambiguous(self):
        for version, produced in [("v0.0.0", "happy-native-v0.0.0-linux-amd64.tar.gz"),
                                  ("native-v0.0.0", "happy-native-v0.0.0-linux-amd64.tar.gz")]:
            archive = self.root / produced
            archive.write_bytes(DATA)
            self.manifest.write_text("".join(
                f"{hashlib.sha256(DATA).hexdigest()}  {name}\n"
                for name in sorted(sum(PACKAGES.archive_names(version), []))
            ))
            self.assertEqual(self.run_tool(wanted=produced, artifact=archive).returncode, 0)

    def test_explicit_basename_and_mismatch_are_distinct(self):
        self.assertEqual(self.run_tool(wanted="happy-v0.0.0-linux-arm64.tar.gz").returncode, 2)
        self.artifact.write_bytes(b"different")
        result = self.run_tool()
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stderr, "candidate_checksum_mismatch\n")
        self.assertEqual(result.stdout, "")

    def run_target(self, target, flavor, selected, version="v0.0.0"):
        return subprocess.run(
            [sys.executable, "-B", str(VERIFIER), str(self.manifest),
             "--version", version, "--target", target, "--flavor", flavor,
             "--file", str(selected)],
            capture_output=True, text=True, timeout=4, check=False,
        )

    def test_explicit_target_rejects_other_valid_package_and_unsupported_flavor(self):
        self.assertEqual(self.run_target("linux/amd64", "portable", self.artifact).returncode, 0)
        self.assertEqual(self.run_target("linux/arm64", "portable", self.artifact).returncode, 2)
        self.assertEqual(self.run_target("darwin/amd64", "systemd", self.artifact).returncode, 2)
        self.assertEqual(self.run_target("openwrt/arm64", "portable", self.artifact).returncode, 2)
        self.assertEqual(self.run_target("linux/amd64", "systemd", self.artifact).returncode, 2)
        native = self.root / PACKAGES.archive_names("v0.0.0")[1][0]
        native.write_bytes(b"other absent artifact")
        self.assertEqual(self.run_target("linux/amd64", "systemd", native).returncode, 0)
        self.assertEqual(self.run_target("linux/amd64", "portable", native,
                                         version="native-v0.0.0").returncode, 2)

    def test_every_generator_target_is_selectable(self):
        portable, native = PACKAGES.archive_names("v0.0.0")
        cases = [(target, "portable", name) for target, name in zip(
            ("linux/amd64", "linux/arm64", "darwin/amd64", "darwin/arm64"), portable,
        )] + [(target, "systemd", name) for target, name in zip(
            ("linux/amd64", "linux/arm64"), native,
        )]
        for target, flavor, name in cases:
            with self.subTest(target=target, flavor=flavor):
                selected = self.root / name
                if selected != self.artifact:
                    selected.write_bytes(b"other absent artifact")
                outcome = self.run_target(target, flavor, selected)
                self.assertEqual(outcome.returncode, 0, outcome.stderr)
                self.assertEqual(outcome.stdout, "candidate_checksum_match_unsigned\n")

    def test_independent_manifest_pin_checks_actual_manifest_bytes_before_archive(self):
        pin = hashlib.sha256(self.good.encode("ascii")).hexdigest()
        for selection in [
            ["--name", EXPECTED, "--file", str(self.artifact)],
            ["--version", "v0.0.0", "--target", "linux/amd64", "--flavor",
             "portable", "--file", str(self.artifact)],
        ]:
            args = [sys.executable, "-B", str(VERIFIER), str(self.manifest),
                    *selection, "--manifest-sha256", pin]
            outcome = subprocess.run(args, capture_output=True, text=True, timeout=4, check=False)
            self.assertEqual(outcome.returncode, 0, outcome.stderr)
            self.assertEqual(outcome.stdout, "candidate_checksum_match_unsigned\n")
        self.artifact.write_bytes(b"wrong selected archive")
        outcome = subprocess.run(args, capture_output=True, text=True, timeout=4, check=False)
        self.assertEqual(outcome.returncode, 1)
        self.assertEqual(outcome.stderr, "candidate_checksum_mismatch\n")
        self.artifact.unlink()
        # Independently alter one still-valid hexadecimal manifest row.
        self.manifest.write_text(("0" if self.good[0] != "0" else "1") + self.good[1:])
        outcome = subprocess.run(args, capture_output=True, text=True, timeout=4, check=False)
        self.assertEqual(outcome.returncode, 1)
        self.assertEqual(outcome.stderr, "manifest_checksum_mismatch\n")
        self.assertEqual(outcome.stdout, "")

    def test_manifest_pin_must_be_one_exact_lowercase_sha256(self):
        base = [sys.executable, "-B", str(VERIFIER), str(self.manifest),
                "--name", EXPECTED, "--file", str(self.artifact)]
        for options in [
            ["--manifest-sha256"],
            ["--manifest-sha256", "A" * 64],
            ["--manifest-sha256", "a" * 65],
            ["--manifest-sha256", "a" * 64, "--manifest-sha256", "a" * 64],
        ]:
            outcome = subprocess.run(base + options, capture_output=True, text=True,
                                     timeout=4, check=False)
            self.assertEqual(outcome.returncode, 2)
            self.assertEqual(outcome.stdout, "")

    def test_duplicate_missing_and_invalid_rows_fail_closed(self):
        for bad in [self.good + self.good.splitlines(keepends=True)[0],
                    "\n".join(self.good.splitlines()[1:]) + "\n",
                    self.good.replace("  happy-", "  ../happy-", 1),
                    self.good.replace("  happy-", " happy-", 1),
                    self.good.rstrip("\n")]:
            self.manifest.write_text(bad)
            result = self.run_tool()
            self.assertEqual(result.returncode, 2)
            self.assertNotIn(str(self.root), result.stderr)
            self.assertEqual(result.stdout, "")

    @unittest.skipUnless(hasattr(os, "O_PATH"), "requires Linux path descriptors")
    def test_archive_reads_its_held_regular_descriptor_not_its_name(self):
        spec = importlib.util.spec_from_file_location("release_artifact_under_test", VERIFIER)
        reader = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(reader)
        opened = []
        original_open = os.open

        def capture(name, flags, *args, **kwargs):
            fd = original_open(name, flags, *args, **kwargs)
            if name == EXPECTED or str(name).startswith("/proc/self/fd/"):
                opened.append((str(name), flags, fd))
            return fd

        with patch.object(reader.os, "open", side_effect=capture):
            digest = reader.read_explicit(str(self.artifact), 1024, reader.digest_file)
        self.assertEqual(digest, hashlib.sha256(DATA).hexdigest())
        self.assertEqual(len(opened), 2)
        name, flags, descriptor = opened[0]
        self.assertEqual(name, EXPECTED)
        self.assertTrue(flags & os.O_PATH)
        self.assertEqual(opened[1][0], f"/proc/self/fd/{descriptor}")
        self.assertFalse(opened[1][1] & os.O_PATH)

    def test_selected_symlinks_and_size_limits_are_refused(self):
        alias = self.root / "alias"
        alias.symlink_to(self.manifest)
        self.assertEqual(self.run_tool(manifest=alias).returncode, 2)
        elsewhere = self.root / "real"
        self.artifact.rename(elsewhere)
        self.artifact.symlink_to(elsewhere)
        self.assertEqual(self.run_tool().returncode, 2)
        self.artifact.unlink()
        with self.artifact.open("wb") as f:
            f.truncate((1 << 30) + 1)
        self.assertEqual(self.run_tool().returncode, 2)
        self.manifest.write_bytes(b"0" * 65537)
        self.assertEqual(self.run_tool().returncode, 2)


if __name__ == "__main__":
    unittest.main()
