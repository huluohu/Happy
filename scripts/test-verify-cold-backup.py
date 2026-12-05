#!/usr/bin/env python3
"""Ordinary checksum and layout behavior over owned synthetic files; never run Docker."""
import gzip
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

COMMAND = Path(__file__).resolve().parents[1] / "docker/verify-cold-backup.py"


@unittest.skipUnless(sys.platform == "linux", "Linux owner-private descriptor contract")
class ColdBackupChecksumTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="happy-backup-digest-")
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.archive = self.directory / "happy-volume.L0c4lF"
        self.archive.write_bytes(gzip.compress(b"owned separate synthetic bytes"))
        self.archive.chmod(0o600)
        self.checksum = hashlib.sha256(self.archive.read_bytes()).hexdigest()

    def invoke(self, *arguments):
        run = subprocess.run(
            [sys.executable, str(COMMAND), *arguments],
            cwd=self.directory, capture_output=True, text=True, timeout=10,
        )
        return run.returncode, run.stdout, run.stderr

    def test_matches_explicit_owner_private_archive_without_writes(self):
        readback = self.archive.read_bytes()
        before = self.archive.stat()
        self.assertEqual(self.invoke(self.archive.name, "--sha256", self.checksum),
                         (0, "backup_checksum_match\n", ""))
        self.assertEqual(self.archive.stat().st_atime_ns, before.st_atime_ns)
        self.assertEqual(self.archive.stat().st_mtime_ns, before.st_mtime_ns)
        self.assertEqual(self.archive.read_bytes(), readback)
        self.assertEqual(list(self.directory.iterdir()), [self.archive])

    def test_different_separately_recorded_checksum_is_not_a_match(self):
        self.assertEqual(self.invoke(str(self.archive), "--sha256", "0" * 64),
                         (1, "", "backup_checksum_mismatch\n"))

    def test_missing_or_invalid_checksum_never_falls_back_to_fingerprinting(self):
        for args in [(self.archive.name,), (self.archive.name, "--sha256", "not-a-digest")]:
            with self.subTest(args=args):
                self.assertEqual(self.invoke(*args),
                                 (2, "", "usage: verify-cold-backup.py ARCHIVE --sha256 EXPECTED\n"))

    def test_unavailable_or_nonprivate_archive_is_refused_without_path_output(self):
        self.archive.chmod(0o640)
        for name in (self.archive.name, "unavailable-owned-test-file"):
            with self.subTest(name=name):
                self.assertEqual(self.invoke(name, "--sha256", self.checksum),
                                 (2, "", "backup_checksum_unavailable\n"))

    def test_archive_alias_is_not_an_explicit_regular_archive(self):
        alias = self.directory / "alias"
        alias.symlink_to(self.archive)
        self.assertEqual(self.invoke(alias.name, "--sha256", self.checksum),
                         (2, "", "backup_checksum_unavailable\n"))

    def test_oversized_archive_is_refused_without_reading_the_sparse_file(self):
        with self.archive.open("r+b") as file:
            file.truncate(16 * 1024**3 + 1)
        self.assertEqual(self.invoke(self.archive.name, "--sha256", self.checksum),
                         (2, "", "backup_checksum_unavailable\n"))

    def writer_fixture(self, enrolled=True, unsupported_link=False):
        volume = self.directory / "synthetic-volume"
        volume.mkdir()
        (volume / "state.json").write_text("{}")
        rules = volume / "private-owned-catalog"
        rules.mkdir()
        (rules / "sensitive-synthetic-name").write_bytes(
            b"synthetic-local-content" * 100000,
        )
        if unsupported_link:
            (volume / "ordinary-local-link").symlink_to("state.json")
        if enrolled:
            (volume / "state.json.identity-required").write_text("synthetic marker")
        with self.archive.open("wb") as output:
            subprocess.run(
                ["tar", "-C", str(volume), "-czf", "-", "."],
                stdout=output, check=True, timeout=5,
            )
        self.checksum = hashlib.sha256(self.archive.read_bytes()).hexdigest()

    def inspect_layout(self, checksum=None):
        return self.invoke(self.archive.name, "--sha256", checksum or self.checksum,
                           "--inspect-layout")

    def test_layout_inspects_owned_gnu_tar_without_disclosing_entries_or_writes(self):
        self.writer_fixture()
        before = self.archive.stat()
        result = self.inspect_layout()
        self.assertEqual(result, (0,
            "backup_layout_inspected files=3 directories=1 state_entry=present "
            "identity_marker_entry=present pending_journal_entry=absent\n", ""))
        self.assertEqual(self.archive.stat().st_mtime_ns, before.st_mtime_ns)
        self.assertEqual(self.archive.stat().st_atime_ns, before.st_atime_ns)
        self.assertCountEqual([entry.name for entry in self.directory.iterdir()],
                              [self.archive.name, "synthetic-volume"])

    def test_layout_refuses_incomplete_owned_archive_even_with_matching_checksum(self):
        self.writer_fixture(enrolled=False)
        self.assertEqual(self.inspect_layout(), (0,
            "backup_layout_inspected files=2 directories=1 state_entry=present "
            "identity_marker_entry=absent pending_journal_entry=absent\n", ""))
        self.archive.write_bytes(self.archive.read_bytes()[:-5])
        self.checksum = hashlib.sha256(self.archive.read_bytes()).hexdigest()
        self.assertEqual(self.inspect_layout(), (2, "", "backup_layout_unavailable\n"))
        # Legacy offered byte equality only, which must remain unchanged.
        self.assertEqual(self.invoke(self.archive.name, "--sha256", self.checksum),
                         (0, "backup_checksum_match\n", ""))

    def test_layout_requires_correct_digest_before_decoding(self):
        self.assertEqual(self.inspect_layout("0" * 64),
                         (1, "", "backup_checksum_mismatch\n"))
        self.assertEqual(self.inspect_layout(), (2, "", "backup_layout_unavailable\n"))

    def test_layout_reports_unsupported_ordinary_link_as_unknown(self):
        self.writer_fixture(unsupported_link=True)
        self.assertEqual(self.inspect_layout(), (2, "", "backup_layout_unavailable\n"))



if __name__ == "__main__":
    unittest.main()
