import gzip
import hashlib
from pathlib import Path
import tempfile
import unittest

from test_stage import executable, stage


def digest(data):
    return hashlib.sha256(data).hexdigest()


class UpgradeVerification(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.archive = self.root / "upgrade.tar.gz"
        self.installed = self.root / "installed"
        self.candidate = self.root / "candidate"
        self.init = self.root / "happy.init"
        self.installed.write_bytes(executable(62))
        self.candidate.write_bytes(executable(62) + b"new")
        self.init.write_bytes((stage.ROOT / "files" / "happy.init").read_bytes())
        stage.build(self.candidate, digest(self.candidate.read_bytes()), "linux-amd64",
                    self.archive, upgrade_from=digest(self.installed.read_bytes()))
        self.approved = digest(self.archive.read_bytes())

    def verify(self, *, approved=None, target="linux-amd64"):
        return stage.verify_upgrade(self.archive, self.approved if approved is None else approved,
                                    target, self.installed, self.init)

    def test_matches_installed_binary_and_procd_without_mutating_inputs(self):
        expected = {p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in self.root.iterdir()}
        receipt = self.verify()
        self.assertEqual(receipt["replacementBinarySha256"], digest(self.candidate.read_bytes()))
        self.assertEqual(receipt["installedBinarySha256"], digest(self.installed.read_bytes()))
        self.assertEqual(receipt["archiveSha256"], self.approved)
        self.assertEqual(receipt["target"], "linux-amd64")
        self.assertEqual(receipt["deviceQualification"], "not-run")
        self.assertEqual(expected, {p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in self.root.iterdir()})

    def test_rejects_unapproved_archive_or_wrong_target(self):
        for options in ({"approved": "b" * 64}, {"approved": "B" * 64}, {"target": "linux-arm64"}):
            with self.subTest(options=options), self.assertRaises(ValueError):
                self.verify(**options)

    def test_rejects_wrong_installed_version_or_init(self):
        self.installed.write_bytes(executable(62) + b"unknown")
        with self.assertRaisesRegex(ValueError, "installed binary"):
            self.verify()
        self.installed.write_bytes(executable(62))
        self.init.write_bytes(b"# modified local init")
        with self.assertRaisesRegex(ValueError, "init script"):
            self.verify()

    def test_rejects_symlink_even_if_bytes_match(self):
        original = self.init.with_suffix(".original")
        self.init.rename(original)
        self.init.symlink_to(original)
        with self.assertRaises(OSError):
            self.verify()

    def test_rejects_first_install_archive_even_if_approved(self):
        self.archive.unlink()
        stage.build(self.candidate, digest(self.candidate.read_bytes()), "linux-amd64", self.archive)
        with self.assertRaises(ValueError):
            self.verify(approved=digest(self.archive.read_bytes()))

    def test_rejects_structurally_invalid_archive_even_if_approved(self):
        original = gzip.decompress(self.archive.read_bytes())
        manifest = original.index(b'"deviceQualification"')
        for body in (
            original.replace(b"payload/happy", b"../unsafe.bin", 1),
            original[:manifest] + b"!" + original[manifest + 1:],
            original[:1024],
            original + b"\x00",
        ):
            with self.subTest(bytes=len(body)):
                self.archive.write_bytes(gzip.compress(body))
                with self.assertRaises(ValueError):
                    self.verify(approved=digest(self.archive.read_bytes()))
