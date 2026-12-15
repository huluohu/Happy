"""Exercise ordinary QDK input checks. No service, installer or Happy is run."""
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import unittest

import test_prepare_qdk_project as fixture

HERE = Path(__file__).resolve().parents[1]


class Vendor(unittest.TestCase):
    def setUp(self):
        self.f = fixture.ProjectFixture()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.vendor = self.f.root/"vendor"
        self.vendor.mkdir(mode=0o700)
        for path in self.f.stage.iterdir():
            if path.name != "happy":
                (self.vendor/path.name).write_bytes(path.read_bytes())

    def check(self, reason=None, extra=()):
        result = subprocess.run([sys.executable, "-IBS", HERE/"check-vendor.py",
                                 "--vendor-dir", self.vendor, *extra],
                                capture_output=True, text=True, timeout=8)
        if reason:
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, "")
            self.assertIn(reason, result.stderr)
            return
        self.assertEqual(result.returncode, 0, result.stderr)
        pins = {p.name:fixture.digest(p.read_bytes()) for p in self.vendor.iterdir()}
        self.assertEqual(json.loads(result.stdout), {
            "status":"ordinary-vendor-input-bytes-only", "sha256":pins,
            "lifecycleVerified":False, "appCenterVerified":False,
            "approved":False, "packageBuilt":False})

    def both_refuse(self, service, reason):
        self.f.put("Happy.sh", service)
        (self.vendor/"Happy.sh").write_bytes(service)
        self.f.refusal(self.f.pin(), reason)
        self.check(reason)

    def test_official_empty_actions(self):
        path = os.environ.get("HAPPY_QDK_TEST_DEB")
        if not path:
            self.skipTest("set HAPPY_QDK_TEST_DEB to the pinned QDK 2.5.4 asset")
        deb = Path(path).read_bytes()
        self.assertEqual(fixture.digest(deb), "b6c0b95b61c11e24b9b50d76a647a7d420fdd5d31d36176e411ab8d604ff55d3")
        raw = subprocess.run(["/usr/bin/dpkg-deb", "--fsys-tarfile", "-"], input=deb,
                             stdout=subprocess.PIPE, check=True, timeout=20).stdout
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as tar:
            template = tar.extractfile("./usr/share/QDK/template/shared/init.sh").read()
        # qbuild --create-env Happy substitutes the name in shared/init.sh.
        generated = template.replace(b"QPKG_NAME=NAME", b'QPKG_NAME="Happy"')
        self.assertEqual(fixture.digest(generated), "dbb4208506b292276e1da9c22c72af98bf35130c25f0d540ff2ee03cc486dc51")
        for label, data in (("template", template), ("generated", generated),
                            ("start", generated.replace(b": ADD STOP ACTIONS HERE", b"exit 73")),
                            ("stop", generated.replace(b": ADD START ACTIONS HERE", b"exit 73"))):
            with self.subTest(label=label):
                self.f.project = self.f.root/label
                self.both_refuse(data, "QDK service placeholder")

    def test_nonexecuting_bytes_not_approval(self):
        marker = self.f.root/"ran"
        service = b'#!/bin/sh\n# : ADD START ACTIONS HERE\n' + f': > "{marker}"\n'.encode() + self.f.service
        (self.vendor/"Happy.sh").write_bytes(service)
        (self.vendor/"package_routines").write_bytes(self.f.routines.replace(b"'false'", b"''"))
        self.check()
        self.assertFalse(marker.exists())
        self.assertFalse(self.f.project.exists())
        self.check("more than once", ("--vendor-dir", self.vendor))
        self.check("unrecognized arguments", ("--with-local-actor",))

    def test_same_ordinary_profile(self):
        self.both_refuse((HERE/"Happy.sh").read_bytes(), "local actor hook")
        self.both_refuse(b"#!/bin/sh\ncase\n", "syntax")
        (self.vendor/"Happy.sh").write_bytes(self.f.service)
        (self.vendor/"package_routines").write_bytes((HERE/"disabled-install/package_routines").read_bytes())
        self.check("local actor profile")

    def test_roster(self):
        extra = self.vendor/"happy"
        extra.write_bytes(b"not a vendor file")
        self.check("roster")
        extra.unlink()
        note = self.vendor/"THIRD_PARTY_NOTICES.md"
        note.unlink()
        self.check("roster")
        note.symlink_to(self.f.stage/note.name)
        self.check("unsafe input")
