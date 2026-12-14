"""Synthetic V2 pair and staged bytes. The package user and catalog response
are the two substitutions from the shared Export fixture. No installed DSM.
"""
import contextlib
import io
import json
import os
from pathlib import Path
import runpy
import sys
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
CLI = HERE/"prepare-dsm-readback-plan.py"
source = runpy.run_path(str(HERE/"test-export-dsm-folder-copy.py"))
stage = runpy.run_path(str(HERE.parent/"packaging/native/synology/prepare-stage.py"))
sha = source["sha"]


class Proposal(unittest.TestCase):
    def setUp(self):
        self.f = source["Export"]()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.store, self.args = self.f.stage_for_check()
        self.base = self.f.copy.box
        self.out = self.base/"output"
        self.out.mkdir(0o700)
        self.product = self.f.copy.reader.read_bytes()
        self.backup = source["TOOL"].read_bytes()
        self.package = self.base/"package.tgz"
        self.make_package()
        self.args.update(confirm="propose-dsm-readback-v1", dsm_volume="/volume1", installation_sha256="d"*64,
                         package=str(self.package), private_parent=str(self.out),
                         private_parent_id=source["ident"](self.out))

    def make_package(self):
        raw = stage["payload"](self.product, dict(revision="b"*40, tree="c"*40, binarySHA256=sha(self.product)),
                               b"pass\n", self.backup, stage_readback=True)
        self.package.write_bytes(raw)
        self.args.update(package_sha256=sha(raw))

    def invoke(self, ok=False, **changed):
        args = {**self.args, **changed}
        argv = [str(CLI)] + [s for k,v in args.items() for s in ("--"+k.replace("_","-"),v)]
        output = io.StringIO()
        with patch.object(sys, "argv", argv), contextlib.redirect_stdout(output), self.assertRaises(SystemExit) as result:
            runpy.run_path(str(CLI), run_name="__main__")
        self.assertEqual(result.exception.code, 0 if ok else 1)
        self.assertNotIn(self.f.copy.binding["owner"], output.getvalue())
        self.assertNotIn(str(self.out), output.getvalue())

    def test_private_review_only(self):
        before = self.f.snapshot(self.f.src), self.f.snapshot(self.store)
        self.invoke(True)
        root = self.out/"dsm-readback-proposal"
        self.assertEqual(set(os.listdir(root)), {"plan.json", "review.json"})
        for name in root.iterdir():
            self.assertEqual(name.stat().st_mode & 0o777, 0o600)
        review = json.loads((root/"review.json").read_bytes())
        self.assertIs(review["authorized"], False)
        self.assertEqual(review["targetInstallation"]["identitySHA256"], self.args["installation_sha256"])
        self.assertEqual(review["stagedPathSHA256"], sha(self.args["staged_media"].encode()))
        self.assertEqual(len(review["sources"]), 7)
        for name, pin in review["sources"].items():
            self.assertEqual(pin, sha((HERE.parent/name).read_bytes()))
        self.assertEqual(review["files"], 1)
        published = self.f.snapshot(root)
        self.invoke()
        self.assertEqual(self.f.snapshot(root), published)
        self.assertEqual(before, (self.f.snapshot(self.f.src), self.f.snapshot(self.store)))

    def test_approval_and_path_boundaries(self):
        for name in ("private_parent_id", "parent_id", "package_sha256", "receipt_sha256", "tool_sha256",
                     "installation_sha256", "reader_sha256", "original_media_root", "staged_mount_id",
                     "registration_sha256", "binary_sha256", "staged_media_id"):
            with self.subTest(name=name):
                self.invoke(**{name:self.args[name]+"1"})
        self.invoke(dsm_volume="/volume01")
        self.invoke(private_parent=str(self.store), private_parent_id=source["ident"](self.store))
        self.invoke(private_parent="/etc")
        self.invoke(installation_sha256="0"*64)
        self.assertFalse(os.listdir(self.out))

    def test_mismatched_reapproved_payload(self):
        original = stage["SPK"].regular_at
        for source_name in stage["READBACK"]:
            def drift(name, *args, **kwargs):
                raw = original(name, *args, **kwargs)
                return raw+b"# drift\n" if name == HERE.parent/source_name else raw
            with self.subTest(name=source_name), patch.object(stage["SPK"], "regular_at", side_effect=drift):
                self.backup = drift(source["TOOL"], None, 65536)
                self.make_package()
                self.invoke()
                self.assertFalse(os.listdir(self.out))
        self.f.copy.run_reader.assert_not_called()

    def test_changed_file_is_not_a_plan(self):
        (self.store/self.f.copy.blob).write_bytes(b"other")
        self.invoke()
        self.assertFalse(os.listdir(self.out))

    def test_publication_refuses_a_concurrent_directory(self):
        final = self.out/"dsm-readback-proposal"
        original = os.fsync
        def collide(fd):
            if not final.exists():
                final.mkdir(0o700)
            original(fd)
        with patch.object(os, "fsync", side_effect=collide):
            self.invoke()
        self.assertTrue(final.is_dir())
        self.assertFalse(os.listdir(final))


if __name__ == "__main__":
    unittest.main()
