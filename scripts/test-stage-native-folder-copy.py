"""Disposable private trees and a synthetic catalog result. No service or Docker."""
import contextlib
import io
import json
import os
from pathlib import Path
import runpy
import unittest
from unittest.mock import patch


here = Path(__file__).resolve().parent
fixture = runpy.run_path(str(here / "test-native-folder-copy.py"))
stage = runpy.run_path(str(here / "stage-native-folder-copy.py"))
sha = fixture["sha"]


class StageCopy(unittest.TestCase):
    def setUp(self):
        self.copy = fixture["NativeCopy"]()
        self.addCleanup(self.copy.doCleanups)
        self.copy.setUp()
        self.parent = self.copy.box / "private"
        self.parent.mkdir(0o700)
        self.directory = self.parent / "staged-media"
        self.args = dict(copy=str(self.copy.root), original_media_root=self.copy.original,
                         registration_sha256=sha(self.copy.registration.read_bytes()),
                         media_sha256=sha(self.copy.archive.read_bytes()),
                         reader=str(self.copy.reader), reader_sha256=sha(self.copy.reader.read_bytes()),
                         private_parent=str(self.parent), private_parent_id=stage["identity"](self.parent.stat()))

    def invoke(self, expected="stage_unconfirmed", **override):
        args = {**self.args, **override}
        argv = [part for k, v in args.items() for part in ("--" + k.replace("_", "-"), v)]
        stream = io.StringIO()
        with contextlib.redirect_stdout(stream), contextlib.redirect_stderr(stream):
            self.assertEqual(stage["main"](argv), int(expected != "offline_media_staged"))
        result = json.loads(stream.getvalue())
        self.assertEqual(result["status"], expected)
        self.assertNotIn(str(self.parent), stream.getvalue())
        self.assertNotIn(self.copy.original, stream.getvalue())
        return result

    def test_complete_readback_and_no_overwrite(self):
        originals = {p: p.read_bytes() for p in self.copy.root.iterdir()}
        result = self.invoke("offline_media_staged")
        self.assertEqual(result, dict(status="offline_media_staged", directory="staged-media",
                                      stagedMediaId=stage["identity"](self.directory.stat()), files=1, bytes=5))
        self.assertEqual(self.copy.run_reader.call_count, 2)
        store = self.directory / "private-files-v1"
        self.assertEqual({p.name: p.read_bytes() for p in store.iterdir()},
                         {"index.json": self.copy.index, self.copy.blob: self.copy.content})
        self.copy.check(True, staged_media=str(self.directory), staged_media_id=result["stagedMediaId"])
        stamp = self.directory.stat()
        self.invoke()
        self.assertEqual(stamp, self.directory.stat())
        self.assertEqual(originals, {p: p.read_bytes() for p in self.copy.root.iterdir()})

    def test_private_empty_distinct_approved_parent_only(self):
        self.invoke(private_parent_id="0:0")
        self.invoke(private_parent=str(self.copy.root), private_parent_id=stage["identity"](self.copy.root.stat()))
        alias = self.copy.box / "alias"
        alias.symlink_to(self.parent, target_is_directory=True)
        self.invoke(private_parent=str(alias))
        self.invoke(original_media_root=str(self.parent))
        self.parent.chmod(0o750)
        self.invoke()
        self.parent.chmod(0o700)
        (self.parent / "existing").write_bytes(b"keep")
        self.invoke()
        self.assertEqual((self.parent / "existing").read_bytes(), b"keep")
        self.copy.run_reader.assert_not_called()

    def test_bad_pins_and_catalog_fail_before_any_staging(self):
        with patch.object(os, "mkdir", side_effect=AssertionError("premature staging")):
            for key in ("registration_sha256", "media_sha256", "reader_sha256"):
                self.invoke(**{key: "0" * 64})
            self.copy.reply["blobs"][0]["bytes"] += 1
            self.invoke()
        self.assertEqual(os.listdir(self.parent), [])

    def test_failed_file_sync_and_bad_readback_clean_owned_work_only(self):
        with patch.object(os, "fsync", side_effect=OSError("full")):
            self.invoke()
        self.assertEqual(os.listdir(self.parent), [])

        def changed(argv, **kwargs):
            for pending in self.parent.iterdir():
                (pending / "private-files-v1" / self.copy.blob).write_bytes(b"other")
            return self.copy.respond(argv, **kwargs)

        self.copy.run_reader.side_effect = changed
        self.invoke()
        self.assertEqual(os.listdir(self.parent), [])

    def test_unowned_replacement_not_cleaned(self):
        def replaced(argv, **kwargs):
            for pending in self.parent.iterdir():
                item = pending / "private-files-v1" / self.copy.blob
                item.unlink()
                item.write_bytes(b"unrelated")
            return self.copy.respond(argv, **kwargs)

        self.copy.run_reader.side_effect = replaced
        self.invoke()
        self.assertFalse(self.directory.exists())
        pending, = self.parent.iterdir()
        self.assertTrue(pending.name.startswith(".stage-"))
        self.assertEqual((pending / "private-files-v1" / self.copy.blob).read_bytes(), b"unrelated")

    def test_rename_racing_empty_target_survives(self):
        original = stage["publish"]
        survivor = []

        def racing(*args):
            self.directory.mkdir()
            survivor.append(self.directory.stat())
            return original(*args)

        with patch.dict(stage["main"].__globals__, publish=racing):
            self.invoke()
        self.assertEqual(survivor, [self.directory.stat()])
        self.assertEqual(os.listdir(self.parent), ["staged-media"])

    def test_post_rename_sync_error_never_reports_success_or_removes_stage(self):
        sync = os.fsync

        def fail_parent(fd):
            if self.directory.exists() and os.path.samestat(os.fstat(fd), self.parent.stat()):
                raise OSError("durability uncertain")
            sync(fd)

        with patch.object(os, "fsync", side_effect=fail_parent):
            self.invoke()
        self.assertEqual((self.directory / "private-files-v1" / self.copy.blob).read_bytes(), self.copy.content)
        self.invoke()

    def test_parent_replaced_during_authorization_never_receives_data(self):
        prior = self.copy.box / "retained"

        def replaced(argv, **kwargs):
            self.parent.rename(prior)
            self.parent.mkdir(0o700)
            return self.copy.respond(argv, **kwargs)

        self.copy.run_reader.side_effect = replaced
        self.invoke()
        self.assertEqual(os.listdir(prior), [])
        self.assertEqual(os.listdir(self.parent), [])


if __name__ == "__main__":
    unittest.main()
