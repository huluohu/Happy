"""Disposable private trees and a synthetic catalog result. No service or Docker."""
import contextlib
import io
import json
import os
from pathlib import Path
import runpy
import unittest
import sys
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

    def emit(self):
        args = [value for k, v in self.args.items() if not k.startswith("private_")
                for value in ("--" + k.replace("_", "-"), v)]
        output = self.copy.box / "manifest"
        with output.open("x") as stream, contextlib.redirect_stdout(stream):
            output.chmod(0o600)
            self.assertEqual(stage["copy"].main([*args, "--emit-import-manifest"]), 0)
        return output.read_bytes()

    def receive(self, raw, ok=False, mode=0o600, retained=False, emit_staged_id=False, **overrides):
        path = self.copy.box / "transfer"
        path.write_bytes(raw)
        path.chmod(mode)
        values = {k: v for k, v in self.args.items() if k not in ("registration_sha256", "media_sha256")}
        values["approved_manifest_sha256"] = sha(raw)
        values.update(overrides)
        argv = [part for k, v in values.items() for part in ("--" + k.replace("_", "-"), v)]
        stream = io.StringIO()
        if emit_staged_id:
            argv.append("--emit-staged-id")
        with path.open() as source, patch.object(sys, "stdin", source), contextlib.redirect_stdout(stream):
            self.assertEqual(stage["main"](argv), 0 if ok else 1)
        result = json.loads(stream.getvalue())
        self.assertEqual(result["status"], "offline_media_staged" if ok else "stage_unconfirmed")
        if ok:
            self.assertEqual(result["manifestSHA256"], sha(raw))
            self.assertEqual((self.directory / "private-files-v1" / self.copy.blob).read_bytes(), self.copy.content)
        elif not retained:
            self.assertEqual(os.listdir(self.parent), [])

    def approved_readback(self, raw, *, valid=False, omit=(), extra=(), mode=0o600, **overrides):
        path = self.copy.box / "approved-input"
        path.write_bytes(raw)
        path.chmod(mode)
        values = {k: self.args[k] for k in ("copy", "original_media_root", "reader", "reader_sha256")}
        values.update(staged_media=str(self.directory), staged_media_id=stage["identity"](self.directory.stat()),
                      approved_manifest_sha256=sha(raw))
        values.update(overrides)
        argv = [part for k, v in values.items() if k not in omit for part in ("--" + k.replace("_", "-"), v)]
        stream = io.StringIO()
        with path.open() as src, patch.object(sys, "stdin", src), contextlib.redirect_stdout(stream), \
                contextlib.redirect_stderr(stream):
            self.assertEqual(stage["copy"].main([*argv, *extra]), 0 if valid else 1)
        expected = dict(status="not_verified")
        if valid:
            expected = dict(status="staged_media_matches_copy", files=1, bytes=5, manifestSHA256=sha(raw))
        self.assertEqual(json.loads(stream.getvalue()), expected)

    def test_approved_readback_reuses_the_original_manifest_without_republishing(self):
        raw = self.emit()
        self.receive(raw, True)
        def inventory():
            return {p: (p.stat().st_ino, p.stat().st_ctime_ns) for base in (self.parent, self.copy.root)
                    for p in (base, *base.rglob("*"))}
        before = inventory()
        self.approved_readback(raw, valid=True)
        self.approved_readback(raw, valid=True)
        self.assertEqual(inventory(), before)
        self.directory.rename(self.parent / "retained")
        self.directory.mkdir(0o700)
        (self.parent / "retained/private-files-v1").rename(self.directory / "private-files-v1")
        self.approved_readback(raw, staged_media_id=stage["identity"]((self.parent / "retained").stat()))

    def test_approved_readback_needs_separate_pins_and_staged_scope(self):
        raw = self.emit()
        self.receive(raw, True)
        self.copy.run_reader.reset_mock()
        for omit in (("staged_media", "staged_media_id"), ("staged_media",), ("staged_media_id",),
                     ("reader_sha256",), ("original_media_root",), ("approved_manifest_sha256",)):
            self.approved_readback(raw, omit=omit)
        self.approved_readback(raw, approved_manifest_sha256="f" * 64)
        self.approved_readback(raw, reader_sha256="f" * 64)
        self.approved_readback(raw, original_media_root="/another")
        self.approved_readback(raw, mode=0o644)
        self.approved_readback(raw, extra=("--approved-manifest-sha256", sha(raw)))
        self.approved_readback(raw, extra=("--emit-import-manifest",))
        self.approved_readback(raw, registration_sha256=self.args["registration_sha256"])
        self.approved_readback(raw, media_sha256=self.args["media_sha256"],
                               registration_sha256=self.args["registration_sha256"])
        self.copy.run_reader.assert_not_called()

    def test_approved_readback_recounts_and_checks_staged_bytes(self):
        raw = self.emit()
        self.receive(raw, True)
        self.approved_readback(raw.replace(b'"files":1', b'"files":0'))
        self.approved_readback(raw.replace(b'"bytes":5', b'"bytes":4'))
        (self.directory / "private-files-v1" / self.copy.blob).write_bytes(b"other")
        self.approved_readback(raw)

    def test_manifest_argument_errors_never_write_to_artifact(self):
        copy = stage["copy"]
        flag = "--emit-import-manifest"
        output = self.copy.box / "prior"
        output.write_bytes(b"retain")
        output.chmod(0o600)
        for option in (flag, flag + "=", flag + "=true", flag + "=false"):
            cases = [[option]]
            for help_flag in ("-h", "--help", "-hh"):
                cases.extend(([help_flag, option], [option, help_flag]))
            for argv in cases:
                with self.subTest(argv=argv), output.open("a") as stream, \
                        contextlib.redirect_stdout(stream), contextlib.redirect_stderr(io.StringIO()) as errors:
                    self.assertEqual(copy.main(argv), 1)
                    self.assertEqual(json.loads(errors.getvalue()), {"status": "not_verified"})
                    stream.flush()
                    self.assertEqual(output.read_bytes(), b"retain")
        self.copy.run_reader.assert_not_called()

    def test_standalone_help_still_prints_usage(self):
        for option in ("-h", "--help"):
            with contextlib.redirect_stdout(io.StringIO()) as stream, self.assertRaises(SystemExit) as result:
                stage["copy"].main([option])
            self.assertEqual(result.exception.code, 0)
            self.assertIn("--emit-import-manifest", stream.getvalue())

    def test_manifest_writer_refuses_shared_or_prepopulated_output(self):
        args = [value for k, v in self.args.items() if not k.startswith("private_")
                for value in ("--" + k.replace("_", "-"), v)]
        for mode, original in ((0o644, b""), (0o600, b"retain")):
            output = self.copy.box / "prior"
            output.write_bytes(original)
            output.chmod(mode)
            with output.open("a") as stream, contextlib.redirect_stdout(stream), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(stage["copy"].main([*args, "--emit-import-manifest"]), 1)
            self.assertEqual(output.read_bytes(), original)

    def test_manifest_handoff_is_portable_not_a_path_permission(self):
        raw = self.emit()
        self.assertNotIn(b"/", raw)
        self.assertNotIn(self.copy.binding["owner"].encode(), raw)
        self.assertEqual(json.loads(raw)["originalRootSHA256"], sha(self.copy.original.encode()))
        moved = self.copy.box / "moved"
        self.copy.root.rename(moved)
        self.receive(raw, True, copy=str(moved))

    def test_manifest_strict_bytes_and_independent_approvals(self):
        raw = self.emit()
        self.copy.run_reader.reset_mock()
        self.receive(raw, original_media_root="/not-mounted/stale")
        self.receive(raw, approved_manifest_sha256="a" * 64)
        self.receive(raw, reader_sha256="c" * 64)
        self.receive(raw, media_sha256=self.args["media_sha256"])
        self.receive(raw, mode=0o644)
        self.receive(raw, private_parent_id="0:0")
        self.receive(raw, private_parent=str(self.copy.root),
                     private_parent_id=stage["identity"](self.copy.root.stat()))
        for bad in (raw + b" ", raw[:-2], raw * 2, raw.replace(b"{", b'{"files":1,', 1),
                    raw.replace(b'"files":1', b'"files":true'), b"x" * 4097):
            self.receive(bad)
        self.copy.run_reader.assert_not_called()
        self.receive(raw.replace(b'"bytes":5', b'"bytes":4'))
        self.copy.pack(content=b"other")
        self.receive(raw)

    def test_manifest_does_not_accept_changed_published_media(self):
        raw = self.emit()
        original = stage["publish"]

        def swapped(*args):
            original(*args)
            (self.directory / "private-files-v1" / self.copy.blob).write_bytes(b"other")

        with patch.dict(stage["main"].__globals__, publish=swapped):
            self.receive(raw, retained=True)
        self.assertEqual((self.directory / "private-files-v1" / self.copy.blob).read_bytes(), b"other")

    def test_direct_pins_do_not_accept_changed_published_media(self):
        original = stage["publish"]
        originals = {p: p.read_bytes() for p in self.copy.root.iterdir()}
        blob = self.directory / "private-files-v1" / self.copy.blob

        def changed(*args):
            original(*args)
            blob.write_bytes(b"other")

        with patch.dict(stage["main"].__globals__, publish=changed):
            self.invoke()
        self.assertEqual(blob.read_bytes(), b"other")
        self.assertEqual(originals, {p: p.read_bytes() for p in self.copy.root.iterdir()})

    def swapped_published_member(self, manifest):
        original = stage["publish"]
        index = self.directory / "private-files-v1" / "index.json"
        retained = self.copy.box / "saved-index"
        replacement = []

        def swap(*args):
            original(*args)
            index.rename(retained)
            index.write_bytes(retained.read_bytes())
            index.chmod(0o600)
            replacement.append(index.stat())

        with patch.dict(stage["main"].__globals__, publish=swap):
            if manifest:
                self.receive(self.emit(), retained=True)
            else:
                self.invoke()
        self.assertTrue(os.path.samestat(replacement[0], index.stat()))
        self.assertFalse(os.path.samestat(retained.stat(), index.stat()))
        self.assertEqual(index.read_bytes(), self.copy.index)

    def test_manifest_refuses_equal_bytes_on_replaced_published_inode(self):
        self.swapped_published_member(True)

    def test_direct_pins_refuse_equal_bytes_on_replaced_published_inode(self):
        self.swapped_published_member(False)

    def test_lost_publication_reply_uses_prepublication_id_for_readback(self):
        manifest = self.emit()
        review = io.StringIO()
        original = stage["publish"]

        def interrupted(*args):
            self.assertRegex(review.getvalue(), r"^staged-media-id [0-9]+:[0-9]+\n$")
            self.assertFalse(self.directory.exists())
            original(*args)
            raise OSError("lost reply")

        with contextlib.redirect_stderr(review), patch.dict(stage["main"].__globals__, publish=interrupted):
            self.receive(manifest, retained=True, emit_staged_id=True)
        saved = review.getvalue().split()[1]
        # A second attempt cannot remove an unconfirmed earlier publication.
        self.receive(manifest, retained=True, emit_staged_id=True)
        self.assertEqual(saved, stage["identity"](self.directory.stat()))
        self.approved_readback(manifest, valid=True, staged_media_id=saved)
        self.approved_readback(manifest, staged_media_id="1:1")
        (self.directory/"private-files-v1"/self.copy.blob).write_bytes(b"other")
        self.approved_readback(manifest, staged_media_id=saved)

    def test_prepublication_id_requires_delivery_before_rename(self):
        argv = [part for k, v in self.args.items() for part in ("--"+k.replace("_", "-"), v)]
        class Broken(io.StringIO):
            def flush(self):
                raise BrokenPipeError()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(Broken()), \
                patch.dict(stage["main"].__globals__, publish=lambda *_: self.fail("published")):
            self.assertEqual(stage["main"]([*argv, "--emit-staged-id"]), 1)
        self.assertEqual(os.listdir(self.parent), [])
        self.assertGreater(self.copy.run_reader.call_count, 0)

    def test_review_delay_rechecks_target_and_preserves_other_entries(self):
        argv = [part for k, v in self.args.items() for part in ("--"+k.replace("_", "-"), v)]
        other = self.parent/"unrelated"
        class Delayed(io.StringIO):
            def flush(self):
                other.write_bytes(b"keep")
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(Delayed()), \
                patch.dict(stage["main"].__globals__, publish=lambda *_: self.fail("published")):
            self.assertEqual(stage["main"]([*argv, "--emit-staged-id"]), 1)
        self.assertEqual(os.listdir(self.parent), ["unrelated"])
        self.assertEqual(other.read_bytes(), b"keep")

    def test_emitted_id_and_normal_receipt_agree_without_changing_source(self):
        manifest = self.emit()
        before = {p: p.read_bytes() for p in self.copy.root.iterdir()}
        review = io.StringIO()
        with contextlib.redirect_stderr(review):
            self.receive(manifest, ok=True, emit_staged_id=True)
        self.assertEqual(review.getvalue(), "staged-media-id " + stage["identity"](self.directory.stat()) + "\n")
        self.approved_readback(manifest, valid=True)
        self.assertEqual(before, {p: p.read_bytes() for p in self.copy.root.iterdir()})

    def test_review_delay_changed_copy_does_not_publish_direct_pins(self):
        archive = self.copy.archive
        class Delayed(io.StringIO):
            def flush(self):
                archive.write_bytes(b"new archive pending review")
        argv = [part for k, v in self.args.items() for part in ("--"+k.replace("_", "-"), v)]
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(Delayed()):
            self.assertEqual(stage["main"]([*argv, "--emit-staged-id"]), 1)
        self.assertEqual(archive.read_bytes(), b"new archive pending review")
        self.assertEqual(os.listdir(self.parent), [])

    def test_review_delay_changed_registration_does_not_publish_manifest(self):
        manifest = self.emit()
        marker = self.copy.registration
        class Delayed(io.StringIO):
            def flush(self):
                marker.write_bytes(b"new registration pending review")
        with contextlib.redirect_stderr(Delayed()):
            self.receive(manifest, emit_staged_id=True)
        self.assertEqual(marker.read_bytes(), b"new registration pending review")

    def test_uncertain_rename_preserves_published_files(self):
        original = stage["publish"]

        def interrupted(*args):
            original(*args)
            raise OSError("publication result lost")

        with patch.dict(stage["main"].__globals__, publish=interrupted):
            self.invoke()
        store = self.directory / "private-files-v1"
        self.assertEqual((store / self.copy.blob).read_bytes(), self.copy.content)
        self.assertEqual((store / "index.json").read_bytes(), self.copy.index)

    def test_complete_readback_and_no_overwrite(self):
        originals = {p: p.read_bytes() for p in self.copy.root.iterdir()}
        result = self.invoke("offline_media_staged")
        self.assertEqual(result, dict(status="offline_media_staged", directory="staged-media",
                                      stagedMediaId=stage["identity"](self.directory.stat()), files=1, bytes=5))
        self.assertEqual(self.copy.run_reader.call_count, 3)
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
