"""Synthetic DSM V2 -> native offline copier. No installed package or live service."""
import contextlib
import fcntl
import io
import json
import os
from pathlib import Path
import pwd
import runpy
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
TOOL = HERE.parent/"packaging/native/synology/backup-pair.py"
dsm = runpy.run_path(str(TOOL))
native = runpy.run_path(str(HERE/"test-stage-native-folder-copy.py"))
bridge = runpy.run_path(str(HERE/"export-dsm-folder-copy.py"))
sha = dsm["sha"]
run_cli = subprocess.run


def ident(path):
    st = path.stat()
    return f"{st.st_dev}:{st.st_ino}"


class Export(unittest.TestCase):
    def setUp(self):
        self.stage = native["StageCopy"]()
        self.addCleanup(self.stage.doCleanups)
        self.stage.setUp()
        self.copy = self.stage.copy
        self.actor = SimpleNamespace(pw_uid=os.getuid(), pw_gid=os.getgid())
        lookup = patch.object(pwd, "getpwnam", return_value=self.actor)
        lookup.start()
        self.addCleanup(lookup.stop)
        self.vault = self.copy.box/"vault"
        self.vault.mkdir(0o700)
        self.src = self.vault/"export"
        self.src.mkdir(0o700)
        self.rec = dict(format=dsm["V2"], binary="a"*64, registration=self.stage.args["registration_sha256"],
                        observation="b"*64, archives={}, members={})
        app = {k:b"private app placeholder" for k in dsm["APP"]}
        app[dsm["REG"]] = self.copy.registration.read_bytes()
        app[dsm["MARKER"]] = b"happy-identity-required-v1\n"
        for role, data in (("app",app), ("media",{self.copy.blob:self.copy.content,"index.json":self.copy.index})):
            folder = self.copy.box/role
            folder.mkdir()
            entries = {}
            for key, raw in data.items():
                (folder/key).write_bytes(raw)
                (folder/key).chmod(0o600)
                entries[key] = len(raw), sha(raw)
            self.rec["members"][role] = {}
            self.rec["archives"][role] = dsm["archive"](self.src, role, folder, entries, True,
                                                         inventory=self.rec["members"][role])
            (self.src/(role+".tar")).chmod(0o600)
        raw = dsm["canonical"](self.rec)
        (self.src/"receipt.json").write_bytes(raw)
        (self.src/"receipt.json").chmod(0o600)
        self.args = dict(pair=str(self.src), parent_id=ident(self.vault), receipt_sha256=sha(raw),
                         binary_sha256=self.rec["binary"], registration_sha256=self.rec["registration"],
                         original_media_root=self.copy.original, tool_sha256=sha(TOOL.read_bytes()),
                         confirm="export-private-media-v2")
        self.destination(self.copy.box)

    def destination(self, base):
        temp = tempfile.TemporaryDirectory(dir=base)
        self.addCleanup(temp.cleanup)
        self.dest = Path(temp.name).resolve()
        self.args.update(private_parent=str(self.dest), private_parent_id=ident(self.dest))

    def distinct(self):
        base = os.environ.get("HAPPY_TEST_EXPORT_PARENT")
        if not base or Path(base).stat().st_dev == self.src.stat().st_dev:
            self.skipTest("set HAPPY_TEST_EXPORT_PARENT to a private test path on a second filesystem")
        self.destination(base)

    def run_export(self, ok=False, **changes):
        argv = [part for k,v in {**self.args, **changes}.items() for part in ("--"+k.replace("_","-"), v)]
        if changes.get("emit_pending_review"):
            self.assertEqual(argv.pop(), "1")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(bridge["main"](argv), 0 if ok else 1)
        self.assertNotIn(self.copy.original, out.getvalue())
        self.assertNotIn(self.copy.binding["owner"], out.getvalue())
        self.copy.run_reader.assert_not_called()
        return json.loads(out.getvalue())

    def test_export_two_members_only_then_existing_receiver(self):
        self.distinct()
        result = self.run_export(True)
        self.assertEqual(result["status"], "offline_media_exported")
        target = self.dest/"offline-media"
        self.assertEqual({p.name for p in target.iterdir()}, {dsm["REG"], "media.tgz"})
        self.assertEqual((target/dsm["REG"]).read_bytes(), self.copy.registration.read_bytes())
        self.assertEqual(result["mediaSHA256"], sha((target/"media.tgz").read_bytes()))
        self.run_export()
        self.stage.args.update(copy=str(target), media_sha256=result["mediaSHA256"])
        manifest = self.stage.emit()
        self.stage.receive(manifest, True)

    def original_v1_receipt(self):
        legacy = {k:v for k,v in self.rec.items() if k != "members"}
        legacy["format"] = "happy-dsm-stopped-pair-v1"
        raw = dsm["canonical"](legacy)
        (self.src/"receipt.json").write_bytes(raw)
        self.args.update(receipt_sha256=sha(raw), confirm="export-private-media-v1")

    def v1_cli(self, ok=False, **changes):
        argv = [part for k,v in {**self.args, **changes}.items() for part in ("--"+k.replace("_","-"), v)]
        if changes.get("emit_pending_review"):
            self.assertEqual(argv.pop(), "1")
        # Only substitute the absent DSM account name in this synthetic setup.
        bootstrap = """
import os, pwd, runpy, sys
pwd.getpwnam = lambda account: pwd.getpwuid(os.getuid())
sys.argv = sys.argv[1:]
runpy.run_path(sys.argv[0], run_name="__main__")
"""
        result = run_cli([sys.executable, "-IBS", "-c", bootstrap,
                                 str(HERE/"export-dsm-folder-copy.py"), *argv], env={},
                                capture_output=True, timeout=12)
        self.assertEqual(result.returncode, 0 if ok else 1, (result.stdout, result.stderr))
        for hidden in (self.copy.original, self.copy.binding["owner"], str(self.src)):
            self.assertNotIn(hidden.encode(), result.stdout+result.stderr)
        return json.loads(result.stdout)

    def test_export_original_v1_media_to_existing_receiver(self):
        self.distinct()
        self.original_v1_receipt()
        original = self.snapshot(self.src)
        result = self.v1_cli(True)
        self.assertEqual(result["status"], "offline_media_exported")
        self.assertEqual(result["sourceReceiptSHA256"], self.args["receipt_sha256"])
        target = self.dest/"offline-media"
        self.assertEqual({p.name for p in target.iterdir()}, {dsm["REG"], "media.tgz"})
        self.assertEqual((target/dsm["REG"]).read_bytes(), self.copy.registration.read_bytes())
        self.assertEqual(result["mediaSHA256"], sha((target/"media.tgz").read_bytes()))
        self.stage.args.update(copy=str(target), media_sha256=result["mediaSHA256"])
        self.stage.receive(self.stage.emit(), True)
        self.v1_cli()  # No overwrite or retry into the existing destination.
        self.assertEqual(self.snapshot(self.src), original)

    def test_v1_export_never_crosses_receipt_approval_or_corrupted_archive(self):
        self.distinct()
        self.v1_cli(confirm="export-private-media-v1")  # V2 is not V1.
        self.original_v1_receipt()
        self.v1_cli(confirm="export-private-media-v2")  # V1 is not V2.
        self.v1_cli(emit_pending_review="1")
        for pin in ("tool_sha256", "binary_sha256", "registration_sha256", "receipt_sha256"):
            with self.subTest(pin=pin):
                self.v1_cli(**{pin: "0"*64})
        self.v1_cli(original_media_root="/incorrect-original")
        for name in ("app.tar", "media.tar", "receipt.json"):
            with self.subTest(file=name):
                path = self.src/name
                raw = path.read_bytes()
                path.write_bytes(raw[:-1]+b"x")
                self.v1_cli()
                path.write_bytes(raw)
                self.assertEqual(list(self.dest.iterdir()), [])

    def stage_for_check(self, same_device=False):
        self.distinct()
        result = self.run_export(True)
        target = self.dest/"offline-media"
        temp = tempfile.TemporaryDirectory(dir=self.copy.box if same_device else self.dest.parent)
        self.addCleanup(temp.cleanup)
        self.stage.parent = Path(temp.name).resolve()
        self.stage.directory = self.stage.parent/"staged-media"
        self.stage.args.update(copy=str(target), media_sha256=result["mediaSHA256"],
                               private_parent=str(self.stage.parent), private_parent_id=ident(self.stage.parent))
        self.stage.receive(self.stage.emit(), True)
        self.copy.run_reader.reset_mock()
        target.rename(self.dest/"intermediate-offline")
        args = {k:v for k,v in self.args.items() if k not in ("private_parent", "private_parent_id")}
        with bridge["verify"].open_parent("/", self.stage.directory.parts[1:]) as fd:
            mount = bridge["copy"]["mount_id"](fd)
        args.update(confirm="check-staged-media-v2", staged_media=str(self.stage.directory),
                    staged_media_id=ident(self.stage.directory), staged_mount_id=mount,
                    reader=str(self.copy.reader), reader_sha256=sha(self.copy.reader.read_bytes()))
        return self.stage.directory/"private-files-v1", args

    def check_stage(self, args, ok=False):
        argv = [part for k,v in args.items() for part in ("--"+k.replace("_","-"), v)]
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(bridge["main"](argv), 0 if ok else 1)
        failure = "staged_media_not_verified" if args["confirm"] == "check-staged-media-v2" else "export_unconfirmed"
        expected = dict(status="staged_media_matches_v2", files=1, bytes=5) if ok else dict(status=failure)
        self.assertEqual(json.loads(out.getvalue()), expected)

    def test_direct_v2_staged_comparison_without_intermediate_or_writes(self):
        store, args = self.stage_for_check()
        before = self.snapshot(self.src), self.snapshot(store)
        with patch.object(os, "mkdir", side_effect=AssertionError), patch.object(os, "fsync", side_effect=AssertionError):
            self.check_stage(args, True)
            self.check_stage(args, True)
        self.assertEqual(before, (self.snapshot(self.src), self.snapshot(store)))
        self.assertEqual(self.copy.run_reader.call_count, 2)
        for name in ("receipt_sha256", "binary_sha256", "registration_sha256", "tool_sha256",
                     "reader_sha256", "original_media_root", "staged_media_id", "staged_mount_id"):
            self.check_stage({**args, name:args[name]+"1"})
        for action in ("export-private-media-v2", "activate", "rollback", "finish-private-media-v2"):
            self.check_stage({**args, "confirm":action})
        self.check_stage({**args, "private_parent":str(self.dest), "private_parent_id":ident(self.dest)})
        self.assertEqual(before, (self.snapshot(self.src), self.snapshot(store)))

    def test_same_filesystem_stage_is_not_a_separate_target(self):
        _, args = self.stage_for_check(same_device=True)
        self.check_stage(args)

    def test_stage_replaced_during_catalog_check_is_not_confirmed(self):
        store, args = self.stage_for_check()
        def replace(*values, **options):
            raw = (store/self.copy.blob).read_bytes()
            (store/self.copy.blob).unlink()
            (store/self.copy.blob).write_bytes(raw)
            (store/self.copy.blob).chmod(0o600)
            return self.copy.respond(*values, **options)
        self.copy.run_reader.side_effect = replace
        self.check_stage(args)

    def test_changed_stage_content_or_catalog_never_matches_original(self):
        store, args = self.stage_for_check()
        substitutions = [(self.copy.blob, b"other")]
        for value in (b"1"*32, b"2"*64, b"3"*64):
            substitutions.append(("index.json", self.copy.index.replace(value, b"9"*len(value))))
        for name, data in substitutions:
            path = store/name
            old = path.read_bytes()
            path.write_bytes(data)
            self.check_stage(args)
            self.assertEqual(path.read_bytes(), data)
            path.write_bytes(old)
        self.copy.reply["blobs"] = []
        self.check_stage(args)

    def test_lost_stage_reply_after_export_rechecks_without_republishing(self):
        self.distinct()
        result = self.run_export(True)
        target = self.dest/"offline-media"
        source_before = self.snapshot(self.src)
        transfer_before = self.snapshot(target)
        self.stage.args.update(copy=str(target), media_sha256=result["mediaSHA256"])
        manifest = self.stage.emit()
        tool = native["stage"]
        review = io.StringIO()

        def lost_reply(*args):
            tool["publish"](*args)
            raise InterruptedError()

        with contextlib.redirect_stderr(review), patch.dict(tool["main"].__globals__, publish=lost_reply):
            self.stage.receive(manifest, retained=True, emit_staged_id=True)
        label, saved = review.getvalue().split()
        self.assertEqual(label, "staged-media-id")
        self.stage.approved_readback(manifest, valid=True, staged_media_id=saved)
        self.assertEqual(self.snapshot(self.src), source_before)
        self.assertEqual(self.snapshot(target), transfer_before)
        self.assertEqual(os.listdir(self.stage.directory), ["private-files-v1"])

    def interrupted(self):
        self.distinct()
        review = io.StringIO()
        def interrupt(*args):
            raise InterruptedError()
        with patch.dict(bridge["backup"], publish=interrupt), \
                contextlib.redirect_stderr(review):
            self.run_export(emit_pending_review="1")
        self.pending = self.dest/bridge["PARTIAL"]
        self.assertFalse((self.dest/bridge["FINAL"]).exists())
        label, directory, pin = review.getvalue().split()
        self.assertEqual(label, "pending-offline-media-v2")
        self.assertEqual(directory, ident(self.pending))
        self.assertRegex(pin, r"^[0-9a-f]{64}$")
        self.finish = dict(confirm="finish-private-media-v2", pending_id=directory, pending_review_sha256=pin)

    def snapshot(self, path):
        return {p.name:(ident(p), p.read_bytes()) for p in path.iterdir()}

    def test_finish_preserves_exact_pending_pair_and_never_repeats(self):
        self.interrupted()
        before = self.snapshot(self.pending)
        self.run_export()
        result = self.run_export(True, **self.finish)
        final = self.dest/bridge["FINAL"]
        self.assertEqual(ident(final), self.finish["pending_id"])
        self.assertEqual(result["mediaSHA256"], sha(before["media.tgz"][1]))
        self.run_export(**self.finish)
        self.assertEqual(before, self.snapshot(final))
        self.assertFalse(self.pending.exists())

    def test_finish_wrong_review_or_source_stays_inactive(self):
        self.interrupted()
        before = self.snapshot(self.pending)
        for key in ("pending_id", "pending_review_sha256", "receipt_sha256", "parent_id",
                    "registration_sha256", "private_parent_id", "binary_sha256", "tool_sha256"):
            self.run_export(**{**self.finish, key:"0"*64})
        self.run_export(**self.finish, emit_pending_review="1")
        source = self.src/"media.tar"
        old = source.rename(self.vault/"retained")
        source.write_bytes(old.read_bytes())
        source.chmod(0o600)
        self.run_export(**self.finish)
        self.assertEqual(before, self.snapshot(self.pending))
        self.assertFalse((self.dest/bridge["FINAL"]).exists())

    def test_finish_replaced_same_content_since_review(self):
        self.interrupted()
        path = self.pending/"media.tgz"
        temporary = self.pending/"replacement"
        temporary.write_bytes(path.read_bytes())
        temporary.chmod(0o600)
        temporary.replace(path)
        before = self.snapshot(self.pending)
        self.run_export(**self.finish)
        self.assertEqual(before, self.snapshot(self.pending))
        self.assertFalse((self.dest/bridge["FINAL"]).exists())

    def test_finish_truncated_file_preserved(self):
        self.interrupted()
        archive = self.pending/"media.tgz"
        archive.write_bytes(archive.read_bytes()[:-1])
        before = self.snapshot(self.pending)
        self.run_export(**self.finish)
        self.assertEqual(before, self.snapshot(self.pending))

    def test_finish_same_bytes_replaced_during_verification_rejected(self):
        self.interrupted()
        original = bridge["verify"].archive_checksum
        replaced = []
        def swap(*args, **kw):
            result = original(*args, **kw)
            path = self.pending/dsm["REG"]
            temporary = self.pending/"replace"
            temporary.write_bytes(path.read_bytes())
            temporary.chmod(0o600)
            temporary.replace(path)
            replaced.append(ident(path))
            return result
        with patch.object(bridge["verify"], "archive_checksum", side_effect=swap):
            self.run_export(**self.finish)
        self.assertEqual(replaced, [ident(self.pending/dsm["REG"])])
        self.assertFalse((self.dest/bridge["FINAL"]).exists())

    def test_finish_compression_drift_or_late_final_never_rewrites(self):
        self.interrupted()
        before = self.snapshot(self.pending)
        original = bridge["pack"]
        def drift(source, output, *args):
            original(source, output, *args)
            output.write(b"drift")
        with patch.dict(bridge["main"].__globals__, pack=drift):
            self.run_export(**self.finish)
        self.assertEqual(before, self.snapshot(self.pending))
        final = self.dest/bridge["FINAL"]
        def collide(*args):
            original(*args)
            final.mkdir()
            (final/"keep").write_bytes(b"kept")
        with patch.dict(bridge["main"].__globals__, pack=collide):
            self.run_export(**self.finish)
        self.assertEqual((final/"keep").read_bytes(), b"kept")
        self.assertEqual(before, self.snapshot(self.pending))

    def published_without_reply(self):
        self.interrupted()
        publish = bridge["backup"]["publish"]
        def interrupted(*args):
            publish(*args)
            raise InterruptedError()
        with patch.dict(bridge["backup"], publish=interrupted):
            self.run_export(**self.finish)
        self.final = self.dest/bridge["FINAL"]
        self.assertEqual(ident(self.final), self.finish["pending_id"])
        self.inspect = dict(confirm="inspect-final-media-v2", expected_final_id=self.finish["pending_id"])

    def test_inspect_original_export_after_lost_finish_reply_is_read_only(self):
        self.published_without_reply()
        before = self.snapshot(self.final)
        source = self.snapshot(self.src)
        with patch.dict(bridge["backup"], publish=self.fail), patch.object(os, "fsync", side_effect=AssertionError):
            for _ in range(2):
                self.assertEqual(self.run_export(True, **self.inspect), dict(
                    status="offline_media_bytes_matched", registrationSHA256=self.args["registration_sha256"],
                    mediaSHA256=sha(before["media.tgz"][1]), sourceReceiptSHA256=self.args["receipt_sha256"]))
        self.run_export(**self.finish)
        self.assertEqual(self.snapshot(self.final), before)
        self.assertEqual(self.snapshot(self.src), source)

    def test_inspect_requires_original_approvals_and_prior_directory(self):
        self.published_without_reply()
        before = self.snapshot(self.final)
        for key in ("expected_final_id", "private_parent_id", "parent_id", "binary_sha256", "tool_sha256",
                    "registration_sha256", "receipt_sha256", "original_media_root"):
            self.run_export(**{**self.inspect, key:"0"*64})
        self.run_export(confirm=self.inspect["confirm"])
        self.run_export(**self.inspect, emit_pending_review="1")
        self.run_export(**self.inspect, pending_id=self.finish["pending_id"])
        self.run_export(**self.finish, expected_final_id=self.finish["pending_id"])
        self.assertEqual(self.snapshot(self.final), before)
        with tempfile.TemporaryDirectory(dir=self.dest.parent) as box:
            saved = self.final.rename(Path(box)/"old")
            self.final.mkdir(0o700)
            for leaf, (_, raw) in before.items():
                (self.final/leaf).write_bytes(raw)
                (self.final/leaf).chmod(0o600)
            self.run_export(**self.inspect)
            self.assertEqual(self.snapshot(saved), before)

    def test_inspect_requires_complete_source_and_both_unchanged_files(self):
        self.published_without_reply()
        for path in (self.final/"media.tgz", self.final/dsm["REG"], self.src/"app.tar", self.src/"media.tar"):
            data = path.read_bytes()
            path.write_bytes(data[:-1])
            self.run_export(**self.inspect)
            self.assertEqual(path.read_bytes(), data[:-1])
            path.unlink()
            self.run_export(**self.inspect)
            self.assertFalse(path.exists())
            path.write_bytes(data)
            path.chmod(0o600)

    def test_inspect_refuses_equal_byte_substitution_during_read(self):
        self.published_without_reply()
        checksum = bridge["verify"].archive_checksum
        for leaf in ("media.tgz", dsm["REG"]):
            path = self.final/leaf
            old = ident(path)
            def swap(*args, **kw):
                result = checksum(*args, **kw)
                replacement = self.final/"replacement"
                replacement.write_bytes(path.read_bytes())
                replacement.chmod(0o600)
                replacement.replace(path)
                return result
            with patch.object(bridge["verify"], "archive_checksum", side_effect=swap):
                self.run_export(**self.inspect)
            self.assertNotEqual(ident(path), old)

    def test_same_filesystem_rejected(self):
        self.run_export()
        self.assertFalse(os.listdir(self.dest))

    def test_approvals_and_authority_precede_output(self):
        self.distinct()
        for key in ("binary_sha256","receipt_sha256","registration_sha256","tool_sha256","private_parent_id",
                    "parent_id","original_media_root","confirm"):
            self.run_export(**{key:"0"*64})
        self.actor.pw_uid += 1
        self.run_export()
        self.assertFalse(os.listdir(self.dest))

    def test_truncated_or_extra_never_accepted(self):
        self.distinct()
        (self.src/"extra").touch()
        self.run_export()
        (self.src/"extra").unlink()
        for name in ("app.tar","media.tar","receipt.json"):
            path = self.src/name
            original = path.read_bytes()
            path.write_bytes(original[:-1])
            self.run_export()
            path.write_bytes(original)
        self.assertFalse(os.listdir(self.dest))

    def test_original_locks_held_and_changed_member_rejected(self):
        self.distinct()
        original = bridge["pack"]
        def replace(*args):
            for p in (self.vault, self.src):
                fd = os.open(p, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    with self.assertRaises(BlockingIOError):
                        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                finally:
                    os.close(fd)
            original(*args)
            path = self.src/"media.tar"
            old = path.rename(self.vault/"old")
            path.write_bytes(old.read_bytes())
            path.chmod(0o600)
        with patch.dict(bridge["main"].__globals__, pack=replace):
            self.run_export()
        self.assertTrue((self.vault/"old").exists())
        self.assertFalse((self.dest/"offline-media").exists())

    def test_different_registration_even_with_matching_archive_approval(self):
        self.distinct()
        index = self.copy.index.replace(b"2"*64, b"9"*64)
        (self.copy.box/"media/index.json").write_bytes(index)
        (self.src/"media.tar").unlink()
        self.rec["archives"]["media"] = dsm["archive"](
            self.src, "media", self.copy.box/"media",
            {"index.json":(len(index), sha(index)), self.copy.blob:(len(self.copy.content),sha(self.copy.content))},
            True, inventory=self.rec["members"]["media"])
        (self.src/"media.tar").chmod(0o600)
        raw = dsm["canonical"](self.rec)
        (self.src/"receipt.json").write_bytes(raw)
        self.run_export(receipt_sha256=sha(raw))
        self.assertFalse((self.dest/"offline-media").exists())

    def test_swapped_published_file_never_confirms(self):
        self.distinct()
        original = bridge["backup"]["publish"]
        def swap(*args):
            original(*args)
            path = self.dest/"offline-media/media.tgz"
            data = path.read_bytes()
            path.unlink()
            path.write_bytes(data)
            path.chmod(0o600)
        with patch.dict(bridge["backup"], publish=swap):
            self.run_export()
        self.assertTrue((self.dest/"offline-media/media.tgz").exists())

    def test_late_destination_is_never_replaced(self):
        self.distinct()
        original = bridge["pack"]
        def compete(*args):
            original(*args)
            (self.dest/"offline-media").mkdir()
            (self.dest/"offline-media/keep").write_bytes(b"kept")
        with patch.dict(bridge["main"].__globals__, pack=compete):
            self.run_export()
        self.assertEqual((self.dest/"offline-media/keep").read_bytes(), b"kept")
