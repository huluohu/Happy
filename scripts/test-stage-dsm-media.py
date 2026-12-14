"""Disposable V2 and media roots. Only Happy account lookup and the catalog
reply are simulated by the Export fixture. No installed service or activation.
Set TMPDIR to disposable synthetic storage and HAPPY_TEST_DSM_MEDIA_PARENT
to a separate native ext4/btrfs private scratch parent, outside the repo.
"""
import contextlib
import argparse
import io
import json
import os
from pathlib import Path
import pty
import runpy
import select
import sys
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
fixture = runpy.run_path(str(HERE/"test-export-dsm-folder-copy.py"))
cli = runpy.run_path(str(HERE/"stage-dsm-media.py"))
env = cli["main"].__globals__
ident = fixture["ident"]


class Direct(unittest.TestCase):
    def setUp(self):
        f = self.f = fixture["Export"]()
        self.addCleanup(f.doCleanups)
        native = fixture["native"]["fixture"]["NativeCopy"]
        save = native.save_marker

        def registration(obj):
            self.old = obj.box/"old"
            self.old.mkdir(mode=0o700)
            (self.old/"keep").write_bytes(b"original")
            obj.original = str(self.old)
            obj.marker["mediaRoot"] = obj.original
            save(obj)

        with patch.object(native, "save_marker", registration):
            f.setUp()
        scratch = os.environ.get("HAPPY_TEST_DSM_MEDIA_PARENT")
        if not scratch or Path(scratch).stat().st_dev == f.src.stat().st_dev:
            self.skipTest("require separate native HAPPY_TEST_DSM_MEDIA_PARENT")
        f.destination(scratch)
        self.args = dict(f.args, reader=str(f.copy.reader), reader_sha256=fixture["sha"](f.copy.reader.read_bytes()),
                         original_root_id=ident(self.old))
        del self.args["confirm"]
        self.before = f.snapshot(f.src), f.snapshot(self.old)

    def invoke(self, ok=False, approve=lambda *_: True, **changes):
        opts = {**self.args, **changes}
        argv = [s for k,v in opts.items() for s in ("--"+k.replace("_","-"), v)]
        out, err = io.StringIO(), io.StringIO()
        with patch.dict(env, approve=approve), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(cli["main"](argv), 0 if ok else 1, err.getvalue())
        self.assertEqual(self.before, (self.f.snapshot(self.f.src), self.f.snapshot(self.old)))
        for secret in (self.f.copy.binding["owner"], str(self.old), str(self.f.src), str(self.f.dest)):
            self.assertNotIn(secret, out.getvalue())
        return json.loads(out.getvalue())

    def f_mount(self, path):
        with cli["verify"].open_parent("/", path.parts[1:]) as fd:
            return str(cli["unique"](fd))

    def test_direct_and_existing_readback(self):
        result = self.invoke(True)
        self.assertEqual(result["status"], "inactive_media_checked")
        self.assertIs(result["authorized"], False)
        target, = self.f.dest.iterdir()
        self.assertEqual(result["directory"], target.name)
        self.assertTrue(target.name.startswith("inactive-media-"))
        self.assertEqual(set(os.listdir(target)), {"private-files-v1"})
        store = target/"private-files-v1"
        self.assertEqual({p.name:p.read_bytes() for p in store.iterdir()},
                         {self.f.copy.blob:b"owned", "index.json":self.f.copy.index})
        self.assertEqual(result["stagedMediaId"], ident(target))
        self.assertEqual(result["mountUnique"], self.f_mount(target))
        opts = {k:v for k,v in self.args.items() if k not in ("private_parent","private_parent_id","original_root_id")}
        opts.update(confirm="check-staged-media-v2", staged_media=str(target),
                    staged_media_id=result["stagedMediaId"], staged_mount_id=result["mountId"])
        self.f.check_stage(opts, True)
        before = self.f.snapshot(store)
        self.invoke()
        self.assertEqual(before, self.f.snapshot(store))

    def test_proposal_from_unchanged_stage(self):
        result = self.invoke(True)
        target = self.f.dest/result["directory"]
        snapshot = self.f.snapshot(target/"private-files-v1")
        script = runpy.run_path(str(HERE/"prepare-dsm-readback-plan.py"))
        product = self.f.copy.reader.read_bytes()
        raw = script["stage"]["payload"](product, dict(revision="b"*40, tree="c"*40,
                    binarySHA256=self.args["reader_sha256"]), b"pass\n",
                    fixture["TOOL"].read_bytes(), stage_readback=True)
        package = self.f.copy.box/"package.tgz"
        package.write_bytes(raw)
        with tempfile.TemporaryDirectory(dir=self.f.dest.parent) as scratch:
            opts = {k:v for k,v in self.args.items() if k != "original_root_id"}
            opts.update(confirm="propose-dsm-readback-v1", staged_media=str(target),
                        staged_media_id=result["stagedMediaId"], staged_mount_id=result["mountId"],
                        installation_sha256="d"*64, dsm_volume="/volume1", package=str(package),
                        package_sha256=fixture["sha"](raw), private_parent=scratch,
                        private_parent_id=ident(Path(scratch)))
            script["propose"](argparse.Namespace(**opts))
            root = Path(scratch)/"dsm-readback-proposal"
            self.assertIs(json.loads((root/"review.json").read_bytes())["authorized"], False)
            self.assertEqual(json.loads((root/"plan.json").read_bytes())["Staged"], str(target))
        self.assertEqual(snapshot, self.f.snapshot(target/"private-files-v1"))

    def test_cancel_wrong_pins_and_nonempty(self):
        self.invoke(approve=lambda *_: False)
        for k in ("private_parent_id", "original_root_id", "reader_sha256", "receipt_sha256",
                  "tool_sha256", "registration_sha256", "binary_sha256"):
            self.invoke(**{k:self.args[k]+"0"})
        self.assertFalse(os.listdir(self.f.dest))
        (self.f.dest/"keep").touch()
        self.invoke()
        self.assertEqual(os.listdir(self.f.dest), ["keep"])

    def test_rename_while_confirming(self):
        def swap(*_):
            moved = self.f.dest.with_suffix(".held")
            self.f.dest.rename(moved)
            self.addCleanup(moved.rmdir)
            self.f.dest.mkdir(mode=0o700)
            return True
        self.invoke(approve=swap)
        self.assertFalse(os.listdir(self.f.dest))

    def test_mount_changed_even_if_classic_identity_matches(self):
        original = cli["unique"]
        changed = False

        def trigger(*_):
            nonlocal changed
            changed = True
            return True

        def observed(fd):
            return original(fd) + int(changed and os.path.samestat(os.fstat(fd), self.f.dest.stat()))

        with patch.dict(env, unique=observed):
            self.invoke(approve=trigger)
        self.assertFalse(os.listdir(self.f.dest))

    def test_same_volume(self):
        parent = self.f.copy.box/"same"
        parent.mkdir(mode=0o700)
        self.invoke(private_parent=str(parent), private_parent_id=ident(parent))
        self.assertFalse(os.listdir(parent))

    def test_unknown_acl_and_unsupported_mount(self):
        with patch.object(os, "listxattr", return_value=["system.syno_acl_self"]):
            self.invoke()
        with patch.object(os, "getxattr", side_effect=PermissionError):
            self.invoke()
        with patch.dict(env, unique=lambda fd: 0):
            self.invoke()
        self.assertFalse(os.listdir(self.f.dest))

    def test_late_old_mount_changed(self):
        real = cli["unique"]
        def replacement(fd):
            changed = self.f.copy.run_reader.call_count > 1 and os.path.samestat(os.fstat(fd), self.old.stat())
            return real(fd) + int(changed)
        with patch.dict(env, unique=replacement):
            self.invoke()
        self.assertEqual(self.f.copy.run_reader.call_count, 2)
        child, = self.f.dest.iterdir()
        self.assertTrue(child.name.startswith("inactive-media-"))

    def test_short_media_write(self):
        write = os.write
        def short(fd, data):
            return write(fd, data[:-1] if data == b"owned" else data)
        with patch.object(os, "write", side_effect=short):
            self.invoke()
        child, = self.f.dest.iterdir()
        store = child/"private-files-v1"
        self.assertTrue(child.name.startswith("inactive-media-"))
        self.assertEqual((store/self.f.copy.blob).read_bytes(), b"owne")
        self.assertFalse((store/"index.json").exists())

    def test_interrupted_write_is_inactive_and_not_retried(self):
        with patch.object(os, "fsync", side_effect=OSError):
            self.invoke()
        child, = self.f.dest.iterdir()
        self.assertTrue(child.name.startswith("inactive-media-"))
        self.invoke()
        self.assertEqual(list(self.f.dest.iterdir()), [child])

    def test_final_readback_required(self):
        real = self.f.copy.respond
        def drift(*args, **kwargs):
            if self.f.copy.run_reader.call_count > 1:
                raise ValueError()
            return real(*args, **kwargs)
        self.f.copy.run_reader.side_effect = drift
        self.invoke()
        child, = self.f.dest.iterdir()
        self.assertTrue(child.name.startswith("inactive-media-"))

    def test_pipe_rejected(self):
        with patch.object(sys, "stdin", io.StringIO("STAGE 123\n")):
            self.invoke(approve=cli["approve"])
        self.assertFalse(os.listdir(self.f.dest))

    def test_real_terminal_stage_then_nonreplay(self):
        argv = [s for k,v in self.args.items() for s in ("--"+k.replace("_","-"),v)]
        pid, fd = pty.fork()
        if pid == 0:
            try:
                code = cli["main"](argv)
                sys.stdout.flush()
                os._exit(code)
            except BaseException:
                os._exit(2)
        try:
            data = b""
            while b"\n" not in data:
                self.assertTrue(select.select([fd], [], [], 5)[0])
                data += os.read(fd, 4096)
            prompt = json.loads(data.splitlines()[0])
            self.assertEqual(prompt["scope"]["inputs"], self.args)
            self.assertFalse(os.listdir(self.f.dest))
            os.write(fd, prompt["typeToStage"].encode()+b"\n")
            reply = b""
            while b"inactive_media_checked" not in reply:
                self.assertTrue(select.select([fd], [], [], 5)[0])
                reply += os.read(fd, 4096)
            self.assertEqual(os.waitpid(pid, 0)[1], 0)
            target, = self.f.dest.iterdir()
            self.assertEqual(target.name, prompt["scope"]["directory"])
            self.assertNotIn(self.f.copy.binding["owner"].encode(), data+reply)
            self.assertEqual((target/"private-files-v1"/self.f.copy.blob).read_bytes(), b"owned")
            self.invoke()
        finally:
            os.close(fd)

    def test_terminal_fresh_confirmation(self):
        def attempt(previous):
            pid, fd = pty.fork()
            if pid == 0:
                try:
                    accepted = cli["approve"]({"scope":"fixture"})
                    os._exit(0 if accepted else 1)
                except BaseException:
                    os._exit(2)
            try:
                data = b""
                while b"\n" not in data:
                    self.assertTrue(select.select([fd], [], [], 5)[0])
                    data += os.read(fd, 4096)
                response = json.loads(data.splitlines()[0])["typeToStage"].encode()
                os.write(fd, (previous or response)+b"\n")
                self.assertEqual(os.waitpid(pid, 0)[1], 256 if previous else 0)
                return response
            finally:
                os.close(fd)
        prior = attempt(None)
        self.assertNotEqual(prior, attempt(prior))


if __name__ == "__main__":
    unittest.main()
