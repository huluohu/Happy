#!/usr/bin/env python3
"""Linux synthetic CLI test. Simulate the package account and device numbers only."""
import contextlib
import io
import json
import os
from pathlib import Path
import pwd
import runpy
import sys
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().with_name("rebuild-dsm-inactive-store.py")
helper = runpy.run_path(str(SCRIPT))
tool = helper["READER"]
reader = runpy.run_path(str(tool))
sha, canonical = reader["sha"], reader["canonical"]


def distinct_devices(paths):
    # Everything is synthetic on a single temporary filesystem.
    class View:
        def __init__(self, original, dev):
            self.original, self.st_dev = original, dev

        def __getattr__(self, field):
            return getattr(self.original, field)

    def project(p, st):
        p = str(p)
        if p.startswith("/proc/self/fd/"):
            fd, _, rest = p[len("/proc/self/fd/"):].partition("/")
            p = os.readlink("/proc/self/fd/"+fd)+"/"+rest
        for i, root in enumerate(paths, 1):
            if p == str(root) or p.startswith(str(root)+"/"):
                return View(st, st.st_dev+i)
        return st

    stat, fstat = os.stat, os.fstat

    def projected(p, *args, **kw):
        st = stat(p, *args, **kw)
        if isinstance(p, int):
            return project(f"/proc/self/fd/{p}", st)
        if "dir_fd" in kw and kw["dir_fd"] is not None:
            p = f"/proc/self/fd/{kw['dir_fd']}/"+str(p)
        return project(p, st)

    stack = contextlib.ExitStack()
    stack.enter_context(patch.object(os, "stat", projected))
    stack.enter_context(patch.object(os, "fstat", lambda fd: project(f"/proc/self/fd/{fd}", fstat(fd))))
    return stack


class Rebuild(unittest.TestCase):
    def setUp(self):
        self.addCleanup(os.umask, os.umask(0o077))
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name).resolve()
        vault, app, lost, log, dest = [root/n for n in ("vault", "app", "lost", "journal", "dest")]
        for p in (vault, app, lost, log, dest):
            p.mkdir()
        self.dest, self.app, self.lost, self.log = dest, app, lost, log
        pair = vault/"pair"
        pair.mkdir()
        actor = SimpleNamespace(pw_uid=os.getuid(), pw_gid=os.getgid())
        mapping = patch.object(pwd, "getpwnam", return_value=actor)
        mapping.start()
        self.addCleanup(mapping.stop)
        self.devices = [app, lost, dest]
        self.addCleanup(distinct_devices(self.devices).close)
        original = canonical(dict(largeMediaProfile="mounted-media-v1", mediaRoot=str(root/"unused")))
        data = dict.fromkeys(reader["APP"], b"owned fixture")
        data[reader["MARKER"]] = b"happy-identity-required-v1\n"
        data[reader["REG"]] = original
        record = dict(format=reader["V2"], binary="a"*64, registration=sha(original),
                      observation="b"*64, members={}, archives={})
        self.media = {"index.json": b"{}", "b-"+"d"*32: b"owned media"}
        for role, items, prefix in (("app", data, "happy/"), ("media", self.media, "private-files-v1/")):
            tar = b""
            roster = {}
            for name, raw in sorted(items.items()):
                hdr = tarfile.TarInfo(prefix+name)
                hdr.mode, hdr.size = 0o600, len(raw)
                tar += hdr.tobuf(format=tarfile.USTAR_FORMAT)+raw+bytes(-len(raw) % 512)
                roster[name] = dict(mode=0o600, size=len(raw), sha256=sha(raw))
            tar += bytes(1024)
            (pair/(role+".tar")).write_bytes(tar)
            record["members"][role], record["archives"][role] = roster, sha(tar)
        manifest = canonical(record)
        (pair/"receipt.json").write_bytes(manifest)
        key = lambda p: helper["key"](p.stat())
        self.common = ["--tool-sha256", sha(tool.read_bytes()), "--receipt-sha256", sha(manifest),
                       "--registration-sha256", sha(original), "--binary-sha256", record["binary"],
                       "--parent-id", key(vault)]
        self.options = ["--output", str(pair), *self.common, "--candidate-app", str(app),
                        "--candidate-app-id", key(app), "--candidate-store", str(lost),
                        "--candidate-store-id", key(lost)]
        journal = ["--journal-dir", str(log), "--journal-id", key(log)]
        reply = self.call(tool, ["stage-cold-v2", *self.options, *journal, "--confirm", "stage-private-plaintext"])
        ticket = reply.split()[1]
        self.call(tool, ["finish-inactive-v2", *self.options, *journal, "--journal-sha256", ticket,
                         "--confirm", "finish-inactive-only"])
        self.original_log = [*journal, "--journal-sha256", ticket]
        self.child = app/"happy-app.inactive"
        fd = os.open(dest, helper["DIR"])
        try:
            approval = key(dest)+":"+helper["mount"](fd)
        finally:
            os.close(fd)
        self.args = ["--pair", str(pair), *self.common, "--journal", str(log), "--journal-id", key(log),
                     "--journal-sha256", ticket, "--app", str(app), "--app-id", key(app),
                     "--app-child-id", key(self.child), "--lost-store", str(lost),
                     "--new-store", str(dest), "--new-store-id", approval,
                     "--confirm", "owner-approved-encrypted-inactive-store-only"]
        lost.rename(root/"unavailable")
        self.options[-3], self.options[-1] = str(dest), key(dest)

    def call(self, script, args, fail=False):
        out, err = io.StringIO(), io.StringIO()
        with patch.object(sys, "argv", [str(script), *args]), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            if fail:
                with self.assertRaises(SystemExit) as status:
                    runpy.run_path(str(script), run_name="__main__")
                self.assertEqual(status.exception.code, 1)
                self.assertEqual(out.getvalue(), "")
            else:
                try:
                    runpy.run_path(str(script), run_name="__main__")
                except SystemExit as problem:
                    self.fail(f"{problem}: {err.getvalue()}")
        return out.getvalue()

    def test_rebuild(self):
        watched = [self.app, self.child, *self.child.iterdir(), self.log, *self.log.iterdir()]
        before = [reader["stamp"](p.stat()) for p in watched]
        # The original full-pair command requires two empty roots and refuses this survivor.
        self.call(tool, ["prepare-cold-v2", *self.options, "--confirm", "prepare-inactive-cold-v2"], True)
        self.assertEqual(list(self.dest.iterdir()), [])
        self.assertTrue(self.call(SCRIPT, self.args).startswith("rebuilt-inactive-store-only "))
        self.assertEqual(before, [reader["stamp"](p.stat()) for p in watched])
        self.assertFalse(self.lost.exists())
        self.assertEqual(self.call(tool, ["verify-cold-v2", *self.options]), "inactive-v2-bytes-only\n")
        self.call(SCRIPT, self.args, True)
        self.call(tool, ["inspect-inactive-v2", *self.options, *self.original_log], True)

    def test_refuse(self):
        for flag in ("--app-child-id", "--parent-id", "--tool-sha256", "--journal-sha256", "--lost-store",
                     "--registration-sha256", "--binary-sha256", "--receipt-sha256", "--new-store-id", "--confirm"):
            args = self.args[:]
            args[args.index(flag)+1] += "1"
            self.call(SCRIPT, args, True)
        self.devices.pop()
        args = self.args[:]
        args[-3] = helper["key"](self.dest.stat())+":"+args[-3].split(":")[-1]
        self.call(SCRIPT, args, True)
        self.devices.append(self.dest)
        f = self.child/"state.json.inactive"
        f.write_bytes(f.read_bytes())
        self.call(SCRIPT, self.args, True)
        self.assertEqual(list(self.dest.iterdir()), [])

    def test_replaced_input(self):
        # Same bytes and original independent digest do not attest a new archive inode.
        path = Path(self.args[1])/"media.tar"
        old = path.with_suffix(".saved")
        path.rename(old)
        path.write_bytes(old.read_bytes())
        old.unlink()
        self.call(SCRIPT, self.args, True)
        self.assertEqual(list(self.dest.iterdir()), [])

    def test_journal_identity(self):
        path = self.log/"inactive-v2.json"
        old = path.with_suffix(".saved")
        path.rename(old)
        path.write_bytes(old.read_bytes())
        old.unlink()
        self.call(SCRIPT, self.args, True)
        self.assertEqual(list(self.dest.iterdir()), [])

    def test_competing_publication(self):
        self.race(False)

    def test_late_change(self):
        self.race(True)

    def race(self, late):
        final = self.dest/helper["FINAL"]
        real = runpy.run_path

        def racing(path, *args, **kw):
            result = real(path, *args, **kw)
            if str(path) == str(tool):
                publish = result["publish"]

                def compete(*values):
                    if not late:
                        final.mkdir()
                    publish(*values)
                    if late:
                        (final/"index.json.inactive").chmod(0o644)
                result["publish"] = compete
            return result

        with patch.object(runpy, "run_path", racing):
            self.call(SCRIPT, self.args, True)
        if late:
            self.assertTrue((final/"index.json.inactive").exists())
            return
        self.assertEqual(list(final.iterdir()), [])
        self.assertTrue((self.dest/helper["PENDING"]).is_dir())


if __name__ == "__main__":
    unittest.main()
