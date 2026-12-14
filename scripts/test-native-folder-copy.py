"""Tiny owned archives, a synthetic catalog answer, no native or Docker process."""
import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location("native_copy", Path(__file__).with_name("verify-native-folder-copy.py"))
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)
sha = lambda data: hashlib.sha256(data).hexdigest()
wire = lambda obj: json.dumps(obj, separators=(",", ":"), ensure_ascii=False).replace("&", r"\u0026").encode()


class NativeCopy(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.box = Path(temp.name)
        self.root = self.box / "offline"
        self.root.mkdir(0o700)
        self.registration = self.root / "file-folders-enrolled-v1.json"
        self.archive = self.root / "media.tgz"
        self.reader = self.box / "approved"
        self.reader.write_bytes(b"synthetic reader not executed")
        self.reader.chmod(0o500)
        self.binding = dict(store="fs-" + "1"*32, owner="2"*64, epoch="3"*64, largeMediaProfile="mounted-media-v1")
        self.original = "/not-mounted/视频 & 音乐"
        self.marker = dict(self.binding, mediaRoot=self.original)
        self.save_marker()
        self.blob = "b-" + "4"*32
        self.content = b"owned"
        self.pack()
        self.reply = dict(version=1, blobs=[dict(id=self.blob, bytes=5, sha256=sha(self.content))])
        runner = patch.object(subprocess, "run", side_effect=self.respond)
        self.run_reader = runner.start()
        self.addCleanup(runner.stop)

    def respond(self, argv, **kw):
        self.assertEqual(argv[1:], ["folders-cold-catalog-check"])
        self.assertTrue(argv[0].startswith("/proc/self/fd/"))
        header = wire(self.binding)
        self.assertEqual(kw["input"], len(header).to_bytes(4, "big") + header + self.index)
        return subprocess.CompletedProcess(argv, 0, stdout=wire(self.reply))

    def save_marker(self):
        self.registration.write_bytes(wire(self.marker))
        self.registration.chmod(0o600)

    def pack(self, content=b"owned", extra=None, binding=None):
        self.index = wire(dict(format="happy-owned-folders-v9", namespace=dict(binding=binding or self.binding)))
        with tarfile.open(self.archive, "w:gz", format=tarfile.USTAR_FORMAT) as out:
            for name, data in ((".", None), ("./private-files-v1", None),
                               ("./private-files-v1/index.json", self.index),
                               ("./private-files-v1/" + self.blob, content)):
                item = tarfile.TarInfo(name)
                if data is None:
                    item.mode, item.type = 0o700, tarfile.DIRTYPE
                else:
                    item.mode, item.size = 0o600, len(data)
                out.addfile(item, None if data is None else io.BytesIO(data))
            if extra:
                item = tarfile.TarInfo("./private-files-v1/b-" + "5"*32)
                item.mode, item.type = 0o600, extra
                out.addfile(item)
        self.archive.chmod(0o600)

    def check(self, ok=False, **change):
        opts = dict(copy=str(self.root), original_media_root=self.original,
                    registration_sha256=sha(self.registration.read_bytes()),
                    media_sha256=sha(self.archive.read_bytes()),
                    reader=str(self.reader), reader_sha256=sha(self.reader.read_bytes()))
        argv = [part for k, v in {**opts, **change}.items() for part in ("--" + k.replace("_", "-"), v)]
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(tool.main(argv), 0 if ok else 1)
        status = "staged_media_matches_copy" if "staged_media" in change else "copy_matches_catalog"
        self.assertEqual(json.loads(output.getvalue()), dict(status=status, files=1, bytes=5)
                         if ok else dict(status="not_verified"))

    def staged(self):
        root = self.box / "staged"
        root.mkdir(0o700)
        store = root / "private-files-v1"
        store.mkdir(0o700)
        for name, body in (("index.json", self.index), (self.blob, self.content)):
            (store / name).write_bytes(body)
            (store / name).chmod(0o600)
        info = root.stat()
        return store, dict(staged_media=str(root), staged_media_id=f"{info.st_dev}:{info.st_ino}")

    def test_stage_matches_exact_archive_not_original_mount(self):
        store, flags = self.staged()
        before = {p: p.stat() for p in (store.parent, store, *store.iterdir())}
        self.check(True, **flags)
        self.run_reader.assert_called_once()
        self.assertEqual(before, {p: p.stat() for p in before})
        (store / self.blob).write_bytes(b"other")
        self.check(**flags)
        (store / self.blob).write_bytes(self.content)
        (store / "index.json").write_bytes(self.index.replace(b"namespace", b"namespacE"))
        self.check(**flags)
        (store / "index.json").write_bytes(self.index)
        self.check(True, **flags)

    def test_stage_disallows_other_entries_alias_and_links(self):
        store, flags = self.staged()
        (store / "extra").touch(mode=0o600)
        self.check(**flags)
        (store / "extra").unlink()
        other = self.box / "other"
        os.link(store / self.blob, other)
        self.check(**flags)
        (store / self.blob).unlink()
        (store / self.blob).symlink_to(other)
        self.check(**flags)
        (store / self.blob).unlink()
        other.rename(store / self.blob)
        (store / self.blob).chmod(0o640)
        self.check(**flags)
        (store / self.blob).chmod(0o600)
        (store.parent / "unexpected").mkdir()
        self.check(**flags)

    def test_stage_requires_both_pins_and_new_location(self):
        store, flags = self.staged()
        self.check(staged_media=str(store.parent))
        self.check(staged_media_id=flags["staged_media_id"])
        self.check(staged_media=str(store.parent), staged_media_id="1:1")
        self.original = str(store.parent)
        self.marker.update(mediaRoot=self.original)
        self.save_marker()
        self.check(**flags)
        self.run_reader.assert_not_called()

    def test_stage_other_mount_and_late_in_place_edit(self):
        store, flags = self.staged()
        original = tool.mount_id

        def mount(fd):
            observed = original(fd)
            if os.path.samestat(os.fstat(fd), (store / self.blob).stat()):
                return observed + "1"
            return observed

        with patch.object(tool, "mount_id", side_effect=mount):
            self.check(**flags)

        read = os.read

        def changed(fd, amount):
            data = read(fd, amount)
            if data == self.content:
                (store / "index.json").write_bytes(self.index + b" ")
            return data

        with patch.object(os, "read", side_effect=changed):
            self.check(**flags)
        self.assertEqual((store / "index.json").read_bytes(), self.index + b" ")

    def test_stage_replaced_while_reading_catalog(self):
        store, flags = self.staged()

        def replace(argv, **kw):
            store.parent.rename(self.box / "retained")
            self.staged()
            return self.respond(argv, **kw)

        self.run_reader.side_effect = replace
        self.check(**flags)
        self.run_reader.assert_called_once()

    def test_only_fixed_copy_files_and_exact_wire(self):
        self.registration.chmod(0o400)
        self.archive.chmod(0o400)
        (self.root / "state.json").mkdir()
        before = {p: p.stat() for p in self.root.iterdir()}
        self.check(True)
        self.run_reader.assert_called_once()
        self.assertEqual(before, {p: p.stat() for p in self.root.iterdir()})

    def test_independent_pins_and_original_root(self):
        for pin in ("registration_sha256", "media_sha256", "reader_sha256"):
            self.check(**{pin: "0"*64})
        self.check(original_media_root="/different")
        self.run_reader.assert_not_called()

    def test_wrong_epoch_or_ordinary_profile(self):
        self.pack(binding=dict(self.binding, epoch="a"*64))
        self.check()
        self.pack()
        del self.marker["largeMediaProfile"]
        self.save_marker()
        self.check()
        self.run_reader.assert_not_called()

    def test_same_size_changed_and_orphan(self):
        self.pack(content=b"other")
        self.check()
        self.pack(extra=tarfile.REGTYPE)
        self.check()
        self.assertEqual(self.run_reader.call_count, 2)

    def test_nonregular_or_linked_files(self):
        for kind in (tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.XHDTYPE):
            self.pack(extra=kind)
            self.check()
        self.pack()
        os.link(self.registration, self.box / "hardlink")
        self.check()
        (self.box / "hardlink").unlink()
        self.archive.rename(self.box / "other")
        self.archive.symlink_to(self.box / "other")
        self.check()
        self.run_reader.assert_not_called()

    def test_catalog_rejection_or_duplicate(self):
        self.reply["blobs"] *= 2
        self.check()
        self.run_reader.side_effect = subprocess.CalledProcessError(1, "reader")
        self.check()

    def test_bad_arguments_do_not_echo_private_paths(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            self.assertEqual(tool.main(["--unknown", str(self.root)]), 1)
        self.assertEqual(json.loads(output.getvalue()), dict(status="not_verified"))
        self.run_reader.assert_not_called()

    def test_marker_changed_during_read(self):
        def change(argv, **kw):
            self.registration.rename(self.box / "old")
            self.save_marker()
            return self.respond(argv, **kw)
        self.run_reader.side_effect = change
        self.check()
        self.run_reader.assert_called_once()


if __name__ == "__main__":
    unittest.main()
