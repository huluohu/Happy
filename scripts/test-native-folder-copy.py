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
        self.index = wire(dict(namespace=dict(binding=binding or self.binding)))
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
        self.assertEqual(json.loads(output.getvalue()), dict(status="copy_matches_catalog", files=1, bytes=5)
                         if ok else dict(status="not_verified"))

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
