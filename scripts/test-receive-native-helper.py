"""Owned, offline receiver fixtures. No helper or service is ever executed."""
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import tarfile
import tempfile
import unittest
from unittest.mock import patch

receive = runpy.run_path(str(Path(__file__).with_name("receive-native-helper.py")))
cli = receive["main"]


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def bundle(arch="amd64", fault=None):
    cpu = 62 if arch == "amd64" else 183
    def elf(machine):
        return b"\x7fELF\x02\x01\x01" + bytes(11) + machine.to_bytes(2, "little") + bytes(44)
    helper = elf(cpu if fault != "cpu" else 245) + b"helper"
    files = {"happy": elf(cpu) + b"product", "happy-native": helper,
             "happy.service.in": b"unit", "docs/keep.md": b"not extracted"}
    if fault == "lookalike":
        files["happy-native.bak"] = files.pop("happy-native")
    members = []
    for name, data in sorted(files.items()):
        members.append(dict(path=name, size=len(data), sha256=sha(data),
                            mode=0o755 if name in ("happy", "happy-native") else 0o644))
    doc = dict(format="happy-native-linux-v1", adapterABI=2 if fault == "abi" else 1,
               arch=arch, os="linux", sourceCommit="a"*40, sourceTree="b"*40, files=members)
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as out:
        for row in members + [dict(path="manifest.json", mode=0o644)]:
            name = row["path"]
            data = files[name] if name in files else json.dumps(doc).encode()
            info = tarfile.TarInfo(name)
            info.mode, info.size = row["mode"], len(data)
            if name == "happy-native" and fault == "link":
                info.type, info.size, info.linkname = tarfile.SYMTYPE, 0, "happy"
            out.addfile(info, io.BytesIO(data))
            if name == "happy-native" and fault == "duplicate":
                out.addfile(info, io.BytesIO(data))
    data = gzip.compress(buf.getvalue(), mtime=0)
    return data + data if fault == "trailing" else data, helper


@unittest.skipUnless(os.sys.platform == "linux", "Linux private helper staging")
class Receive(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.path = self.root / "release.tar.gz"
        self.dest = self.root / "out"
        self.dest.mkdir(mode=0o700)

    def args(self, arch="amd64", fault=None):
        data, self.helper = bundle(arch, fault)
        self.path.write_bytes(data)
        return ["--arch", arch, "--bundle", str(self.path), "--bundle-sha256", sha(data),
                "--helper-sha256", sha(self.helper), "--directory", str(self.dest)]

    def run_cli(self, argv, code):
        with patch("sys.stdout", new_callable=io.StringIO) as out, \
                patch("sys.stderr", new_callable=io.StringIO) as err:
            self.assertEqual(cli(argv), code, err.getvalue())
            if code:
                self.assertEqual(out.getvalue(), "")
            else:
                self.assertEqual(json.loads(out.getvalue())["helperSHA256"], sha(self.helper))

    def test_both_architectures_only_helper_no_overwrite(self):
        for arch in ("amd64", "arm64"):
            with self.subTest(arch=arch):
                args = self.args(arch)
                self.run_cli(args, 0)
                target = self.dest / "happy-native"
                self.assertEqual(list(self.dest.iterdir()), [target])
                self.assertEqual(target.read_bytes(), self.helper)
                self.assertEqual(target.stat().st_mode & 0o7777, 0o500)
                original = target.stat()
                self.run_cli(args, 1)
                self.assertTrue(os.path.samestat(original, target.stat()))
                self.assertEqual(target.read_bytes(), self.helper)
                target.unlink()

    def test_bad_input_has_no_output(self):
        for fault in ("abi", "cpu", "link", "lookalike", "duplicate", "trailing"):
            with self.subTest(fault=fault):
                self.run_cli(self.args(fault=fault), 1)
                self.assertFalse(list(self.dest.iterdir()))
        args = self.args()
        for i, value in ((1, "arm64"), (5, "f"*64), (7, "e"*64), (7, args[5])):
            self.run_cli(args[:i] + [value] + args[i+1:], 1)
            self.assertFalse(list(self.dest.iterdir()))
        for bad in (args[:6] + args[8:], args[:4] + args[6:], args + args[6:8]):
            with patch("sys.stderr", new_callable=io.StringIO), self.assertRaises(SystemExit) as exit:
                cli(bad)
            self.assertEqual(exit.exception.code, 2)
            self.assertFalse(list(self.dest.iterdir()))

    def test_alias_and_replacement(self):
        args = self.args()
        alias = self.root / "alias"
        alias.symlink_to(self.dest)
        self.run_cli(args[:-1] + [str(alias)], 1)
        saved = self.root / "saved"
        original = cli.__globals__["read_helper"]

        def replace(*a):
            data = original(*a)
            self.dest.rename(saved)
            self.dest.mkdir(mode=0o700)
            return data

        with patch.dict(cli.__globals__, read_helper=replace):
            self.run_cli(args, 1)
        self.assertEqual(list(saved.iterdir()), [])
        self.assertEqual(list(self.dest.iterdir()), [])
        actual = self.root / "snapshot"
        self.path.rename(actual)
        self.path.symlink_to(actual)
        self.run_cli(args, 1)
        self.assertFalse(list(self.dest.iterdir()))

    def test_competing_name_and_unsupported_publish_leave_existing_files(self):
        args = self.args()
        target = self.dest / "happy-native"
        with patch("os.link", side_effect=OSError("unsupported")):
            self.run_cli(args, 1)
        self.assertFalse(list(self.dest.iterdir()))
        link = os.link

        def competing(*a, **kwargs):
            target.write_bytes(b"other")
            return link(*a, **kwargs)

        with patch("os.link", competing):
            self.run_cli(args, 1)
        self.assertEqual(list(self.dest.iterdir()), [target])
        self.assertEqual(target.read_bytes(), b"other")

    def test_new_mount_or_same_bytes_different_archive(self):
        args = self.args()
        original = cli.__globals__["read_helper"]
        mount = cli.__globals__["mount_id"]
        changed = False

        def swap(*a):
            nonlocal changed
            data = original(*a)
            changed = True
            return data

        def rebind(fd):
            return b"alternate" if changed and os.path.samestat(os.fstat(fd), self.dest.stat()) else mount(fd)

        with patch.dict(cli.__globals__, read_helper=swap, mount_id=rebind):
            self.run_cli(args, 1)
        self.assertFalse(list(self.dest.iterdir()))

        def replace(*a):
            data = original(*a)
            prior = self.root / "old"
            self.path.rename(prior)
            self.path.write_bytes(prior.read_bytes())
            return data

        with patch.dict(cli.__globals__, read_helper=replace):
            self.run_cli(args, 1)
        self.assertFalse(list(self.dest.iterdir()))


if __name__ == "__main__":
    unittest.main()
