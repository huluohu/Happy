import hashlib
import os
from pathlib import Path
import runpy
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

TOOL = Path(__file__).resolve().parents[1]/"prepare-disabled-restore.py"
APP = "11111111-1111-1111-1111-111111111111"
FILES = "22222222-2222-2222-2222-222222222222"


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def committed(layout, enabled="1"):
    settings = {"enabled": enabled, "port": "16666", "management_transport": "https",
                "storage": "overlay" if layout == "overlay" else "mounted"}
    if layout != "overlay":
        settings["mount_uuid"] = APP
    if layout == "split":
        settings["user_files_uuid"] = FILES
    return ("\nconfig happy 'main'\n"+"".join(f"\toption {k} '{v}'\n" for k, v in settings.items())+"\n").encode()


class DisabledOutput(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.parent = Path(tmp.name).resolve()
        self.output = self.parent/"handoff"

    def invoke(self, *options, layout="split", data=None, pin=None):
        raw = committed(layout) if data is None else data
        args = [sys.executable, "-IBS", str(TOOL), "--approved-port", "16666",
                "--backup-sha256", pin or digest(raw)]
        if layout != "split":
            args += ["--legacy-layout", layout]
        if layout != "overlay":
            args += ["--approved-app-uuid", APP]
        if layout == "split":
            args += ["--approved-files-uuid", FILES]
        return subprocess.run([*args, *options], input=raw, capture_output=True, timeout=10)

    def test_original_stream(self):
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, committed("split", "0"))

    def test_publish_each_layout(self):
        for layout in ("split", "overlay", "mounted"):
            with self.subTest(layout=layout):
                folder = self.parent/layout
                result = self.invoke("--output-dir", str(folder), layout=layout)
                self.assertEqual(result.returncode, 0, result.stderr)
                expected = committed(layout, "0")
                checksum = (digest(expected)+"\n").encode()
                self.assertEqual(result.stdout, checksum)
                self.assertEqual(set(os.listdir(folder)), {"disabled-happy", "disabled-happy.sha256"})
                self.assertEqual(stat.S_IMODE(folder.stat().st_mode), 0o700)
                for name, payload in (("disabled-happy", expected), ("disabled-happy.sha256", checksum)):
                    item = folder/name
                    self.assertEqual(stat.S_IMODE(item.stat().st_mode), 0o600)
                    self.assertEqual(item.stat().st_nlink, 1)
                    self.assertEqual(item.read_bytes(), payload)

    def test_invalid_approvals_leave_nothing(self):
        for kwargs in (dict(pin="0"*64), dict(data=committed("split", "2")),
                       dict(data=committed("split").replace(APP.encode(), FILES.encode())),
                       dict(data=committed("split").replace(b"https", b"http"))):
            result = self.invoke("--output-dir", str(self.output), **kwargs)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, b"")
            self.assertEqual(list(self.parent.iterdir()), [])

    def test_existing_or_linked_destination(self):
        self.output.mkdir()
        alias = self.parent/"alias"
        alias.symlink_to(self.output)
        self.output.chmod(0o700)
        for path in (self.output, alias, alias/"child"):
            result = self.invoke("--output-dir", str(path))
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, b"")
        self.assertTrue(alias.is_symlink())
        self.assertEqual(list(self.output.iterdir()), [])

    def test_output_cannot_be_supplied_twice(self):
        result = self.invoke("--output-dir", str(self.output), "--output-dir", str(self.output))
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.output.exists())

    def test_enabled_input_cannot_be_published_directly(self):
        publish = runpy.run_path(str(TOOL))["publish_disabled"]
        with self.assertRaises(ValueError):
            publish(str(self.output), committed("split"))
        self.assertEqual(list(self.parent.iterdir()), [])

    def test_private_parent_required(self):
        self.parent.chmod(0o755)
        self.assertNotEqual(self.invoke("--output-dir", str(self.output)).returncode, 0)
        self.assertFalse(self.output.exists())

    def test_replacement_before_publish(self):
        publish = runpy.run_path(str(TOOL))["publish_disabled"]
        sync = os.fsync
        replaced = []

        def swap(fd):
            sync(fd)
            if not replaced and stat.S_ISDIR(os.fstat(fd).st_mode):
                item = next(self.parent.glob("*/disabled-happy"))
                item.rename(self.parent/"retained")
                item.write_bytes(committed("split"))
                item.chmod(0o600)
                replaced.append(item)

        with patch.object(os, "fsync", side_effect=swap):
            with self.assertRaises((OSError, ValueError)):
                publish(str(self.output), committed("split", "0"))
        self.assertFalse(self.output.exists())
        self.assertEqual(replaced[0].read_bytes(), committed("split"))
        self.assertEqual((self.parent/"retained").read_bytes(), committed("split", "0"))

    def test_parent_sync_failure_is_not_success(self):
        publish = runpy.run_path(str(TOOL))["publish_disabled"]
        sync = os.fsync

        def fail_parent(fd):
            if os.path.samestat(os.fstat(fd), self.parent.stat()):
                raise OSError("interrupted parent synchronization")
            sync(fd)

        with patch.object(os, "fsync", side_effect=fail_parent):
            with self.assertRaises(OSError):
                publish(str(self.output), committed("split", "0"))
        self.assertEqual((self.output/"disabled-happy").read_bytes(), committed("split", "0"))

    def test_late_directory_is_not_replaced(self):
        publish = runpy.run_path(str(TOOL))["publish_disabled"]
        sync = os.fsync

        def occupy(fd):
            sync(fd)
            if not self.output.exists() and stat.S_ISDIR(os.fstat(fd).st_mode):
                self.output.mkdir()

        with patch.object(os, "fsync", side_effect=occupy):
            with self.assertRaises((OSError, ValueError)):
                publish(str(self.output), committed("split", "0"))
        self.assertEqual(list(self.output.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
