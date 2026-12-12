"""Exercise the real native project path without invoking a vendor tool."""
import hashlib
import io
import tarfile
import json
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parents[1]
fixture = runpy.run_path(str(HERE / "tests/test_stage_project.py"))


class BuildFPK(unittest.TestCase):
    def setUp(self):
        self.cmd = runpy.run_path(str(HERE / "build-fpk.py"))
        self.project = fixture["Project"]()
        self.project.setUp()
        self.addCleanup(self.project.doCleanups)
        self.record = {"sha256": fixture["sha"](self.project.elf)}
        self.source = {"sourceCommit": "1" * 40, "sourceTree": "2" * 40}

    def test_native_stage_is_bound_to_both_build_record_and_git_tree(self):
        lock = self.cmd["prepare"](self.source, self.record, *self.project.args)
        self.assertEqual(json.loads((self.project.out / "Happy.lock.json").read_bytes()), lock)
        self.assertEqual(lock["members"]["app/bin/happy"]["sha256"], self.record["sha256"])
        self.assertIn("app/libexec/configure-launch.py", lock["members"])
        self.assertIn("cmd/main", lock["members"])
        for field in ("sourceCommit", "sourceTree"):
            with self.assertRaises(ValueError):
                self.cmd["match"](lock, dict(self.source, **{field: "3" * 40}), self.record)
        with self.assertRaises(ValueError):
            self.cmd["match"](lock, self.source, {"sha256": "f" * 64})

    def test_no_unpinned_or_non_executable_packer(self):
        launch = self.cmd["pack"]
        with tempfile.TemporaryDirectory() as tmp, patch("subprocess.run") as command:
            binary = Path(tmp) / "fnpack"
            binary.write_bytes(b"inert input")
            for mode in (0o400, 0o500):
                binary.chmod(mode)
                with self.assertRaises(ValueError):
                    launch(binary, Path(tmp))
            command.assert_not_called()

    def test_manifest_must_preserve_all_release_settings(self):
        fields = self.cmd["manifest"]
        config = self.cmd["project"]["metadata"]("1.2.3")["manifest"]
        checksum = hashlib.md5(b"compressed bytes", usedforsecurity=False).hexdigest()
        expected = (config + "checksum=" + checksum + "\n").encode()
        fields(expected, "1.2.3", checksum)
        for changed in (expected.replace(b"Happy", b"Other"), expected + b"service_port=88\n",
                        expected + b"appname=Happy\n", expected.replace(checksum.encode(), b"0" * 32)):
            with self.assertRaises(ValueError):
                fields(changed, "1.2.3", checksum)

    def test_readback_checks_staged_application_members_including_actual_hooks(self):
        lock = self.cmd["prepare"](self.source, self.record, *self.project.args)
        staged = self.project.out / "Happy"
        for root in ("app", "cmd"):
            directory = staged / root
            expected = {name[len(root) + 1:]: pin for name, pin in lock["members"].items()
                        if name.startswith(root + "/")}
            # Exercise the member reader with the small real staged files;
            # no vendor or purported FPK output is produced.
            for changed in (False, True):
                data = io.BytesIO()
                with tarfile.open(fileobj=data, mode="w:gz", format=tarfile.USTAR_FORMAT) as tar:
                    for member in sorted(directory.iterdir()):
                        tar.add(member, arcname=member.name)
                data.seek(0)
                with tarfile.open(fileobj=data, mode="r:gz") as archive:
                    if changed:
                        pin = "bin/happy" if root == "app" else "main"
                        modified = {**expected, pin: dict(expected[pin], mode=0o644)}
                        with self.assertRaises(ValueError):
                            self.cmd["check_members"](archive, modified, {})
                    else:
                        self.assertEqual(self.cmd["check_members"](archive, expected, {}), {})
