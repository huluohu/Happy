#!/usr/bin/env python3
"""Offline namespace records, not an actual mounted-volume qualification."""
import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch, mock_open


entry = Path(__file__).with_name("check-native-storage-layout.py")
spec = importlib.util.spec_from_file_location("layout", entry)
layout = importlib.util.module_from_spec(spec)
spec.loader.exec_module(layout)
ordinary = "ordinary"
large = "mounted-media-v1"
app = "/opt/happy"
media = "/mnt/user files"
root = "1 0 8:1 / / rw - ext4 /dev/a rw"
mounted = r"2 1 8:2 / /mnt/user\040files rw shared:4 - ext4 /dev/b rw"


class Layout(unittest.TestCase):
    def test_distinct_devices_and_specific_app_parent(self):
        nearer = "8 1 8:7 /sub /opt rw - ext4 /dev/c rw"
        for profile in (ordinary, large):
            selected = layout.select(app, media, profile, [nearer, root, mounted])
            self.assertEqual([(m.number, m.device) for m in selected],
                             [(8, (8, 7)), (2, (8, 2))])

    def test_effective_app_mount_must_be_writable_and_durable(self):
        parent = "8 1 8:7 /sub /opt rw - ext4 /dev/c rw"
        direct = "9 8 8:8 / /opt/happy rw - xfs /dev/d rw"
        for profile in (ordinary, large):
            for item, reason in (
                (parent.replace("ext4", "tmpfs"), "app_not_durable"),
                (parent.replace("ext4", "ramfs"), "app_not_durable"),
                (parent.replace("rw -", "ro -"), "app_not_writable"),
                (parent[:-2] + "ro", "app_not_writable"),
                (parent.replace("rw -", "ro,rw -"), "app_not_writable"),
            ):
                with self.subTest(profile=profile, item=item):
                    with self.assertRaisesRegex(layout.Refused, reason):
                        layout.select(app, media, profile, [root, mounted, item])
                    # Only the effective mount counts, in either mountinfo order.
                    for roots in ([item, direct], [direct, item]):
                        selected, _ = layout.select(app, media, profile, [root, mounted, *roots])
                        self.assertEqual(selected.number, 9)

    def test_remote_mount_source_does_not_override_role_flags(self):
        remote = "8 1 0:29 / /opt rw - nfs4 host:/volume rw,vers=4"
        for profile in (ordinary, large):
            self.assertEqual(layout.select(app, media, profile, [root, mounted, remote])[0].number, 8)
            with self.assertRaisesRegex(layout.Refused, "app_not_writable"):
                layout.select(app, media, profile, [root, mounted, remote.replace("rw,vers", "ro,vers")])
            with self.assertRaisesRegex(layout.Refused, "media_not_writable"):
                layout.select(app, media, profile, [root, mounted[:-2] + "ro", remote])

    def test_ordinary_bind_must_not_map_to_application_subtree(self):
        bind = mounted.replace("8:2 / ", "8:1 /home/lib ")
        self.assertEqual(layout.select(app, media, ordinary, [root, bind])[1].number, 2)
        with self.assertRaisesRegex(layout.Refused, "separate_filesystem_required"):
            layout.select(app, media, large, [root, bind])
        for path in ["/opt", "/opt/happy", "/opt/happy/files"]:
            with self.subTest(path=path), self.assertRaisesRegex(layout.Refused, "overlap"):
                layout.select(app, media, ordinary, [root, bind.replace("/home/lib", path)])

    def test_refusals(self):
        for records in (
            [root], [root, mounted, mounted], [root, mounted.replace("rw shared", "ro shared")],
            [root, mounted[:-2] + "ro"], [root, mounted.replace("ext4", "tmpfs")],
            [root, mounted.replace("2 1", "1 1")], [root, mounted.replace("rw shared", "ro,rw shared")],
            [root, mounted, "3 2 8:3 / /opt/happy/other rw - ext4 /dev/c rw"],
            [root, mounted, mounted.replace("files ", "files/sub ").replace("2 1", "4 2")],
            [root, mounted.replace("040", "055")], [root, mounted, "bad"],
        ):
            with self.subTest(records=records), self.assertRaises(layout.Refused):
                layout.select(app, media, ordinary, records)

    def test_descriptor_evidence_must_match_the_selected_record(self):
        row = layout.select(app, media, large, [root, mounted])[1]
        for number, device, mode, flags, owner, expected in (
            (2, 2, 0o700, 0, 88, None),
            (3, 2, 0o700, 0, 88, "mount_changed"),
            (2, 3, 0o700, 0, 88, "mount_changed"),
            (2, 2, 0o755, 0, 88, "private_service_directory_required"),
            (2, 2, 0o700, os.ST_RDONLY, 88, "read_only"),
            (2, 2, 0o700, 0, 89, "private_service_directory_required"),
        ):
            record = SimpleNamespace(st_uid=owner, st_mode=mode, st_dev=os.makedev(8, device))
            with self.subTest(number=number, expected=expected), \
                    patch.object(os, "fstat", return_value=record), \
                    patch.object(os, "geteuid", return_value=88), \
                    patch.object(os, "fstatvfs", return_value=SimpleNamespace(f_flag=flags)), \
                    patch("builtins.open", mock_open(read_data="mnt_id:\t%d\n" % number)):
                if expected:
                    with self.assertRaisesRegex(layout.Refused, expected):
                        layout.observe(99, row)
                else:
                    self.assertIs(layout.observe(99, row), record)

    def test_path_rejection_before_inspection(self):
        for path in ["/", "local", "//a", "/a/", "/a/../b", "/opt", "/opt/happy/files", app]:
            with self.subTest(path=path), self.assertRaises(layout.Refused):
                layout.check(app, path, ordinary)

    def test_only_private_disposable_directories_no_mount_probe(self):
        with tempfile.TemporaryDirectory() as temporary:
            state = Path(temporary) / "app"
            state.mkdir(mode=0o700)
            alias = Path(temporary) / "alias"
            alias.symlink_to(state, target_is_directory=True)
            self.assertEqual(os.listdir(state), [])
            with self.assertRaises(OSError):
                with layout.open_root(str(alias)):
                    self.fail("followed symlink")
            result = subprocess.run(
                [sys.executable, "-B", str(entry), "--data", str(state),
                 "--media-root", str(state / "child")], capture_output=True, check=False,
            )
            self.assertEqual(result.returncode, 1)
            self.assertIn(b"overlap", result.stdout)
            self.assertNotIn(os.fsencode(temporary), result.stdout + result.stderr)
            self.assertEqual(os.listdir(state), [])


if __name__ == "__main__":
    unittest.main()
