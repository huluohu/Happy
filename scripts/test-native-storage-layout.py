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
                    patch.object(layout, "check_private_acl", create=True), \
                    patch.object(os, "fstatvfs", return_value=SimpleNamespace(f_flag=flags)), \
                    patch("builtins.open", mock_open(read_data="mnt_id:\t%d\n" % number)):
                if expected:
                    with self.assertRaisesRegex(layout.Refused, expected):
                        layout.observe(99, row)
                else:
                    self.assertIs(layout.observe(99, row), record)

    def test_explicit_two_mount_cli_requires_live_app_point_and_stable_roles(self):
        from contextlib import nullcontext, redirect_stdout
        import io
        import json

        direct = "8 1 8:7 / /opt/happy rw - ext4 /dev/c rw"
        parent = direct.replace("/opt/happy", "/opt")
        live = [root, direct, mounted]
        fallback = [root, parent, mounted]

        def run(first, last=None, *, strict=True, same_inode=False, profile=large):
            argv = [str(entry), "--data", app, "--media-root", media]
            if profile == large:
                argv += ["--media-profile", large]
            if strict:
                argv.append("--require-data-mount")
            snapshots = iter([first] if last is None else [first, last])
            reads = []

            def read(path, *args, **kwargs):
                if path == "/proc/self/mountinfo":
                    reads.append(path)
                    return io.StringIO("\n".join(next(snapshots)) + "\n")
                self.assertIn(path, ("/proc/self/fdinfo/8", "/proc/self/fdinfo/2"))
                return io.StringIO("mnt_id:\t" + path.rsplit("/", 1)[1] + "\n")

            def info(fd):
                return SimpleNamespace(st_uid=88, st_mode=0o40700, st_ino=8 if same_inode else fd,
                                       st_dev=os.makedev(8, 7 if fd == 8 or same_inode else 2))

            out = io.StringIO()
            with patch.object(sys, "argv", argv), patch.object(sys, "platform", "linux"), \
                    patch.object(layout, "open_root", side_effect=lambda path: nullcontext({app: 8, media: 2}[path])), \
                    patch.object(os, "geteuid", return_value=88), patch.object(os, "fstat", side_effect=info), \
                    patch.object(layout, "check_private_acl", create=True), \
                    patch.object(os, "fstatvfs", return_value=SimpleNamespace(f_flag=0)), \
                    patch("builtins.open", side_effect=read), redirect_stdout(out):
                code = layout.main()
            result = json.loads(out.getvalue())
            self.assertEqual(code, int(result["status"] == "not_verified"))
            if strict:
                self.assertEqual(len(reads), 1 if last is None else 2)
            self.assertNotIn(app, out.getvalue())
            self.assertNotIn(media, out.getvalue())
            return result

        self.assertEqual(run(fallback, fallback[::-1], strict=False),
                         dict(status="layout_only", profile=large, sharedFilesystem=False, enrollmentChecked=False))
        for profile in (ordinary, large):
            for parent_id, point in ((8, app), (2, r"/mnt/user\040files")):
                child = f"7 {parent_id} 8:8 / {point}/nested rw - xfs /dev/d rw"
                with self.subTest(profile=profile, point=point):
                    result = run(fallback, [*fallback, child], strict=False, profile=profile)
                    self.assertEqual(result.get("reason"), "nested_mount")
            with self.subTest(profile=profile, change="same-device-rebind"):
                replacement = mounted.replace("2 1", "9 1")
                result = run(fallback, [root, parent, replacement], strict=False, profile=profile)
                self.assertEqual(result.get("reason"), "mount_changed")
        for profile in (large, ordinary):
            self.assertEqual(run(fallback, profile=profile)["reason"], "separate_data_mount_required")
            result = run(live, live[::-1], profile=profile)
            self.assertEqual(result, dict(status="layout_only", profile=profile, sharedFilesystem=False,
                                          enrollmentChecked=False, dataMountChecked=True))
        alias = mounted.replace("8:2 / ", "8:7 / ")
        self.assertEqual(run([root, direct, alias], profile=ordinary)["reason"], "overlap")
        bind = [root, direct.replace("8:7 / ", "8:7 /state "), alias.replace("8:7 / ", "8:7 /media ")]
        self.assertEqual(run(bind, profile=ordinary, same_inode=True)["reason"], "overlap")
        for replacement, reason in (
            (fallback, "separate_data_mount_required"),
            ([root, mounted], "separate_data_mount_required"),
            ([root, direct], "separate_media_mount_required"),
            ([root, direct.replace("8 1", "9 1"), mounted], "mount_changed"),
            ([root, direct, mounted.replace("2 1", "9 1")], "mount_changed"),
            ([root, direct.replace("rw -", "ro -"), mounted], "app_not_writable"),
            ([root, direct, mounted, "7 8 8:8 / /opt/happy/temp rw - xfs /dev/d rw"], "nested_mount"),
        ):
            with self.subTest(reason=reason):
                self.assertEqual(run(live, replacement)["reason"], reason)

    @unittest.skipUnless(sys.platform == "linux" and os.geteuid() != 0, "Linux service account")
    def test_private_mode_alone_does_not_allow_hidden_acl(self):
        from contextlib import redirect_stdout
        import errno
        import fcntl
        import io
        import json

        # Simulate mount records and ACL responses on real private roots.
        # The descriptor used for each ACL query must support fgetxattr.
        with tempfile.TemporaryDirectory() as tmp:
            paths = [str(Path(tmp).resolve()/role) for role in ("state", "library")]
            for name in paths:
                os.mkdir(name, 0o700)
            ids = [os.stat(name).st_ino for name in paths]
            dev = os.stat(paths[0]).st_dev
            records = "".join(
                f"{n} 1 {os.major(dev)}:{os.minor(dev)} /{n} " +
                name.replace(" ", r"\040") + " rw - ext4 /dev/fixture rw\n"
                for n, name in enumerate(paths, 10))

            def read(name, *args, **kw):
                if name == "/proc/self/mountinfo":
                    return io.StringIO(records)
                fd = int(name.rsplit("/", 1)[1])
                return io.StringIO("mnt_id:\t%d\n" % (10 + ids.index(os.fstat(fd).st_ino)))

            def run(query):
                out = io.StringIO()
                argv = [str(entry), "--data", paths[0], "--media-root", paths[1],
                        "--require-data-mount"]
                with patch.object(sys, "argv", argv), patch("builtins.open", side_effect=read), \
                        patch.object(os, "getxattr", side_effect=query), redirect_stdout(out):
                    code = layout.main()
                self.assertNotIn(str(tmp), out.getvalue())
                self.assertTrue(all(not os.listdir(p) for p in paths))
                return code, json.loads(out.getvalue())

            def absent(fd, key):
                self.assertFalse(fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_PATH)
                self.assertIn(os.fstat(fd).st_ino, ids)
                raise OSError(errno.ENODATA, "absent")

            self.assertEqual(run(absent)[0], 0)
            for inode in ids:
                for key in ("system.posix_acl_access", "system.posix_acl_default"):
                    for fault in (b"", b"present", errno.EOPNOTSUPP, errno.EACCES):
                        def query(fd, name):
                            if os.fstat(fd).st_ino == inode and name == key:
                                if isinstance(fault, int):
                                    raise OSError(fault, "unavailable")
                                return fault
                            return absent(fd, name)
                        with self.subTest(inode=inode, key=key, fault=fault):
                            self.assertEqual(run(query), (1, {"status": "not_verified",
                                                              "reason": "private_acl_unverified"}))

            seen = []
            def changed(fd, key):
                pair = (os.fstat(fd).st_ino, key)
                if pair in seen and pair == (ids[1], "system.posix_acl_default"):
                    return b"appeared before reopen"
                seen.append(pair)
                return absent(fd, key)

            self.assertEqual(run(changed), (1, {"status": "not_verified",
                                                "reason": "private_acl_unverified"}))

    @unittest.skipUnless(sys.platform == "linux" and os.geteuid() != 0, "Linux service account")
    def test_directory_ancestry_must_be_usable_for_owner_enrollment(self):
        with tempfile.TemporaryDirectory() as temp:
            parent = Path(temp) / "parent"
            leaf = parent / "state"
            parent.mkdir(mode=0o700)
            leaf.mkdir(mode=0o700)
            for mode in (0o700, 0o750, 0o1777):
                parent.chmod(mode)
                with layout.open_root(str(leaf)) as fd:
                    self.assertTrue(os.path.samestat(os.fstat(fd), leaf.stat()))
            for mode in (0o720, 0o757, 0o777):
                parent.chmod(mode)
                with self.subTest(mode=oct(mode)), self.assertRaisesRegex(layout.Refused, "unsafe_ancestry"):
                    with layout.open_root(str(leaf)):
                        self.fail("a private leaf must not hide a writable ancestor")
            parent.chmod(0o700)

    def test_ancestry_owner_and_sticky_are_independent(self):
        for uid, mode, ok in ((0, 0o755, True), (0, 0o1777, True), (10, 0o700, True),
                              (20, 0o700, False), (20, 0o1777, False), (10, 0o777, False)):
            with self.subTest(uid=uid, mode=oct(mode)):
                info = SimpleNamespace(st_uid=uid, st_mode=mode)
                with patch.object(os, "fstat", return_value=info), patch.object(os, "geteuid", return_value=10):
                    if ok:
                        layout.check_ancestor(42)
                    else:
                        with self.assertRaisesRegex(layout.Refused, "unsafe_ancestry"):
                            layout.check_ancestor(42)

    def test_cli_refuses_repeated_layout_choices_before_opening_roots(self):
        with tempfile.TemporaryDirectory() as private:
            state, library = (str(Path(private)/name) for name in ("state", "library"))
            base = [sys.executable, "-IBS", str(entry), "--data", state,
                    "--media-root", library, "--media-profile", large, "--require-data-mount"]
            for extra in (["--media-profile=" + ordinary], ["--media-profile", large],
                          ["--data=" + library], ["--media-root", state], ["--require-data-mount"]):
                with self.subTest(option=extra[0].split("=")[0]):
                    result = subprocess.run(base + extra, capture_output=True, check=False)
                    self.assertEqual(result.returncode, 2)
                    self.assertEqual(result.stdout, b"")
                    self.assertIn(b"provide each input only once", result.stderr)
                    self.assertNotIn(os.fsencode(private), result.stderr)
            self.assertEqual(os.listdir(private), [])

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
            strict = subprocess.run(
                [sys.executable, "-IB", str(entry), "--require-data-mount", "--data", str(alias),
                 "--media-root", str(state)], capture_output=True, check=False,
            )
            self.assertEqual(strict.returncode, 1)
            self.assertIn(b"not_verified", strict.stdout)
            self.assertNotIn(os.fsencode(temporary), strict.stdout + strict.stderr)
            self.assertTrue(alias.is_symlink())
            self.assertEqual(os.listdir(state), [])


if __name__ == "__main__":
    unittest.main()
