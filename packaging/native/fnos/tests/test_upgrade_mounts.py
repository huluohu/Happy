"""Stopped upgrade readback: model mount changes, never mount a filesystem."""
import contextlib
import fcntl
import io
import json
import os
from pathlib import Path
import runpy
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

fixture = runpy.run_path(str(Path(__file__).with_name("test_stage_project.py")))


class UpgradeMounts(unittest.TestCase):
    def test_registered_library_checks_exact_persistent_writable_mount_on_upgrade_and_start(self):
        lifecycle = runpy.run_path(str(Path(__file__).parents[1] / "happy-fnos-lifecycle.py"))
        check = lifecycle["check_library_mounts"]

        def need(ok, reason):
            if not ok:
                raise ValueError(reason)

        p = SimpleNamespace(need=need, fd_mount_id={11: b"11", 22: b"22"}.__getitem__)
        root = b"11 1 8:1 / / rw - ext4 /dev/app rw\n"
        for path, fs, mount_options, super_options, allowed in (
                (b"/user/media", b"ext4", b"rw", b"rw", True),
                (b"/user", b"ext4", b"rw", b"rw", False),
                (b"/user/media", b"tmpfs", b"rw", b"rw", False),
                (b"/user/media", b"ext4", b"ro", b"rw", False),
                (b"/user/media", b"ext4", b"rw", b"ro", False)):
            row = b" ".join((b"22 11 8:2 /", path, mount_options,
                            b"-", fs, b"/dev/media", super_options)) + b"\n"
            with self.subTest(path=path, fs=fs, mount=mount_options, super=super_options), \
                    patch.dict(check.__globals__, open=lambda *_: io.BytesIO(root + row)):
                if allowed:
                    check(p, "/app/state", 11, "/user/media", 22)
                else:
                    with self.assertRaisesRegex(ValueError, "registered file store mounts"):
                        check(p, "/app/state", 11, "/user/media", 22)

    def test_independently_provisioned_exact_media_mount(self):
        media = os.environ.get("HAPPY_FNOS_TEST_EXACT_MEDIA_ROOT")
        if not media:
            self.skipTest("set HAPPY_FNOS_TEST_EXACT_MEDIA_ROOT to an owned exact writable media mount")
        root = Path(__file__).parents[1]
        lifecycle = runpy.run_path(str(root / "happy-fnos-lifecycle.py"))
        preflight = SimpleNamespace(**runpy.run_path(str(root / "installer-input-preflight.py")))
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY | os.O_CLOEXEC
        with tempfile.TemporaryDirectory() as state, contextlib.ExitStack() as held:
            state_fd = os.open(state, flags)
            held.callback(os.close, state_fd)
            media_fd = os.open(media, flags)
            held.callback(os.close, media_fd)
            lifecycle["private_dir"](media_fd, os.geteuid(), os.getegid())
            lifecycle["writable_media"](preflight, media_fd, state_fd)
            lifecycle["check_library_mounts"](preflight, state, state_fd, media, media_fd)

    def test_bundled_upgrade_hooks_refuse_unfinished_owner_enrollment(self):
        project = fixture["Project"]()
        project.setUp()
        self.addCleanup(project.doCleanups)
        project.stage(*project.args)
        package = project.out / "Happy"
        target = package / "app"
        app, cfg = (project.root / role for role in ("app", "config"))
        for directory in (app, cfg):
            directory.mkdir(mode=0o700)
        env = {"TRIM_APPNAME": "Happy", "TRIM_PKGVAR": str(app), "TRIM_PKGETC": str(cfg),
               "TRIM_APPDEST": str(target), "TRIM_DATA_ACCESSIBLE_PATHS": ""}
        for prefix in ("TRIM_", "TRIM_RUN_"):
            env.update({prefix+"UID": str(os.getuid()), prefix+"GID": str(os.getgid()),
                        prefix+"USERNAME": "happy_fnos", prefix+"GROUPNAME": "happy_fnos"})
        entry = str(target/"libexec/happy-fnos-lifecycle.py")
        main = runpy.run_path(entry)["main"]
        with patch.dict(os.environ, env, clear=True), patch("pwd.getpwuid") as user, \
             patch("grp.getgrgid") as group, patch("subprocess.run") as process:
            user.return_value.pw_name = group.return_value.gr_name = "happy_fnos"
            user.return_value.pw_gid = os.getgid()
            self.assertEqual(main("install_callback"), 0)
            lifecycle = app/"happy-lifecycle"
            marker = lifecycle/"worker.stopped"
            stopped = marker.stat()
            state = app/"state"
            state.mkdir(mode=0o700)
            enrolled = state/"state.json.identity-required"
            enrolled.write_bytes(b"happy-identity-required-v1\\n")
            enrolled.chmod(0o600)
            owner = state/"state.json"
            owner.write_bytes(b"owned existing enrollment fixture")
            owner.chmod(0o600)
            pending = state/"state.json.identity-pending"
            payload = b"owned unfinished enrollment fixture"
            listdir, fsync = os.listdir, os.fsync

            def add_pending():
                pending.write_bytes(payload)
                pending.chmod(0o600)

            def observations(fault):
                def observe(path):
                    if fault == "unreadable" and isinstance(path, int) and os.path.samestat(
                            os.fstat(path), state.stat()):
                        raise PermissionError("owned simulated state listing denial")
                    return listdir(path)

                def barrier(fd):
                    fsync(fd)
                    if fault == "late" and os.path.samestat(os.fstat(fd), lifecycle.stat()) and not pending.exists():
                        competing = os.open(lifecycle, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
                        try:
                            with self.assertRaises(BlockingIOError):
                                fcntl.flock(competing, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        finally:
                            os.close(competing)
                        add_pending()
                return observe, barrier

            for action in ("upgrade_init", "upgrade_callback"):
                self.assertEqual((package/"cmd"/action).read_bytes(), (Path(__file__).parents[1]/"cmd/hook").read_bytes())
                for fault in ("initial", "dangling", "late", "unreadable", "clean"):
                    if fault == "initial":
                        add_pending()
                    if fault == "dangling":
                        pending.symlink_to("not-present")
                    initial = pending.lstat() if fault in ("initial", "dangling") else None
                    observe, barrier = observations(fault)
                    with self.subTest(action=action, fault=fault), patch("sys.argv", [entry, action]), \
                         patch("os.listdir", side_effect=observe), patch("os.fsync", side_effect=barrier):
                        with self.assertRaises(SystemExit) as result:
                            runpy.run_path(entry, run_name="__main__")
                        self.assertEqual(result.exception.code, 0 if fault == "clean" else 1)
                    if initial is not None:
                        self.assertTrue(os.path.samestat(initial, pending.lstat()))
                    if fault in ("initial", "late"):
                        self.assertEqual(pending.read_bytes(), payload)
                        pending.unlink()
                    elif fault == "dangling":
                        self.assertEqual(os.readlink(pending), "not-present")
                        pending.unlink()
                    else:
                        self.assertFalse(os.path.lexists(pending))
                    self.assertEqual(stopped, marker.stat())
                    self.assertEqual(owner.read_bytes(), b"owned existing enrollment fixture")
                    self.assertFalse(list(cfg.iterdir()))
            process.assert_not_called()

    def test_uninstall_hook_checks_registered_location_without_opening_disconnected_media(self):
        project = fixture["Project"]()
        project.setUp()
        self.addCleanup(project.doCleanups)
        project.stage(*project.args)
        target = project.out / "Happy/app"
        hook = project.out / "Happy/cmd/uninstall_init"
        self.assertEqual(hook.read_bytes(), (Path(__file__).parents[1]/"cmd/hook").read_bytes())
        self.assertIn(b'uninstall_init)', hook.read_bytes())
        app, cfg = (project.root / role for role in ("app", "config"))
        for directory in (app, cfg):
            directory.mkdir(mode=0o700)
        off_disk = project.root/"not-mounted"/"registered"
        installed = target/"user-files"
        installed.mkdir(mode=0o700)
        witness = installed/"owned-fixture"
        witness.write_bytes(b"retain these file bytes")
        env = {"TRIM_APPNAME": "Happy", "TRIM_PKGVAR": str(app), "TRIM_PKGETC": str(cfg),
               "TRIM_APPDEST": str(target), "TRIM_DATA_ACCESSIBLE_PATHS": ""}
        for prefix in ("TRIM_", "TRIM_RUN_"):
            env.update({prefix+"UID":str(os.getuid()), prefix+"GID":str(os.getgid()),
                        prefix+"USERNAME":"happy_fnos", prefix+"GROUPNAME":"happy_fnos"})
        entry = str(target/"libexec/happy-fnos-lifecycle.py")
        main = runpy.run_path(entry)["main"]
        state = app/"state"
        registration = state/"file-folders-enrolled-v1.json"
        def record(path):
            return json.dumps(dict(store="fs-"+"1"*32, owner="2"*64, epoch="3"*64,
                                   largeMediaProfile="mounted-media-v1", mediaRoot=str(path)),
                              separators=(",",":")).encode()
        with patch.dict(os.environ, env, clear=True), patch("pwd.getpwuid") as user, \
             patch("grp.getgrgid") as group, patch("subprocess.run") as process:
            user.return_value.pw_name = group.return_value.gr_name = "happy_fnos"
            user.return_value.pw_gid = os.getgid()
            self.assertEqual(main("install_callback"), 0)
            state.mkdir(mode=0o700)
            for label, raw, expected in (
                    ("detached", record(off_disk), 0),
                    ("inside replaceable package", record(installed), 1),
                    ("ancestor includes replaceable package", record(target.parent), 1),
                    ("noncanonical path", record(str(off_disk)+"/../another"), 1),
                    ("unparseable", b"invalid registration", 1)):
                with self.subTest(label=label), patch("sys.argv", [entry, "uninstall_init"]):
                    registration.write_bytes(raw)
                    registration.chmod(0o600)
                    with self.assertRaises(SystemExit) as result:
                        runpy.run_path(entry, run_name="__main__")
                    self.assertEqual(result.exception.code, expected)
                    self.assertEqual(registration.read_bytes(), raw)
                    self.assertEqual(witness.read_bytes(), b"retain these file bytes")
                    self.assertFalse(off_disk.exists())
            registration.write_bytes(record(off_disk))
            sync = os.fsync
            def replace_at_barrier(fd):
                sync(fd)
                if os.path.samestat(os.fstat(fd), (app/"happy-lifecycle").stat()):
                    substitute = registration.with_name("same-content")
                    substitute.write_bytes(record(off_disk))
                    substitute.chmod(0o600)
                    substitute.replace(registration)
            with patch("os.fsync", side_effect=replace_at_barrier), patch("sys.argv", [entry, "uninstall_init"]):
                with self.assertRaises(SystemExit) as result:
                    runpy.run_path(entry, run_name="__main__")
                self.assertEqual(result.exception.code, 1)
            self.assertEqual(registration.read_bytes(), record(off_disk))
            self.assertFalse(off_disk.exists())
            process.assert_not_called()

    def test_final_readback_cannot_reuse_stale_writable_mounts(self):
        project = fixture["Project"]()
        project.setUp()
        self.addCleanup(project.doCleanups)
        project.stage(*project.args)
        target = project.out / "Happy/app"
        lock = project.out / "Happy.lock.json"
        app, cfg, files = (project.root / role for role in ("app", "config", "files"))
        for directory in (app, cfg, files):
            directory.mkdir(mode=0o700)
        sample = files / "retained"
        sample.write_bytes(b"owned test bytes")
        env = {"TRIM_APPNAME": "Happy", "TRIM_PKGVAR": str(app), "TRIM_PKGETC": str(cfg),
               "TRIM_APPDEST": str(target), "TRIM_DATA_ACCESSIBLE_PATHS": str(files)}
        for prefix in ("TRIM_", "TRIM_RUN_"):
            env.update({prefix + "UID": str(os.getuid()), prefix + "GID": str(os.getgid()),
                        prefix + "USERNAME": "happy_fnos", prefix + "GROUPNAME": "happy_fnos"})
        main = runpy.run_path(str(target / "libexec/happy-fnos-lifecycle.py"))["main"]
        setup = runpy.run_path(str(target / "libexec/configure-launch.py"))["setup"]
        ns = setup.__globals__
        p, proposal = ns["p"], ns["proposal"]
        args = (str(files), str(lock), fixture["sha"](lock.read_bytes()))
        with patch.dict(os.environ, env, clear=True), patch("pwd.getpwuid") as user, \
                patch("grp.getgrgid") as group, patch("subprocess.run") as process:
            user.return_value.pw_name = group.return_value.gr_name = "happy_fnos"
            user.return_value.pw_gid = os.getgid()
            self.assertEqual(main("install_callback"), 0)
            with patch.dict(ns, confirm=lambda _: True, owner_before_approval=lambda *_: None):
                setup("approve", *args)
                old = setup("revoke", *args)
            check = ("check-upgrade", *args, old["archive"], old["reviewSHA256"])
            saved = cfg / old["archive"]
            snapshot = {q.name: q.read_bytes() for q in saved.iterdir()}
            marker = app / "happy-lifecycle" / "worker.stopped"
            original = marker.stat()
            retained = ns["retained_mounts"]
            vfs, access = os.fstatvfs, os.access

            def fresh(*a, **kw):
                nonlocal calls
                draft = proposal(*a, **kw)
                calls += 1
                return draft

            def matches(fd, change):
                return calls == 2 and case == change and os.path.samestat(os.fstat(fd), affected.stat())

            def identity(fd):
                if matches(fd, "rebind"):
                    return b"new"
                return b"app" if os.path.samestat(os.fstat(fd), app.stat()) else b"files"

            def flags(fd):
                if matches(fd, "readonly"):
                    return SimpleNamespace(f_flag=os.ST_RDONLY)
                return vfs(fd)

            def allowed(path, mode, **kw):
                if "dir_fd" in kw and matches(kw["dir_fd"], "denied"):
                    return False
                return access(path, mode, **kw)

            def writable_mounts(*a, **kw):
                # Substitute only the two data-role observations under test.
                # The private state and original review retain their actual mounts.
                with patch.object(p, "fd_mount_id", identity), patch("os.fstatvfs", flags), \
                        patch("os.access", allowed):
                    return retained(*a, **kw)

            for affected in (app, files):
                for case in ("stable", "rebind", "readonly", "denied"):
                    calls = 0
                    with self.subTest(role=affected.name, case=case), \
                            patch.dict(ns, proposal=fresh, retained_mounts=writable_mounts):
                        if case == "stable":
                            receipt = setup(*check)
                            self.assertTrue(receipt["stopped"] and receipt["separateWritableMounts"])
                            self.assertFalse(receipt["enabled"])
                        else:
                            reason = "mounts changed" if case == "rebind" else "require writable mounts"
                            with self.assertRaisesRegex(ValueError, reason):
                                setup(*check)
                        self.assertEqual(calls, 2)
                    self.assertTrue(os.path.samestat(original, marker.stat()))
                    self.assertEqual(list(cfg.iterdir()), [saved])
                    self.assertEqual({q.name: q.read_bytes() for q in saved.iterdir()}, snapshot)
                    self.assertEqual(sample.read_bytes(), b"owned test bytes")
            process.assert_not_called()
