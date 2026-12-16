"""Read-only launch observations against staged helpers, not a package manager."""
import contextlib
import fcntl
import io
import json
import os
from pathlib import Path
import runpy
import stat
import unittest
from unittest.mock import patch

fixture = runpy.run_path(str(Path(__file__).with_name("test_stage_project.py")))


class VerifyLaunch(unittest.TestCase):
    @contextlib.contextmanager
    def installed(self):
        project = fixture["Project"]()
        project.setUp()
        self.addCleanup(project.doCleanups)
        project.stage(*project.args)
        target = project.out / "Happy/app"
        lock = project.out / "Happy.lock.json"
        app, cfg, files = (project.root / role for role in ("app", "config", "files"))
        for directory in (app, cfg, files):
            directory.mkdir(mode=0o700)
        env = {"TRIM_APPNAME": "Happy", "TRIM_PKGVAR": str(app), "TRIM_PKGETC": str(cfg),
               "TRIM_APPDEST": str(target), "TRIM_DATA_ACCESSIBLE_PATHS": str(files)}
        for prefix in ("TRIM_", "TRIM_RUN_"):
            env.update({prefix + "UID": str(os.getuid()), prefix + "GID": str(os.getgid()),
                        prefix + "USERNAME": "happy_fnos", prefix + "GROUPNAME": "happy_fnos"})
        main = runpy.run_path(str(target / "libexec/happy-fnos-lifecycle.py"))["main"]
        setup = runpy.run_path(str(target / "libexec/configure-launch.py"))["setup"]
        args = (str(files), str(lock), fixture["sha"](lock.read_bytes()))
        with patch.dict(os.environ, env, clear=True), patch("pwd.getpwuid") as user, \
                patch("grp.getgrgid") as group, patch("subprocess.run") as process, \
                patch.dict(setup.__globals__, owner_before_approval=lambda *_: None):
            user.return_value.pw_name = group.return_value.gr_name = "happy_fnos"
            user.return_value.pw_gid = os.getgid()
            self.assertEqual(main("install_callback"), 0)
            yield setup, main, args, app, cfg, files
            process.assert_not_called()

    def test_first_library_precheck_blocks_unsupported_destination_without_writes(self):
        with self.installed() as (setup, main, args, app, cfg, files):
            state = app / "state"
            state.mkdir(mode=0o700)
            for name, body in (("state.json", b"synthetic state"), ("state.json.identity-required", b"happy-identity-required-v1\n")):
                path = state / name
                path.write_bytes(body)
                path.chmod(0o600)
            def check():
                return setup("check-first-library", *args)
            self.assertTrue(setup("preview", *args)["review"])
            with self.assertRaisesRegex(ValueError, "independent writable"):
                check()  # package review alone used to miss this definite incompatibility
            for grant in ("", f"{files}:{files}"):
                with self.subTest(grant=grant), patch.dict(os.environ, TRIM_DATA_ACCESSIBLE_PATHS=grant):
                    with self.assertRaisesRegex(ValueError, "explicitly authorized"):
                        check()
            with patch.dict(os.environ, TRIM_DATA_ACCESSIBLE_PATHS=str(app)):
                with self.assertRaisesRegex(ValueError, "overlapping path roles"):
                    setup("check-first-library", str(app), *args[1:])
            incompatible = files.with_name("unsupported" + chr(92) + "name")
            incompatible.mkdir(mode=0o700)
            with patch.dict(os.environ, TRIM_DATA_ACCESSIBLE_PATHS=str(incompatible)):
                with self.assertRaisesRegex(ValueError, "unsupported enrollment path"):
                    setup("check-first-library", str(incompatible), *args[1:])
            ns = setup.__globals__
            hooks = ns["lifecycle"]
            def model_mount(p, state_path, state_fd, files_path, files_fd):
                self.assertTrue(os.path.samestat(os.fstat(files_fd), files.stat()))
                self.assertTrue(os.path.samestat(os.fstat(state_fd), state.stat()))
                self.assertEqual((state_path, files_path), (str(state), str(files)))
            with patch.dict(hooks, writable_media=lambda *_: None,
                            check_library_mounts=model_mount), patch.object(os, "fsync", side_effect=AssertionError("unexpected write")):
                marker = app / "happy-lifecycle/launch.pending"
                marker.touch()
                with self.assertRaisesRegex(ValueError, "confirmed stopped"):
                    check()
                marker.unlink()
                for path in (state/"private-files-v1", state/"private-folders-v1",
                             state/".folders-enrollment-interrupted",
                             files/"private-files-v1", cfg/"launch-review.json"):
                    path.symlink_to(path.parent/"missing")
                    before = path.lstat()
                    with self.assertRaisesRegex(ValueError, "existing or unfinished"):
                        check()
                    self.assertTrue(os.path.samestat(path.lstat(), before))
                    path.unlink()
                # No enrollment, process invocation, approval, or publication follows success.
                result = check()
                self.assertEqual(result["status"], "first-library-path-checked")
                self.assertFalse(result["authorized"])
                flags, access, proposal = os.fstatvfs, os.access, ns["proposal"]
                for fault in ("readonly", "denied", "readonly-late", "denied-late"):
                    queries = 0

                    def observe(*args, **kwargs):
                        nonlocal queries
                        queries += 1
                        return proposal(*args, **kwargs)

                    def blocked(fd):
                        return (fd is not None and os.path.samestat(os.fstat(fd), state.stat())
                                and (not fault.endswith("-late") or queries >= 2))

                    def readonly(fd):
                        if fault.startswith("readonly") and blocked(fd):
                            return type("Status", (), {"f_flag": os.ST_RDONLY})
                        return flags(fd)

                    def denied(path, mode, **kwargs):
                        if (fault.startswith("denied") and path == "." and mode == (os.W_OK | os.X_OK)
                                and kwargs.get("effective_ids") and blocked(kwargs.get("dir_fd"))):
                            return False
                        return access(path, mode, **kwargs)

                    with self.subTest(state=fault), patch.dict(ns, proposal=observe), \
                            patch("os.fstatvfs", readonly), patch("os.access", denied):
                        with self.assertRaisesRegex(ValueError, "writable application state"):
                            check()
                        self.assertEqual(queries, 2 if fault.endswith("-late") else 1)
                        self.assertEqual(main("status"), 3)
                original = files.with_name("old-files")

                def replace_during_check(*params, **options):
                    model_mount(*params, **options)
                    files.rename(original)
                    files.mkdir(mode=0o700)

                with patch.dict(hooks, check_library_mounts=replace_during_check):
                    with self.assertRaisesRegex(ValueError, "changed"):
                        check()
                self.assertEqual(list(original.iterdir()), [])
            self.assertEqual(list(files.iterdir()), [])
            self.assertEqual(list(cfg.iterdir()), [])
            self.assertEqual({p.name:p.read_bytes() for p in state.iterdir()},
                             {"state.json":b"synthetic state","state.json.identity-required":b"happy-identity-required-v1\n"})

    def test_first_library_requires_an_exact_durable_writable_mount(self):
        with self.installed() as (setup, main, args, app, cfg, files):
            state = app / "state"
            state.mkdir(mode=0o700)
            mount_check = setup.__globals__["lifecycle"]["check_library_mounts"]
            p = setup.__globals__["p"]
            with contextlib.ExitStack() as stack:
                def opened(path):
                    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
                    stack.callback(os.close, fd)
                    return fd
                data_fd, files_fd = opened(state), opened(files)
                check = lambda: mount_check(p, str(state), data_fd, str(files), files_fd)
                for case, rows in (
                    ("actual separate mount", [(files, "rw", "ext4", "rw")]),
                    ("parent only", [(files.parent, "rw", "ext4", "rw")]),
                    ("tmpfs", [(files, "rw", "tmpfs", "rw")]),
                    ("read only", [(files, "ro", "ext4", "rw")]),
                    ("read only backing", [(files, "rw", "ext4", "ro")]),
                    ("duplicate mount", [(files,"rw","ext4","rw"), (files,"rw","ext4","rw")]),
                ):
                    fixture_roster = b"11 3 8:1 / / rw - ext4 sda rw\n" + b"".join(
                        os.fsencode(f"{22+i} 11 8:2 / {path} {flags} - {fs} sdb {superflags}\n")
                        for i, (path, flags, fs, superflags) in enumerate(rows))
                    with self.subTest(case=case), patch.dict(mount_check.__globals__, open=lambda *_:io.BytesIO(fixture_roster)), \
                            patch.object(p, "fd_mount_id", side_effect=lambda fd:b"22" if fd==files_fd else b"11"):
                        if case == "actual separate mount":
                            check()
                        else:
                            with self.assertRaisesRegex(ValueError, "ambiguous registered file store mounts"):
                                check()

    def test_pending_folder_enrollment_blocks_approval_but_not_revocation(self):
        with self.installed() as (setup, main, args, app, cfg, files):
            state = app / "state"
            state.mkdir(mode=0o700)
            registration = state / "file-folders-enrolled-v1.json"
            raw = json.dumps({"store": "fs-" + "a" * 32, "owner": "b" * 64, "epoch": "c" * 64},
                             separators=(",", ":")).encode()
            registration.write_bytes(raw)
            registration.chmod(0o600)
            with patch.dict(setup.__globals__, confirm=lambda _: True):
                self.assertTrue(setup("approve", *args)["enabled"])
                marker = state / ".folders-enrollment-interrupted"
                marker.symlink_to(state / "absent")
                self.assertEqual(main("stop"), 0)
                self.assertFalse(setup("revoke", *args)["enabled"])
            with patch.dict(setup.__globals__, confirm=lambda _: self.fail("unexpected prompt")):
                for action in ("preview", "approve"):
                    with self.subTest(action=action), self.assertRaisesRegex(ValueError, "unfinished folder enrollment"):
                        setup(action, *args)
            self.assertTrue(marker.is_symlink())
            self.assertEqual(registration.read_bytes(), raw)
            self.assertEqual(list(files.iterdir()), [])

    def test_new_approval_needs_complete_version_one_platform_controls(self):
        with self.installed() as (setup, main, args, app, cfg, files):
            lock = Path(args[1])
            original = lock.read_bytes()
            cases = ("manifest", "config/privilege", "config/resource", "cmd/main", "cmd/upgrade_init",
                     "cmd/upgrade_callback", "cmd/uninstall_init", "cmd/config_callback",
                     "sourceTree", "archiveSHA256", "wrong-mode", "invalid-hash", "boolean-size")
            for missing in cases:
                with self.subTest(missing=missing):
                    data = json.loads(original)
                    rows = data["members"]
                    if missing in ("sourceTree", "archiveSHA256"):
                        del data[missing]
                    elif missing == "wrong-mode":
                        rows["cmd/main"]["mode"] = 0o644
                    elif missing == "invalid-hash":
                        rows["config/privilege"]["sha256"] = "?"
                    elif missing == "boolean-size":
                        rows["manifest"]["bytes"] = True
                    else:
                        del rows[missing]
                    lock.write_text(json.dumps(data))
                    pinned = (*args[:2], fixture["sha"](lock.read_bytes()))
                    with patch.dict(setup.__globals__, confirm=lambda _: self.fail("unexpected prompt")):
                        for action, extra in (("approve", ()), ("preview", ()),
                                              ("check-upgrade", ("revoked-" + "a" * 32, "b" * 64, "c" * 64)),
                                              ("approve-upgrade", ("revoked-" + "a" * 32, "b" * 64, "c" * 64))):
                            with self.assertRaisesRegex(ValueError, "incomplete platform lock"):
                                setup(action, *pinned, *extra)
                    self.assertEqual(list(cfg.iterdir()), [])
            lock.write_bytes(original)
            with patch.dict(setup.__globals__, confirm=lambda _: True):
                approved = setup("approve", *args)
                self.assertEqual(setup("verify", *args), approved)
                data = json.loads(original)
                del data["members"]["config/resource"]
                lock.write_text(json.dumps(data))
                earlier = (*args[:2], fixture["sha"](lock.read_bytes()))
                self.assertTrue(setup("verify", *earlier)["enabled"])
                self.assertEqual(main("stop"), 0)
                self.assertFalse(setup("revoke", *earlier)["enabled"])
                self.assertEqual(main("status"), 3)
                self.assertEqual(list(files.iterdir()), [])

    def test_only_payload_requires_executable_mount_for_first_setup(self):
        from types import SimpleNamespace
        with self.installed() as (setup, main, args, app, cfg, files):
            product = (Path(os.environ["TRIM_APPDEST"]) / "bin/happy").stat()
            blocked = True

            def flags(fd):
                # Model a per-file mount. All data can stay noexec even in
                # the positive case. No execution is attempted here.
                if os.path.samestat(os.fstat(fd), product):
                    return SimpleNamespace(f_flag=os.ST_NOEXEC if blocked else os.ST_RDONLY)
                return SimpleNamespace(f_flag=os.ST_NOEXEC)

            def remount(request):
                nonlocal blocked
                blocked = True
                return True

            with patch("os.fstatvfs", side_effect=flags):
                for action in ("preview", "prepare-directories", "approve"):
                    with self.subTest(action=action), patch.dict(setup.__globals__,
                                                               confirm=lambda _: self.fail("unexpected prompt")):
                        with self.assertRaisesRegex(ValueError, "noexec mount"):
                            setup(action, *args)
                for action in ("prepare-directories", "approve"):
                    blocked = False
                    with self.subTest(after_confirm=action), patch.dict(setup.__globals__, confirm=remount):
                        with self.assertRaisesRegex(ValueError, "noexec mount"):
                            setup(action, *args)
                self.assertEqual(list(cfg.iterdir()), [])
                self.assertEqual(list(app.iterdir()), [app / "happy-lifecycle"])
                blocked = False
                with patch.dict(setup.__globals__, confirm=lambda _: True):
                    setup("prepare-directories", *args)
                    write = setup.__globals__["write_new"]

                    def remount_after_review(fd, name, data):
                        nonlocal blocked
                        write(fd, name, data)
                        if name == "launch-review.json":
                            blocked = True

                    with patch.dict(setup.__globals__, write_new=remount_after_review):
                        with self.assertRaisesRegex(ValueError, "noexec mount"):
                            setup("approve", *args)
                    self.assertTrue((cfg / "launch-review.json").exists())
                    self.assertFalse((cfg / "launch-approval.json").exists())
                    blocked = False
                    approved = setup("approve", *args)
                    self.assertEqual(setup("verify", *args), approved)
                    blocked = True
                    with self.assertRaisesRegex(ValueError, "noexec mount"):
                        setup("verify", *args)
                    self.assertFalse(setup("revoke", *args)["enabled"])
                    self.assertFalse((cfg / "launch-approval.json").exists())

    def test_current_manager_version_is_not_a_substitute_for_release_approval(self):
        with self.installed() as (setup, main, args, app, cfg, files):
            legacy = setup("preview", *args)
            current = legacy["version"]
            self.assertEqual(current, "1.2.3")
            with patch.dict(os.environ, TRIM_APPVER=current, TRIM_OLD_APPVER="1.2.2"):
                self.assertEqual(setup("preview", *args), legacy)
                with self.assertRaisesRegex(ValueError, "release lock changed"):
                    setup("preview", *args[:2], "0" * 64)
            for other in ("1.2.2", "1.2.4", "1.2.3 ", ""):
                with self.subTest(version=other), patch.dict(os.environ, TRIM_APPVER=other,
                                                            TRIM_OLD_APPVER=current), \
                        patch.dict(setup.__globals__, confirm=lambda _: self.fail("unexpected prompt")):
                    for action in ("preview", "approve", "prepare-directories"):
                        with self.assertRaisesRegex(ValueError, "^manager version differs from reviewed release$"):
                            setup(action, *args)
                    with self.assertRaisesRegex(ValueError, "^manager version differs from reviewed release$"):
                        setup("check-upgrade", *args, "revoked-" + "1" * 32, "2" * 64)
            self.assertEqual(list(cfg.iterdir()), [])
            self.assertEqual(list(app.iterdir()), [app / "happy-lifecycle"])
            with patch.dict(setup.__globals__, confirm=lambda _: True):
                with patch.dict(os.environ, TRIM_APPVER=current):
                    approved = setup("approve", *args)
                    self.assertEqual(setup("verify", *args), approved)
                with patch.dict(os.environ, TRIM_APPVER="1.2.4", TRIM_OLD_APPVER=current):
                    with self.assertRaisesRegex(ValueError, "^manager version differs from reviewed release$"):
                        setup("verify", *args)
                    self.assertEqual(main("stop"), 0)
                    self.assertFalse(setup("revoke", *args)["enabled"])
            self.assertEqual(main("status"), 3)
            self.assertEqual(list(files.iterdir()), [])

    def test_verify_rejects_registration_changed_after_review_read(self):
        for transition in ("added", "removed", "changed"):
            with self.subTest(transition=transition), self.installed() as (setup, main, args, app, cfg, files):
                state = app / "state"
                state.mkdir(mode=0o700)
                registration = state / "file-folders-enrolled-v1.json"

                def publish(epoch):
                    body = {"store": "fs-" + "a" * 32, "owner": "b" * 64,
                            "epoch": epoch * 64, "mediaRoot": str(files)}
                    registration.write_text(json.dumps(body, separators=(",", ":")), encoding="ascii")
                    registration.chmod(0o600)

                if transition != "added":
                    publish("c")
                context = setup.__globals__
                preflight = context["p"]
                read_pair = preflight.run
                probe = context["lifecycle"]["media_registration"]

                def change(*params):
                    result = read_pair(*params)
                    if transition == "removed":
                        registration.unlink()
                    else:
                        publish("d")
                    return result

                # Model only the external mount; read the actual canonical
                # registration and the staged private approval pair.
                with patch.dict(probe.__globals__, registered_media=lambda *_: None), \
                        patch.dict(context, confirm=lambda _: True, retained_mounts=lambda *_: (4, 7)):
                    original = setup("approve", *args)
                    before = {item.name: item.read_bytes() for item in cfg.iterdir()}
                    for _ in range(2):
                        self.assertEqual(setup("verify", *args), original)
                    self.assertEqual({item.name: item.read_bytes() for item in cfg.iterdir()}, before)
                    with patch.object(preflight, "run", change), self.assertRaisesRegex(
                            ValueError, "registration changed during verification"):
                        setup("verify", *args)
                    self.assertEqual({item.name: item.read_bytes() for item in cfg.iterdir()}, before)
                    with self.assertRaisesRegex(ValueError, "approval readback mismatch"):
                        setup("verify", *args)
                    self.assertEqual(main("status"), 3)

    def test_concurrent_revocation_retires_inflight_verification(self):
        project = fixture["Project"]()
        project.setUp()
        self.addCleanup(project.doCleanups)
        project.stage(*project.args)
        target = project.out / "Happy/app"
        lock = project.out / "Happy.lock.json"
        app, cfg, files = (project.root / role for role in ("app", "config", "files"))
        for directory in (app, cfg, files):
            directory.mkdir(mode=0o700)
        env = {"TRIM_APPNAME": "Happy", "TRIM_PKGVAR": str(app), "TRIM_PKGETC": str(cfg),
               "TRIM_APPDEST": str(target), "TRIM_DATA_ACCESSIBLE_PATHS": str(files)}
        for prefix in ("TRIM_", "TRIM_RUN_"):
            env.update({prefix + "UID": str(os.getuid()), prefix + "GID": str(os.getgid()),
                        prefix + "USERNAME": "happy_fnos", prefix + "GROUPNAME": "happy_fnos"})
        main = runpy.run_path(str(target / "libexec/happy-fnos-lifecycle.py"))["main"]
        setup = runpy.run_path(str(target / "libexec/configure-launch.py"))["setup"]
        self.enterContext(patch.dict(setup.__globals__, owner_before_approval=lambda *_: None))
        args = (str(files), str(lock), fixture["sha"](lock.read_bytes()))
        with patch.dict(os.environ, env, clear=True), patch("pwd.getpwuid") as user, \
                patch("grp.getgrgid") as group, patch("subprocess.run") as process, \
                patch.dict(setup.__globals__, confirm=lambda _: True):
            user.return_value.pw_name = group.return_value.gr_name = "happy_fnos"
            user.return_value.pw_gid = os.getgid()
            self.assertEqual(main("install_callback"), 0)
            receipt = setup("approve", *args)
            before = {path.name: path.read_bytes() for path in cfg.iterdir()}
            # A read-only verification must not compete with the supervisor's
            # exclusive lease. This is not a live worker or a health check.
            lease = os.open(app / "happy-lifecycle", os.O_RDONLY | os.O_DIRECTORY)
            try:
                fcntl.flock(lease, fcntl.LOCK_EX | fcntl.LOCK_NB)
                self.assertEqual(setup("verify", *args), receipt)
            finally:
                os.close(lease)
            preflight = setup.__globals__["p"]
            read_pair = preflight.run
            revoked = {}

            for name in before:
                def replace_record(*params):
                    checked = read_pair(*params)
                    other = cfg / "replacement"
                    other.write_bytes(before[name])
                    other.chmod(0o600)
                    other.replace(cfg / name)
                    return checked

                with self.subTest(name=name), patch.object(preflight, "run", replace_record):
                    with self.assertRaises((OSError, ValueError)):
                        setup("verify", *args)
                self.assertEqual(setup("verify", *args), receipt)

            # A helper can be replaced after both the detached lock and the
            # installed records have passed their individual checks.
            helper = target / "libexec/owned-worker.py"
            original = helper.read_bytes()
            for data in (original, original + b"# other release\n"):
                def replace_helper(*params):
                    checked = read_pair(*params)
                    other = helper.with_name("incoming")
                    other.write_bytes(data)
                    other.chmod(0o644)
                    other.replace(helper)
                    return checked

                with self.subTest(same_bytes=data == original), patch.object(preflight, "run", replace_helper):
                    with self.assertRaises((OSError, ValueError)):
                        setup("verify", *args)
                self.assertEqual({path.name: path.read_bytes() for path in cfg.iterdir()}, before)
                if data != original:
                    with self.assertRaisesRegex(ValueError, "launch helpers"):
                        setup("verify", *args)
                    helper.write_bytes(original)
                self.assertEqual(setup("verify", *args), receipt)

            def replace_payload(*params):
                checked = read_pair(*params)
                payload = target / "bin/happy"
                incoming = payload.with_name("incoming")
                incoming.write_bytes(payload.read_bytes())
                incoming.chmod(0o755)
                incoming.replace(payload)
                return checked

            with patch.object(preflight, "run", replace_payload):
                with self.assertRaises((OSError, ValueError)):
                    setup("verify", *args)
            self.assertEqual(setup("verify", *args), receipt)

            def retire(*params):
                checked = read_pair(*params)
                # Both original readers succeeded; retire this exact pair
                # before verify can return an enabled receipt.
                with patch.object(preflight, "run", read_pair):
                    revoked.update(setup("revoke", *args))
                return checked

            with patch.object(preflight, "run", retire):
                with self.assertRaises((OSError, ValueError)):
                    setup("verify", *args)
            self.assertFalse(revoked["enabled"])
            archive = cfg / revoked["archive"]
            self.assertEqual(list(cfg.iterdir()), [archive])
            self.assertEqual({p.name: p.read_bytes() for p in archive.iterdir()}, before)
            self.assertEqual(main("status"), 3)
            self.assertEqual(list(files.iterdir()), [])
            process.assert_not_called()

    def test_upgrade_checks_retained_archive_mount_through_final_handoff(self):
        for action in ("check-upgrade", "approve-upgrade"):
            for member in ("archive", "launch-approval.json", "launch-review.json"):
                for phase in ("before", "late"):
                    with self.subTest(action=action, member=member, phase=phase), self.installed() as installed:
                        self.check_archive_mount(installed, action, member, phase)

    def check_archive_mount(self, installed, action, member, phase):
        setup, main, args, app, cfg, files = installed
        context = setup.__globals__
        p = context["p"]
        with patch.dict(context, confirm=lambda _: True, retained_mounts=lambda *_: (4, 7)):
            first = setup("approve", *args)
            old = setup("revoke", *args)
            self.assertEqual(main("upgrade_init"), 0)
            binary = Path(os.environ["TRIM_APPDEST"]) / "bin/happy"
            binary.write_bytes(binary.read_bytes() + b"next-release")
            lock = Path(args[1])
            release = json.loads(lock.read_bytes())
            release["version"] = "1.2.4"
            release["members"]["app/bin/happy"].update(
                bytes=binary.stat().st_size, sha256=fixture["sha"](binary.read_bytes()))
            lock.write_text(json.dumps(release))
            self.assertEqual(main("upgrade_callback"), 0)
            inputs = (args[0], args[1], fixture["sha"](lock.read_bytes()), old["archive"],
                      old["reviewSHA256"], first["approvalSHA256"])
            archive = cfg / old["archive"]
            saved = {q.name: q.read_bytes() for q in archive.iterdir()}
            selected = (archive if member == "archive" else archive / member).stat()
            mount, proposal = p.fd_mount_id, context["proposal"]
            changed = phase == "before"
            reads = 0

            def identity(fd):
                return b"another" if changed and os.path.samestat(os.fstat(fd), selected) else mount(fd)

            def readback(*a, **kw):
                nonlocal changed, reads
                draft = proposal(*a, **kw)
                reads += 1
                # Last proposal follows the new review write for approval.
                if reads == (3 if action == "approve-upgrade" else 2):
                    changed = True
                return draft

            with patch.dict(context, proposal=readback), patch.object(p, "fd_mount_id", identity):
                with self.assertRaisesRegex(ValueError, "mount"):
                    setup(action, *inputs)
            self.assertTrue(changed)
            self.assertFalse((cfg / "launch-approval.json").exists())
            pending = cfg / "launch-review.json"
            self.assertEqual(pending.exists(), action == "approve-upgrade" and phase == "late")
            if pending.exists():
                digest = fixture["sha"](pending.read_bytes())
                setup("withdraw-upgrade-review", *inputs, new_review=digest)
                self.assertEqual((cfg / "withdrawn-review.json").read_bytes(), saved["launch-review.json"])
            self.assertFalse(setup("check-upgrade", *inputs)["enabled"])
            self.assertEqual({q.name: q.read_bytes() for q in archive.iterdir()}, saved)
            self.assertEqual(main("status"), 3)
            self.assertEqual(list(files.iterdir()), [])

    def test_registered_upgrade_uses_start_library_mount_policy(self):
        for scenario in ("normal", "state", "files", "late", "first-state", "first-files",
                         "first-rebind", "first-late", "verify-files"):
            with self.subTest(scenario=scenario), self.installed() as (setup, main, args, app, cfg, files):
                ns = setup.__globals__
                p = ns["p"]
                state = app / "state"
                state.mkdir(mode=0o700)
                registration = state / "file-folders-enrolled-v1.json"
                data = dict(store="fs-" + "a" * 32, owner="b" * 64, epoch="c" * 64,
                            largeMediaProfile="mounted-media-v1", mediaRoot=str(files))
                registration.write_bytes(json.dumps(data, separators=(",", ":")).encode())
                registration.chmod(0o600)
                scope = ns["lifecycle"]["media_registration"].__globals__
                retained = ns["retained_mounts"]
                added = None
                media_id = b"22"

                # Real approval, registration and lifecycle records. Model the
                # separate mount and its kernel roster only, not the parser.
                def media(held, edges, preflight, location, *rest):
                    return preflight.held_path(held, preflight.components(location["path"]), os.getuid(), edges)

                def identify(fd):
                    return media_id if os.path.samestat(os.fstat(fd), files.stat()) else b"11"

                def observe(*a, **kw):
                    with patch.object(p, "fd_mount_id", identify):
                        return retained(*a, **kw)

                def roster(path, *a, **kw):
                    if path != "/proc/self/mountinfo":
                        return open(path, *a, **kw)
                    rows = f"11 1 8:1 / / rw - ext4 sda rw\n{media_id.decode()} 11 8:2 / {files} rw - ext4 sdb rw\n"
                    if added:
                        rows += f"33 11 8:3 / {added}/child rw - ext4 sdc rw\n"
                    return io.BytesIO(os.fsencode(rows))

                def confirm(request):
                    nonlocal added
                    if scenario == "late" and request.get("action") == "approve-upgrade":
                        added = files
                    return True

                # The manager callback loads its own lifecycle and preflight
                # module. Model its mountinfo and fd IDs together, just as for
                # the separately loaded interactive setup. Keep the real
                # parser and all lock/record and directory checks.
                lifecycle_main = main.__globals__
                check_hook_mounts = lifecycle_main["check_library_mounts"]

                def observe_hook_mounts(preflight, *args, **options):
                    with patch.object(preflight, "fd_mount_id", identify):
                        return check_hook_mounts(preflight, *args, **options)

                with patch.dict(ns, confirm=confirm, retained_mounts=observe), \
                        patch.dict(scope, registered_media=media, open=roster), \
                        patch.dict(lifecycle_main, writable_media=lambda *_: None, open=roster,
                                   check_library_mounts=observe_hook_mounts):
                    if scenario.startswith(("first-", "verify-")):
                        import sys
                        entry = Path(os.environ["TRIM_APPDEST"]) / "libexec/installer-input-preflight.py"
                        dispatcher = runpy.run_path(str(entry))["main"]
                        grant = cfg / "launch-approval.json"
                        review = cfg / "launch-review.json"
                        marker = app / "happy-lifecycle/worker.stopped"
                        original = [(item, item.stat(), item.read_bytes()) for item in (registration, marker)]
                        real_sync = os.fsync

                        def sync(fd):
                            nonlocal added, media_id
                            real_sync(fd)
                            if review.exists() and not grant.exists() and stat.S_ISREG(os.fstat(fd).st_mode):
                                if scenario == "first-late":
                                    added = files
                                if scenario == "first-rebind":
                                    media_id = b"44"

                        def invoke(action, ok=False):
                            argv = ["preflight", "setup", action, "--files", args[0],
                                    "--lock", args[1], "--lock-sha256", args[2]]
                            with patch.object(sys, "argv", argv), patch.object(runpy, "run_path", return_value=ns), \
                                    contextlib.redirect_stdout(io.StringIO()) as out, \
                                    contextlib.redirect_stderr(io.StringIO()) as err:
                                if ok:
                                    dispatcher()
                                    return json.loads(out.getvalue())
                                with self.assertRaises(SystemExit) as result:
                                    dispatcher()
                                self.assertEqual(result.exception.code, 1)
                                self.assertFalse(out.getvalue())
                                self.assertIn("mount", err.getvalue())

                        if scenario == "verify-files":
                            approval = invoke("approve", True)
                            self.assertEqual(approval, invoke("verify", True))
                            before = {q: q.read_bytes() for q in cfg.iterdir()}
                            added = files
                            invoke("verify")
                            self.assertEqual(before, {q: q.read_bytes() for q in cfg.iterdir()})
                        else:
                            added = {"first-state": state, "first-files": files}.get(scenario)
                            with patch("os.fsync", side_effect=sync):
                                invoke("approve")
                            self.assertEqual(list(cfg.iterdir()), [review] if scenario in
                                             ("first-late", "first-rebind") else [])
                            added, media_id = None, b"22"
                            self.assertEqual(invoke("approve", True), invoke("verify", True))
                        for item, st, body in original:
                            self.assertTrue(os.path.samestat(st, item.stat()))
                            self.assertEqual(body, item.read_bytes())
                        self.assertEqual(list(files.iterdir()), [])
                        self.assertEqual(main("status"), 3)
                        continue
                    sentinel = files / "existing-user-file"
                    sentinel.write_bytes(b"retained original data")
                    original_file = sentinel.stat()
                    first = setup("approve", *args)
                    old = setup("revoke", *args)
                    archive = cfg / old["archive"]
                    saved = {q.name: q.read_bytes() for q in archive.iterdir()}
                    pins = (old["archive"], old["reviewSHA256"], first["approvalSHA256"])
                    self.assertEqual(main("upgrade_init"), 0)
                    binary = Path(os.environ["TRIM_APPDEST"]) / "bin/happy"
                    content = binary.read_bytes() + b"fixture-2"
                    binary.unlink()
                    binary.write_bytes(content)
                    binary.chmod(0o755)
                    lock = Path(args[1])
                    manifest = json.loads(lock.read_bytes())
                    manifest["version"] = "1.2.4"
                    manifest["members"]["app/bin/happy"].update(bytes=len(content), sha256=fixture["sha"](content))
                    lock.write_text(json.dumps(manifest))
                    args = (*args[:2], fixture["sha"](lock.read_bytes()))
                    self.assertEqual(main("upgrade_callback"), 0)
                    added = {"state": state, "files": files}.get(scenario)
                    if scenario in ("normal", "late"):
                        self.assertFalse(setup("check-upgrade", *args, *pins)["enabled"])
                    else:
                        with self.assertRaisesRegex(ValueError, "ambiguous registered file store mounts"):
                            setup("check-upgrade", *args, *pins)
                    if scenario == "normal":
                        next_launch = setup("approve-upgrade", *args, *pins)
                        self.assertEqual(next_launch, setup("verify", *args))
                        self.assertTrue(next_launch["enabled"])
                    else:
                        with self.assertRaisesRegex(ValueError, "ambiguous registered file store mounts"):
                            setup("approve-upgrade", *args, *pins)
                        self.assertEqual(list(cfg.iterdir()), [archive])
                    self.assertEqual(saved, {q.name: q.read_bytes() for q in archive.iterdir()})
                    self.assertTrue(os.path.samestat(original_file, sentinel.stat()))
                    self.assertEqual(sentinel.read_bytes(), b"retained original data")
                    self.assertEqual(main("status"), 3)

    def test_prior_approval_binds_registered_upgrade(self):
        project = fixture["Project"]()
        project.setUp()
        self.addCleanup(project.doCleanups)
        project.stage(*project.args)
        target = project.out / "Happy/app"
        lock = project.out / "Happy.lock.json"
        app, cfg, files = (project.root / role for role in ("app", "config", "files"))
        for directory in (app, cfg, files):
            directory.mkdir(mode=0o700)
        env = {"TRIM_APPNAME": "Happy", "TRIM_PKGVAR": str(app), "TRIM_PKGETC": str(cfg),
               "TRIM_APPDEST": str(target), "TRIM_DATA_ACCESSIBLE_PATHS": str(files)}
        for prefix in ("TRIM_", "TRIM_RUN_"):
            env.update({prefix + "UID": str(os.getuid()), prefix + "GID": str(os.getgid()),
                        prefix + "USERNAME": "happy_fnos", prefix + "GROUPNAME": "happy_fnos"})
        main = runpy.run_path(str(target / "libexec/happy-fnos-lifecycle.py"))["main"]
        setup = runpy.run_path(str(target / "libexec/configure-launch.py"))["setup"]
        self.enterContext(patch.dict(setup.__globals__, owner_before_approval=lambda *_: None))
        args = (str(files), str(lock), fixture["sha"](lock.read_bytes()))
        with patch.dict(os.environ, env, clear=True), patch("pwd.getpwuid") as user, \
                patch("grp.getgrgid") as group, patch("subprocess.run") as process:
            user.return_value.pw_name = group.return_value.gr_name = "happy_fnos"
            user.return_value.pw_gid = os.getgid()
            self.assertEqual(main("install_callback"), 0)
            cfg_record = cfg / "launch-approval.json"
            context = setup.__globals__
            media = {"digest": None}
            cli = context["cli"]
            options = ["--files", args[0], "--lock", args[1], "--lock-sha256", args[2]]

            def run(action, *extra):
                result = io.StringIO()
                with contextlib.redirect_stdout(result):
                    cli([action, *options, *extra])
                return json.loads(result.getvalue())

            # No external media in this test: model only the mount pair and
            # registration probe. Use real private records and stopped lease.
            with patch.dict(context, confirm=lambda _: True, retained_mounts=lambda *_: (4, 7)), \
                    patch.dict(context["lifecycle"], media_registration=lambda *_: media["digest"]):
                for registered in (True, False):
                    media["digest"] = "a" * 64 if registered else None
                    issued = setup("approve", *args)
                    self.assertEqual(issued, run("verify"))
                    # The digest tracks actual bytes, not re-encoded JSON.
                    cfg_record.write_bytes(b" " + cfg_record.read_bytes())
                    expected = fixture["sha"](cfg_record.read_bytes())
                    pre_revoke = run("verify")
                    old = setup("revoke", *args)
                    query = ["--archive", old["archive"], "--prior-review-sha256", old["reviewSHA256"]]
                    pin = ["--prior-approval-sha256", expected]
                    held = cfg / old["archive"] / cfg_record.name
                    original = held.read_bytes()

                    def denied(*extra):
                        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
                            run("check-upgrade", *query, *extra)
                        self.assertEqual(error.exception.code, 1)

                    if registered:
                        denied()
                    else:
                        self.assertTrue(run("check-upgrade", *query)["stopped"])
                    self.assertEqual(pre_revoke["approvalSHA256"], expected)
                    denied(pin[0], "0" * 64)
                    verified = run("check-upgrade", *query, *pin)
                    self.assertTrue(verified["stopped"])
                    self.assertFalse(verified["enabled"])
                    self.assertEqual(verified["priorApprovalSHA256"], expected)
                    self.assertEqual(held.read_bytes(), original)

                    def replace_after_read(*_):
                        replacement = held.with_name("another")
                        replacement.write_bytes(original)
                        replacement.chmod(0o600)
                        replacement.replace(held)
                        return (4, 7)

                    with patch.dict(context, retained_mounts=replace_after_read):
                        denied(*pin)
                    if registered:
                        media["digest"] = None
                        denied()
                        denied(*pin)
                        media["digest"] = "b" * 64
                        denied(*pin)
                        held.write_bytes(original.replace(b"a" * 64, b"b" * 64))
                        denied()
                        denied(*pin)
                    else:
                        media["digest"] = "a" * 64
                        denied()
                        denied(*pin)
                    self.assertFalse(cfg_record.exists())
            self.assertEqual(list(files.iterdir()), [])
            process.assert_not_called()

    def test_upgrade_approval_keeps_original_archive_and_mounts_through_confirmation(self):
        project = fixture["Project"]()
        project.setUp()
        self.addCleanup(project.doCleanups)
        project.stage(*project.args)
        target = project.out / "Happy/app"
        lock = project.out / "Happy.lock.json"
        app, cfg, files = (project.root / role for role in ("app", "config", "files"))
        for directory in (app, cfg, files):
            directory.mkdir(mode=0o700)
        env = {"TRIM_APPNAME": "Happy", "TRIM_PKGVAR": str(app), "TRIM_PKGETC": str(cfg),
               "TRIM_APPDEST": str(target), "TRIM_DATA_ACCESSIBLE_PATHS": str(files)}
        for prefix in ("TRIM_", "TRIM_RUN_"):
            env.update({prefix + "UID": str(os.getuid()), prefix + "GID": str(os.getgid()),
                        prefix + "USERNAME": "happy_fnos", prefix + "GROUPNAME": "happy_fnos"})
        main = runpy.run_path(str(target / "libexec/happy-fnos-lifecycle.py"))["main"]
        setup = runpy.run_path(str(target / "libexec/configure-launch.py"))["setup"]
        self.enterContext(patch.dict(setup.__globals__, owner_before_approval=lambda *_: None))
        args = (str(files), str(lock), fixture["sha"](lock.read_bytes()))
        with patch.dict(os.environ, env, clear=True), patch("pwd.getpwuid") as user, \
                patch("grp.getgrgid") as group, patch("subprocess.run") as process:
            user.return_value.pw_name = group.return_value.gr_name = "happy_fnos"
            user.return_value.pw_gid = os.getgid()
            self.assertEqual(main("install_callback"), 0)
            cfg_record = cfg / "launch-approval.json"
            context = setup.__globals__
            media = {"digest": None}
            cli = context["cli"]
            options = ["--files", args[0], "--lock", args[1], "--lock-sha256", args[2]]

            def run(action, *extra):
                result = io.StringIO()
                with contextlib.redirect_stdout(result):
                    cli([action, *options, *extra])
                return json.loads(result.getvalue())

            sha = fixture["sha"]
            mounts = [(4, 7)]
            review = cfg / "launch-review.json"
            with patch.dict(context, confirm=lambda _: True, retained_mounts=lambda *_: mounts[0]), \
                    patch.dict(context["lifecycle"], media_registration=lambda *_: media["digest"]):
                media["digest"] = "a" * 64
                first = run("approve")
                old = run("revoke")
                archive = cfg / old["archive"]
                retained = {item.name: item.read_bytes() for item in archive.iterdir()}
                self.assertEqual(main("upgrade_init"), 0)
                binary = target / "bin/happy"
                content = binary.read_bytes() + b"fixture-2"
                binary.unlink()
                binary.write_bytes(content)
                binary.chmod(0o755)
                manifest = json.loads(lock.read_text())
                manifest["version"] = "1.2.4"
                manifest["members"]["app/bin/happy"].update(bytes=len(content), sha256=sha(content))
                lock.write_text(json.dumps(manifest))
                options[-1] = sha(lock.read_bytes())
                self.assertEqual(main("upgrade_callback"), 0)
                query = ["--archive", old["archive"], "--prior-review-sha256", old["reviewSHA256"]]
                pin = ["--prior-approval-sha256", first["approvalSHA256"]]
                self.assertFalse(run("check-upgrade", *query, *pin)["enabled"])

                def denied(*extra):
                    with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
                        run("approve-upgrade", *query, *extra)
                    self.assertEqual(error.exception.code, 1)
                    self.assertFalse(cfg_record.exists())

                denied()
                denied(pin[0], "0" * 64)
                with patch.dict(context, confirm=lambda _: False):
                    denied(*pin)

                def swap(request):
                    self.assertEqual(request["action"], "approve-upgrade")
                    self.assertEqual(request["priorApprovalSHA256"], first["approvalSHA256"])
                    self.assertEqual(request["payloadSHA256"], sha(content))
                    mounts[0] = (4, 8)
                    return True

                with patch.dict(context, confirm=swap):
                    denied(*pin)
                self.assertFalse(review.exists())
                mounts[0] = (4, 7)
                media["digest"] = "b" * 64
                denied(*pin)
                media["digest"] = "a" * 64

                # Lost storage after the review was written: launch remains
                # disabled. A fresh explicit confirmation can resume the pair.
                write = context["write_new"]

                def change_after_review(*params):
                    write(*params)
                    mounts[0] = (4, 8)

                with patch.dict(context, write_new=change_after_review):
                    denied(*pin)
                self.assertTrue(review.is_file())
                mounts[0] = (4, 7)
                answer = run("approve-upgrade", *query, *pin)
                self.assertEqual(answer, run("verify"))
                self.assertEqual(answer["payloadSHA256"], sha(content))
                self.assertEqual(answer["mediaRegistrationSHA256"], media["digest"])
                self.assertTrue(answer["enabled"])
                self.assertEqual(main("status"), 3)
                self.assertEqual(retained, {item.name: item.read_bytes() for item in archive.iterdir()})
                self.assertEqual(list(files.iterdir()), [])
            process.assert_not_called()
