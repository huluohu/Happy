"""Controlled interruption of the installed setup CLI; no manager or service."""
import contextlib
import io
import json
import fcntl
import os
from pathlib import Path
import runpy
import shutil
import tempfile
import unittest
from unittest.mock import patch

fixture = runpy.run_path(str(Path(__file__).with_name("test_stage_project.py")))


class FinishRevocation(unittest.TestCase):
    def test_interrupted_publication_leaves_only_single_link_records(self):
        for name in ("launch-review.json", "launch-approval.json"):
            with self.subTest(record=name), self.installed() as (setup, main, args, cfg, files):
                target = cfg / name
                sync, unlink = os.fsync, os.unlink

                def interrupt_sync(fd):
                    if target.exists() and os.path.samestat(os.fstat(fd), cfg.stat()):
                        raise InterruptedError("before directory sync")
                    sync(fd)

                def interrupt_unlink(path, **kwargs):
                    if target.exists() and str(path).startswith(".happy-setup-"):
                        raise InterruptedError("after separate hard link")
                    unlink(path, **kwargs)

                with patch("os.fsync", side_effect=interrupt_sync), patch("os.unlink", side_effect=interrupt_unlink):
                    with self.assertRaises(InterruptedError):
                        setup("approve", *args)
                original = target.stat()
                self.assertEqual(original.st_nlink, 1)
                self.assertEqual(list(cfg.glob(".happy-setup-*")), [])
                self.assertEqual(main("upgrade_init"), 1)
                if name == "launch-review.json":
                    self.assertFalse((cfg / "launch-approval.json").exists())
                    self.assertTrue(setup("approve", *args)["enabled"])
                self.assertTrue(setup("verify", *args)["enabled"])
                self.assertTrue(os.path.samestat(original, target.stat()))
                self.assertFalse(setup("revoke", *args)["enabled"])
                self.assertEqual(main("upgrade_init"), 0)
                self.assertEqual(list(files.iterdir()), [])

    def test_setup_refuses_missing_noreplace_without_activating(self):
        with self.installed() as (setup, main, args, cfg, files):
            with patch("ctypes.CDLL", return_value=object()), self.assertRaisesRegex(ValueError, "no-replace"):
                setup("approve", *args)
            self.assertEqual(list(cfg.iterdir()), [])
            self.assertEqual(main("start"), 1)
            self.assertTrue(setup("approve", *args)["enabled"])
            self.assertTrue(setup("verify", *args)["enabled"])

    def test_setup_preserves_replaced_temporary_name(self):
        with self.installed() as (setup, main, args, cfg, files):
            sync = os.fsync

            def replace_temp(fd):
                sync(fd)
                [original] = cfg.glob(".happy-setup-*")
                original.rename(cfg / "retained")
                original.write_bytes(b"replacement")

            with patch("os.fsync", side_effect=replace_temp), self.assertRaisesRegex(ValueError, "before publication"):
                setup("approve", *args)
            [temporary] = cfg.glob(".happy-setup-*")
            self.assertEqual(temporary.read_bytes(), b"replacement")
            self.assertEqual(set(cfg.iterdir()), {temporary, cfg / "retained"})

    def test_setup_racing_record_is_not_replaced(self):
        for name in ("launch-review.json", "launch-approval.json"):
            with self.subTest(record=name), self.installed() as (setup, main, args, cfg, files):
                sync = os.fsync
                target = cfg / name

                def compete(fd):
                    sync(fd)
                    if os.path.samestat(os.fstat(fd), cfg.stat()):
                        return
                    if name == "launch-review.json" or (cfg / "launch-review.json").exists():
                        target.write_bytes(b"competing record")

                with patch("os.fsync", side_effect=compete), self.assertRaises(FileExistsError):
                    setup("approve", *args)
                self.assertEqual(target.read_bytes(), b"competing record")
                self.assertEqual(list(cfg.glob(".happy-setup-*")), [])
                self.assertEqual(list(files.iterdir()), [])

    def test_competing_archive_target_never_replaces_either_record(self):
        module = runpy.run_path(str(Path(__file__).resolve().parents[1] / "configure-launch.py"))
        with tempfile.TemporaryDirectory() as temp:
            cfg = Path(temp)
            records = [cfg / module[key] for key in ("APPROVAL", "REVIEW")]
            for record in records:
                record.write_bytes(b"original")
                record.chmod(0o600)
            pins = {record.name: module["p"].stamp(record.stat()) for record in records}
            sync = os.fsync
            with contextlib.ExitStack() as held:
                directory = os.open(temp, os.O_DIRECTORY | os.O_RDONLY)
                held.callback(os.close, directory)
                fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)

                def compete(fd):
                    if fd == directory:
                        [archive] = cfg.glob("revoked-*")
                        (archive / records[0].name).write_bytes(b"competing record")
                    sync(fd)

                with patch("os.fsync", side_effect=compete), self.assertRaises(FileExistsError):
                    module["archive_pair"](directory, os.geteuid(), os.getegid(), pins)
            [archive] = cfg.glob("revoked-*")
            self.assertEqual((archive / records[0].name).read_bytes(), b"competing record")
            self.assertEqual(pins, {record.name: module["p"].stamp(record.stat()) for record in records})

    def test_registered_media_remains_a_unique_grant_during_both_upgrade_hooks(self):
        parent = os.environ.get("HAPPY_FNOS_TEST_FILES_PARENT")
        if not parent:
            self.skipTest("set HAPPY_FNOS_TEST_FILES_PARENT to a second owned test mount")
        with tempfile.TemporaryDirectory(dir=parent) as medium, self.installed() as (setup, main, args, cfg, other):
            files = Path(medium) / "files"
            files.mkdir(mode=0o700)
            self.enterContext(fixture["model_registered_mount"](files, cfg.parent / "app"))
            variable = "TRIM_DATA_ACCESSIBLE_PATHS"
            os.environ[variable] = str(files)
            args = (str(files), *args[1:])
            setup("prepare-directories", *args)
            registration = cfg.parent / "app/state/file-folders-enrolled-v1.json"
            entry = dict(store="fs-" + "a"*32, owner="a"*64, epoch="b"*64,
                         largeMediaProfile="mounted-media-v1", mediaRoot=str(files))
            raw = json.dumps(entry, separators=(",", ":")).encode()
            registration.write_bytes(raw)
            registration.chmod(0o600)
            sample = files / "retained"
            sample.write_bytes(b"keep")
            flags, access = os.fstatvfs, os.access
            state = registration.parent

            def is_state(fd):
                return fd is not None and os.path.samestat(os.fstat(fd), state.stat())

            def readonly_state(fd):
                return type("Status", (), {"f_flag": os.ST_RDONLY}) if is_state(fd) else flags(fd)

            with patch("os.fstatvfs", readonly_state):
                with patch.dict(setup.__globals__, confirm=lambda _: self.fail("confirmation before state check")):
                    with self.assertRaisesRegex(ValueError, "writable application state"):
                        setup("approve", *args)
                self.assertEqual(sorted(p.name for p in cfg.iterdir()), ["happy"])
            armed = False
            write = setup.__globals__["write_new"]

            def start_approval(*args, **kwargs):
                nonlocal armed
                if args[1] == "launch-approval.json":
                    armed = True
                return write(*args, **kwargs)

            def late_deny(path, mode, **kw):
                if (armed and path == "." and mode == (os.W_OK | os.X_OK)
                        and kw.get("effective_ids") and is_state(kw.get("dir_fd"))):
                    return False
                return access(path, mode, **kw)

            with patch.dict(setup.__globals__, write_new=start_approval), patch("os.access", late_deny):
                with self.assertRaisesRegex(ValueError, "writable application state"):
                    setup("approve", *args)
                self.assertTrue(armed)
                self.assertEqual(sorted(p.name for p in cfg.iterdir()), ["happy", "launch-review.json"])

            # The grant may already be visible when the final payload read
            # observes a change. Do not report success or delete/replay it.
            guard = setup.__globals__["p"]
            read, armed = guard.run, False

            def final_read(*args, **options):
                nonlocal armed
                observed = read(*args, **options)
                armed = (cfg / "launch-approval.json").exists()
                return observed

            with patch.object(guard, "run", final_read), patch("os.access", late_deny):
                with self.assertRaisesRegex(ValueError, "writable application state"):
                    setup("approve", *args)
                self.assertTrue(armed)
                self.assertTrue((cfg / "launch-approval.json").is_file())
                self.assertTrue(setup("verify", *args)["enabled"])  # Observation is not permission to start.
                self.assertEqual(main("status"), 3)

            with patch.dict(main.__globals__, upgrade_media=lambda *_: self.fail("still enabled")):
                for action in ("upgrade_init", "upgrade_callback"):
                    self.assertEqual(main(action), 1)
            archive = cfg / setup("revoke", *args)["archive"]
            saved = {q.name: q.read_bytes() for q in archive.iterdir()}
            executable = str(Path(os.environ["TRIM_APPDEST"]) / "libexec/happy-fnos-lifecycle.py")

            def invoke(action):
                with patch("sys.argv", [executable, action]), self.assertRaises(SystemExit) as result:
                    runpy.run_path(executable, run_name="__main__")
                return result.exception.code

            for action in ("upgrade_init", "upgrade_callback"):
                for grant in ("", str(other), f"{files}:{files}", f"{files}/child"):
                    with self.subTest(action=action, grant=grant), patch.dict(os.environ, {variable: grant}):
                        self.assertEqual(invoke(action), 1)
                        self.assertEqual(invoke("uninstall_init"), 0)
                with patch.dict(os.environ, {variable: f"/unused/absent:{files}"}):
                    self.assertEqual(invoke(action), 0)
                for path in (other, cfg, cfg.parent / "app", Path(os.environ["TRIM_APPDEST"])):
                    with self.subTest(action=action, overlap=path.name), patch.dict(os.environ, {variable: str(path)}):
                        registration.write_bytes(json.dumps(dict(entry, mediaRoot=str(path)), separators=(",", ":")).encode())
                        self.assertEqual(invoke(action), 1)
                registration.write_bytes(raw)
                sync = os.fsync
                for change in ("grant", "registration", "media", "readonly", "config",
                               "state-readonly", "state-denied", "state-readonly-late", "state-denied-late"):
                    synced = False

                    def drift(fd):
                        nonlocal synced
                        sync(fd)
                        synced = True
                        if change == "grant":
                            os.environ[variable] = str(other)
                        elif change == "registration":
                            registration.write_bytes(raw)
                        elif change == "config":
                            (cfg / "launch-review.json").touch()
                        elif change == "media":
                            files.rename(files.parent / "previous")
                            files.mkdir(mode=0o700)

                    def readonly(fd):
                        if change == "readonly" and synced and os.path.samestat(os.fstat(fd), files.stat()):
                            return type("Status", (), {"f_flag": os.ST_RDONLY})
                        if change.startswith("state-readonly") and (not change.endswith("-late") or synced):
                            return readonly_state(fd)
                        return flags(fd)

                    def denied(path, mode, **kw):
                        if (change.startswith("state-denied") and (not change.endswith("-late") or synced)
                                and path == "." and mode == (os.W_OK | os.X_OK) and kw.get("effective_ids")
                                and is_state(kw.get("dir_fd"))):
                            return False
                        return access(path, mode, **kw)

                    with self.subTest(action=action, change=change), patch.dict(os.environ), \
                            patch("os.fsync", drift), patch("os.fstatvfs", readonly), patch("os.access", denied):
                        try:
                            self.assertEqual(invoke(action), 1)
                            self.assertEqual(synced, change not in ("state-readonly", "state-denied"))
                        finally:
                            if change == "config":
                                (cfg / "launch-review.json").unlink()
                            if (files.parent / "previous").exists():
                                files.rmdir()
                                (files.parent / "previous").rename(files)
                self.assertEqual(registration.read_bytes(), raw)
                self.assertEqual(sample.read_bytes(), b"keep")
                self.assertEqual({q.name: q.read_bytes() for q in archive.iterdir()}, saved)
                self.assertEqual(main("status"), 3)

    def test_finish_revoke_after_approved_upgrade_on_distinct_mounts(self):
        self.exercise_retained_upgrade(False)

    def test_withdraw_only_interrupted_upgrade_review(self):
        self.exercise_retained_upgrade(True)

    def test_unregistered_upgrade_rechecks_mounts_and_helpers_at_approval_publication_and_readback(self):
        for when, fault in (("stable", None), ("before", "mount"), ("after", "mount"),
                            ("before", "helper"), ("after", "helper"), ("before", "same-helper")):
            with self.subTest(when=when, fault=fault), self.installed() as (setup, main, args, cfg, files):
                ns = setup.__globals__
                p = ns["p"]
                old = setup("approve", *args)
                archive = setup("revoke", *args)["archive"]
                self.assertEqual(main("upgrade_init"), 0)
                saved = {f.name: f.read_bytes() for f in (cfg / archive).iterdir()}
                user_file = files / "preserved"
                user_file.write_bytes(b"same user bytes")
                exe = Path(os.environ["TRIM_APPDEST"]) / "bin/happy"
                data = exe.read_bytes() + b"next-owned-fixture"
                exe.unlink()
                exe.write_bytes(data)
                exe.chmod(0o755)
                lock = Path(args[1])
                package = json.loads(lock.read_bytes())
                package["version"] = "1.2.4"
                package["members"]["app/bin/happy"].update(bytes=len(data), sha256=fixture["sha"](data))
                lock.write_text(json.dumps(package))
                args = (*args[:2], fixture["sha"](lock.read_bytes()),
                        archive, old["reviewSHA256"], old["approvalSHA256"])
                self.assertEqual(main("upgrade_callback"), 0)
                approval = cfg / ns["APPROVAL"]
                changed = False
                helper = exe.parents[1] / "libexec/owned-worker.py"
                original_helper = helper.read_bytes()
                replacement = (original_helper + b"\n# owned fixture change\n"
                               if fault == "helper" else original_helper)
                helper_identity = helper.stat()
                retained, write_new, fsync = ns["retained_mounts"], ns["write_new"], os.fsync

                def observe(*a, **kw):
                    def identity(fd):
                        if os.path.samestat(os.fstat(fd), files.stat()):
                            return b"replacement" if changed and fault in ("mount", None) else b"original-files"
                        return b"original-app"
                    with patch.object(p, "fd_mount_id", identity):
                        return retained(*a, **kw)

                def change():
                    nonlocal changed
                    if changed:
                        return
                    changed = True
                    if fault in ("helper", "same-helper"):
                        incoming = helper.with_name("owned-replacement")
                        incoming.write_bytes(replacement)
                        incoming.chmod(0o644)
                        incoming.replace(helper)

                def publish(directory, name, raw, **options):
                    if name != approval.name:
                        return write_new(directory, name, raw, **options)

                    def synced(fd):
                        fsync(fd)
                        if when == "before":
                            change()

                    with patch("os.fsync", side_effect=synced):
                        result = write_new(directory, name, raw, **options)
                    if when == "after":
                        change()
                    return result

                with patch.dict(ns, retained_mounts=observe, write_new=publish):
                    if when == "stable":
                        observed = setup("check-upgrade", *args)
                        def lose_receipt(directory, name, raw, **options):
                            result = write_new(directory, name, raw, **options)
                            if name == approval.name:
                                raise InterruptedError("lost receipt after real publication")
                            return result
                        with patch.dict(ns, write_new=lose_receipt), self.assertRaises(InterruptedError):
                            setup("approve-upgrade", *args)
                        with self.assertRaisesRegex(ValueError, "current launch approval"):
                            setup("check-upgrade", *args)
                        with patch.dict(ns, write_new=lambda *_a, **_kw: self.fail("unexpected write"),
                                        confirm=lambda *_: self.fail("unexpected prompt")):
                            generation = observed["upgradeObservationSHA256"]
                            result = setup("check-recorded-upgrade", *args, upgrade_observation=generation)
                            self.assertEqual(result["status"], "recorded-upgrade-state-verified")
                            self.assertTrue(result["stopped"] and result["approvalPresent"])
                            self.assertFalse(result["originalInvocationVerified"] or result["replayAuthorized"])
                            with self.assertRaisesRegex(ValueError, "observation"):
                                setup("check-recorded-upgrade", *args, upgrade_observation="0"*64)
                            changed = True
                            with self.assertRaisesRegex(ValueError, "observation"):
                                setup("check-recorded-upgrade", *args, upgrade_observation=generation)
                            changed = False
                            saved_dir = cfg / archive
                            moved = cfg.parent / "original-revocation"
                            saved_dir.rename(moved)
                            shutil.copytree(moved, saved_dir)
                            try:
                                with self.assertRaisesRegex(ValueError, "observation"):
                                    setup("check-recorded-upgrade", *args, upgrade_observation=generation)
                            finally:
                                shutil.rmtree(saved_dir)
                                moved.rename(saved_dir)
                            state_fd = os.open(cfg.parent / "app/happy-lifecycle", os.O_DIRECTORY)
                            try:
                                fcntl.flock(state_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                                with self.assertRaises(BlockingIOError):
                                    setup("check-recorded-upgrade", *args, upgrade_observation=generation)
                            finally:
                                os.close(state_fd)
                    else:
                        reason = "mounts changed" if fault == "mount" else "changed"
                        with self.assertRaisesRegex(ValueError, reason):
                            setup("approve-upgrade", *args)
                self.assertEqual(approval.exists(), when != "before")
                if approval.exists():
                    self.assertTrue(json.loads(approval.read_bytes())["enabled"])
                self.assertTrue((cfg / ns["REVIEW"]).exists())
                self.assertEqual(list(cfg.glob(".happy-setup-*")), [])
                self.assertEqual({f.name: f.read_bytes() for f in (cfg / archive).iterdir()}, saved)
                self.assertEqual(user_file.read_bytes(), b"same user bytes")
                if fault in ("helper", "same-helper"):
                    self.assertEqual(helper.read_bytes(), replacement)
                    self.assertFalse(os.path.samestat(helper_identity, helper.stat()))
                self.assertEqual(main("status"), 3)

    def test_failed_handoff_cannot_regrant_the_archived_approval(self):
        for reencoded in (False, True):
            with self.subTest(reencoded=reencoded), self.installed() as (setup, main, args, cfg, files):
                ns = setup.__globals__
                p, retained, proposal = ns["p"], ns["retained_mounts"], ns["proposal"]
                original = setup("approve", *args)
                grant = cfg / ns["APPROVAL"]
                if reencoded:
                    grant.write_bytes(json.dumps(json.loads(grant.read_bytes()), indent=2).encode())
                pin = setup("verify", *args)["approvalSHA256"]
                self.assertEqual(original["approvalSHA256"] != pin, reencoded)
                archive = setup("revoke", *args)["archive"]
                inputs = (*args, archive, original["reviewSHA256"])
                folder = cfg / archive
                before = {x.name: (p.stamp(x.stat()), x.read_bytes()) for x in folder.iterdir()}
                self.assertEqual(main("upgrade_init"), 0)

                # Model just the second storage mount; use the real archive,
                # file identities, lifecycle lock and authorization reader.
                def mounts(*a, **kw):
                    def identity(fd):
                        return b"22" if os.path.samestat(os.fstat(fd), files.stat()) else b"11"
                    with patch.object(p, "fd_mount_id", identity):
                        return retained(*a, **kw)

                def deny(_):
                    self.fail("unexpected approval prompt")

                with patch.dict(ns, retained_mounts=mounts, confirm=deny):
                    with self.assertRaisesRegex(ValueError, "unchanged launch approval"):
                        setup("approve-upgrade", *inputs, pin)
                    self.assertFalse(setup("check-upgrade", *inputs, pin)["approvalDistinct"])
                    self.assertNotIn("approvalDistinct", setup("check-upgrade", *inputs))
                    with self.assertRaisesRegex(ValueError, "prior-approval-sha256"):
                        setup("approve-upgrade", *inputs)
                    with self.assertRaisesRegex(ValueError, "different archived approval"):
                        setup("approve-upgrade", *inputs, "0" * 64)

                    # Same bytes do not qualify an approval on another mount.
                    previous = (folder / grant.name).stat()
                    actual_mount = p.fd_mount_id

                    def changed_mount(fd):
                        return b"rebound" if os.path.samestat(previous, os.fstat(fd)) else actual_mount(fd)

                    with patch.object(p, "fd_mount_id", changed_mount):
                        for action in ("check-upgrade", "approve-upgrade"):
                            with self.assertRaisesRegex(ValueError, "mount"):
                                setup(action, *inputs, pin)

                    # A different pinned payload may reach human review,
                    # but a cancelled request must leave the archive intact.
                    def changed(*a, **kw):
                        return dict(proposal(*a, **kw), payloadSHA256="b" * 64)

                    with patch.dict(ns, proposal=changed, confirm=lambda _: False):
                        self.assertTrue(setup("check-upgrade", *inputs, pin)["approvalDistinct"])
                        with self.assertRaisesRegex(ValueError, "upgrade approval cancelled"):
                            setup("approve-upgrade", *inputs, pin)
                self.assertEqual(os.listdir(cfg), [archive])
                self.assertEqual(before, {x.name: (p.stamp(x.stat()), x.read_bytes()) for x in folder.iterdir()})
                self.assertEqual(main("status"), 3)
                self.assertEqual(os.listdir(files), [])

    def test_withdraw_upgrade_refuses_identical_approval_with_different_encoding(self):
        parent = os.environ.get("HAPPY_FNOS_TEST_FILES_PARENT")
        if not parent:
            self.skipTest("set HAPPY_FNOS_TEST_FILES_PARENT to a second owned test mount")
        with tempfile.TemporaryDirectory(dir=parent) as medium, self.installed() as (setup, main, args, cfg, _):
            files = Path(medium) / "files"
            files.mkdir(mode=0o700)
            os.environ["TRIM_DATA_ACCESSIBLE_PATHS"] = str(files)
            args = (str(files), *args[1:])
            ns = setup.__globals__
            grant = cfg / ns["APPROVAL"]
            review = cfg / ns["REVIEW"]
            canonical = setup("approve", *args)
            equivalent = json.dumps(json.loads(grant.read_bytes()), indent=2).encode()
            grant.write_bytes(equivalent)
            digest = fixture["sha"](equivalent)
            self.assertNotEqual(canonical["approvalSHA256"], digest)
            self.assertEqual(setup("verify", *args)["approvalSHA256"], digest)
            archive = setup("revoke", *args)["archive"]
            pins = (archive, canonical["reviewSHA256"], digest)
            checked = setup("check-upgrade", *args, *pins)
            self.assertFalse(checked["approvalDistinct"])
            with patch.dict(ns, confirm=lambda _: self.fail("must reject before confirmation")), \
                    self.assertRaisesRegex(ValueError, "unchanged launch approval"):
                setup("approve-upgrade", *args, *pins)
            self.assertFalse(review.exists() or grant.exists())
            # Reproduce the review-only residue left by the previous version.
            directory = os.open(cfg, os.O_RDONLY | os.O_DIRECTORY)
            try:
                ns["write_new"](directory, review.name, (cfg / archive / review.name).read_bytes())
            finally:
                os.close(directory)
            original = review.stat()
            with patch.dict(ns, confirm=lambda _: self.fail("must reject before confirmation")), \
                    self.assertRaisesRegex(ValueError, "ambiguous prior approval"):
                setup("withdraw-upgrade-review", *args, *pins, new_review=checked["reviewSHA256"])
            self.assertTrue(os.path.samestat(original, review.stat()))
            self.assertEqual((cfg / archive / grant.name).read_bytes(), equivalent)
            self.assertFalse(grant.exists() or (cfg / ns["WITHDRAWN"]).exists())
            self.assertEqual(main("upgrade_init"), 1)
            self.assertEqual(main("status"), 3)

    def test_withdraw_second_interrupted_upgrade_review(self):
        self.exercise_retained_upgrade(True, second=True)

    def exercise_retained_upgrade(self, withdraw, *, second=False):
        parent = os.environ.get("HAPPY_FNOS_TEST_FILES_PARENT")
        if not parent:
            self.skipTest("set HAPPY_FNOS_TEST_FILES_PARENT to a second owned test mount")
        with tempfile.TemporaryDirectory(dir=parent) as medium, self.installed() as (setup, main, args, cfg, _):
            files = Path(medium) / "files"
            files.mkdir(mode=0o700)
            self.enterContext(fixture["model_registered_mount"](files, cfg.parent / "app"))
            os.environ["TRIM_DATA_ACCESSIBLE_PATHS"] = str(files)
            lock = Path(args[1])
            args = (str(files), *args[1:])
            setup("prepare-directories", *args)
            registration = cfg.parent / "app/state/file-folders-enrolled-v1.json"
            reg = dict(store="fs-" + "a"*32, owner="a"*64, epoch="b"*64,
                       largeMediaProfile="mounted-media-v1", mediaRoot=str(files))
            registration.write_bytes(json.dumps(reg, separators=(",", ":")).encode())
            registration.chmod(0o600)
            sentinel = files / "sample"
            sentinel.write_bytes(b"preserved")
            previous = setup("approve", *args)
            first = setup("revoke", *args)["archive"]
            self.assertEqual(main("upgrade_init"), 0)
            exe = Path(os.environ["TRIM_APPDEST"]) / "bin/happy"
            data = exe.read_bytes() + b"next-fixture"
            exe.unlink()
            exe.write_bytes(data)
            exe.chmod(0o755)
            package = json.loads(lock.read_bytes())
            package["version"] = "1.2.4"
            package["members"]["app/bin/happy"].update(bytes=len(data), sha256=fixture["sha"](data))
            lock.write_text(json.dumps(package))
            args = (*args[:2], fixture["sha"](lock.read_bytes()))
            self.assertEqual(main("upgrade_callback"), 0)
            pins = (first, previous["reviewSHA256"], previous["approvalSHA256"])
            if withdraw and not second:
                return self.withdraw_interrupted(setup, main, args, cfg, pins, registration, sentinel)
            if not withdraw:
                ns = setup.__globals__
                publish, access = ns["write_new"], os.access
                armed = False

                def stage_grant(*args, **options):
                    nonlocal armed
                    if args[1] == "launch-approval.json":
                        armed = True
                    return publish(*args, **options)

                def deny_state(path, mode, **options):
                    fd = options.get("dir_fd")
                    if (armed and fd is not None and path == "." and mode == (os.W_OK | os.X_OK)
                            and options.get("effective_ids")
                            and os.path.samestat(os.fstat(fd), registration.parent.stat())):
                        return False
                    return access(path, mode, **options)

                with patch.dict(ns, write_new=stage_grant), patch("os.access", deny_state):
                    with self.assertRaisesRegex(ValueError, "writable application state"):
                        setup("approve-upgrade", *args, *pins)
                    self.assertTrue(armed)
                    self.assertFalse((cfg / "launch-approval.json").exists())
                    self.assertEqual(main("status"), 3)
            active = setup("approve-upgrade", *args, *pins)
            self.assertNotEqual(active["approvalSHA256"], previous["approvalSHA256"])
            if second:
                second_archive = setup("revoke", *args)["archive"]
                self.assertEqual(main("upgrade_init"), 0)
                data += b"third-fixture"
                exe.unlink()
                exe.write_bytes(data)
                exe.chmod(0o755)
                package["version"] = "1.2.5"
                package["members"]["app/bin/happy"].update(bytes=len(data), sha256=fixture["sha"](data))
                lock.write_text(json.dumps(package))
                args = (*args[:2], fixture["sha"](lock.read_bytes()))
                self.assertEqual(main("upgrade_callback"), 0)
                current = (second_archive, active["reviewSHA256"], active["approvalSHA256"])
                return self.withdraw_interrupted(setup, main, args, cfg, current, registration, sentinel,
                                                 earlier=pins)
            ns = setup.__globals__
            with patch.dict(ns, move_record=self.interrupt_review(ns["move_record"])), self.assertRaises(InterruptedError):
                setup("revoke", *args)
            [other] = [x for x in cfg.glob("revoked-*") if x.name != first]
            before = [*list((cfg / first).iterdir()), registration, sentinel, other / ns["APPROVAL"]]
            saved = [(path.stat().st_ino, path.read_bytes()) for path in before]
            review = cfg / ns["REVIEW"]
            original = review.stat()
            argv = ["finish-revoke", "--files", args[0], "--lock", args[1], "--lock-sha256", args[2],
                    "--archive", other.name, "--prior-review-sha256", active["reviewSHA256"],
                    "--prior-approval-sha256", active["approvalSHA256"]]
            extra = ["--retained-pair", ":".join(pins)]
            self.assertEqual(main("upgrade_init"), 1)
            for more in ([], extra * 2, ["--retained-pair", ":".join((*pins[:2], "0"*64))],
                         ["--retained-pair", ":".join((other.name, *pins[1:]))]):
                with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                    ns["cli"](argv + more)
                self.assertTrue(os.path.samestat(review.stat(), original))
            shown = []
            with patch.dict(ns, confirm=lambda prompt: shown.append(prompt) or True), contextlib.redirect_stdout(io.StringIO()):
                ns["cli"](argv + extra)
            self.assertEqual(shown[0]["retainedPairs"], [extra[1]])
            self.assertTrue(os.path.samestat((other / ns["REVIEW"]).stat(), original))
            self.assertEqual(saved, [(path.stat().st_ino, path.read_bytes()) for path in before])
            self.assertFalse((cfg / ns["APPROVAL"]).exists())
            self.assertEqual(main("upgrade_init"), 0)
            self.assertEqual(main("status"), 3)

    def withdraw_interrupted(self, setup, main, args, cfg, pins, registration, sentinel, *, earlier=None):
        ns = setup.__globals__
        checked = setup("check-upgrade", *args, *pins)
        self.assertTrue(checked["approvalDistinct"])
        archive, prior, approved = pins
        files = [*list((cfg / archive).iterdir()), registration, sentinel]
        if earlier:
            files.extend((cfg / earlier[0]).iterdir())
        before = [(f.stat().st_ino, f.read_bytes()) for f in files]
        review, grant, destination = [cfg / ns[k] for k in ("REVIEW", "APPROVAL", "WITHDRAWN")]
        publish = ns["write_new"]

        def interrupt(fd, name, data, **options):
            if name == grant.name:
                raise InterruptedError
            publish(fd, name, data, **options)

        with patch.dict(ns, write_new=interrupt), self.assertRaises(InterruptedError):
            setup("approve-upgrade", *args, *pins)
        original = review.stat(), review.read_bytes()
        self.assertFalse(grant.exists())
        self.assertEqual(main("upgrade_init"), 1)
        self.assertEqual(main("uninstall_init"), 1)
        argv = ["withdraw-upgrade-review", "--files", args[0], "--lock", args[1],
                "--lock-sha256", args[2], "--archive", archive, "--prior-review-sha256", prior,
                "--prior-approval-sha256", approved, "--new-review-sha256", checked["reviewSHA256"]]

        def refuse(command):
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                ns["cli"](command)
            self.assertTrue(os.path.samestat(review.stat(), original[0]))
            self.assertFalse(grant.exists())

        if earlier:
            pair = ["--retained-pair", ":".join(earlier)]
            with patch.dict(ns, confirm=lambda _: self.fail("must reject ambiguous history before confirmation")):
                refuse(argv)
                refuse(argv + pair * 2)
                refuse(argv + ["--retained-pair", ":".join(pins)])
                for bad in ((earlier[0], "0"*64, earlier[2]), (*earlier[:2], "0"*64)):
                    refuse(argv + ["--retained-pair", ":".join(bad)])
                # A different byte pin must not turn a second copy of B into A.
                old = cfg / earlier[0] / grant.name
                saved = old.read_bytes()
                equivalent = json.dumps(json.loads((cfg / archive / grant.name).read_bytes()), indent=2).encode()
                old.write_bytes(equivalent)
                duplicate = (earlier[0], prior, fixture["sha"](equivalent))
                self.assertNotEqual(duplicate[2], approved)
                self.assertEqual(prior, earlier[1])
                refuse(argv + ["--retained-pair", ":".join(duplicate)])
                old.write_bytes(saved)
            argv.extend(pair)

        for flag in ("--lock-sha256", "--prior-review-sha256", "--prior-approval-sha256", "--new-review-sha256"):
            changed = list(argv)
            changed[changed.index(flag) + 1] = "0"*64
            refuse(changed)
        refuse(argv[:-2])
        destination.write_bytes(b"keep")
        refuse(argv)
        self.assertEqual(destination.read_bytes(), b"keep")
        destination.unlink()
        with patch.dict(ns, confirm=lambda _: False):
            refuse(argv)
        previous = ns["retained_mounts"]
        with patch.dict(ns, retained_mounts=lambda *a: previous(*a)[::-1] if drift else previous(*a)):
            drift = []
            with patch.dict(ns, confirm=lambda _: drift.append(True) or True):
                refuse(argv)
        shown, out = [], io.StringIO()
        with contextlib.redirect_stdout(out), patch.dict(ns, confirm=lambda r: shown.append(r) or True):
            ns["cli"](argv)
        self.assertEqual(shown[0]["action"], argv[0])
        self.assertEqual(shown[0]["priorApprovalSHA256"], approved)
        if earlier:
            self.assertEqual(shown[0]["retainedPairs"], [pair[1]])
        self.assertFalse(json.loads(out.getvalue())["enabled"])
        self.assertTrue(os.path.samestat(original[0], destination.stat()))
        self.assertEqual(original[1], destination.read_bytes())
        self.assertEqual(before, [(f.stat().st_ino, f.read_bytes()) for f in files])
        self.assertFalse(grant.exists() or review.exists())
        self.assertEqual(main("upgrade_init"), 0)
        self.assertEqual(main("uninstall_init"), 0)
        self.assertEqual(main("status"), 3)

    @staticmethod
    def interrupt_review(move):
        def interrupt(directory, archive, member):
            if member == "launch-review.json":
                raise InterruptedError
            move(directory, archive, member)
        return interrupt

    def test_finish_only_the_stable_gap_with_both_original_pins(self):
        self.exercise_interruption(after_sync=True)

    def test_first_archive_sync_failure_preserves_single_link_recovery(self):
        self.exercise_interruption(after_sync=False)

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
                patch.dict(setup.__globals__, confirm=lambda _: True, owner_before_approval=lambda *_: None):
            user.return_value.pw_name = group.return_value.gr_name = "happy_fnos"
            user.return_value.pw_gid = os.getgid()
            self.assertEqual(main("install_callback"), 0)
            yield setup, main, args, cfg, files
            process.assert_not_called()

    def exercise_interruption(self, after_sync):
        with self.installed() as (setup, main, args, cfg, files):
            app = cfg.parent / "app"
            receipt = setup("approve", *args)
            approval = cfg / "launch-approval.json"
            review = cfg / "launch-review.json"
            original = {x.name: (x.stat().st_ino, x.read_bytes()) for x in (approval, review)}
            grant_pin = fixture["sha"](approval.read_bytes())
            prior = receipt["reviewSHA256"]
            sync = os.fsync

            def interrupt(fd):
                # Both a failed archive sync and interruption after the
                # source sync must leave the same one-link recovery shape.
                here = os.path.samestat(os.fstat(fd), cfg.stat())
                if not after_sync and not here and approval.name in os.listdir(fd):
                    raise InterruptedError
                sync(fd)
                if after_sync and here and approval.name not in os.listdir(fd):
                    raise InterruptedError

            with patch("os.fsync", side_effect=interrupt), self.assertRaises(InterruptedError):
                setup("revoke", *args)
            [archive] = cfg.glob("revoked-*")
            held = archive / approval.name
            self.assertFalse(approval.exists())
            self.assertTrue(held.exists())
            self.assertEqual(held.stat().st_nlink, 1)
            self.assertEqual(review.stat().st_nlink, 1)
            self.assertEqual(original, {x.name: (x.stat().st_ino, x.read_bytes()) for x in (held, review)})
            self.assertEqual(main("upgrade_init"), 1)
            self.assertEqual(main("uninstall_init"), 1)
            argv = ["finish-revoke", "--files", args[0], "--lock", args[1], "--lock-sha256", args[2],
                    "--archive", archive.name, "--prior-review-sha256", prior,
                    "--prior-approval-sha256", grant_pin]
            cli = setup.__globals__["cli"]

            def refused(values):
                with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as result:
                    cli(values)
                self.assertEqual(result.exception.code, 1)
                self.assertEqual(original, {x.name: (x.stat().st_ino, x.read_bytes()) for x in (held, review)})
                self.assertFalse(approval.exists())

            for values in (argv[:-2], argv[:-1] + ["0" * 64], argv[:-3] + ["0" * 64] + argv[-2:]):
                refused(values)
            with patch.dict(setup.__globals__, confirm=lambda _: False):
                refused(argv)
            lock_fd = os.open(app / "happy-lifecycle", os.O_DIRECTORY)
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                refused(argv)
            finally:
                os.close(lock_fd)
            duplicate = archive / review.name
            duplicate.write_bytes(review.read_bytes())
            duplicate.chmod(0o600)
            refused(argv)
            duplicate.unlink()
            os.link(review, duplicate)
            refused(argv)
            duplicate.unlink()
            second = cfg / ("revoked-" + ("0" if archive.name[-1] != "0" else "1") * 32)
            second.mkdir(mode=0o700)
            refused(argv)
            second.rmdir()
            move = setup.__globals__["move_review"]

            def competing(*args):
                duplicate.write_bytes(b"unrelated")
                move(*args)

            with patch.dict(setup.__globals__, move_review=competing):
                refused(argv)
            self.assertEqual(duplicate.read_bytes(), b"unrelated")
            duplicate.unlink()
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                cli(argv)
            result = json.loads(output.getvalue())
            self.assertFalse(result["enabled"])
            self.assertEqual(result["archive"], archive.name)
            self.assertEqual(result["reviewSHA256"], prior)
            self.assertEqual(list(cfg.iterdir()), [archive])
            self.assertEqual(original, {x.name: (x.stat().st_ino, x.read_bytes()) for x in archive.iterdir()})
            self.assertEqual(main("upgrade_init"), 0)
            self.assertEqual(main("uninstall_init"), 0)
            self.assertEqual(main("start"), 1)
            self.assertEqual(list(files.iterdir()), [])

    def test_withdraw_only_interrupted_initial_review_without_enabling(self):
        with self.installed() as (setup, main, args, cfg, files):
            ns = setup.__globals__
            preview = setup("preview", *args)
            review = cfg / "launch-review.json"
            grant = cfg / "launch-approval.json"
            saved = cfg / "withdrawn-review.json"
            write = ns["write_new"]

            def interrupted(fd, name, data, **options):
                if name == grant.name:
                    raise InterruptedError
                write(fd, name, data, **options)

            with patch.dict(ns, write_new=interrupted), self.assertRaises(InterruptedError):
                setup("approve", *args)
            before = review.stat()
            content = review.read_bytes()
            self.assertEqual(fixture["sha"](content), preview["reviewSHA256"])
            self.assertEqual(main("uninstall_init"), 1)
            self.assertEqual(main("upgrade_init"), 1)
            argv = ["withdraw-review", "--files", args[0], "--lock", args[1], "--lock-sha256", args[2],
                    "--prior-review-sha256", preview["reviewSHA256"]]

            def refused(values):
                with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as result:
                    ns["cli"](values)
                self.assertEqual(result.exception.code, 1)
                self.assertTrue(os.path.samestat(before, review.stat()))
                self.assertEqual(content, review.read_bytes())

            refused(argv[:-2])
            refused(argv[:-1] + ["0" * 64])
            refused(argv[:6] + ["0" * 64] + argv[7:])
            with patch.dict(ns, confirm=lambda _: False):
                refused(argv)
            for extra in (grant, cfg / ("revoked-" + "a" * 32), saved):
                extra.write_bytes(b"existing evidence")
                refused(argv)
                self.assertEqual(extra.read_bytes(), b"existing evidence")
                extra.unlink()
            pending = cfg.parent / "app/happy-lifecycle/launch.pending"
            pending.write_bytes(b"unconfirmed")
            refused(argv)
            pending.unlink()
            lease = os.open(cfg.parent / "app/happy-lifecycle", os.O_DIRECTORY)
            try:
                fcntl.flock(lease, fcntl.LOCK_EX | fcntl.LOCK_NB)
                refused(argv)
            finally:
                os.close(lease)

            def racing(*_args, **kw):
                saved.write_bytes(b"winner")
                move(*_args, **kw)

            move = ns["move_record"]
            with patch.dict(ns, move_record=racing):
                refused(argv)
            self.assertEqual(saved.read_bytes(), b"winner")
            saved.unlink()
            output = io.StringIO()
            with patch.dict(ns, write_new=lambda *_: self.fail("unexpected write")), contextlib.redirect_stdout(output):
                ns["cli"](argv)
            result = json.loads(output.getvalue())
            self.assertFalse(result["enabled"])
            self.assertEqual(result["withdrawnReview"], saved.name)
            self.assertEqual(list(cfg.iterdir()), [saved])
            self.assertTrue(os.path.samestat(before, saved.stat()))
            self.assertEqual(content, saved.read_bytes())
            self.assertEqual(main("start"), 1)
            self.assertEqual(main("uninstall_init"), 0)
            self.assertEqual(main("upgrade_init"), 0)
            self.assertEqual(list(files.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
