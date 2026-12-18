"""Local fnOS source-project integration. No manager, signer or installer."""
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import shlex
import stat
import struct
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import zlib

ROOT = Path(__file__).resolve().parents[1]
elf_fixture = runpy.run_path(str(ROOT / "tests/test_installer_preflight_contract.py"))["elf_fixture"]
sha = lambda data: hashlib.sha256(data).hexdigest()


DISTRIBUTION = {"THIRD_PARTY_NOTICES.md": b"fixture notices\r\n",
                "core.cdx.json": b'{"components": []}\n',
                "web.cdx.json": b'{"components":[]}\n',
                "licenses/Vue-MIT.txt": b"vue notice\n",
                "licenses/ip2region-MIT.md": b"ip2region notice\n"}


def png(n):
    def chunk(name, data):
        return struct.pack(">I", len(data)) + name + data + struct.pack(">I", zlib.crc32(name + data))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", n, n, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress((b"\0" + b"abc" * n) * n)) + chunk(b"IEND", b""))


def model_registered_mount(files, app):
    # The optional fixtures use disposable children of an independently
    # provided second filesystem. They exercise real file custody and
    # replacements without mounting on the host. Only the mountinfo row
    # models a registered mount whose root is the disposable directory.
    preflight = runpy.run_path(str(ROOT / "installer-input-preflight.py"))
    def held_mount_id(directory):
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            return preflight["fd_mount_id"](fd)
        finally:
            os.close(fd)

    mount_id, app_id = held_mount_id(files), held_mount_id(app)
    if mount_id == app_id:
        raise ValueError("fixture requires a second owned filesystem")

    def encode(path):
        return (os.fsencode(path).replace(b"\\", rb"\134").replace(b" ", rb"\040")
                .replace(b"\t", rb"\011").replace(b"\n", rb"\012"))

    opened = open

    def mountinfo(path, *args, **kwargs):
        if path != "/proc/self/mountinfo":
            return opened(path, *args, **kwargs)
        with opened(path, *args, **kwargs) as f:
            rows = f.read().splitlines()
        # Some test runners stack a writable /tmp over a hidden underlying
        # mount. Model a clean app namespace as well, using the actual held
        # app mount rather than trusting the covered same-path row.
        app_row, = [row.split(b" ") for row in rows if row.split(b" ", 1)[0] == app_id]
        rows = [row for row in rows if row.split(b" ")[4] != app_row[4] or
                row.split(b" ", 1)[0] == app_id]
        index, = [i for i, row in enumerate(rows) if row.split(b" ", 1)[0] == mount_id]
        fields = rows[index].split(b" ")
        backing, original = (preflight["mount_parts"](fields[i]) for i in (3, 4))
        named = preflight["components"](str(files))
        if named[:len(original)] != original:
            raise ValueError("fixture media is not under its observed mount")
        fields[3] = encode("/" + "/".join(backing + named[len(original):]))
        fields[4] = encode(str(files))
        fields[fields.index(b"-") + 1] = b"ext4"
        rows[index] = b" ".join(fields)
        return io.BytesIO(b"\n".join(rows) + b"\n")

    return patch("builtins.open", mountinfo)


class Project(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.out = self.root / "build"
        self.elf = elf_fixture("good", "x86_64")
        self.args = [self.root / "native.tar.gz", None, "1" * 40, "1.2.3", self.root,
                     sha(png(80)), sha(png(256)), self.out]
        for icon, n in (("ICON.PNG", 80), ("ICON_256.PNG", 256)):
            (self.root / icon).write_bytes(png(n))
        self.package()
        self.stage = runpy.run_path(str(ROOT / "stage-project.py"))["stage"]

    def package(self, name="module/LICENSE", raw=b"license", arch="amd64", *, omit=None, corrupt=None, executable=None, resize=None, profile=None):
        inventory = {"modules": {"module": {"files": {name: sha(b"license")}}}}
        rows = {"happy": self.elf, "happy-native": self.elf+b"helper", "licenses/runtime/" + name: raw,
                "licenses/runtime/inventory.json": json.dumps(inventory).encode(),
                "docs/fixture.md": b"not projected", "licenses/private.txt": b"not projected",
                **DISTRIBUTION}
        if omit:
            del rows[omit]
        manifest = {"format": "happy-native-linux-v1", "sourceCommit": "1" * 40, "sourceTree": "2" * 40,
                    "arch": arch, "os": "linux", "cgoEnabled": False,
                    "adapterABI": 1, "cliProfile": "happy-060bf561-v1", "isa": "v1",
                    "files": [{"path": p, "size": len(v), "sha256": sha(v),
                               "mode": 0o755 if p in ("happy", "happy-native") else 0o644} for p, v in rows.items()]}
        if profile is not None:
            manifest.update(profile)
        for record in manifest["files"]:
            if record["path"] == executable:
                record["mode"] = 0o755
            if record["path"] == resize:
                record["size"] += 1
        if corrupt:
            rows[corrupt] = b"!" + rows[corrupt][1:]
        rows["manifest.json"] = json.dumps(manifest).encode()
        with tarfile.open(self.args[0], "w:gz") as tar:
            for path, data in rows.items():
                item = tarfile.TarInfo(path)
                item.mode = 0o755 if path in ("happy", "happy-native", executable) else 0o644
                item.size = len(data)
                tar.addfile(item, io.BytesIO(data))
        self.args[1] = sha(self.args[0].read_bytes())

    def test_native_profile_must_match_linux_abi1_before_staging(self):
        changes = (dict(adapterABI=2), dict(adapterABI=True),
                   dict(cliProfile="happy-native-restart-v2"), dict(isa="v8.0"))
        for index, change in enumerate(changes):
            with self.subTest(change=change):
                self.package(profile=change)
                output = self.root / f"rejected-{index}"
                with self.assertRaisesRegex(ValueError, "ABI1"):
                    self.stage(*self.args[:-1], output)
                self.assertFalse(output.exists())
        self.package()
        self.stage(*self.args)
        self.assertEqual((self.out / "Happy/app/bin/happy").read_bytes(), self.elf)

    def test_distribution_copies_only_pinned_native_inputs(self):
        self.stage(*self.args)
        top = self.out / "Happy/app/share/happy"
        for name, raw in DISTRIBUTION.items():
            self.assertEqual((top / name).read_bytes(), raw)
            self.assertEqual(stat.S_IMODE((top / name).stat().st_mode), 0o644)
        self.assertFalse((top / "licenses/private.txt").exists())

    def test_incomplete_or_changed_native_distribution_stops_before_staging(self):
        for change in ("omit", "corrupt", "executable", "resize"):
            for name in DISTRIBUTION:
                with self.subTest(name=name, change=change):
                    self.package(**{change: name})
                    with self.assertRaises(ValueError):
                        self.stage(*self.args)
                    self.assertFalse(self.out.exists())

    def test_main_refuses_non_package_actor_before_loading_installed_helper(self):
        self.stage(*self.args)
        top = self.out / "Happy"
        env = {"TRIM_APPNAME": "Happy", "TRIM_APPDEST": str(top / "app")}
        for prefix in ("TRIM_", "TRIM_RUN_"):
            env.update({prefix + "UID": str(os.getuid()), prefix + "GID": str(os.getgid()),
                        prefix + "USERNAME": "happy_fnos", prefix + "GROUPNAME": "happy_fnos"})
        # Observe dispatch only. Never touch the host service or require a package account.
        helper = top / "app/libexec/happy-fnos-lifecycle.py"
        helper.write_text("raise SystemExit(73)\n")
        if subprocess.check_output(["id", "-un"]).strip() == b"happy_fnos":
            env["TRIM_RUN_UID"] = "0"
        for action in ("start", "stop", "status"):
            with self.subTest(action=action):
                self.assertEqual(subprocess.run([str(top / "cmd/main"), action], env=env).returncode, 1)

    def test_closed_project_and_installed_private_lifecycle(self):
        self.stage(*self.args)
        top = self.out / "Happy"
        lock = json.loads((self.out / "Happy.lock.json").read_bytes())
        self.assertEqual(lock["sourceCommit"], self.args[2])
        self.assertEqual(lock["archiveSHA256"], self.args[1])
        files = {str(p.relative_to(top)): p for p in top.rglob("*") if p.is_file()}
        self.assertEqual(set(files), set(lock["members"]))
        for name, path in files.items():
            self.assertEqual(lock["members"][name], {"sha256": sha(path.read_bytes()),
                                                       "mode": stat.S_IMODE(path.stat().st_mode),
                                                       "bytes": path.stat().st_size})
        self.assertEqual(files["app/bin/happy"].read_bytes(), self.elf)
        self.assertEqual(files["app/share/happy/notices/module/LICENSE"].read_bytes(), b"license")
        self.assertNotIn("docs/fixture.md", files)
        self.assertFalse(any("approval" in p or "review" in p for p in files))
        self.assertEqual(len(list((top / "cmd").iterdir())), 9)
        for entry in (top / "cmd").iterdir():
            self.assertEqual(stat.S_IMODE(entry.stat().st_mode), 0o755)
            subprocess.run(["/bin/sh", "-n", str(entry)], check=True)
        self.assertEqual(subprocess.run([str(files["cmd/main"]), "restart"]).returncode, 1)
        with self.assertRaises(FileExistsError):
            self.stage(*self.args)
        app, cfg = self.root / "var", self.root / "etc"
        app.mkdir(mode=0o700)
        cfg.mkdir(mode=0o700)
        env = {"TRIM_APPNAME": "Happy", "TRIM_PKGVAR": str(app), "TRIM_PKGETC": str(cfg),
               "TRIM_APPDEST": str(top / "app")}
        for prefix in ("TRIM_", "TRIM_RUN_"):
            env.update({prefix + "UID": str(os.getuid()), prefix + "GID": str(os.getgid()),
                        prefix + "USERNAME": "happy_fnos", prefix + "GROUPNAME": "happy_fnos"})
        main = runpy.run_path(str(files["app/libexec/happy-fnos-lifecycle.py"]))["main"]
        with patch.dict(os.environ, env, clear=True), patch("pwd.getpwuid") as user, patch("grp.getgrgid") as group:
            user.return_value.pw_name = group.return_value.gr_name = "happy_fnos"
            user.return_value.pw_gid = os.getgid()
            self.assertEqual(main("install_callback"), 0)
            self.assertEqual(main("install_callback"), 0)
            self.assertEqual(main("status"), 3)
            self.assertEqual(main("stop"), 0)
            self.assertEqual(main("start"), 1)
            self.assertEqual(list(cfg.iterdir()), [])
            self.assertEqual(main("uninstall_init"), 0)
            self.assertEqual(list(cfg.iterdir()), [])
            (app / "happy-lifecycle/launch.pending").touch()
            self.assertEqual(main("status"), 1)
            self.assertEqual(main("upgrade_init"), 1)
            self.assertEqual(main("uninstall_init"), 1)
            group.return_value.gr_name = "other"
            with self.assertRaises(ValueError):
                main("status")

    def test_uninstall_requires_separate_stable_payload_before_removal(self):
        self.check_payload_transition("uninstall_init")

    def test_upgrade_requires_separate_stable_payload_before_replacement(self):
        self.check_payload_transition("upgrade_init")

    def test_upgrade_requires_separate_stable_payload_after_replacement(self):
        self.check_payload_transition("upgrade_callback")

    def check_payload_transition(self, action):
        self.stage(*self.args)
        target = self.out / "Happy/app"
        app, cfg = self.root / "var", self.root / "etc"
        app.mkdir(mode=0o700)
        cfg.mkdir(mode=0o700)
        env = {"TRIM_APPNAME": "Happy", "TRIM_PKGVAR": str(app), "TRIM_PKGETC": str(cfg)}
        for prefix in ("TRIM_", "TRIM_RUN_"):
            env.update({prefix + "UID": str(os.getuid()), prefix + "GID": str(os.getgid()),
                        prefix + "USERNAME": "happy_fnos", prefix + "GROUPNAME": "happy_fnos"})

        def invoke(directory, command=action):
            script = str(directory / "libexec/happy-fnos-lifecycle.py")
            with patch.dict(os.environ, TRIM_APPDEST=str(directory)), patch("sys.argv", [script, command]):
                with self.assertRaises(SystemExit) as result:
                    runpy.run_path(script, run_name="__main__")
                return result.exception.code

        with patch.dict(os.environ, env, clear=True), patch("pwd.getpwuid") as user, patch("grp.getgrgid") as group:
            user.return_value.pw_name = group.return_value.gr_name = "happy_fnos"
            user.return_value.pw_gid = os.getgid()
            self.assertEqual(invoke(target, "install_callback"), 0)
            marker = app / "happy-lifecycle/worker.stopped"
            original = marker.stat()
            self.assertEqual(invoke(target), 0)  # never approved
            if action == "upgrade_callback":
                self.assertEqual(invoke(target, "upgrade_init"), 0)
                # A different released payload is allowed between hooks, at
                # the same manager path. Both retained records must survive.
                (app / "owner-fixture").write_bytes(b"retained")
                (cfg / "config-fixture").write_bytes(b"retained")
                prior = target.rename(self.root / "prior-payload")
                self.elf += b"new-elf"
                self.package()
                self.args[3] = "1.2.4"
                self.args[-1] = self.root / "next"
                self.stage(*self.args)
                (self.args[-1] / "Happy/app").rename(target)
                self.assertFalse(prior.samefile(target))
                self.assertNotEqual((prior / "bin/happy").read_bytes(), (target / "bin/happy").read_bytes())
                self.assertEqual(invoke(target), 0)
            # Model the final worker transition: the pending name was
            # removed, but its directory durability barrier was interrupted.
            pending = marker.parent / "launch.pending"
            pending.write_bytes(b"happy-fnos-owned-worker-v1\n")
            sync = os.fsync
            with patch("os.fsync", side_effect=AssertionError("pending worker")):
                self.assertEqual(invoke(target), 1)
            endpoint = pending.rename(marker.parent / "worker.sock")
            with patch("os.fsync", side_effect=AssertionError("ambiguous endpoint")):
                self.assertEqual(invoke(target), 1)
            self.assertEqual(endpoint.read_bytes(), b"happy-fnos-owned-worker-v1\n")
            endpoint.unlink()
            with patch("os.fsync", side_effect=OSError("directory sync failed")):
                self.assertEqual(invoke(target), 1)
            self.assertTrue(os.path.samestat(original, marker.stat()))

            def sync_stopped(fd):
                self.assertTrue(os.path.samestat(os.fstat(fd), marker.parent.stat()))
                other = os.open(marker.parent, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    with self.assertRaises(BlockingIOError):
                        fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
                finally:
                    os.close(other)
                sync(fd)

            with patch("os.fsync", side_effect=sync_stopped) as barrier:
                self.assertEqual(invoke(target), 0)
                barrier.assert_called_once()

            def reappeared(fd):
                sync(fd)
                pending.write_bytes(b"later transition")

            with patch("os.fsync", side_effect=reappeared):
                self.assertEqual(invoke(target), 1)
            self.assertEqual(pending.read_bytes(), b"later transition")
            pending.unlink()
            self.assertTrue(os.path.samestat(original, marker.stat()))
            held_marker = self.root / "held-marker"

            def replace_marker(fd):
                sync(fd)
                marker.rename(held_marker)
                marker.write_bytes(held_marker.read_bytes())
                marker.chmod(0o600)

            with patch("os.fsync", side_effect=replace_marker):
                self.assertEqual(invoke(target), 1)
            self.assertTrue(os.path.samestat(original, held_marker.stat()))
            self.assertFalse(os.path.samestat(original, marker.stat()))
            marker.unlink()
            held_marker.rename(marker)
            with self.subTest(layout="payload equals config"), patch.dict(os.environ, TRIM_PKGETC=str(target)):
                target.chmod(0o700)
                try:
                    self.assertEqual(invoke(target), 1)
                finally:
                    target.chmod(0o755)
            for private, label in ((app, "TRIM_PKGVAR"), (cfg, "TRIM_PKGETC")):
                with self.subTest(role=label, layout="payload inside retained"):
                    nested = private / "payload"
                    target.rename(nested)
                    try:
                        self.assertEqual(invoke(nested), 1)
                    finally:
                        nested.rename(target)
                with self.subTest(role=label, layout="retained inside payload"):
                    nested = target / "retained"
                    private.rename(nested)
                    try:
                        with patch.dict(os.environ, {label: str(nested)}):
                            self.assertEqual(invoke(target), 1)
                    finally:
                        nested.rename(private)

            saved = target.with_name("previous")
            entries = os.listdir

            def swap(fd):
                names = entries(fd)
                if isinstance(fd, int) and os.path.samestat(os.fstat(fd), cfg.stat()) and not saved.exists():
                    target.rename(saved)
                    target.mkdir(mode=0o755)
                return names

            with patch("os.listdir", side_effect=swap):
                self.assertEqual(invoke(target), 1)
            self.assertTrue(saved.is_dir())
            self.assertEqual(list(target.iterdir()), [])
            target.rmdir()
            saved.rename(target)
            self.assertEqual(invoke(target), 0)
            if action == "upgrade_callback":
                self.assertEqual((app / "owner-fixture").read_bytes(), b"retained")
                self.assertEqual((cfg / "config-fixture").read_bytes(), b"retained")
                self.assertEqual(list(cfg.iterdir()), [cfg / "config-fixture"])
            else:
                self.assertEqual(list(cfg.iterdir()), [])
            self.assertTrue(os.path.samestat(original, marker.stat()))

    def test_first_install_rejects_old_or_overlapping_roots_without_enabling_launch(self):
        self.stage(*self.args)
        target = self.out / "Happy/app"
        main = runpy.run_path(str(target / "libexec/happy-fnos-lifecycle.py"))["main"]
        app, cfg = self.root / "var", self.root / "etc"
        app.mkdir(mode=0o700)
        cfg.mkdir(mode=0o700)
        env = {"TRIM_APPNAME": "Happy", "TRIM_PKGVAR": str(app), "TRIM_PKGETC": str(cfg),
               "TRIM_APPDEST": str(target)}
        for prefix in ("TRIM_", "TRIM_RUN_"):
            env.update({prefix + "UID": str(os.getuid()), prefix + "GID": str(os.getgid()),
                        prefix + "USERNAME": "happy_fnos", prefix + "GROUPNAME": "happy_fnos"})

        def refused():
            try:
                code = main("install_callback")
            except (ValueError, OSError):
                # The installed __main__ maps these errors to exit 1.
                return
            self.assertEqual(code, 1)

        with patch.dict(os.environ, env, clear=True), patch("pwd.getpwuid") as user, \
                patch("grp.getgrgid") as group, patch("subprocess.run") as process:
            user.return_value.pw_name = group.return_value.gr_name = "happy_fnos"
            user.return_value.pw_gid = os.getgid()
            for label in ("TRIM_PKGVAR", "TRIM_PKGETC"):
                with self.subTest(inside_payload=label):
                    nested = target / label
                    nested.mkdir(mode=0o700)
                    with patch.dict(os.environ, {label: str(nested)}):
                        refused()
                    self.assertEqual(list(nested.iterdir()), [])
                    self.assertEqual(list(app.iterdir()), [])
                    nested.rmdir()
            # Do not acknowledge an install if the manager replaced the
            # payload while the stopped record was being synced.
            prior = target.with_name("prior")
            sync_dir = os.fsync
            def replace_target(fd):
                sync_dir(fd)
                if not prior.exists():
                    target.rename(prior)
                    target.mkdir(mode=0o755)
            with patch("os.fsync", side_effect=replace_target):
                refused()
            self.assertTrue(prior.is_dir())
            self.assertEqual(list(app.iterdir()), [])
            target.rmdir()
            prior.rename(target)
            for name in ("launch-approval.json", "launch-review.json", "unrelated"):
                record = cfg / name
                record.write_bytes(b"preserve")
                previous = record.stat()
                refused()
                self.assertEqual(list(app.iterdir()), [])
                self.assertEqual(record.stat(), previous)
                self.assertEqual(record.read_bytes(), b"preserve")
                record.unlink()
            link = self.root / "config-link"
            link.symlink_to(cfg)
            for alias in (app, link, self.root / "missing"):
                with patch.dict(os.environ, TRIM_PKGETC=str(alias)):
                    refused()
                self.assertEqual(list(app.iterdir()), [])
            cfg.chmod(0o755)
            refused()
            self.assertEqual(list(app.iterdir()), [])
            cfg.chmod(0o700)
            sync = os.fsync
            for fail_at in (1, 2, 3):
                calls = []
                def fail_sync(fd):
                    calls.append(fd)
                    if len(calls) == fail_at:
                        raise OSError("sync failed")
                    sync(fd)
                with patch("os.fsync", side_effect=fail_sync):
                    refused()
                self.assertEqual(len(calls), fail_at)
                self.assertEqual(list(app.iterdir()), [])
            stopped = app / "happy-lifecycle/worker.stopped"
            def replaced(fd):
                stopped.unlink()
                stopped.write_bytes(b"foreign")
                raise OSError("sync failed after replacement")
            with patch("os.fsync", side_effect=replaced):
                refused()
            self.assertEqual(stopped.read_bytes(), b"foreign")
            stopped.unlink()
            stopped.parent.rmdir()
            late = cfg / "launch-review.json"
            def config_changed(fd):
                sync(fd)
                if not late.exists():
                    late.write_bytes(b"later review")
            with patch("os.fsync", side_effect=config_changed):
                refused()
            self.assertEqual(list(app.iterdir()), [])
            self.assertEqual(late.read_bytes(), b"later review")
            late.unlink()
            self.assertEqual(main("install_callback"), 0)
            before = stopped.stat()
            expected = stopped.read_bytes()
            with patch("os.fsync", side_effect=replace_target):
                refused()
            self.assertTrue(os.path.samestat(stopped.stat(), before))
            self.assertEqual(stopped.read_bytes(), expected)
            target.rmdir()
            prior.rename(target)
            order = [before.st_ino, stopped.parent.stat().st_ino, app.stat().st_ino]
            for fail_at in (1, 2, 3, None):
                calls = []
                def retry_sync(fd):
                    calls.append(os.fstat(fd).st_ino)
                    if len(calls) == fail_at:
                        raise OSError("retry sync failed")
                    sync(fd)
                with patch("os.fsync", side_effect=retry_sync):
                    if fail_at:
                        refused()
                    else:
                        self.assertEqual(main("install_callback"), 0)
                self.assertEqual(calls, order[:fail_at])
                self.assertTrue(os.path.samestat(stopped.stat(), before))
                self.assertEqual(stopped.read_bytes(), expected)
            with patch("os.fsync", side_effect=config_changed):
                refused()
            self.assertEqual(late.read_bytes(), b"later review")
            self.assertTrue(os.path.samestat(stopped.stat(), before))
            late.unlink()
            old = self.root / "original-marker"
            def swapped_marker(fd):
                sync(fd)
                if not old.exists():
                    stopped.rename(old)
                    stopped.write_bytes(expected)
                    stopped.chmod(0o600)
            with patch("os.fsync", side_effect=swapped_marker):
                refused()
            self.assertTrue(os.path.samestat(old.stat(), before))
            self.assertFalse(os.path.samestat(stopped.stat(), before))
            self.assertEqual(stopped.read_bytes(), expected)
            stopped.unlink()
            old.rename(stopped)
            (app / "state").mkdir(mode=0o700)
            refused()
            self.assertTrue((app / "state").is_dir())
            self.assertTrue(os.path.samestat(stopped.stat(), before))
            self.assertEqual(main("upgrade_init"), 0)
            self.assertEqual(main("uninstall_init"), 0)
            # No custody if opening or locking a freshly named directory fails.
            other = self.root / "other"
            other.mkdir(mode=0o700)
            opened, flock = os.open, fcntl.flock
            def cannot_open(name, *args, **kwargs):
                if name == "happy-lifecycle":
                    raise PermissionError("open failed")
                return opened(name, *args, **kwargs)
            def cannot_lock(fd, mode):
                if not os.path.samestat(os.fstat(fd), other.stat()):
                    raise BlockingIOError("locked elsewhere")
                return flock(fd, mode)
            with patch.dict(os.environ, TRIM_PKGVAR=str(other)):
                for failure in (patch("os.open", side_effect=cannot_open),
                                patch("fcntl.flock", side_effect=cannot_lock)):
                    with failure:
                        refused()
                    self.assertEqual(list((other / "happy-lifecycle").iterdir()), [])
                    (other / "happy-lifecycle").rmdir()
            process.assert_not_called()

    def test_approved_external_folder_registration_is_required_on_every_start(self):
        parent = os.environ.get("HAPPY_FNOS_TEST_FILES_PARENT")
        if not parent:
            self.skipTest("set HAPPY_FNOS_TEST_FILES_PARENT to a second owned test mount")
        with tempfile.TemporaryDirectory(dir=parent) as external:
            self.check_launch(Path(external))

    def test_stopped_diagnostic_in_operator_guide_matches_packaged_cli(self):
        guide = (ROOT / "README.md").read_text()
        section = guide.split("### If the package refuses to start\n", 1)[1].split("\n## ", 1)[0]
        commands = [shlex.split(line) for line in section.splitlines()
                    if line.startswith("/usr/bin/python3 -IB ") and "check-config" in line]
        self.assertEqual(commands, [[
            "/usr/bin/python3", "-IB", "$TRIM_APPDEST/libexec/happy-fnos-lifecycle.py", "check-config",
        ]])
        self.assertIn("application-storage", section)
        self.assertIn("setup_happy verify", section)
        self.stage(*self.args)
        target = self.out / "Happy/app"
        command = [arg.replace("$TRIM_APPDEST", str(target)) for arg in commands[0]]
        help_result = subprocess.run(command[:-1] + ["--help"], check=True,
                                     capture_output=True, text=True, timeout=5)
        self.assertIn("check-config", help_result.stdout)
        self.assertIn("No start, IPC or login.", help_result.stdout)
        refused = subprocess.run(command, env={"PATH": "/usr/bin:/bin"},
                                 capture_output=True, text=True, timeout=5)
        self.assertEqual(refused.returncode, 1)
        self.assertEqual(refused.stdout, "")

    def test_explicit_approval_routes_only_enrolled_state_to_fixed_launch(self):
        self.check_launch(None)

    def test_pending_folder_enrollment_prevents_start_before_probes(self):
        self.check_launch(None, pending=True)

    def check_launch(self, external, *, pending=False):
        self.stage(*self.args)
        target = self.out / "Happy/app"
        roles = {"target": target}
        for role in ("app", "etc", "files"):
            roles[role] = (external if external and role == "files" else self.root) / role
            roles[role].mkdir(mode=0o700)
        if external:
            self.enterContext(model_registered_mount(roles["files"], roles["app"]))
        env = {"TRIM_APPNAME": "Happy", "TRIM_PKGVAR": str(roles["app"]),
               "TRIM_PKGETC": str(roles["etc"]), "TRIM_APPDEST": str(target),
               "TRIM_DATA_ACCESSIBLE_PATHS": str(roles["files"])}
        for prefix in ("TRIM_", "TRIM_RUN_"):
            env.update({prefix + "UID": str(os.getuid()), prefix + "GID": str(os.getgid()),
                        prefix + "USERNAME": "happy_fnos", prefix + "GROUPNAME": "happy_fnos"})
        main = runpy.run_path(str(target / "libexec/happy-fnos-lifecycle.py"))["main"]
        load = main.__globals__["load"]
        modules = {name: load(name) for name in ("owned-worker", "installer-input-preflight")}
        state = roles["app"] / "state"
        cfg = roles["etc"]
        review = {"format": "happy-fnos-installer-path-input-v1", "appname": "Happy",
                  "uid": os.getuid(), "gid": os.getgid(),
                  "roots": {k: {"path": str(p), "ino": p.stat().st_ino, "dev": p.stat().st_dev}
                            for k, p in roles.items()}}
        configure = runpy.run_path(str(target / "libexec/configure-launch.py"))
        raw = configure["encode"](review)
        approval = {"enabled": True, "reviewSHA256": sha(raw),
                    "payloadSHA256": sha(self.elf), "payloadBytes": len(self.elf)}
        row = {"schema": 36, "format": "enrolled", "services": 0, "enabledServices": 0, "unresolvedJobs": 0}
        report = {"mode": "read-only", "source": row, "candidate": row, "enrolledFence": True,
                  "pendingJournal": False, "disposition": "enrolled_backup_untrusted",
                  "blockers": ["independent_authorization_required", "qualified_apply_unavailable",
                               "candidate_identity_not_authority"], "grantIssued": False, "applyAvailable": False}

        def write(path, data):
            path.write_bytes(data)
            path.chmod(0o600)

        with patch.dict(os.environ, env, clear=True), patch("pwd.getpwuid") as user, \
                patch("grp.getgrgid") as group, patch.dict(main.__globals__, load=modules.__getitem__), \
                patch.object(modules["owned-worker"], "launch_and_wait", return_value=0) as launch, \
                patch("subprocess.run") as probe:
            user.return_value.pw_name = group.return_value.gr_name = "happy_fnos"
            user.return_value.pw_gid = os.getgid()
            self.assertEqual(main("install_callback"), 0)
            with patch.object(modules["owned-worker"], "lifetime_request") as ipc:
                self.assertEqual(main("check-config"), 1)
                ipc.assert_not_called()
            launch.assert_not_called()
            probe.assert_not_called()
            write(cfg / "launch-review.json", raw)
            write(cfg / "launch-approval.json", json.dumps(approval).encode())
            state.mkdir(mode=0o700)
            (cfg / "happy").mkdir(mode=0o700)
            write(cfg / "happy/password-policy.json", b"fixture")
            for name in ("state.json", "management-ca.pem", "management-tls.json"):
                write(state / name, b"fixture")
            write(state / "state.json.identity-required", b"happy-identity-required-v1\n")
            probe.return_value.returncode = 0
            # Changing only the mount ID models a bind mount of the same
            # inode. Ordinary metadata and all reviewed roots still match.
            preflight = modules["installer-input-preflight"]
            mount_id = preflight.fd_mount_id
            probe.return_value.stdout = json.dumps(report).encode()
            if pending:
                marker = state / ".folders-enrollment-interrupted"
                marker.mkdir(mode=0o700)
                for action in ("check-config", "start"):
                    with self.subTest(action=action), self.assertRaisesRegex(ValueError, "unfinished folder enrollment"):
                        main(action)
                launch.assert_not_called()
                probe.assert_not_called()
                self.assertTrue(marker.is_dir())
                self.assertEqual(main("stop"), 0)
                return

            def nested(fd):
                return b"other-mount" if os.path.samestat(os.fstat(fd), member.stat()) else mount_id(fd)

            for member, reason in ((state, "owner-state"), (cfg / "happy", "password-policy"),
                                   (state / "state.json.identity-required", "owner-state"),
                                   (state / "state.json", "owner-state"),
                                   (state / "management-tls.json", "management-tls"),
                                   (state / "management-ca.pem", "management-tls"),
                                   (cfg / "happy/password-policy.json", "password-policy")):
                with self.subTest(mount=member.name), patch.object(preflight, "fd_mount_id", nested), \
                        patch("sys.stderr", new_callable=io.StringIO) as stream:
                    self.assertEqual(main("start"), 1)
                    self.assertEqual(stream.getvalue(), "Happy start refused: " + reason + ".\n")
                probe.assert_not_called()
                launch.assert_not_called()

            # The named file may be overmounted after its initial descriptor
            # was checked. The old descriptor still belongs to the right mount.
            mount_target = cfg / "happy/password-policy.json"
            before = set()

            def late_mount(fd):
                if os.path.samestat(os.fstat(fd), mount_target.stat()):
                    if probe.call_count == 0:
                        before.add(fd)
                    elif fd not in before:
                        return b"other-mount"
                return mount_id(fd)

            with patch.object(preflight, "fd_mount_id", late_mount):
                with self.assertRaisesRegex(ValueError, "private input mount"):
                    main("start")
            self.assertEqual(probe.call_count, 3)
            probe.reset_mock()
            launch.assert_not_called()

            # Neither readback nor actual start may accept a different mount
            # for the private launch pair, even if all file bytes are identical.
            for member in (cfg / "launch-approval.json", cfg / "launch-review.json"):
                for action in ("check-config", "start"):
                    with self.subTest(record=member.name, action=action), \
                            patch.object(preflight, "fd_mount_id", nested):
                        with self.assertRaisesRegex(ValueError, "private input mount"):
                            main(action)
                    probe.assert_not_called()
                    launch.assert_not_called()
                    before = set()
                    mount_target = member
                    with self.subTest(late=member.name, action=action), \
                            patch.object(preflight, "fd_mount_id", late_mount):
                        with self.assertRaisesRegex(ValueError, "private input mount"):
                            main(action)
                    self.assertEqual(probe.call_count, 3)
                    probe.reset_mock()
                    launch.assert_not_called()

            # Read-only probes can succeed even if the worker cannot journal
            # a start or Happy cannot persist state. Never test via a write.
            from types import SimpleNamespace
            worker = roles["app"] / "happy-lifecycle"
            stopped = worker / "worker.stopped"
            marker_stamp = preflight.stamp(stopped.stat())
            current_files = {p.name: preflight.stamp(p.stat()) for p in state.iterdir()}
            real_vfs, real_access = os.fstatvfs, os.access

            def storage_flags(fd):
                if (os.path.samestat(os.fstat(fd), directory.stat())
                        and event == "readonly" and probe.call_count >= after):
                    return SimpleNamespace(f_flag=os.ST_RDONLY)
                return real_vfs(fd)

            def access(path, mode, **kwargs):
                fd = kwargs.get("dir_fd")
                if (event == "denied" and fd is not None and mode == os.W_OK | os.X_OK
                        and kwargs.get("effective_ids") and os.path.samestat(os.fstat(fd), directory.stat())):
                    return False
                return real_access(path, mode, **kwargs)

            # Registration also holds an app descriptor. A rebind cannot
            # change the mount of *any* previously opened descriptor.
            open_path = preflight.held_path

            def reopened(stack, parts, uid, edges, **kwargs):
                fd = open_path(stack, parts, uid, edges, **kwargs)
                if event == "rebind" and probe.call_count == 3 and os.path.samestat(os.fstat(fd), roles["app"].stat()):
                    rebound.add(fd)
                return fd

            def storage_mount(fd):
                return b"other-mount" if fd in rebound else mount_id(fd)

            for directory, event, after in ((state, "readonly", 0), (worker, "readonly", 0),
                                            (state, "readonly", 3), (worker, "readonly", 3),
                                            (state, "denied", 0), (worker, "denied", 0),
                                            (roles["app"], "rebind", 3)):
                for action in ("check-config", "start"):
                    rebound = set()
                    probe.reset_mock()
                    with self.subTest(role=directory.name, fault=event, action=action, after=after), \
                            patch("os.fstatvfs", storage_flags), patch("os.access", access), \
                            patch.object(preflight, "held_path", reopened), \
                            patch.object(preflight, "fd_mount_id", storage_mount), \
                            patch("sys.stderr", new_callable=io.StringIO) as stream:
                        self.assertEqual(main(action), 1)
                        self.assertEqual(stream.getvalue(), "Happy " + action + " refused: application-storage.\n")
                        self.assertEqual(probe.call_count, after)
                        launch.assert_not_called()
                        self.assertEqual(list(worker.iterdir()), [stopped])
                        self.assertEqual(preflight.stamp(stopped.stat()), marker_stamp)
                        self.assertEqual({p.name: preflight.stamp(p.stat()) for p in state.iterdir()}, current_files)
            probe.reset_mock()
            with patch("os.fstatvfs", side_effect=AssertionError("stop must not require launch readiness")):
                self.assertEqual(main("stop"), 0)
            launch.assert_not_called()
            probe.assert_not_called()

            grant = cfg / "launch-approval.json"
            original_grant = grant.read_bytes()

            def withdraw_restore(*_, **kwargs):
                if probe.call_count == 2:
                    prior = grant.stat()
                    grant.write_bytes(json.dumps(dict(approval, enabled=False)).encode())
                    grant.write_bytes(original_grant)
                    # Keep the test deterministic even on a coarse filesystem.
                    os.utime(grant, ns=(prior.st_atime_ns, prior.st_mtime_ns - 2_000_000_000))
                    self.assertTrue(os.path.samestat(prior, grant.stat()))
                return probe.return_value

            for action in ("check-config", "start"):
                probe.side_effect = withdraw_restore
                with self.subTest(changed=action), self.assertRaisesRegex(ValueError, "path identity"):
                    main(action)
                self.assertEqual(probe.call_count, 3)
                probe.reset_mock(side_effect=True)
                launch.assert_not_called()
                self.assertEqual(grant.read_bytes(), original_grant)

            # The explicit manual check runs exactly the approved inspection
            # argv. Never dispatch a launch, health request, or control action.
            with patch.object(modules["owned-worker"], "lifetime_request") as ipc:
                lifecycle = roles["app"] / "happy-lifecycle"
                with lifecycle.joinpath("worker.stopped").open("rb") as marker:
                    before = os.fstat(marker.fileno())
                    lease = os.open(lifecycle, os.O_DIRECTORY | os.O_RDONLY)
                    try:
                        fcntl.flock(lease, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        self.assertEqual(main("check-config"), 1)
                    finally:
                        os.close(lease)
                    probe.assert_not_called()
                    exe = str(target / "bin/happy")
                    self.assertEqual(main("check-config"), 0)
                    self.assertEqual([call.args[0] for call in probe.call_args_list], [
                        [exe, "management-tls-check", "--data=" + str(state), "--listen=127.0.0.1:16666"],
                        [exe, "password-policy-check", "--file", str(cfg / "happy/password-policy.json")],
                        [exe, "--data=" + str(state), "--recovery-inspect=" + str(state / "state.json"),
                         "--listen=deliberately-not-a-listener"]])
                    self.assertEqual(list(lifecycle.iterdir()), [lifecycle / "worker.stopped"])
                    self.assertTrue(os.path.samestat(before, (lifecycle / "worker.stopped").stat()))
                    probe.reset_mock()
                with patch.object(modules["owned-worker"], "confirmed_stopped", return_value=False):
                    self.assertEqual(main("check-config"), 1)
                    probe.assert_not_called()
                for index, reason in enumerate(("management-tls", "password-policy", "owner-state")):
                    ok = subprocess.CompletedProcess([], 0, stdout=json.dumps(report).encode())
                    probe.side_effect = [ok] * index + [subprocess.CompletedProcess([], 1, stderr=b"private")]
                    with patch("sys.stderr", new_callable=io.StringIO) as stream:
                        self.assertEqual(main("check-config"), 1)
                        self.assertEqual(stream.getvalue(), "Happy check-config refused: " + reason + ".\n")
                    self.assertEqual(probe.call_count, index + 1)
                    probe.reset_mock(side_effect=True)
                with patch.object(modules["owned-worker"], "confirmed_stopped", side_effect=[True, False]):
                    self.assertEqual(main("check-config"), 1)
                    self.assertEqual(probe.call_count, 3)
                    probe.reset_mock()
                ipc.assert_not_called()
                launch.assert_not_called()

            # Show which private setup step failed, never the underlying
            # command, path, certificate, input, or native error text.
            for member, reason in ((state / "management-ca.pem", "management-tls"),
                                   (cfg / "happy/password-policy.json", "password-policy"),
                                   (state / "state.json", "owner-state")):
                data = member.read_bytes()
                member.unlink()
                with patch("sys.stderr", new_callable=io.StringIO) as stream:
                    self.assertEqual(main("start"), 1)
                    self.assertEqual(stream.getvalue(), "Happy start refused: " + reason + ".\n")
                write(member, data)
                launch.assert_not_called()
                probe.assert_not_called()
            for index, reason in enumerate(("management-tls", "password-policy", "owner-state")):
                ok = subprocess.CompletedProcess([], 0, stdout=json.dumps(report).encode())
                probe.side_effect = [ok] * index + [subprocess.TimeoutExpired(["private"], 3)]
                with patch("sys.stderr", new_callable=io.StringIO) as stream:
                    self.assertEqual(main("start"), 1)
                    self.assertEqual(stream.getvalue(), "Happy start refused: " + reason + ".\n")
                launch.assert_not_called()
                probe.reset_mock(side_effect=True)
            for bad in ({"enrolledFence": False}, {"pendingJournal": True}, {"grantIssued": True},
                        {"candidate": dict(row, schema=37)}, {"source": dict(row, format="missing")}):
                probe.return_value.stdout = json.dumps(dict(report, **bad)).encode()
                self.assertEqual(main("start"), 1)
                launch.assert_not_called()
            probe.reset_mock()
            probe.return_value.stdout = json.dumps(report).encode()
            self.assertEqual(main("start"), 0)
            launch.assert_called_once()
            argv = launch.call_args.args[2]
            self.assertEqual(argv[0], str(target / "bin/happy"))
            self.assertIn("--data=" + str(state), argv)
            self.assertIn("--management-trust-ca", argv)
            self.assertIn("--listen=127.0.0.1:16666", argv)
            self.assertEqual([c.args[0][1] for c in probe.call_args_list],
                             ["management-tls-check", "password-policy-check", "--data=" + str(state)])
            self.assertFalse(any(arg.startswith("--require-enrolled-media-root=") for arg in argv))
            if not external:
                # Supply a second filesystem observation for this one owned
                # directory only. Keep the real files, descriptors, private
                # grants, original mount parser and stopped transition lock.
                actual = roles["files"].stat()
                device = os.makedev(7, 619)
                review["roots"]["files"]["dev"] = device
                raw = configure["encode"](review)
                data = json.dumps({"store": "fs-" + "a" * 32, "owner": "a" * 64, "epoch": "b" * 64,
                                   "largeMediaProfile": "mounted-media-v1", "mediaRoot": str(roles["files"])},
                                  separators=(",", ":")).encode()
                write(state / "file-folders-enrolled-v1.json", data)
                write(cfg / "launch-review.json", raw)
                write(grant, json.dumps(dict(approval, reviewSHA256=sha(raw),
                                              mediaRegistrationSHA256=sha(data))).encode())
                stat_path, stat_fd, vfs = os.stat, os.fstat, os.fstatvfs
                coordinates = preflight.backing_coordinates

                def media_id(info):
                    if not os.path.samestat(info, actual):
                        return info
                    fields = {key: getattr(info, key) for key in dir(info) if key.startswith("st_")}
                    fields["st_dev"] = device
                    return SimpleNamespace(**fields)

                def mounted(fd):
                    if not os.path.samestat(stat_fd(fd), actual):
                        return mount_id(fd)
                    return b"929202" if event == "rebind" and probe.call_count == 3 else b"929201"

                def flags(fd):
                    if os.path.samestat(stat_fd(fd), actual) and event == "readonly" and probe.call_count == 3:
                        return SimpleNamespace(f_flag=os.ST_RDONLY)
                    return vfs(fd)

                def roster(original, rows):
                    return coordinates(original + b"929201 1 7:619 / / rw - tmpfs tmpfs rw\n", rows)

                original_open = open

                def mountinfo(name, *args, **kwargs):
                    if name != "/proc/self/mountinfo":
                        return original_open(name, *args, **kwargs)

                    def encode_path(path):
                        return os.fsencode(path).replace(b"\\", rb"\134").replace(b" ", rb"\040")

                    files = encode_path(roles["files"])
                    private = encode_path(state)
                    # Use a private namespace table rather than inheriting the
                    # test runner's real stacked /tmp covering the fixture.
                    fd = os.open(state, os.O_RDONLY | os.O_DIRECTORY)
                    try:
                        active = mount_id(fd)
                    finally:
                        os.close(fd)
                    base = b"929205" if active != b"929205" else b"929206"
                    table = base + b" 1 7:618 / / rw - tmpfs tmpfs rw\n"
                    table += active + b" " + base + b" 7:618 / " + encode_path(state.parent) + b" rw - tmpfs tmpfs rw\n"
                    media_at, media_fs = files, b"ext4"
                    if probe.call_count == phase:
                        if event == "files-mount-ancestor":
                            media_at = encode_path(roles["files"].parent)
                        elif event == "files-mount-ephemeral":
                            media_fs = b"tmpfs"
                    table += (b"929201 " + base + b" 7:619 / " + media_at
                              + b" rw - " + media_fs + b" /dev/fixture rw\n")
                    if event == "shadowed-root-stack" and probe.call_count == phase:
                        table += b"929207 1 7:618 / / rw - tmpfs tmpfs rw\n"
                    extra = {
                        "state-child": private + rb"/old\040state",
                        "files-child": files + rb"/album\134040",
                        "stacked": encode_path(state.parent),
                        "sibling": files + rb"\040copy/album",
                        "unrelated": private + rb"-other/tmp\011one\012two",
                    }.get(event)
                    if extra is not None and probe.call_count == phase:
                        row = b"929203 1 7:620 / " + extra + b" rw - ext4 /dev/fixture rw\n"
                        table += row
                        if event == "stacked":
                            table += row.replace(b"929203", b"929204", 1)
                    return io.BytesIO(table)

                phase = 0
                with patch.dict(main.__globals__, open=mountinfo), \
                        patch.object(preflight, "fd_mount_id", mounted), \
                        patch.object(preflight, "backing_coordinates", roster), \
                        patch("os.stat", lambda *a, **k: media_id(stat_path(*a, **k))), \
                        patch("os.fstat", lambda fd: media_id(stat_fd(fd))), patch("os.fstatvfs", flags):
                    for event in ("unchanged", "rebind", "readonly"):
                        for action in ("check-config", "start"):
                            launch.reset_mock()
                            probe.reset_mock()
                            with self.subTest(media=event, action=action):
                                if event != "unchanged":
                                    with self.assertRaisesRegex(ValueError, "registered file store"):
                                        main(action)
                                    launch.assert_not_called()
                                else:
                                    self.assertEqual(main(action), 0)
                                    self.assertEqual(launch.call_count, int(action == "start"))
                                self.assertEqual(probe.call_count, 3)
                    for phase in (0, 3):
                        for event in ("state-child", "files-child", "stacked", "sibling", "unrelated",
                                      "shadowed-root-stack", "files-mount-ancestor", "files-mount-ephemeral"):
                            for action in ("check-config", "start"):
                                launch.reset_mock()
                                probe.reset_mock()
                                with self.subTest(media=event, action=action, phase=phase):
                                    if event in ("sibling", "unrelated", "shadowed-root-stack"):
                                        self.assertEqual(main(action), 0)
                                        self.assertEqual(launch.call_count, int(action == "start"))
                                        self.assertEqual(probe.call_count, 3)
                                    else:
                                        with self.assertRaisesRegex(ValueError, "registered file store"):
                                            main(action)
                                        launch.assert_not_called()
                                        self.assertEqual(probe.call_count, phase)
                self.assertEqual(list(roles["files"].iterdir()), [])
                return
            launch.reset_mock()
            setup = configure["setup"]
            lock = self.out / "Happy.lock.json"
            args = (str(roles["files"]), str(lock), sha(lock.read_bytes()))
            registration = state / "file-folders-enrolled-v1.json"
            binding = {"store":"fs-" + "a" * 32, "owner":"a" * 64, "epoch":"b" * 64,
                       "largeMediaProfile":"mounted-media-v1", "mediaRoot":str(roles["files"])}
            data = json.dumps(binding, separators=(",", ":")).encode()
            write(registration, data)

            def nested_registration(fd):
                return b"other-mount" if os.path.samestat(os.fstat(fd), registration.stat()) else mount_id(fd)

            with patch.object(preflight, "fd_mount_id", nested_registration):
                with self.assertRaisesRegex(ValueError, "private input mount"):
                    main("start")
            launch.assert_not_called()
            # A previously app-only approval does not grant a newly enrolled store.
            with self.assertRaises(ValueError):
                main("start")
            launch.assert_not_called()
            with patch.dict(setup.__globals__, confirm=lambda _: True, owner_before_approval=lambda *_: None):
                setup("revoke", *args)
                approved = setup("approve", *args)
                self.assertEqual(approved["mediaRegistrationSHA256"], sha(data))
                self.assertEqual(approved, setup("verify", *args))
            self.assertEqual(main("start"), 0)
            self.assertEqual(launch.call_args.args[2][-1], "--require-enrolled-media-root=" + args[0])
            launch.reset_mock()
            for altered in (data + b" ", data.replace(b"b" * 64, b"c" * 64),
                            data.replace(b"/files", b"/another")):
                write(registration, altered)
                with self.assertRaises(ValueError):
                    main("start")
                with self.assertRaises(ValueError):
                    setup("verify", *args)
            registration.unlink()
            with self.assertRaises(ValueError):
                main("start")
            launch.assert_not_called()
            with patch.dict(setup.__globals__, confirm=lambda _: True):
                self.assertFalse(setup("revoke", *args)["enabled"])

    def test_complete_only_new_interrupted_preparation(self):
        self.exercise_completion("normal")

    def test_completion_refuses_cleared_state(self):
        self.exercise_completion("cleared")

    def test_completion_refuses_exchanged_state(self):
        self.exercise_completion("swapped")

    def test_completion_refuses_existing_config(self):
        self.exercise_completion("collision")

    def test_completion_refuses_exchanged_parent(self):
        self.exercise_completion("parent")

    def test_prepare_rejects_late_directory_or_stopped_changes(self):
        for case in ("state", "populated", "stopped", "mount"):
            with self.subTest(case=case):
                scenario = Project()
                scenario.setUp()
                try:
                    scenario.exercise_completion(case)
                finally:
                    scenario.doCleanups()

    def test_completion_rejects_late_replacement_of_just_created_config(self):
        self.exercise_completion("late-config")

    def exercise_completion(self, case):
        self.stage(*self.args)
        target = self.out / "Happy/app"
        lock = self.out / "Happy.lock.json"
        app, cfg, files = (self.root / role for role in ("app", "config", "files"))
        for directory in (app, cfg, files):
            directory.mkdir(mode=0o700)
        env = {"TRIM_APPNAME": "Happy", "TRIM_PKGVAR": str(app), "TRIM_PKGETC": str(cfg),
               "TRIM_APPDEST": str(target), "TRIM_DATA_ACCESSIBLE_PATHS": str(files)}
        for prefix in ("TRIM_", "TRIM_RUN_"):
            env.update({prefix + "UID": str(os.getuid()), prefix + "GID": str(os.getgid()),
                        prefix + "USERNAME": "happy_fnos", prefix + "GROUPNAME": "happy_fnos"})
        main = runpy.run_path(str(target / "libexec/happy-fnos-lifecycle.py"))["main"]
        setup = runpy.run_path(str(target / "libexec/configure-launch.py"))["setup"]
        args = ("prepare-directories", str(files), str(lock), sha(lock.read_bytes()))
        state, config = app / "state", cfg / "happy"
        with patch.dict(os.environ, env, clear=True), patch("pwd.getpwuid") as user, \
                patch("grp.getgrgid") as group, patch("subprocess.run") as process:
            user.return_value.pw_name = group.return_value.gr_name = "happy_fnos"
            user.return_value.pw_gid = os.getgid()
            self.assertEqual(main("install_callback"), 0)
            import contextlib
            import re
            ns = setup.__globals__
            preview = setup("preview", *args[1:])["reviewSHA256"]
            scratch = self.root / "scratch"
            scratch.mkdir(mode=0o700)
            proposal = ns["proposal"]

            def altered(*values, **kwargs):
                result = proposal(*values, **kwargs)
                if state.exists() and config.exists():
                    changed.append(True)
                    if case == "stopped":
                        (app / "happy-lifecycle/worker.stopped").rename(scratch / "former")
                    elif case == "populated":
                        (config / "existing").write_bytes(b"keep")
                    elif case != "mount":
                        leaf = state if case == "state" else config
                        leaf.rename(scratch / "former")
                        leaf.mkdir(mode=0o700)
                return result

            changed = []
            if case in ("state", "populated", "stopped", "mount"):
                get_mount = ns["p"].fd_mount_id

                def rebound(fd):
                    if case == "mount" and changed and os.path.samestat(os.fstat(fd), config.stat()):
                        return b"99999999"
                    return get_mount(fd)

                with patch.dict(ns, confirm=lambda _: True, proposal=altered), \
                        patch.object(ns["p"], "fd_mount_id", side_effect=rebound), \
                        self.assertRaisesRegex(ValueError, "final checks incomplete"):
                    setup(*args)
                self.assertEqual(changed, [True])
                self.assertTrue(state.is_dir() and config.is_dir())
                if case == "populated":
                    self.assertEqual((config / "existing").read_bytes(), b"keep")
                elif case != "mount":
                    self.assertTrue((scratch / "former").exists())
                self.assertEqual(list(cfg.iterdir()), [config])
                self.assertEqual(list(files.iterdir()), [])
                process.assert_not_called()
                return
            mkdir = os.mkdir

            def fail_second(name, *values, **kwargs):
                if name == "happy":
                    raise PermissionError(13, "private-path")
                return mkdir(name, *values, **kwargs)

            with patch.dict(ns, confirm=lambda _: True), patch("os.mkdir", side_effect=fail_second), \
                    self.assertRaisesRegex(ValueError, "state created") as error:
                setup(*args)
            original = state.stat()
            self.assertFalse(config.exists())
            self.assertNotIn("private-path", str(error.exception))
            self.assertNotIn(str(app), str(error.exception))
            proof = re.search(r"--state-id ([0-9]+:[0-9]+) --preparation-sha256 ([a-f0-9]{64})", str(error.exception))
            self.assertIsNotNone(proof)
            self.assertEqual(proof[1], f"{original.st_dev}:{original.st_ino}")
            command = ["complete-directories", "--files", args[1], "--lock", args[2], "--lock-sha256", args[3],
                       "--prior-review-sha256", preview, "--state-id", proof[1], "--preparation-sha256", proof[2]]

            def refused(argv):
                with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as result:
                    ns["cli"](argv)
                self.assertEqual(result.exception.code, 1)
                self.assertEqual(list(cfg.iterdir()), [])

            with patch.dict(ns, confirm=lambda _: False):
                refused(command)
            with patch.dict(ns, confirm=lambda _: True):
                refused(command[:-2])
                for index in (6, 8, 10, 12):
                    wrong = list(command)
                    wrong[index] = "0:1" if index == 10 else "0" * 64
                    refused(wrong)
                with patch.dict(os.environ, TRIM_DATA_ACCESSIBLE_PATHS=""):
                    refused(command)
                held = os.open(app / "happy-lifecycle", os.O_DIRECTORY)
                try:
                    fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    refused(command)
                finally:
                    os.close(held)

                mount = ns["p"].fd_mount_id
                with patch.object(ns["p"], "fd_mount_id", side_effect=lambda fd:
                                  b"999999" if os.path.samestat(os.fstat(fd), original) else mount(fd)):
                    refused(command)

                if case == "late-config":
                    with patch.dict(ns, proposal=altered), contextlib.redirect_stderr(io.StringIO()), \
                            self.assertRaises(SystemExit) as result:
                        ns["cli"](command)
                    self.assertEqual(result.exception.code, 1)
                    self.assertEqual(changed, [True])
                    self.assertTrue((scratch / "former").is_dir() and config.is_dir())
                    self.assertTrue(os.path.samestat(original, state.stat()))
                    self.assertEqual(list(cfg.iterdir()), [config])
                    self.assertEqual(list(files.iterdir()), [])
                    process.assert_not_called()
                    return
                if case == "cleared":
                    mark = state / "existing"
                    mark.write_text("private")
                    refused(command)
                    self.assertEqual(mark.read_text(), "private")
                    mark.unlink()
                    self.assertNotEqual(original.st_ctime_ns, state.stat().st_ctime_ns)
                    refused(command)
                    return
                if case == "swapped":
                    def swap(_):
                        state.rename(app / "former")
                        state.mkdir(mode=0o700)
                        return True
                    with patch.dict(ns, confirm=swap):
                        refused(command)
                    self.assertTrue(os.path.samestat(original, (app / "former").stat()))
                    return
                if case == "parent":
                    cfg.rename(cfg.parent / "former")
                    cfg.mkdir(mode=0o700)
                    refused(command)
                    return
                if case == "collision":
                    config.mkdir(mode=0o700)
                    other = config / "existing"
                    other.write_text("keep")
                    with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                        ns["cli"](command)
                    self.assertEqual(other.read_text(), "keep")
                    return
                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    ns["cli"](command)
                result = json.loads(output.getvalue())
                self.assertFalse(result["enabled"])
                self.assertTrue(result["stopped"])
                self.assertEqual(result["action"], command[0])
                self.assertEqual(result["stateId"], proof[1])
                self.assertEqual(list(cfg.iterdir()), [config])
                self.assertEqual(list(config.iterdir()), [])
                self.assertEqual(stat.S_IMODE(config.stat().st_mode), 0o700)
                self.assertTrue(os.path.samestat(original, state.stat()))
                self.assertEqual(list(state.iterdir()), [])
                created = config.stat()
                with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                    ns["cli"](command)
                self.assertTrue(os.path.samestat(created, config.stat()))
            self.assertEqual(main("status"), 3)
            self.assertEqual(main("start"), 1)
            self.assertEqual(list(files.iterdir()), [])
            process.assert_not_called()

    def test_first_owner_via_installed_setup_entry(self):
        import contextlib
        import sys
        self.stage(*self.args)
        target = self.out / "Happy/app"
        lock = self.out / "Happy.lock.json"
        app, cfg, files = (self.root / role for role in ("app", "config", "files"))
        for directory in (app, cfg, files):
            directory.mkdir(mode=0o700)
        env = {"TRIM_APPNAME": "Happy", "TRIM_PKGVAR": str(app), "TRIM_PKGETC": str(cfg),
               "TRIM_APPDEST": str(target), "TRIM_DATA_ACCESSIBLE_PATHS": str(files)}
        for prefix in ("TRIM_", "TRIM_RUN_"):
            env.update({prefix + "UID": str(os.getuid()), prefix + "GID": str(os.getgid()),
                        prefix + "USERNAME": "happy_fnos", prefix + "GROUPNAME": "happy_fnos"})
        lib = target / "libexec"
        lifecycle = runpy.run_path(str(lib / "happy-fnos-lifecycle.py"))["main"]
        entry = runpy.run_path(str(lib / "installer-input-preflight.py"))["main"]
        pin = sha(lock.read_bytes())
        program = target / "bin/happy"
        data = app / "state"
        record = data / "state.json"
        marker = data / "state.json.identity-required"
        row = {"schema": 36, "format": "enrolled", "services": 0, "enabledServices": 0, "unresolvedJobs": 0}
        report = {"mode": "read-only", "source": row, "candidate": row, "enrolledFence": True,
                  "pendingJournal": False, "disposition": "enrolled_backup_untrusted",
                  "blockers": ["independent_authorization_required", "qualified_apply_unavailable",
                               "candidate_identity_not_authority"], "grantIssued": False, "applyAvailable": False}

        def write(path, data):
            path.write_bytes(data)
            path.chmod(0o600)

        policy = cfg / "happy/password-policy.json"
        approved = sha(b"private-fixture")

        def invoke(success=False, extra=(), digest=approved):
            argv = ["preflight", "setup", "enroll-owner", "--files", str(files),
                    "--lock", str(lock), "--lock-sha256", pin, "--policy-sha256", digest, *extra]
            with patch.object(sys, "argv", argv), contextlib.redirect_stdout(io.StringIO()) as out, \
                    contextlib.redirect_stderr(io.StringIO()) as err:
                if success:
                    entry()
                    self.assertEqual(json.loads(out.getvalue()), {
                        "action": "enroll-owner", "stopped": True, "enabled": False,
                        "ownerState": "enrolled_login_not_checked"})
                else:
                    with self.assertRaises(SystemExit) as result:
                        entry()
                    self.assertEqual(result.exception.code, 1)
                    self.assertFalse(out.getvalue())
                self.assertNotIn("private-fixture", out.getvalue() + err.getvalue())

        calls = []
        scenario = "normal"

        def native(argv, **opts):
            self.assertTrue(program.samefile(opts["executable"]))
            self.assertEqual(opts["env"], {"PATH": "/usr/bin:/bin", "LANG": "C"})
            fd = os.open(app / "happy-lifecycle", os.O_DIRECTORY | os.O_RDONLY)
            try:
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            finally:
                os.close(fd)
            if argv[1] == "password-policy-check":
                self.assertEqual(argv, [str(program), "password-policy-check", "--file", str(policy)])
                calls.append("policy")
                if scenario == "policy changed":
                    write(policy, b"substituted")
                if scenario == "invalid policy":
                    return subprocess.CompletedProcess(argv, 1, b"private-fixture")
                return subprocess.CompletedProcess(argv, 0, b'{"status":"valid","entryCount":1}')
            if argv[1] == "-data":
                self.assertEqual(argv, [str(program), "-data", str(data), "-identity-action",
                                        "initialize-interactive", "-password-policy", str(policy)])
                self.assertTrue(opts["stdin"].isatty())
                self.assertIs(opts["stdin"], opts["stdout"])
                self.assertIs(opts["stdin"], opts["stderr"])
                calls.append("wizard")
                if scenario.startswith("retry") and calls.count("wizard") == 1:
                    write(native_lock, b"")
                    if scenario == "retry media":
                        write(data / "file-folders-enrolled-v1.json", b"retained")
                    if scenario == "retry busy":
                        guard = original_open(native_lock, "rb")
                        guards.append(guard)
                        fcntl.flock(guard, fcntl.LOCK_EX)
                    if scenario == "retry interrupted":
                        return subprocess.CompletedProcess(argv, -2)
                    if scenario == "retry success exit":
                        return subprocess.CompletedProcess(argv, 0)
                    return subprocess.CompletedProcess(argv, 1)
                if scenario.startswith("retry"):
                    # The real native child must acquire its own flock.
                    with original_open(native_lock, "rb") as child:
                        fcntl.flock(child, fcntl.LOCK_EX | fcntl.LOCK_NB)
                if scenario == "retry twice":
                    return subprocess.CompletedProcess(argv, 1)
                if scenario == "cancelled":
                    return subprocess.CompletedProcess(argv, 1)
                if scenario == "missing output":
                    return subprocess.CompletedProcess(argv, 0)
                write(record, b"private-fixture")
                write(marker, b"happy-identity-required-v1\n")
                return subprocess.CompletedProcess(argv, 0)
            self.assertEqual(argv, [str(program), "--data=" + str(data), "--recovery-inspect=" + str(record),
                                    "--listen=deliberately-not-a-listener"])
            calls.append("readback")
            return subprocess.CompletedProcess(argv, 0, json.dumps(report).encode())

        master, slave = os.openpty()
        self.addCleanup(os.close, master)
        self.addCleanup(os.close, slave)
        original_open = open

        def terminal(path, *args, **kwargs):
            if path == "/dev/tty" and scenario == "no terminal":
                raise OSError("private-fixture")
            return original_open(os.dup(slave) if path == "/dev/tty" else path, *args, **kwargs)

        with patch.dict(os.environ, env, clear=True), patch("pwd.getpwuid") as user, \
                patch("grp.getgrgid") as group, patch("subprocess.run", side_effect=native), \
                patch("builtins.open", side_effect=terminal):
            user.return_value.pw_name = group.return_value.gr_name = "happy_fnos"
            user.return_value.pw_gid = os.getgid()
            self.assertEqual(lifecycle("install_callback"), 0)
            data.mkdir(mode=0o700)
            policy.parent.mkdir(mode=0o700)
            invoke()
            write(policy, b"private-fixture")
            invoke(extra=("--policy", str(policy)))
            invoke(digest="0"*64)
            policy.chmod(0o644)
            invoke()
            policy.chmod(0o600)
            for path in (record, marker, data / "state.json.identity-pending", cfg / "launch-review.json",
                         cfg / "launch-approval.json", policy.parent / "extra", data / "access-token"):
                write(path, b"private-fixture")
                invoke()
                self.assertEqual(path.read_bytes(), b"private-fixture")
                path.unlink()
            stopped = app / "happy-lifecycle/worker.stopped"
            stopped.rename(self.root / "stopped")
            invoke()
            (self.root / "stopped").rename(stopped)
            fd = os.open(app / "happy-lifecycle", os.O_DIRECTORY | os.O_RDONLY)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                invoke()
            finally:
                os.close(fd)
            scenario = "no terminal"
            invoke()
            self.assertFalse(calls)
            # A prior policy rename can be visible despite a failed directory
            # sync. Reconcile the installed bytes, never reinstall the policy.
            scenario = "cancelled"  # Any native probe is already too early.
            real_sync = os.fsync
            for fault in ("file", "directory", "replace", "swap directory"):
                calls.clear()
                with self.subTest(fault=fault):
                    seen = []
                    def sync(fd):
                        st = os.fstat(fd)
                        if os.path.samestat(st, policy.stat()):
                            seen.append("file")
                        elif os.path.samestat(st, policy.parent.stat()):
                            seen.append("directory")
                        else:
                            self.fail("unexpected setup sync")
                        real_sync(fd)
                        if fault == seen[-1]:
                            raise OSError("private-fixture")
                        if fault == "replace" and seen[-1] == "file":
                            policy.rename(self.root / "old-policy")
                            write(policy, b"private-fixture")
                        if fault == "swap directory" and seen[-1] == "directory":
                            policy.parent.rename(self.root / "old-directory")
                            policy.parent.mkdir(mode=0o700)
                            write(policy, b"private-fixture")
                    with patch("os.fsync", side_effect=sync):
                        invoke()
                    self.assertFalse(calls)
                    self.assertEqual(seen, ["file"] if fault in ("file", "replace") else ["file", "directory"])
                    self.assertEqual(list(data.iterdir()), [])
                    self.assertEqual(list(cfg.iterdir()), [policy.parent])
                    self.assertEqual(policy.read_bytes(), b"private-fixture")
                    self.assertEqual(list(files.iterdir()), [])
            calls.clear()
            synced = []
            def durable(fd):
                synced.append(os.fstat(fd).st_ino)
                self.assertFalse(calls)
                real_sync(fd)
            for scenario in ("invalid policy", "policy changed", "cancelled", "missing output"):
                with self.subTest(scenario=scenario):
                    invoke()
                    self.assertEqual(calls, ["policy"] if "policy" in scenario else ["policy", "wizard"])
                    self.assertEqual(list(data.iterdir()), [])
                    self.assertEqual(set(cfg.iterdir()), {policy.parent})
                    write(policy, b"private-fixture")
                    calls.clear()
            # Never adopt a lock observed before the original wizard.
            native_lock = data / "state.json.lock"
            write(native_lock, b"")
            invoke(extra=("--offer-owner-retry",))
            self.assertFalse(calls)
            native_lock.unlink()
            guards = []
            original_run = runpy.run_path

            def retry(draft):
                self.assertEqual(draft["action"], "retry-owner")
                calls.append("retry")
                with original_open(native_lock, "rb") as other, self.assertRaises(BlockingIOError):
                    fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
                if scenario == "retry replaced":
                    native_lock.rename(self.root / "old-lock")
                    write(native_lock, b"")
                return scenario != "retry declined"

            def load(path):
                mod = original_run(path)
                if Path(path).name == "configure-launch.py":
                    mod["cli"].__globals__["confirm"] = retry
                return mod

            with patch.object(runpy, "run_path", load):
                no_retry = ("retry busy", "retry media", "retry interrupted", "retry default", "retry success exit")
                for scenario in (*no_retry, "retry declined", "retry replaced", "retry twice", "retry ok"):
                    with self.subTest(case=scenario):
                        calls.clear()
                        options = () if scenario == "retry default" else ("--offer-owner-retry",)
                        invoke(success=scenario == "retry ok", extra=options)
                        expected = ["policy", "wizard"]
                        if scenario not in no_retry:
                            expected.append("retry")
                        if scenario in ("retry twice", "retry ok"):
                            expected += ["policy", "wizard"]
                        if scenario == "retry ok":
                            expected.append("readback")
                        self.assertEqual(calls, expected)
                        self.assertTrue(native_lock.is_file())
                        if scenario == "retry busy":
                            guards.pop().close()
                        if scenario == "retry media":
                            (data / "file-folders-enrolled-v1.json").unlink()
                        # Reset the private fixture for a separate fresh installation.
                        for path in (native_lock, record, marker):
                            path.unlink(missing_ok=True)
            calls.clear()
            scenario = "normal"
            expected = [policy.stat().st_ino, policy.parent.stat().st_ino]
            with patch("os.fsync", side_effect=durable):
                invoke(True)
            self.assertEqual(synced, expected)
            invoke()  # Never initialize twice.
            self.assertEqual(calls, ["policy", "wizard", "readback"])
            self.assertEqual(set(data.iterdir()), {record, marker})
            self.assertEqual(set(cfg.iterdir()), {policy.parent})
            self.assertEqual(list(policy.parent.iterdir()), [policy])
            self.assertEqual(list(files.iterdir()), [])

    def test_stopped_management_tls_via_installed_setup_entry(self):
        import contextlib
        import sys
        self.stage(*self.args)
        target = self.out / "Happy/app"
        lock = self.out / "Happy.lock.json"
        app, cfg, files = (self.root / role for role in ("app", "config", "files"))
        for directory in (app, cfg, files):
            directory.mkdir(mode=0o700)
        env = {"TRIM_APPNAME": "Happy", "TRIM_PKGVAR": str(app), "TRIM_PKGETC": str(cfg),
               "TRIM_APPDEST": str(target), "TRIM_DATA_ACCESSIBLE_PATHS": str(files)}
        for prefix in ("TRIM_", "TRIM_RUN_"):
            env.update({prefix + "UID": str(os.getuid()), prefix + "GID": str(os.getgid()),
                        prefix + "USERNAME": "happy_fnos", prefix + "GROUPNAME": "happy_fnos"})
        lib = target / "libexec"
        lifecycle = runpy.run_path(str(lib / "happy-fnos-lifecycle.py"))["main"]
        entry = runpy.run_path(str(lib / "installer-input-preflight.py"))["main"]
        pin = sha(lock.read_bytes())
        program = target / "bin/happy"
        data = app / "state"
        record = data / "state.json"
        marker = data / "state.json.identity-required"
        row = {"schema": 36, "format": "enrolled", "services": 0, "enabledServices": 0, "unresolvedJobs": 0}
        report = {"mode": "read-only", "source": row, "candidate": row, "enrolledFence": True,
                  "pendingJournal": False, "disposition": "enrolled_backup_untrusted",
                  "blockers": ["independent_authorization_required", "qualified_apply_unavailable",
                               "candidate_identity_not_authority"], "grantIssued": False, "applyAvailable": False}

        def write(path, data):
            path.write_bytes(data)
            path.chmod(0o600)

        source = self.root/"private-tls"
        ca, tls = "management-ca.pem", "management-tls.json"
        source.mkdir(mode=0o700)
        pair = {ca: b"fixture-ca", tls: b"private-fixture-tls"}
        for name, content in pair.items():
            write(source/name, content)
        args = ["preflight", "setup", "install-management-tls", "--files", str(files),
                "--lock", str(lock), "--lock-sha256", pin, "--tls-directory", str(source),
                "--ca-sha256", sha(pair[ca]), "--tls-sha256", sha(pair[tls])]
        complete = args[:2] + ["complete-management-tls"] + args[3:]
        resync = args[:2] + ["resync-management-tls"] + args[3:]
        original = runpy.run_path
        approved = True
        interrupt = False
        accepted = True
        calls = []

        def load(path):
            module = original(path)
            if Path(path).name == "configure-launch.py":
                module["cli"].__globals__["confirm"] = lambda draft: approved
                if interrupt:
                    def drop_second(parent, name, raw, **options):
                        if name == tls:
                            raise OSError("interrupted")
                        return module["write_new"](parent, name, raw, **options)
                    module["cli"].__globals__["write_new"] = drop_second
            return module

        def invoke(argv=args, success=False):
            with patch.object(sys, "argv", argv), patch.object(runpy, "run_path", load), \
                    contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err:
                if success:
                    entry()
                    self.assertEqual(json.loads(out.getvalue()), {
                        "action": argv[2], "stopped": True, "enabled": False})
                else:
                    with self.assertRaises(SystemExit):
                        entry()
                    self.assertFalse(out.getvalue())
                self.assertNotIn("private-fixture", out.getvalue() + err.getvalue())
                self.assertEqual(os.listdir(cfg), ["happy"])

        def check(argv, **options):
            self.assertTrue(program.samefile(options["executable"]))
            self.assertEqual(options["stdin"], subprocess.DEVNULL)
            self.assertEqual(options["stderr"], subprocess.DEVNULL)
            if argv[1] == "--data=" + str(data):
                self.assertEqual(argv[2:], ["--recovery-inspect=" + str(record), "--listen=deliberately-not-a-listener"])
                return subprocess.CompletedProcess(argv, 0, json.dumps(report).encode())
            root = Path(argv[2].removeprefix("--data="))
            calls.append(root)
            self.assertEqual(argv, [str(program), "management-tls-check", "--data=" + str(root),
                                    "--listen=127.0.0.1:16666"])
            self.assertEqual(options["stdout"], subprocess.DEVNULL)
            for name, raw in pair.items():
                self.assertEqual((root/name).read_bytes(), raw)
                self.assertEqual(stat.S_IMODE((root/name).stat().st_mode), 0o600)
            with open(data/"state.json.lock", "rb") as stream, self.assertRaises(BlockingIOError):
                fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return subprocess.CompletedProcess(argv, 0 if accepted else 1)

        with patch.dict(os.environ, env, clear=True), patch("pwd.getpwuid") as user, \
                patch("grp.getgrgid") as group, patch("subprocess.run", side_effect=check):
            user.return_value.pw_name = group.return_value.gr_name = "happy_fnos"
            user.return_value.pw_gid = os.getgid()
            self.assertEqual(lifecycle("install_callback"), 0)
            data.mkdir(mode=0o700)
            (cfg/"happy").mkdir(mode=0o700)
            write(cfg/"happy/password-policy.json", b"private-fixture")
            write(record, b"private-fixture")
            write(marker, b"marker")
            write(data/"state.json.lock", b"")
            for bad in (args[:-2], args[:-1]+["0"*64], args + args[-2:], args[:2]+["approve"]+args[3:]):
                invoke(bad)
            with open(data/"state.json.lock", "rb") as held:
                fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
                invoke()
            approved = False
            invoke()
            approved = True
            (source/tls).chmod(0o644)
            invoke()
            (source/tls).chmod(0o600)
            write(data/ca, b"prior")
            invoke()
            self.assertEqual((data/ca).read_bytes(), b"prior")
            (data/ca).unlink()
            accepted = False
            invoke()
            self.assertEqual(calls[-1:], [source])
            self.assertFalse((data/ca).exists() or (data/tls).exists())
            accepted = True
            def replace(*a, **kw):
                result = check(*a, **kw)
                if a[0][1] == "management-tls-check":
                    (source/tls).rename(self.root/"retained-copy")
                    write(source/tls, pair[tls])
                return result
            with patch("subprocess.run", side_effect=replace):
                invoke()
            self.assertFalse((data/ca).exists() or (data/tls).exists())
            interrupt = True
            invoke()
            self.assertEqual((data/ca).read_bytes(), pair[ca])
            self.assertFalse((data/tls).exists())
            interrupt = False
            invoke()
            self.assertFalse((data/tls).exists())
            # Only the explicit completion command can finish an interrupted pair.
            held_ca = data/ca
            original_ca = held_ca.stat()
            approved = False
            invoke(complete)
            approved = True
            invoke(complete[:-1]+["0"*64])
            invoke(complete[:-3]+["0"*64]+complete[-2:])
            accepted = False
            invoke(complete)
            accepted = True
            with open(data/"state.json.lock", "rb") as held:
                fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
                invoke(complete)
            self.assertFalse((data/tls).exists())
            self.assertTrue(os.path.samestat(original_ca, held_ca.stat()))
            invoke(complete, success=True)
            self.assertEqual(calls[-2:], [source, data])
            self.assertEqual(held_ca.stat().st_ctime_ns, original_ca.st_ctime_ns)
            self.assertTrue(os.path.samestat(original_ca, held_ca.stat()))
            installed = (data/tls).stat()
            invoke(complete)
            self.assertTrue(os.path.samestat(installed, (data/tls).stat()))
            self.assertEqual((data/tls).read_bytes(), pair[tls])
            self.assertEqual(lifecycle("status"), 3)
            self.assertEqual(lifecycle("start"), 1)
            # Reset only this isolated fixture to exercise invalid and fresh states.
            (data/tls).unlink()
            # Replacing the anchor with equal bytes during the source check
            # does not transfer confirmation to its new inode.
            def replace_anchor(*a, **kw):
                result = check(*a, **kw)
                if a[0][1] == "management-tls-check":
                    held_ca.rename(self.root/"original-ca")
                    write(held_ca, pair[ca])
                return result
            with patch("subprocess.run", side_effect=replace_anchor):
                invoke(complete)
            self.assertTrue((self.root/"original-ca").exists())
            self.assertFalse((data/tls).exists())
            write(held_ca, b"unapproved-ca")
            invoke(complete)
            self.assertEqual(held_ca.read_bytes(), b"unapproved-ca")
            held_ca.unlink()
            invoke(complete)
            self.assertFalse(held_ca.exists() or (data/tls).exists())
            # Lost durability acknowledgement after the second rename: both
            # files exist, but neither creation command may publish again.
            sync = os.fsync
            def fail_final_sync(fd):
                if (data/tls).exists() and os.path.samestat(os.fstat(fd), data.stat()):
                    raise OSError("directory sync interrupted")
                sync(fd)
            with patch("os.fsync", side_effect=fail_final_sync):
                invoke()
            snapshots = {name: (data/name).stat() for name in pair}
            invoke()
            invoke(complete)
            approved = False
            invoke(resync)
            approved = True
            invoke(resync[:-1] + ["0"*64])
            invoke(resync[:-3] + ["0"*64] + resync[-2:])
            with open(data/"state.json.lock", "rb") as held:
                fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
                invoke(resync)
            accepted = False
            with patch("os.fsync", side_effect=AssertionError("unverified pair")):
                invoke(resync)
            accepted = True
            with patch("os.fsync", side_effect=fail_final_sync):
                invoke(resync)
            with patch("os.fsync", wraps=sync) as flushed:
                invoke(resync, success=True)
                flushed.assert_called_once()
            self.assertEqual(calls[-2:], [source, data])
            for name, info in snapshots.items():
                self.assertTrue(os.path.samestat(info, (data/name).stat()))
                self.assertEqual(info.st_ctime_ns, (data/name).stat().st_ctime_ns)
            self.assertEqual(lifecycle("status"), 3)
            self.assertEqual(lifecycle("start"), 1)
            def changed_after_sync(fd):
                self.assertTrue(os.path.samestat(os.fstat(fd), data.stat()))
                sync(fd)
                (data/tls).rename(self.root/"prior-tls")
                write(data/tls, pair[tls])
            with patch("os.fsync", side_effect=changed_after_sync) as raced:
                invoke(resync)
                raced.assert_called_once()
            self.assertTrue(os.path.samestat(snapshots[tls], (self.root/"prior-tls").stat()))
            self.assertEqual((data/tls).read_bytes(), pair[tls])
            # Reset this fixture only, retaining the normal first-import test.
            (data/tls).unlink()
            invoke(resync)
            (data/ca).unlink()
            invoke(success=True)
            self.assertEqual(calls[-2:], [source, data])
            invoke()
            for name, raw in pair.items():
                self.assertEqual((data/name).read_bytes(), raw)
                self.assertEqual((source/name).read_bytes(), raw)

    def test_import_after_original_revocation_keeps_both_records_and_never_launches(self):
        import contextlib
        import sys
        parent = os.environ.get("HAPPY_FNOS_TEST_FILES_PARENT")
        if not parent:
            self.skipTest("set HAPPY_FNOS_TEST_FILES_PARENT to a second owned test mount")
        media = tempfile.TemporaryDirectory(dir=parent)
        self.addCleanup(media.cleanup)
        files = Path(media.name)
        self.stage(*self.args)
        target, lock = self.out/"Happy/app", self.out/"Happy.lock.json"
        app, cfg, source = (self.root/name for name in ("app", "cfg", "reviewed-private-tls"))
        for directory in (app, cfg, source):
            directory.mkdir(mode=0o700)
        data, private = app/"state", cfg/"happy"
        env = {"TRIM_APPNAME":"Happy", "TRIM_PKGVAR":str(app), "TRIM_PKGETC":str(cfg),
               "TRIM_APPDEST":str(target), "TRIM_DATA_ACCESSIBLE_PATHS":str(files)}
        for prefix in ("TRIM_", "TRIM_RUN_"):
            env.update({prefix+"UID":str(os.getuid()), prefix+"GID":str(os.getgid()),
                        prefix+"USERNAME":"happy_fnos", prefix+"GROUPNAME":"happy_fnos"})
        lib = target/"libexec"
        loader = runpy.run_path
        lifecycle = loader(str(lib/"happy-fnos-lifecycle.py"))["main"]
        entry = loader(str(lib/"installer-input-preflight.py"))["main"]
        module = loader(str(lib/"configure-launch.py"))
        ns = module["setup"].__globals__
        args = ["--files", str(files), "--lock", str(lock), "--lock-sha256", sha(lock.read_bytes())]
        ca, tls = "management-ca.pem", "management-tls.json"
        pair = {ca:b"fixture approved CA", tls:b"private-fixture TLS"}
        startup, replaced, replacement = [], False, None
        row = {"schema":36, "format":"enrolled", "services":0, "enabledServices":0, "unresolvedJobs":0}
        report = {"mode":"read-only", "source":row, "candidate":row, "enrolledFence":True,
                  "pendingJournal":False, "disposition":"enrolled_backup_untrusted",
                  "blockers":["independent_authorization_required","qualified_apply_unavailable",
                              "candidate_identity_not_authority"], "grantIssued":False, "applyAvailable":False}

        def write(path, raw):
            path.write_bytes(raw)
            path.chmod(0o600)

        for name, raw in pair.items():
            write(source/name, raw)
        flags = ["--tls-directory",str(source),"--ca-sha256",sha(pair[ca]),"--tls-sha256",sha(pair[tls])]

        def read_package(path, *args, **kwargs):
            return module if path == str(lib/"configure-launch.py") else loader(path, *args, **kwargs)

        def invoke(action, extra=(), *, success=True):
            argv = ["setup", "setup", action, *args, *extra]
            with patch.object(sys, "argv", argv), patch.object(runpy, "run_path", side_effect=read_package), \
                 contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err:
                if not success:
                    with self.assertRaises(SystemExit) as refused:
                        entry()
                    self.assertEqual((refused.exception.code, out.getvalue()), (1,""), err.getvalue())
                    self.assertNotIn("private-fixture", err.getvalue())
                    return
                entry()
                return json.loads(out.getvalue())

        def probe(argv, **options):
            nonlocal replaced
            startup.append(argv[1])
            self.assertTrue((target/"bin/happy").samefile(options["executable"]))
            if argv[1] == "management-tls-check":
                location = Path(argv[2].removeprefix("--data="))
                self.assertIn(location, (source,data))
                if replacement is not None and location == source and not replaced:
                    leaf = archived/replacement
                    old = self.root/"original archive member"
                    leaf.rename(old)
                    write(leaf, old.read_bytes())
                    replaced = True
                return subprocess.CompletedProcess(argv, 0)
            if argv[1] == "password-policy-check":
                return subprocess.CompletedProcess(argv, 0)
            self.assertEqual(argv[1:], ["--data="+str(data), "--recovery-inspect="+str(data/"state.json"),
                                         "--listen=deliberately-not-a-listener"])
            return subprocess.CompletedProcess(argv, 0, json.dumps(report).encode())

        with patch.dict(os.environ, env, clear=True), patch("pwd.getpwuid") as user, \
             patch("grp.getgrgid") as group, patch("subprocess.run", side_effect=probe), \
             patch("os.fork", side_effect=AssertionError("TLS recovery must not dispatch a worker")), \
             patch.dict(ns, confirm=lambda _: True):
            user.return_value.pw_name = group.return_value.gr_name = "happy_fnos"
            user.return_value.pw_gid = os.getgid()
            self.assertEqual(lifecycle("install_callback"), 0)
            data.mkdir(mode=0o700)
            private.mkdir(mode=0o700)
            write(data/"state.json", b"private-fixture original owner")
            write(data/"state.json.identity-required", b"fixture enrollment marker")
            write(data/"state.json.lock", b"")
            write(private/"password-policy.json", b"private-fixture policy")
            # Reproduce the shipped old approval behavior, then invoke the
            # real package verifier and formal revoke to obtain its archive.
            with patch.dict(ns, owner_before_approval=lambda *_: None):
                approval = invoke("approve")
            self.assertEqual(lifecycle("start"), 1)
            self.assertEqual(invoke("verify"), approval)
            revoked = invoke("revoke")["archive"]
            archived = cfg/revoked
            original = {name:((archived/name).stat().st_ino, (archived/name).read_bytes())
                        for name in ("launch-review.json","launch-approval.json")}
            pins = ["--archive",revoked,"--prior-review-sha256",approval["reviewSHA256"],
                    "--prior-approval-sha256",approval["approvalSHA256"]]
            no_tls = {"state.json","state.json.identity-required","state.json.lock"}
            invoke("install-management-tls", flags, success=False)
            invoke("install-management-tls", flags + pins[:-2], success=False)
            invoke("install-management-tls", flags + pins[:-1]+["0"*64], success=False)
            unknown = cfg/"launch-review.json"
            write(unknown, b"ambiguous launch review")
            invoke("install-management-tls", flags + pins, success=False)
            self.assertEqual(unknown.read_bytes(), b"ambiguous launch review")
            unknown.unlink()
            extra = cfg/("revoked-" + "0"*32)
            extra.mkdir(mode=0o700)
            invoke("install-management-tls", flags + pins, success=False)
            self.assertTrue(extra.is_dir())
            extra.rmdir()
            self.assertEqual({path.name for path in data.iterdir()}, no_tls)
            # The native TLS read boundary replaces an approved record with
            # identical bytes on a new inode; this must not authorize a write.
            replacement = "launch-approval.json"
            invoke("install-management-tls", flags + pins, success=False)
            self.assertTrue(replaced)
            self.assertEqual({path.name for path in data.iterdir()}, no_tls)
            # Restore the original archive member only in this fixture;
            # a refusal itself has no authority to adopt or repair records.
            (archived/replacement).unlink()
            (self.root/"original archive member").rename(archived/replacement)
            replacement = None
            final = invoke("install-management-tls", flags + pins)
            self.assertIs(final["stopped"], True)
            self.assertIs(final["enabled"], False)
            self.assertEqual(set(cfg.iterdir()), {private, archived})
            self.assertEqual({name:((archived/name).stat().st_ino, (archived/name).read_bytes())
                              for name in original}, original)
            unchanged = {name:((data/name).stat().st_ino, (data/name).read_bytes()) for name in pair}
            invoke("install-management-tls", flags + pins, success=False)
            self.assertIs(invoke("resync-management-tls", flags + pins)["enabled"], False)
            self.assertEqual({name:((data/name).stat().st_ino, (data/name).read_bytes()) for name in pair},
                             unchanged)
            self.assertEqual({name:raw for name, (_, raw) in unchanged.items()}, pair)
            self.assertEqual((data/"state.json").read_bytes(), b"private-fixture original owner")
            self.assertEqual(lifecycle("status"), 3)
            self.assertEqual(lifecycle("start"), 1)
            with patch.dict(ns, confirm=lambda _: False):
                invoke("approve", success=False)
            self.assertFalse((cfg/"launch-approval.json").exists())
            self.assertEqual(list(files.iterdir()), [])
            self.assertIn("management-tls-check", startup)

    def test_stopped_enrollment_via_installed_setup_entry(self):
        import contextlib
        import sys
        self.stage(*self.args)
        target = self.out / "Happy/app"
        lock = self.out / "Happy.lock.json"
        app, cfg, files = (self.root / role for role in ("app", "config", "files"))
        for directory in (app, cfg, files):
            directory.mkdir(mode=0o700)
        env = {"TRIM_APPNAME": "Happy", "TRIM_PKGVAR": str(app), "TRIM_PKGETC": str(cfg),
               "TRIM_APPDEST": str(target), "TRIM_DATA_ACCESSIBLE_PATHS": str(files)}
        for prefix in ("TRIM_", "TRIM_RUN_"):
            env.update({prefix + "UID": str(os.getuid()), prefix + "GID": str(os.getgid()),
                        prefix + "USERNAME": "happy_fnos", prefix + "GROUPNAME": "happy_fnos"})
        lib = target / "libexec"
        lifecycle = runpy.run_path(str(lib / "happy-fnos-lifecycle.py"))["main"]
        entry = runpy.run_path(str(lib / "installer-input-preflight.py"))["main"]
        pin = sha(lock.read_bytes())
        program = target / "bin/happy"
        data = app / "state"
        record = data / "state.json"
        marker = data / "state.json.identity-required"
        row = {"schema": 36, "format": "enrolled", "services": 0, "enabledServices": 0, "unresolvedJobs": 0}
        report = {"mode": "read-only", "source": row, "candidate": row, "enrolledFence": True,
                  "pendingJournal": False, "disposition": "enrolled_backup_untrusted",
                  "blockers": ["independent_authorization_required", "qualified_apply_unavailable",
                               "candidate_identity_not_authority"], "grantIssued": False, "applyAvailable": False}

        def write(path, data):
            path.write_bytes(data)
            path.chmod(0o600)

        def invoke(success=False, digest=pin):
            argv = ["preflight", "setup", "check-enrollment", "--files", str(files),
                    "--lock", str(lock), "--lock-sha256", digest]
            with patch.object(sys, "argv", argv), contextlib.redirect_stdout(io.StringIO()) as out, \
                    contextlib.redirect_stderr(io.StringIO()) as err:
                if success:
                    entry()
                    self.assertEqual(json.loads(out.getvalue()), {
                        "action": "check-enrollment", "stopped": True, "enabled": False,
                        "ownerState": "enrolled_login_not_checked"})
                else:
                    with self.assertRaises(SystemExit) as result:
                        entry()
                    self.assertEqual(result.exception.code, 1)
                    self.assertFalse(out.getvalue())
                self.assertNotIn("private-fixture", out.getvalue() + err.getvalue())
                self.assertNotIn("candidate", out.getvalue() + err.getvalue())

        tls, ca = "management-tls.json", "management-ca.pem"
        policy = cfg/"happy/password-policy.json"
        source = self.root/"approved-tls"
        source.mkdir(mode=0o700)
        pair = {tls: b"private-fixture-tls", ca: b"fixture-ca"}
        for name, raw in pair.items():
            write(source/name, raw)
        fail_probe, replace_tls = None, False

        def inspect(argv, **options):
            if argv[1] in ("management-tls-check", "password-policy-check"):
                self.assertTrue(program.samefile(options["executable"]))
                self.assertEqual(options["stdin"], subprocess.DEVNULL)
                self.assertEqual(options["stderr"], subprocess.DEVNULL)
                self.assertEqual(options["env"], {"PATH": "/usr/bin:/bin", "LANG": "C"})
                if argv[1] == "management-tls-check":
                    root = Path(argv[2].removeprefix("--data="))
                    self.assertIn(root, (data, source))
                    self.assertEqual(argv[3:], ["--listen=127.0.0.1:16666"])
                    self.assertEqual({name:(root/name).read_bytes() for name in pair}, pair)
                    if replace_tls and root == data:
                        previous = self.root/"same TLS bytes"
                        (data/tls).rename(previous)
                        write(data/tls, previous.read_bytes())
                else:
                    self.assertEqual(argv[2:], ["--file", str(policy)])
                    self.assertEqual(policy.read_bytes(), b"private-fixture-policy")
                return subprocess.CompletedProcess(argv, int(argv[1] == fail_probe))
            self.assertEqual(argv, [str(program), "--data=" + str(data), "--recovery-inspect=" + str(record),
                                    "--listen=deliberately-not-a-listener"])
            self.assertTrue(program.samefile(options["executable"]))
            self.assertIn(int(options["executable"].split("/")[-1]), options["pass_fds"])
            self.assertEqual(options["stdin"], subprocess.DEVNULL)
            self.assertEqual(options["env"], {"PATH": "/usr/bin:/bin", "LANG": "C"})
            fd = os.open(app / "happy-lifecycle", os.O_DIRECTORY | os.O_RDONLY)
            try:
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            finally:
                os.close(fd)
            return subprocess.CompletedProcess(argv, 0, json.dumps(report).encode())

        command = runpy.run_path(str(lib / "configure-launch.py"))
        loader = runpy.run_path

        def read_command(path, *args, **kwargs):
            return command if path == str(lib / "configure-launch.py") else loader(path, *args, **kwargs)

        def approve(success=False, message="owner enrollment unconfirmed"):
            argv = ["preflight", "setup", "approve", "--files", str(files),
                    "--lock", str(lock), "--lock-sha256", pin]
            with patch.object(sys, "argv", argv), patch.object(runpy, "run_path", side_effect=read_command), \
                 patch.dict(command["setup"].__globals__, confirm=lambda proposal: True), \
                 contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err:
                if success:
                    entry()
                    self.assertTrue(json.loads(out.getvalue())["enabled"])
                else:
                    with self.assertRaises(SystemExit) as result:
                        entry()
                    self.assertEqual(result.exception.code, 1)
                    self.assertIn(message, err.getvalue())
                    self.assertFalse(out.getvalue())
                self.assertNotIn("private-fixture", out.getvalue() + err.getvalue())

        with patch.dict(os.environ, env, clear=True), patch("pwd.getpwuid") as user, \
                patch("grp.getgrgid") as group, patch("subprocess.run", side_effect=inspect) as proc:
            user.return_value.pw_name = group.return_value.gr_name = "happy_fnos"
            user.return_value.pw_gid = os.getgid()
            self.assertEqual(lifecycle("install_callback"), 0)
            approve()
            self.assertEqual(list(cfg.iterdir()), [])
            self.assertFalse(data.exists())
            self.assertEqual(lifecycle("status"), 3)
            data.mkdir(mode=0o700)
            (cfg / "happy").mkdir(mode=0o700)
            invoke()
            write(record, b"private-fixture")
            invoke()
            write(marker, b"private-fixture")
            invoke(digest="0"*64)
            for path in (data / "access-token", data / "state.json.identity-pending",
                         cfg / "launch-review.json", cfg / "launch-approval.json"):
                write(path, b"private-fixture")
                invoke()
                self.assertEqual(path.read_bytes(), b"private-fixture")
                path.unlink()
            for member, mode in ((marker, 0o600), (data, 0o700), (cfg / "happy", 0o700)):
                member.chmod(mode | 0o044)
                invoke()
                member.chmod(mode)
            stopped = app / "happy-lifecycle/worker.stopped"
            stopped.rename(self.root / "stopped")
            invoke()
            (self.root / "stopped").rename(stopped)
            fd = os.open(app / "happy-lifecycle", os.O_DIRECTORY | os.O_RDONLY)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                invoke()
            finally:
                os.close(fd)
            proc.assert_not_called()
            invoke(True)
            proc.assert_called_once()
            for key, value in (("grantIssued", True), ("pendingJournal", True), ("enrolledFence", False)):
                with patch.dict(report, {key: value}):
                    invoke()
            self.assertEqual(proc.call_count, 4)
            self.assertEqual(set(data.iterdir()), {record, marker})
            self.assertEqual(set(cfg.iterdir()), {cfg / "happy"})
            self.assertEqual(record.read_bytes(), b"private-fixture")
            for path in (record, marker, lock, program):
                def replace(*args, **kwargs):
                    result = inspect(*args, **kwargs)
                    old = self.root / ("prior-" + path.name)
                    path.rename(old)
                    write(path, old.read_bytes())
                    path.chmod(stat.S_IMODE(old.stat().st_mode))
                    return result
                proc.side_effect = replace
                invoke()
            self.assertEqual(proc.call_count, 8)
            def granted(*args, **kwargs):
                result = inspect(*args, **kwargs)
                write(cfg / "launch-approval.json", b"private-fixture")
                return result
            proc.side_effect = granted
            invoke()
            self.assertEqual(proc.call_count, 9)
            self.assertEqual((cfg / "launch-approval.json").read_bytes(), b"private-fixture")
            (cfg / "launch-approval.json").unlink()
            proc.side_effect = inspect
            with patch.dict(report, enrolledFence=False):
                approve()
            self.assertEqual(set(cfg.iterdir()), {cfg / "happy"})
            write(policy, b"private-fixture-policy")
            write(data/"state.json.lock", b"")
            approve(message="launch prerequisites unconfirmed")
            self.assertEqual(set(cfg.iterdir()), {cfg/"happy"})
            self.assertEqual(lifecycle("status"), 3)
            self.assertEqual(lifecycle("start"), 1)

            argv = ["preflight", "setup", "install-management-tls", "--files", str(files),
                    "--lock", str(lock), "--lock-sha256", pin, "--tls-directory", str(source),
                    "--ca-sha256", sha(pair[ca]), "--tls-sha256", sha(pair[tls])]
            with patch.object(sys, "argv", argv), patch.object(runpy, "run_path", side_effect=read_command), \
                 patch.dict(command["setup"].__globals__, confirm=lambda _: True), \
                 contextlib.redirect_stdout(io.StringIO()) as out:
                entry()
                self.assertEqual(json.loads(out.getvalue()), {"action": "install-management-tls",
                                 "stopped": True, "enabled": False})
            for fail_probe in ("management-tls-check", "password-policy-check"):
                approve(message="launch prerequisites unconfirmed")
                self.assertEqual(set(cfg.iterdir()), {cfg/"happy"})
            fail_probe = None
            (data/tls).chmod(0o644)
            approve(message="launch prerequisites unconfirmed")
            (data/tls).chmod(0o600)
            self.assertEqual(set(cfg.iterdir()), {cfg/"happy"})
            replace_tls = True
            approve(message="launch prerequisites unconfirmed")
            replace_tls = False
            self.assertEqual(set(cfg.iterdir()), {cfg/"happy"})
            observations = 0

            def owner_disappears_after_review(*args, **kwargs):
                nonlocal observations
                result = inspect(*args, **kwargs)
                if args[0][1].startswith("--data="):
                    observations += 1
                if observations == 2:
                    self.assertTrue((cfg / "launch-review.json").exists())
                    marker.unlink()
                return result

            proc.side_effect = owner_disappears_after_review
            approve()
            self.assertEqual(observations, 2)
            self.assertTrue((cfg / "launch-review.json").exists())
            self.assertFalse((cfg / "launch-approval.json").exists())
            self.assertEqual(lifecycle("status"), 3)
            write(marker, b"private-fixture")
            proc.side_effect = inspect
            approve(True)
            self.assertTrue((cfg / "launch-approval.json").is_file())
            self.assertEqual(set(data.iterdir()), {record, marker, data/"state.json.lock", data/tls, data/ca})
            self.assertEqual(lifecycle("status"), 3)

    def test_stopped_install_policy_uses_the_installed_setup_entry(self):
        import contextlib
        import sys
        self.stage(*self.args)
        target = self.out / "Happy/app"
        lock = self.out / "Happy.lock.json"
        app, cfg, files = (self.root / role for role in ("app", "config", "files"))
        for directory in (app, cfg, files):
            directory.mkdir(mode=0o700)
        env = {"TRIM_APPNAME": "Happy", "TRIM_PKGVAR": str(app), "TRIM_PKGETC": str(cfg),
               "TRIM_APPDEST": str(target), "TRIM_DATA_ACCESSIBLE_PATHS": str(files)}
        for prefix in ("TRIM_", "TRIM_RUN_"):
            env.update({prefix + "UID": str(os.getuid()), prefix + "GID": str(os.getgid()),
                        prefix + "USERNAME": "happy_fnos", prefix + "GROUPNAME": "happy_fnos"})
        lib = target / "libexec"
        lifecycle = runpy.run_path(str(lib / "happy-fnos-lifecycle.py"))["main"]
        entry = runpy.run_path(str(lib / "installer-input-preflight.py"))["main"]
        source = self.root / "policy.json"
        raw = b'{"version":1,"source":"example","license":"test","entries":["example-only"]}'
        source.write_bytes(raw)
        source.chmod(0o600)
        state, config = app / "state", cfg / "happy"
        dest = config / "password-policy.json"
        original = runpy.run_path
        approved = True
        def load(path):
            module = original(path)
            if Path(path).name == "configure-launch.py":
                module["cli"].__globals__["confirm"] = lambda draft: approved
            return module

        def invoke(action, *extra, success=True, loader=load):
            argv = ["preflight", "setup", action, "--files", str(files), "--lock", str(lock),
                    "--lock-sha256", sha(lock.read_bytes()), *extra]
            with patch.object(sys, "argv", argv), patch.object(runpy, "run_path", loader), \
                    contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err:
                if success:
                    entry()
                else:
                    with self.assertRaises(SystemExit):
                        entry()
                    self.assertFalse(out.getvalue())
                    if loader is not load:
                        self.assertIn("policy installation unconfirmed", err.getvalue())
                self.assertNotIn("example-only", out.getvalue() + err.getvalue())
                return json.loads(out.getvalue()) if success else None

        def check(argv, **options):
            self.assertEqual(argv[1:3], ["password-policy-check", "--file"])
            program = target / "bin/happy"
            self.assertTrue(program.samefile(options["executable"]))
            self.assertIn(int(options["executable"].split("/")[-1]), options["pass_fds"])
            staged = Path(argv[3])
            self.assertEqual(staged.parent, config)
            self.assertNotEqual(staged, dest)
            self.assertEqual(staged.read_bytes(), raw)
            self.assertEqual(stat.S_IMODE(staged.stat().st_mode), 0o600)
            return subprocess.CompletedProcess(argv, 0, b'{"status":"valid","entryCount":1}')

        args = ("install-policy", "--policy", str(source), "--policy-sha256", sha(raw))
        with patch.dict(os.environ, env, clear=True), patch("pwd.getpwuid") as user, \
                patch("grp.getgrgid") as group, patch("subprocess.run", side_effect=check) as proc:
            user.return_value.pw_name = group.return_value.gr_name = "happy_fnos"
            user.return_value.pw_gid = os.getgid()
            self.assertEqual(lifecycle("install_callback"), 0)
            invoke("prepare-directories")
            approved = False
            invoke(*args, success=False)
            approved = True
            invoke(*args[:-1], "0"*64, success=False)
            invoke(*args, "--policy", str(source), success=False)
            source.chmod(0o644)
            invoke(*args, success=False)
            source.chmod(0o600)
            (state/"existing").touch()
            invoke(*args, success=False)
            (state/"existing").unlink()
            fd = os.open(app/"happy-lifecycle", os.O_DIRECTORY | os.O_RDONLY)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                invoke(*args, success=False)
            finally:
                os.close(fd)
            proc.assert_not_called()
            def replace_source(*a, **kw):
                result = check(*a, **kw)
                source.rename(self.root/"prior-policy")
                source.write_bytes(raw)
                source.chmod(0o600)
                return result
            def replace_config(*a, **kw):
                result = check(*a, **kw)
                config.rename(cfg/"prior")
                config.mkdir(mode=0o700)
                return result
            for change in (lambda *a, **kw: subprocess.CompletedProcess([], 1, b""), replace_source, replace_config):
                proc.side_effect = change
                invoke(*args, success=False)
                self.assertEqual(list(config.iterdir()), [])
            self.assertEqual(list((cfg/"prior").iterdir()), [])
            (cfg/"prior").rmdir()
            def replace_copy(*a, **kw):
                result = check(*a, **kw)
                staged = Path(a[0][3])
                staged.rename(self.root/"held-copy")
                staged.write_bytes(raw)
                staged.chmod(0o600)
                return result
            proc.side_effect = replace_copy
            invoke(*args, success=False)
            retained, = config.iterdir()
            self.assertNotEqual(retained, dest)
            self.assertEqual(retained.read_bytes(), raw)
            retained.unlink()  # Remove only the substituted test fixture.
            def competing_install(*a, **kw):
                result = check(*a, **kw)
                dest.write_bytes(b"other installation")
                return result
            proc.side_effect = competing_install
            invoke(*args, success=False)
            self.assertEqual(dest.read_bytes(), b"other installation")
            dest.unlink()
            proc.side_effect = check
            # Lose the published policy between write_new's last check and
            # the installed setup entry's completion. No second policy check,
            # deletion, or receipt is allowed for the new occupant.
            for fault in ("replace", "edit", "mode", "at-handoff"):
                with self.subTest(fault=fault):
                    seen = []
                    def late_change(path):
                        module = load(path)
                        if Path(path).name == "configure-launch.py":
                            scope = module["cli"].__globals__
                            if fault == "at-handoff":
                                recheck = scope["lifecycle"]["recheck_mounts"]
                                def change_at_handoff(api, mounts):
                                    recheck(api, mounts)
                                    if not seen and dest.exists():
                                        dest.write_bytes(b"!" + raw[1:])
                                        seen.append((dest.stat(), dest.read_bytes()))
                                scope["lifecycle"]["recheck_mounts"] = change_at_handoff
                                return module
                            publish = scope["write_new"]
                            def change(*a, **kw):
                                stamp = publish(*a, **kw)
                                if fault == "replace":
                                    other = config/"other"
                                    other.write_bytes(raw)
                                    other.chmod(0o600)
                                    other.replace(dest)
                                elif fault == "mode":
                                    dest.chmod(0o644)
                                else:
                                    dest.write_bytes(b"!" + raw[1:])
                                seen.append((dest.stat(), dest.read_bytes()))
                                return stamp
                            scope["write_new"] = change
                        return module
                    before = proc.call_count
                    try:
                        invoke(*args, success=False, loader=late_change)
                    finally:
                        if seen:
                            self.assertEqual(seen, [(dest.stat(), dest.read_bytes())])
                            self.assertEqual(list(config.iterdir()), [dest])
                            dest.unlink()  # Only this fixture's substituted policy.
                    self.assertEqual(len(seen), 1)
                    self.assertEqual(proc.call_count, before + 1)
                    self.assertFalse(list(state.iterdir()) or list(files.iterdir()))
                    self.assertEqual(source.read_bytes(), raw)
            # Simulate losing the installed process after it fsyncs and opens
            # the full staging file, but before it can rename or run cleanup.
            def interrupted(*a, **kw):
                check(*a, **kw)
                os._exit(73)
            proc.side_effect = interrupted
            worker = os.fork()
            if worker == 0:
                try:
                    invoke(*args)
                finally:
                    os._exit(74)
            self.assertEqual(os.waitpid(worker, 0)[1], 73 << 8)
            staged, = config.iterdir()
            self.assertRegex(staged.name, r"^\.happy-setup-[0-9a-f]{32}$")
            saved_stage = staged.stat()
            self.assertEqual(staged.read_bytes(), raw)
            self.assertFalse(dest.exists())
            proc.side_effect = check
            invoke(*args, success=False)  # A fresh import never adopts a staged file.
            resumed = ("finish-staged-policy", *args[1:], "--staged-policy-id",
                       f"{saved_stage.st_dev}:{saved_stage.st_ino}")
            invoke(*resumed[:-1], f"{saved_stage.st_dev}:{saved_stage.st_ino + 1}", success=False)
            invoke(*resumed[:4], "0"*64, *resumed[5:], success=False)
            approved = False
            invoke(*resumed, success=False)
            approved = True
            entered = config/"other"
            entered.write_bytes(b"other")
            invoke(*resumed, success=False)
            entered.unlink()
            staged.write_bytes(b"!" + raw[1:])
            invoke(*resumed, success=False)
            self.assertEqual(staged.read_bytes(), b"!" + raw[1:])
            staged.write_bytes(raw)
            self.assertTrue(os.path.samestat(saved_stage, staged.stat()))
            result = invoke(*resumed)
            self.assertEqual(result, dict(action="finish-staged-policy", stopped=True, enabled=False,
                                          policySHA256=sha(raw)))
            self.assertTrue(os.path.samestat(saved_stage, dest.stat()))
            self.assertEqual(dest.read_bytes(), raw)
            self.assertEqual(list(config.iterdir()), [dest])
            self.assertFalse(list(state.iterdir()) or list(files.iterdir()))
            self.assertEqual(lifecycle("status"), 3)
            invoke(*resumed, success=False)  # Neither a repeat nor replacement is available.
            master, slave = os.openpty()
            original_open = open
            calls = []
            def tty(path, *a, **kw):
                return original_open(os.dup(slave) if path == "/dev/tty" else path, *a, **kw)
            def enroll(argv, **opts):
                self.assertTrue((target/"bin/happy").samefile(opts["executable"]))
                self.assertTrue(os.path.samestat(saved_stage, dest.stat()))
                self.assertEqual(dest.read_bytes(), raw)
                if argv[1] == "password-policy-check":
                    calls.append("policy")
                    self.assertEqual(argv[2:], ["--file", str(dest)])
                    return subprocess.CompletedProcess(argv, 0, b'{"status":"valid","entryCount":1}')
                if argv[1] == "-data":
                    calls.append("wizard")
                    self.assertEqual(argv[2:], [str(state), "-identity-action", "initialize-interactive",
                                               "-password-policy", str(dest)])
                    self.assertTrue(opts["stdin"].isatty())
                    for name in ("state.json", "state.json.identity-required"):
                        with original_open(state/name, "xb", opener=lambda path, flags: os.open(path, flags, 0o600)) as f:
                            f.write(b"owned fixture")
                    return subprocess.CompletedProcess(argv, 0)
                self.assertEqual(argv[1:], ["--data=" + str(state), "--recovery-inspect=" + str(state/"state.json"),
                                             "--listen=deliberately-not-a-listener"])
                calls.append("readback")
                owner = {"schema": 36, "format": "enrolled", "services": 0,
                         "enabledServices": 0, "unresolvedJobs": 0}
                report = {"mode": "read-only", "source": owner, "candidate": owner, "enrolledFence": True,
                          "pendingJournal": False, "disposition": "enrolled_backup_untrusted",
                          "blockers": ["independent_authorization_required", "qualified_apply_unavailable",
                                       "candidate_identity_not_authority"],
                          "grantIssued": False, "applyAvailable": False}
                return subprocess.CompletedProcess(argv, 0, json.dumps(report).encode())
            proc.side_effect = enroll
            try:
                with patch("builtins.open", side_effect=tty):
                    self.assertEqual(invoke("enroll-owner", "--policy-sha256", sha(raw)), {
                        "action": "enroll-owner", "stopped": True, "enabled": False,
                        "ownerState": "enrolled_login_not_checked"})
            finally:
                os.close(slave)
                os.close(master)
            self.assertEqual(calls, ["policy", "wizard", "readback"])
            self.assertTrue(os.path.samestat(saved_stage, dest.stat()))
            self.assertEqual(lifecycle("status"), 3)
            self.assertFalse(list(files.iterdir()))
            dest.unlink()  # Reuse only these disposable fixtures for the normal path.
            for record in state.iterdir():
                record.unlink()
            proc.side_effect = check
            result = invoke(*args)
            self.assertEqual(result, dict(action="install-policy", stopped=True, enabled=False, policySHA256=sha(raw)))
            saved = dest.stat()
            invoke(*args, success=False)
            self.assertTrue(os.path.samestat(saved, dest.stat()))
            self.assertEqual(dest.read_bytes(), raw)
            self.assertEqual(stat.S_IMODE(saved.st_mode), 0o600)
            self.assertEqual(list(cfg.iterdir()), [config])
            self.assertEqual(list(state.iterdir()), [])
            self.assertEqual(list(files.iterdir()), [])
            self.assertEqual(lifecycle("status"), 3)

    def test_prepare_directories_only_on_explicit_stopped_fresh_setup(self):
        self.stage(*self.args)
        target = self.out / "Happy/app"
        lock = self.out / "Happy.lock.json"
        app, cfg, files = (self.root / role for role in ("app", "config", "files"))
        for directory in (app, cfg, files):
            directory.mkdir(mode=0o700)
        env = {"TRIM_APPNAME": "Happy", "TRIM_PKGVAR": str(app), "TRIM_PKGETC": str(cfg),
               "TRIM_APPDEST": str(target), "TRIM_DATA_ACCESSIBLE_PATHS": str(files)}
        for prefix in ("TRIM_", "TRIM_RUN_"):
            env.update({prefix + "UID": str(os.getuid()), prefix + "GID": str(os.getgid()),
                        prefix + "USERNAME": "happy_fnos", prefix + "GROUPNAME": "happy_fnos"})
        main = runpy.run_path(str(target / "libexec/happy-fnos-lifecycle.py"))["main"]
        setup = runpy.run_path(str(target / "libexec/configure-launch.py"))["setup"]
        args = ("prepare-directories", str(files), str(lock), sha(lock.read_bytes()))
        state, config = app / "state", cfg / "happy"
        with patch.dict(os.environ, env, clear=True), patch("pwd.getpwuid") as user, \
                patch("grp.getgrgid") as group, patch("subprocess.run") as process:
            user.return_value.pw_name = group.return_value.gr_name = "happy_fnos"
            user.return_value.pw_gid = os.getgid()
            self.assertEqual(main("install_callback"), 0)
            self.assertFalse(state.exists() or config.exists())
            p = setup.__globals__["p"]
            mount = p.fd_mount_id
            lease = app / "happy-lifecycle"
            for covered in (lease, lease / "worker.stopped"):
                def alternate(fd):
                    return b"90000000" if os.path.samestat(os.fstat(fd), covered.stat()) else mount(fd)

                with patch.object(p, "fd_mount_id", side_effect=alternate), \
                        patch.dict(setup.__globals__, confirm=lambda _: True):
                    with self.assertRaises(ValueError):
                        setup(*args)
                self.assertFalse(state.exists() or config.exists())
            with patch.dict(setup.__globals__, confirm=lambda _: False):
                with self.assertRaisesRegex(ValueError, "cancelled"):
                    setup(*args)

            def concurrent_setup(request):
                self.assertEqual(request["action"], "prepare-directories")
                config.mkdir(mode=0o700)
                return True

            with patch.dict(setup.__globals__, confirm=concurrent_setup):
                with self.assertRaises(ValueError):
                    setup(*args)
            self.assertFalse(state.exists())
            self.assertEqual(list(config.iterdir()), [])
            config.rmdir()
            with patch.dict(setup.__globals__, confirm=lambda _: True):
                with patch.dict(os.environ, TRIM_DATA_ACCESSIBLE_PATHS=""):
                    with self.assertRaises(ValueError):
                        setup(*args)
                with patch.dict(os.environ, TRIM_RUN_UID="0"):
                    with self.assertRaises(ValueError):
                        setup(*args)
                handle = os.open(app / "happy-lifecycle", os.O_RDONLY | os.O_DIRECTORY)
                try:
                    fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    with self.assertRaises(BlockingIOError):
                        setup(*args)
                finally:
                    os.close(handle)
                self.assertFalse(state.exists() or config.exists())
                def inspect():
                    return setup("inspect-directories", *args[1:])["directories"]

                config.symlink_to(files)
                with self.assertRaises(ValueError):
                    setup(*args)
                self.assertEqual(inspect(), {"state": "missing", "config": "conflict"})
                self.assertTrue(config.is_symlink())
                self.assertFalse(state.exists())
                config.unlink()
                state.mkdir(mode=0o700)
                old = state / "state.json"
                old.write_bytes(b"keep")
                with self.assertRaises(ValueError):
                    setup(*args)
                self.assertEqual(inspect(), {"state": "conflict", "config": "missing"})
                self.assertEqual(old.read_bytes(), b"keep")
                self.assertFalse(config.exists())
                old.unlink()
                state.rmdir()
                mkdir = os.mkdir

                def deny_second(name, *values, **kwargs):
                    if name == "happy":
                        raise PermissionError("private-path")
                    return mkdir(name, *values, **kwargs)

                with patch("os.mkdir", side_effect=deny_second):
                    with self.assertRaisesRegex(ValueError, "state created.*inspect-directories") as failure:
                        setup(*args)
                    self.assertNotIn("private-path", str(failure.exception))
                def stamp():
                    return [(entry.stat().st_ino, entry.stat().st_mode, entry.stat().st_ctime_ns)
                            for entry in (app, state, cfg)]

                initial = stamp()
                with patch.dict(os.environ, TRIM_RUN_UID="0"):
                    with self.assertRaises(ValueError):
                        inspect()
                self.assertEqual(inspect(), {"state": "empty-private", "config": "missing"})
                with self.assertRaises(ValueError):
                    setup(*args)
                self.assertEqual(stamp(), initial)
                self.assertEqual(list(state.iterdir()), [])
                self.assertEqual(list(cfg.iterdir()), [])
                state.rmdir()  # Remove only the test-owned empty fixture for a fresh case.
                receipt = setup(*args)
                self.assertEqual(inspect(), {"state": "empty-private", "config": "empty-private"})
                self.assertEqual(receipt["directories"], {"state": str(state), "config": str(config)})
                self.assertFalse(receipt["enabled"])
                self.assertTrue(receipt["stopped"])
                with self.assertRaises(ValueError):
                    setup(*args)
            self.assertEqual(main("status"), 3)
            self.assertEqual(list(cfg.iterdir()), [config])
            self.assertEqual(list(files.iterdir()), [])
            for directory in (state, config):
                self.assertEqual(list(directory.iterdir()), [])
                self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o700)
                self.assertEqual(directory.stat().st_uid, os.getuid())
            process.assert_not_called()

    def test_recheck_stopped_marker_before_first_approval(self):
        self.check_interrupted_approval(False)

    def test_recheck_locked_lifecycle_before_first_approval(self):
        self.check_interrupted_approval(True)

    def check_interrupted_approval(self, replace_directory):
        self.stage(*self.args)
        target = self.out / "Happy/app"
        lock = self.out / "Happy.lock.json"
        digest = sha(lock.read_bytes())
        app, cfg, files = (self.root / role for role in ("app", "config", "files"))
        for directory in (app, cfg, files):
            directory.mkdir(mode=0o700)
        env = {"TRIM_APPNAME": "Happy", "TRIM_PKGVAR": str(app), "TRIM_PKGETC": str(cfg),
               "TRIM_APPDEST": str(target), "TRIM_DATA_ACCESSIBLE_PATHS": str(files)}
        for prefix in ("TRIM_", "TRIM_RUN_"):
            env.update({prefix + "UID": str(os.getuid()), prefix + "GID": str(os.getgid()),
                        prefix + "USERNAME": "happy_fnos", prefix + "GROUPNAME": "happy_fnos"})
        main = runpy.run_path(str(target / "libexec/happy-fnos-lifecycle.py"))["main"]
        setup = runpy.run_path(str(target / "libexec/configure-launch.py"))["setup"]
        args = (str(files), str(lock), digest)
        with patch.dict(os.environ, env, clear=True), patch("pwd.getpwuid") as user, \
                patch("grp.getgrgid") as group, patch("subprocess.run") as process:
            user.return_value.pw_name = group.return_value.gr_name = "happy_fnos"
            user.return_value.pw_gid = os.getgid()
            self.assertEqual(main("install_callback"), 0)
            # A release readback can be slow. Change the stopped evidence
            # only after the review exists, just before committing approval.
            lifecycle = app / "happy-lifecycle"
            marker = lifecycle / "worker.stopped"
            review = cfg / "launch-review.json"
            approval = cfg / "launch-approval.json"
            proposal = setup.__globals__["proposal"]
            expected = setup("preview", *args)["reviewSHA256"]

            def interrupted(*a, **kw):
                nonlocal calls
                result = proposal(*a, **kw)
                calls += 1
                if calls == 3:
                    self.assertEqual(sha(review.read_bytes()), expected)
                    source.rename(saved)
                    if source == lifecycle:
                        # The old descriptor still owns its lock. The new
                        # directory has a valid marker but is not that lock.
                        lifecycle.mkdir(mode=0o700)
                        marker.write_bytes((saved / marker.name).read_bytes())
                        marker.chmod(0o600)
                return result

            source = lifecycle if replace_directory else marker
            calls = 0
            saved = self.root / ("saved-" + source.name)
            before = source.stat()
            with patch.dict(setup.__globals__, proposal=interrupted, confirm=lambda _: True, owner_before_approval=lambda *_: None):
                with self.assertRaisesRegex(ValueError, "package status changed"):
                    setup("approve", *args)
                self.assertEqual(calls, 3)
                self.assertEqual(set(cfg.iterdir()), {review})
                self.assertFalse(approval.exists())
                self.assertEqual(sha(review.read_bytes()), expected)
                self.assertTrue(os.path.samestat(saved.stat(), before))
            if source == lifecycle:
                self.assertEqual(marker.read_bytes(), (saved / marker.name).read_bytes())
                lifecycle.rename(self.root / "replacement")
            saved.rename(source)
            # Restoring the original objects does not enable launch. Even a
            # matching retained review needs a new terminal confirmation.
            with patch.dict(setup.__globals__, confirm=lambda _: False):
                with self.assertRaisesRegex(ValueError, "approval cancelled"):
                    setup("approve", *args)
            self.assertEqual(set(cfg.iterdir()), {review})
            with patch.dict(setup.__globals__, confirm=lambda _: True, owner_before_approval=lambda *_: None):
                receipt = setup("approve", *args)
                self.assertTrue(receipt["enabled"])
                self.assertEqual(receipt, setup("verify", *args))
            process.assert_not_called()

    def test_private_setup_requires_explicit_grant_release_pin_and_fresh_confirmation(self):
        self.stage(*self.args)
        target = self.out / "Happy/app"
        lock = self.out / "Happy.lock.json"
        digest = sha(lock.read_bytes())
        app, cfg, files = (self.root / role for role in ("app", "config", "files"))
        for directory in (app, cfg, files):
            directory.mkdir(mode=0o700)
        env = {"TRIM_APPNAME": "Happy", "TRIM_PKGVAR": str(app), "TRIM_PKGETC": str(cfg),
               "TRIM_APPDEST": str(target), "TRIM_DATA_ACCESSIBLE_PATHS": str(files)}
        for prefix in ("TRIM_", "TRIM_RUN_"):
            env.update({prefix + "UID": str(os.getuid()), prefix + "GID": str(os.getgid()),
                        prefix + "USERNAME": "happy_fnos", prefix + "GROUPNAME": "happy_fnos"})
        main = runpy.run_path(str(target / "libexec/happy-fnos-lifecycle.py"))["main"]
        setup = runpy.run_path(str(target / "libexec/configure-launch.py"))["setup"]
        args = (str(files), str(lock), digest)
        with patch.dict(os.environ, env, clear=True), patch("pwd.getpwuid") as user, \
                patch("grp.getgrgid") as group, patch("subprocess.run") as process:
            user.return_value.pw_name = group.return_value.gr_name = "happy_fnos"
            user.return_value.pw_gid = os.getgid()
            self.assertEqual(main("install_callback"), 0)
            for bad in ((str(files), str(lock), "9" * 64), (str(app), str(lock), digest)):
                with self.assertRaises(ValueError):
                    setup("preview", *bad)
            with patch.dict(os.environ, TRIM_DATA_ACCESSIBLE_PATHS=""):
                with self.assertRaises(ValueError):
                    setup("preview", *args)
            # A valid product alone is insufficient after a partial upgrade.
            for name in ("happy-fnos-lifecycle.py", "owned-worker.py",
                         "installer-input-preflight.py", "configure-launch.py"):
                helper = target / "libexec" / name
                original = helper.read_bytes()
                helper.write_bytes(b"!" + original[1:])
                with self.assertRaisesRegex(ValueError, "^installed launch helpers differ from release$"):
                    setup("preview", *args)
                helper.write_bytes(original)
            helper = target / "libexec/configure-launch.py"
            original = helper.read_bytes()
            helper.unlink()
            helper.symlink_to(lock)
            with self.assertRaisesRegex(ValueError, "^installed launch helpers differ from release$"):
                setup("preview", *args)
            helper.unlink()
            helper.write_bytes(original)
            helper.chmod(0o644)

            def change_mode(_):
                helper.chmod(0o666)
                return True

            with patch.dict(setup.__globals__, confirm=change_mode):
                with self.assertRaisesRegex(ValueError, "installed launch helpers"):
                    setup("approve", *args)
            self.assertEqual(list(cfg.iterdir()), [])
            helper.chmod(0o644)
            draft = setup("preview", *args)
            self.assertFalse(draft["enabled"])
            self.assertEqual(draft["review"]["roots"]["files"]["ino"], files.stat().st_ino)
            self.assertEqual(list(cfg.iterdir()), [])
            with patch.dict(setup.__globals__, confirm=lambda proposal: False):
                with self.assertRaises(ValueError):
                    setup("approve", *args)
            self.assertEqual(list(cfg.iterdir()), [])

            def swap(_):
                files.rename(self.root / "previous")
                files.mkdir(mode=0o700)
                return True

            with patch.dict(setup.__globals__, confirm=swap):
                with self.assertRaises(ValueError):
                    setup("approve", *args)
            self.assertEqual(list(cfg.iterdir()), [])
            with patch.dict(setup.__globals__, confirm=lambda proposal: True, owner_before_approval=lambda *_: None):
                receipt = setup("approve", *args)
                self.assertTrue(receipt["enabled"])
                self.assertEqual(receipt, setup("verify", *args))
                with self.assertRaises((FileExistsError, ValueError)):
                    setup("approve", *args)
            review = cfg / "launch-review.json"
            approval = cfg / "launch-approval.json"
            self.assertEqual({review, approval}, set(cfg.iterdir()))
            for path in (review, approval):
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
                self.assertEqual(path.stat().st_nlink, 1)
            pin = json.loads(approval.read_bytes())
            self.assertEqual(pin, {"enabled": True, "reviewSHA256": sha(review.read_bytes()),
                                   "payloadBytes": len(self.elf), "payloadSHA256": sha(self.elf)})
            self.assertEqual(json.loads(review.read_bytes()), receipt["review"])
            helper.unlink()
            with self.assertRaisesRegex(ValueError, "^installed launch helpers differ from release$"):
                setup("verify", *args)
            helper.write_bytes(original)
            helper.chmod(0o644)
            review.write_bytes(review.read_bytes() + b" ")
            with self.assertRaises(ValueError):
                setup("verify", *args)
            process.assert_not_called()
            self.assertEqual(list(files.iterdir()), [])
            self.assertEqual(main("status"), 3)

    def test_revoke_archives_only_the_reviewed_pair_and_allows_new_grant(self):
        self.stage(*self.args)
        target = self.out / "Happy/app"
        lock = self.out / "Happy.lock.json"
        digest = sha(lock.read_bytes())
        app, cfg, files = (self.root / role for role in ("app", "config", "files"))
        for directory in (app, cfg, files):
            directory.mkdir(mode=0o700)
        env = {"TRIM_APPNAME": "Happy", "TRIM_PKGVAR": str(app), "TRIM_PKGETC": str(cfg),
               "TRIM_APPDEST": str(target), "TRIM_DATA_ACCESSIBLE_PATHS": str(files)}
        for prefix in ("TRIM_", "TRIM_RUN_"):
            env.update({prefix + "UID": str(os.getuid()), prefix + "GID": str(os.getgid()),
                        prefix + "USERNAME": "happy_fnos", prefix + "GROUPNAME": "happy_fnos"})
        main = runpy.run_path(str(target / "libexec/happy-fnos-lifecycle.py"))["main"]
        setup = runpy.run_path(str(target / "libexec/configure-launch.py"))["setup"]
        args = (str(files), str(lock), digest)
        with patch.dict(os.environ, env, clear=True), patch("pwd.getpwuid") as user, \
                patch("grp.getgrgid") as group, patch("subprocess.run") as process:
            user.return_value.pw_name = group.return_value.gr_name = "happy_fnos"
            user.return_value.pw_gid = os.getgid()
            self.assertEqual(main("install_callback"), 0)
            accept = lambda draft: True
            with patch.dict(setup.__globals__, confirm=accept, owner_before_approval=lambda *_: None):
                setup("approve", *args)
            self.assertEqual(main("upgrade_init"), 1)
            self.assertEqual(main("upgrade_callback"), 1)
            original = {path.name: path.read_bytes() for path in cfg.iterdir()}
            # Configuration requires the same separate private roots, but
            # unlike an upgrade must not revoke or inspect an existing grant.
            entry = str(target / "libexec/happy-fnos-lifecycle.py")
            link = self.root / "etc-link"
            link.symlink_to(cfg)
            shared = self.root / "shared"
            shared.mkdir()
            shared.chmod(0o755)
            for hook in ("config_init", "config_callback"):
                for root in (cfg, app, app / "happy-lifecycle", link, self.root / "missing", shared):
                    with self.subTest(hook=hook, root=root.name), patch.dict(os.environ, TRIM_PKGETC=str(root)), \
                            patch("sys.argv", [entry, hook]):
                        with self.assertRaises(SystemExit) as result:
                            runpy.run_path(entry, run_name="__main__")
                        self.assertEqual(result.exception.code, 0 if root == cfg else 1)
            self.assertEqual(original, {path.name: path.read_bytes() for path in cfg.iterdir()})
            self.assertFalse((self.root / "missing").exists())
            self.assertEqual(list(files.iterdir()), [])
            # A stopped worker does not revoke permission for future starts.
            self.assertEqual(main("stop"), 0)
            self.assertEqual(main("status"), 3)
            with self.subTest(approved=True):
                self.assertEqual(main("uninstall_init"), 1)
            for hook in ("upgrade_init", "upgrade_callback", "uninstall_init"):
                for alias in (app, app / "happy-lifecycle"):
                    with self.subTest(hook=hook, alias=alias.name), patch.dict(os.environ, TRIM_PKGETC=str(alias)):
                        self.assertEqual(main(hook), 1)
            self.assertEqual(main("install_callback"), 1)
            self.assertEqual(original, {path.name: path.read_bytes() for path in cfg.iterdir()})
            sample = files / "untouched"
            sample.write_text("user content")
            state = app / "happy-lifecycle"
            with patch.dict(setup.__globals__, confirm=lambda _: False):
                with self.assertRaisesRegex(ValueError, "cancelled"):
                    setup("revoke", *args)
            with patch.dict(setup.__globals__, confirm=accept):
                fd = os.open(state, os.O_DIRECTORY)
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    with self.assertRaises(BlockingIOError):
                        setup("revoke", *args)
                    for cmd in ("start", "uninstall_init", "config_init", "upgrade_init"):
                        self.assertEqual(main(cmd), 1)
                    self.assertEqual(main("status"), 1)
                    self.assertEqual(main("stop"), 1)
                finally:
                    os.close(fd)
                (state / "launch.pending").touch()
                with self.assertRaises(ValueError):
                    setup("revoke", *args)
                (state / "launch.pending").unlink()
                with self.assertRaises(ValueError):
                    setup("revoke", args[0], args[1], "0" * 64)
                self.assertEqual(original, {path.name: path.read_bytes() for path in cfg.iterdir()})
                def replace_review(_):
                    review = cfg / "launch-review.json"
                    fresh = cfg / "another"
                    fresh.write_bytes(review.read_bytes())
                    fresh.chmod(0o600)
                    fresh.replace(review)
                    return True

                with patch.dict(setup.__globals__, confirm=replace_review):
                    with self.assertRaises(ValueError):
                        setup("revoke", *args)
                self.assertEqual(original, {path.name: path.read_bytes() for path in cfg.iterdir()})
                # A damaged worker must not lock an operator out of revocation.
                worker_path = target / "libexec/owned-worker.py"
                healthy = worker_path.read_bytes()
                worker_path.write_bytes(healthy + b"# mixed release")
                with self.assertRaisesRegex(ValueError, "installed launch helpers"):
                    setup("verify", *args)
                receipt = setup("revoke", *args)
                self.assertFalse(receipt["enabled"])
                worker_path.write_bytes(healthy)
                archive = cfg / receipt["archive"]
                self.assertEqual(list(cfg.iterdir()), [archive])
                self.assertEqual(stat.S_IMODE(archive.stat().st_mode), 0o700)
                self.assertEqual(original, {path.name: path.read_bytes() for path in archive.iterdir()})
                self.assertEqual(main("start"), 1)
                self.assertEqual(main("uninstall_init"), 0)
                self.assertEqual(main("upgrade_init"), 0)
                self.assertEqual(main("upgrade_callback"), 0)
                for record in original:
                    pending = cfg / record
                    pending.write_bytes(original[record])
                    pending.chmod(0o600)
                    with self.subTest(unfinished=record):
                        self.assertEqual(main("uninstall_init"), 1)
                        self.assertEqual(pending.read_bytes(), original[record])
                    pending.unlink()
                self.assertEqual(main("uninstall_init"), 0)
                self.assertEqual(sample.read_text(), "user content")
                # A stopped observation must remain true while the hook checks
                # the absence of launch records, even on an interrupted setup.
                entries = os.listdir
                def interrupted(fd):
                    names = entries(fd)
                    if isinstance(fd, int) and os.path.samestat(os.fstat(fd), cfg.stat()):
                        (state / "launch.pending").touch()
                    return names
                with patch("os.listdir", side_effect=interrupted):
                    self.assertEqual(main("uninstall_init"), 1)
                (state / "launch.pending").unlink()
                with self.assertRaisesRegex(ValueError, "distinct writable mounts"):
                    setup("check-upgrade", *args, receipt["archive"], receipt["reviewSHA256"])
                self.assertEqual(main("status"), 3)
                with self.assertRaises(FileNotFoundError):
                    setup("revoke", *args)
                replacement = self.root / "replacement"
                replacement.mkdir(mode=0o700)
                with patch.dict(os.environ, TRIM_DATA_ACCESSIBLE_PATHS=str(replacement)), \
                     patch.dict(setup.__globals__, owner_before_approval=lambda *_: None):
                    new = setup("approve", str(replacement), *args[1:])
                    self.assertEqual(new["review"]["roots"]["files"]["path"], str(replacement))
                self.assertEqual(original, {path.name: path.read_bytes() for path in archive.iterdir()})
                self.assertEqual(sample.read_text(), "user content")
                process.assert_not_called()

    def test_stopped_upgrade_readback_with_two_owned_mounts(self):
        self.stage(*self.args)
        target = self.out / "Happy/app"
        lock = self.out / "Happy.lock.json"
        digest = sha(lock.read_bytes())
        app, cfg, files = (self.root / role for role in ("app", "config", "files"))
        parent = os.environ.get("HAPPY_FNOS_TEST_FILES_PARENT")
        if not parent:
            self.skipTest("set HAPPY_FNOS_TEST_FILES_PARENT to a second owned test mount")
        external = tempfile.TemporaryDirectory(dir=parent)
        self.addCleanup(external.cleanup)
        files = Path(external.name) / "files"
        for directory in (app, cfg, files):
            directory.mkdir(mode=0o700)
        env = {"TRIM_APPNAME": "Happy", "TRIM_PKGVAR": str(app), "TRIM_PKGETC": str(cfg),
               "TRIM_APPDEST": str(target), "TRIM_DATA_ACCESSIBLE_PATHS": str(files)}
        for prefix in ("TRIM_", "TRIM_RUN_"):
            env.update({prefix + "UID": str(os.getuid()), prefix + "GID": str(os.getgid()),
                        prefix + "USERNAME": "happy_fnos", prefix + "GROUPNAME": "happy_fnos"})
        main = runpy.run_path(str(target / "libexec/happy-fnos-lifecycle.py"))["main"]
        setup = runpy.run_path(str(target / "libexec/configure-launch.py"))["setup"]
        args = (str(files), str(lock), digest)
        with patch.dict(os.environ, env, clear=True), patch("pwd.getpwuid") as user, \
                patch("grp.getgrgid") as group, patch("subprocess.run") as process:
            user.return_value.pw_name = group.return_value.gr_name = "happy_fnos"
            user.return_value.pw_gid = os.getgid()
            self.assertEqual(main("install_callback"), 0)
            accept = lambda draft: True
            with patch.dict(setup.__globals__, confirm=accept, owner_before_approval=lambda *_: None):
                setup("approve", *args)
            with patch.dict(setup.__globals__, confirm=accept):
                old = setup("revoke", *args)
            self.assertEqual(main("upgrade_init"), 0)
            # Install a different local fixture ELF and independently reviewed lock.
            binary = target / "bin/happy"
            content = binary.read_bytes() + b"fixture-2"
            binary.unlink()
            binary.write_bytes(content)
            binary.chmod(0o755)
            manifest = json.loads(lock.read_text())
            manifest["version"] = "1.2.4"
            manifest["members"]["app/bin/happy"].update(bytes=len(content), sha256=sha(content))
            lock.write_text(json.dumps(manifest))
            check = ("check-upgrade", str(files), str(lock), sha(lock.read_bytes()),
                     old["archive"], old["reviewSHA256"])
            self.assertEqual(main("upgrade_callback"), 0)
            with self.assertRaises(ValueError):
                setup("check-upgrade", *args, old["archive"], old["reviewSHA256"])
            leftover = cfg / "launch-review.json"
            leftover.touch()
            self.assertEqual(main("upgrade_callback"), 1)
            with self.assertRaises(ValueError):
                setup(*check)
            leftover.unlink()
            helper = target / "libexec/owned-worker.py"
            original = helper.read_bytes()
            helper.write_bytes(original + b"# prior version")
            with self.assertRaisesRegex(ValueError, "installed launch helpers"):
                setup(*check)
            helper.write_bytes(original)
            # A reviewed native executable alone is not a complete upgrade.
            # Readback must refuse the same missing hook as approve-upgrade.
            incomplete = self.out / "missing-hook.json"
            partial = json.loads(lock.read_bytes())
            del partial["members"]["cmd/upgrade_callback"]
            incomplete.write_text(json.dumps(partial))
            cli = runpy.run_path(str(target / "libexec/installer-input-preflight.py"))["main"]
            argv = ["preflight", "setup", "check-upgrade", "--files", str(files),
                    "--lock", str(incomplete), "--lock-sha256", sha(incomplete.read_bytes()),
                    "--archive", old["archive"], "--prior-review-sha256", old["reviewSHA256"]]
            with patch("sys.argv", argv), patch("sys.stderr", new_callable=io.StringIO) as errors, \
                    patch("sys.stdout", new_callable=io.StringIO) as output:
                with self.assertRaises(SystemExit) as refusal:
                    cli()
                self.assertEqual(refusal.exception.code, 1)
                self.assertIn("incomplete platform lock", errors.getvalue())
                self.assertEqual(output.getvalue(), "")
            response = setup(*check)
            self.assertTrue(response["stopped"])
            self.assertFalse(response["enabled"])
            self.assertTrue(response["separateWritableMounts"])
            self.assertEqual(response["payloadSHA256"], sha(content))
            self.assertEqual(main("status"), 3)
            self.assertEqual(main("start"), 1)
            self.assertEqual(os.listdir(cfg), [old["archive"]])
            with self.assertRaises(ValueError):
                setup(*check[:-1], "0" * 64)
            with self.assertRaises(ValueError):
                setup(*check[:-2], "../" + old["archive"], old["reviewSHA256"])
            with patch("os.fstatvfs") as fs:
                fs.return_value.f_flag = os.ST_RDONLY
                with self.assertRaises(ValueError):
                    setup(*check)
            pending = app / "happy-lifecycle/launch.pending"
            pending.touch()
            with self.assertRaises(ValueError):
                setup(*check)
            pending.unlink()
            files.rename(files.parent / "previous")
            files.mkdir(mode=0o700)
            with self.assertRaisesRegex(ValueError, "retained"):
                setup(*check)
            process.assert_not_called()

    def test_manual_confirmation_is_bound_to_shown_draft_and_never_reads_piped_input(self):
        confirm = runpy.run_path(str(ROOT / "configure-launch.py"))["confirm"]
        draft = {"enabled": False, "review": {"files": "chosen directory"}}
        phrase = b"APPROVE Happy " + sha(confirm.__globals__["encode"](draft))[:10].encode() + b"\n"
        with patch("builtins.open") as opened:
            tty = opened.return_value.__enter__.return_value
            tty.isatty.return_value = False
            with self.assertRaises(ValueError):
                confirm(draft)
            tty.readline.assert_not_called()
            tty.isatty.return_value = True
            tty.write.side_effect = len
            for answer in (b"yes\n", b"\n", phrase):
                tty.readline.return_value = answer
                self.assertEqual(confirm(draft), answer == phrase)
            self.assertFalse(confirm(dict(draft, version="changed")))
            revoke = dict(draft, action="revoke")
            self.assertFalse(confirm(revoke))
            tty.readline.return_value = b"REVOKE Happy " + sha(confirm.__globals__["encode"](revoke))[:10].encode() + b"\n"
            self.assertTrue(confirm(revoke))
            self.assertIn(b"Disable", tty.write.call_args[0][0])
            prepare = dict(draft, action="prepare-directories")
            self.assertFalse(confirm(prepare))
            tty.readline.return_value = b"PREPARE Happy " + sha(confirm.__globals__["encode"](prepare))[:10].encode() + b"\n"
            self.assertTrue(confirm(prepare))
            self.assertIn(b"No launch approval", tty.write.call_args[0][0])
            completion = dict(draft, action="complete-management-tls", caSHA256="a"*64, tlsSHA256="b"*64)
            suffix = sha(confirm.__globals__["encode"](completion))[:10].encode() + b"\n"
            tty.readline.return_value = b"INSTALL TLS Happy " + suffix
            self.assertFalse(confirm(completion))
            tty.readline.return_value = b"COMPLETE TLS Happy " + suffix
            self.assertTrue(confirm(completion))
            self.assertFalse(confirm(dict(completion, tlsSHA256="c"*64)))
            resync = dict(completion, action="resync-management-tls")
            self.assertFalse(confirm(resync))
            suffix = sha(confirm.__globals__["encode"](resync))[:10].encode() + b"\n"
            tty.readline.return_value = b"RESYNC TLS Happy " + suffix
            self.assertTrue(confirm(resync))
            self.assertFalse(confirm(dict(resync, caSHA256="c"*64)))
            retry = dict(draft, action="retry-owner", lockID="1:2")
            self.assertFalse(confirm(retry))
            suffix = sha(confirm.__globals__["encode"](retry))[:10].encode() + b"\n"
            tty.readline.return_value = b"RETRY OWNER Happy " + suffix
            self.assertTrue(confirm(retry))
            self.assertFalse(confirm(dict(retry, lockID="1:3")))
            opened.assert_called_with("/dev/tty", "r+b", buffering=0)

    def test_installed_setup_cli_requires_an_explicit_location(self):
        self.stage(*self.args)
        entry = self.out / "Happy/app/libexec/installer-input-preflight.py"
        proc = subprocess.run(["/usr/bin/python3", "-IB", str(entry), "setup", "preview",
                               "--lock", str(self.out / "Happy.lock.json"), "--lock-sha256", "9" * 64],
                              capture_output=True, text=True)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("--files", proc.stderr)
        self.assertEqual(proc.stdout, "")

    def test_wrong_source_bundle_icon_architecture_or_notice_fails_closed(self):
        for idx in (1, 2, 5, 6):
            args = self.args.copy()
            args[idx] = "a" * len(args[idx])
            with self.assertRaises(ValueError):
                self.stage(*args)
            self.assertFalse(self.out.exists())
        for kwargs in ({"arch": "arm64"}, {"name": "../private"}, {"raw": b"altered"}):
            self.package(**kwargs)
            with self.assertRaises(ValueError):
                self.stage(*self.args)
            self.assertFalse(self.out.exists())
