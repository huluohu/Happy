from contextlib import nullcontext, redirect_stdout
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

MODULE = importlib.util.spec_from_file_location("pair_tool", Path(__file__).resolve().parent.parent / "docker/cold-storage-pair.py")
pair_tool = importlib.util.module_from_spec(MODULE)
MODULE.loader.exec_module(pair_tool)
UPGRADE = importlib.util.spec_from_file_location("upgrade_tool", Path(__file__).resolve().parent.parent / "docker/upgrade-storage-local.py")
upgrade_tool = importlib.util.module_from_spec(UPGRADE)
UPGRADE.loader.exec_module(upgrade_tool)


def archive(path, members):
    with tarfile.open(path, "w:gz", format=tarfile.GNU_FORMAT) as stream:
        for name, contents in members:
            info = tarfile.TarInfo(name)
            info.mode = 0o600
            if contents is None:
                info.type = tarfile.DIRTYPE
                info.mode = 0o700
                stream.addfile(info)
            else:
                info.size = len(contents)
                stream.addfile(info, io.BytesIO(contents))
    path.chmod(0o600)
    return hashlib.sha256(path.read_bytes()).hexdigest()


def pack(root, suffix, payload, *, other=False, upgrade_epoch=None):
    directory = root / suffix
    directory.mkdir(mode=0o700)
    bind = dict(store="fs-fixture", epoch="owned-epoch", owner="fixture")
    if upgrade_epoch is not None:
        bind = dict(store="fs-" + "1"*32, owner="2"*64, epoch=upgrade_epoch*64)
    spacing = (",", ":") if upgrade_epoch is not None else None
    reg = json.dumps({**bind, "mediaRoot": pair_tool.MEDIA}, separators=spacing).encode()
    app = archive(directory / "app.tgz", [
        (".", None), ("./state.json", b"app-" + payload),
        ("./file-folders-enrolled-v1.json", reg)])
    index = json.dumps({"namespace":{"binding":{**bind, **({"store":"different"} if other else {})}}}).encode()
    media = archive(directory / "media.tgz", [
        (".", None), ("./private-files-v1", None),
        ("./private-files-v1/index.json", index),
        ("./private-files-v1/b-" + "1"*32, payload)])
    manifest = (json.dumps(dict(version=1,generation=suffix*32,app=app,media=media))+"\n").encode()
    dest = directory / "manifest.json"
    dest.write_bytes(manifest)
    dest.chmod(0o600)
    return directory, hashlib.sha256(manifest).hexdigest()


class PairedColdRestore(unittest.TestCase):
    def test_match_and_mixed_generation(self):
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            snapshots, out = root/"snapshots", root/"restored"
            snapshots.mkdir(mode=0o700); out.mkdir(mode=0o700)
            a, digest = pack(snapshots, "a", b"payload A")
            b, _ = pack(snapshots, "b", b"payload different B")
            restored = pair_tool.stage(str(a), digest, str(out))
            self.assertEqual((restored/"app/state.json").read_bytes(),b"app-payload A")
            old_registration = (restored/"app"/pair_tool.APP_REGISTRATION).read_bytes()
            parsed = pair_tool.validate_pair(str(a), digest, include_registration=True)
            self.assertEqual(parsed[:2], pair_tool.validate_pair(str(a), digest))
            self.assertEqual(parsed[2], (False, hashlib.sha256(old_registration).digest()))
            self.assertEqual((restored/("media/private-files-v1/b-"+"1"*32)).read_bytes(),b"payload A")
            shutil.copyfile(b/"media.tgz", a/"media.tgz")
            with self.assertRaises(ValueError):
                pair_tool.validate_pair(str(a), digest, include_registration=True)
            with self.assertRaises(ValueError):
                pair_tool.stage(str(a),digest,str(out))
            self.assertEqual(list(out.iterdir()),[restored])

    def test_certificate_export_generation_survives_cold_archive_and_repack(self):
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            source, out = root / "data", root / "restore"
            source.mkdir(mode=0o700)
            out.mkdir(mode=0o700)
            generation = Path("certificate-exports") / ("x" * 48) / ("pair-" + "1" * 64)
            (source / generation).mkdir(parents=True, mode=0o700)
            paired, _ = pack(root, "a", b"synthetic media survives")
            registration = dict(store="fs-fixture", owner="fixture", epoch="owned-epoch", mediaRoot=pair_tool.MEDIA)
            (source / "state.json").write_bytes(b"{}")
            (source / pair_tool.APP_REGISTRATION).write_text(json.dumps(registration))
            (source / generation / "fullchain.pem").write_bytes(b"synthetic certificate bytes")
            (source / generation / "privkey.pem").write_bytes(b"synthetic private material")
            previous = root / "gnu.tgz"
            with previous.open("wb") as stream:
                subprocess.run(["tar", "--format=gnu", "-C", str(source), "-czf", "-", "."],
                               stdout=stream, check=True, timeout=10)
            with self.assertRaises(pair_tool.verify.LayoutUnavailable):
                pair_tool.validate_archive(previous, pair_tool.digest_file(previous), "app")

            current = paired / "app.tgz"
            with current.open("wb") as stream:
                pair_tool.restore.staged_tar(source, stream)
            checksum = pair_tool.digest_file(current)
            manifest_path = paired / "manifest.json"
            manifest = json.loads(manifest_path.read_bytes())
            manifest["app"] = checksum
            encoded = (json.dumps(manifest, sort_keys=True, separators=(",", ":")) + "\n").encode()
            manifest_path.write_bytes(encoded)
            digest = hashlib.sha256(encoded).hexdigest()
            staged = pair_tool.stage(str(paired), digest, str(out))
            pair_tool.verify_staged(str(paired), digest, str(staged / "app"), str(staged / "media"))
            self.assertEqual((staged / "app" / generation / "privkey.pem").read_bytes(), b"synthetic private material")
            self.assertEqual((staged / "app" / generation / "privkey.pem").stat().st_mode & 0o777, 0o600)
            self.assertEqual((staged / ("media/private-files-v1/b-" + "1"*32)).read_bytes(), b"synthetic media survives")
            with current.open("rb") as stream:
                expected = pair_tool.restore.archive_inventory(stream)
            with tempfile.TemporaryFile() as stream:
                pair_tool.restore.staged_tar(staged / "app", stream)
                self.assertEqual(pair_tool.restore.archive_inventory(stream), expected)

    def test_archive_from_different_library_does_not_stage(self):
        with tempfile.TemporaryDirectory() as root:
            root=Path(root)
            out=root/"restored"; out.mkdir(mode=0o700)
            a, digest=pack(root,"a",b"content",other=True)
            with self.assertRaises(ValueError):
                pair_tool.stage(str(a),digest,str(out))
            self.assertEqual(list(out.iterdir()),[])

    def test_bounded_and_no_unrelated_file(self):
        with tempfile.TemporaryDirectory() as root:
            root=Path(root); path=root/"denied.tgz"
            a=archive(path,[(".",None),("./private-files-v1",None),
                            ("./private-files-v1/index.json",b"{}"),
                            ("./private-files-v1/extra.txt",b"private unrelated")])
            with self.assertRaises(ValueError):
                pair_tool.validate_archive(path,a,"media")
            old=pair_tool.MEDIA_LIMIT
            try:
                pair_tool.MEDIA_LIMIT=1024
                with self.assertRaises(ValueError):
                    pair_tool.validate_archive(path,a,"media")
            finally:
                pair_tool.MEDIA_LIMIT=old


class PairedBackupInventory(unittest.TestCase):
    def test_requires_complete_separate_mount_inventory_before_copy(self):
        source_id, other_id = "3" * 64, "4" * 64

        class ReachedCopy(Exception):
            pass

        allowed = ("unrelated", "full", "local", "legacy-bind", "omitted-options")
        for case in (*allowed, "app_alias", "media_alias", "missing_peer", "wrong_peer",
                     "subpath", "late-subpath", "bad-subpath", "unknown", "bad-options", "bad-mounts",
                     "wrong-source", "wrong-target", "duplicate", "bind-options", "driver", "nocopy",
                     "unexpected-raw", "late-options", "null-options", "bad-labels", "bad-driver"):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as root:
                root = Path(root)
                app, media, dest = (root / key for key in ("app", "media", "destination"))
                for path in (app, media, dest):
                    path.mkdir(mode=0o700)
                record = {
                    "Id": source_id, "Image": "sha256:" + "5" * 64,
                    "State": {"Status": "exited", "Running": False, "Pid": 0, "ExitCode": 0,
                              "StartedAt": "start", "FinishedAt": "finished"},
                    "Config": {"User": pair_tool.UID, "Labels": {
                        "com.docker.compose.service": "happy", "com.docker.compose.project": "fixture"}},
                    "HostConfig": {"Privileged": False},
                    "Mounts": [
                        {"Destination": pair_tool.STATE, "Type": "volume", "Driver": "local",
                         "Name": "fixture_happy_data", "Source": str(app), "RW": True},
                        {"Destination": pair_tool.MEDIA, "Type": "bind", "Propagation": "rprivate",
                         "Source": str(media), "RW": True},
                    ],
                }
                spec = {"Type": "volume", "Source": "fixture_happy_data", "Target": pair_tool.STATE}
                bind = {"Type": "bind", "Source": str(media), "Target": pair_tool.MEDIA}
                options = {"Subpath": "", "NoCopy": False}
                if case == "local":
                    options.update(Labels={"owner": "fixture"}, DriverConfig={"Name": "local", "Options": {}})
                if case == "subpath": options["Subpath"] = "other"
                if case == "bad-subpath": options["Subpath"] = None
                if case == "unknown": options["SubPath"] = "other"
                if case == "driver": options["DriverConfig"] = {"Name": "local", "Options": {"device": "/other"}}
                if case == "nocopy": options["NoCopy"] = "false"
                if case == "bad-labels": options["Labels"] = {"owner": 1}
                if case == "bad-driver": options["DriverConfig"] = "local"
                if case == "unexpected-raw": spec["Subpath"] = "other"
                if case == "wrong-source": spec["Source"] = "other_data"
                if case == "wrong-target": spec["Target"] = "/other"
                if case == "bind-options": bind["VolumeOptions"] = {"Subpath": "other"}
                if case != "omitted-options": spec["VolumeOptions"] = [] if case == "bad-options" else options
                if case == "null-options": spec["VolumeOptions"] = None
                if case == "legacy-bind":
                    record["HostConfig"]["Binds"] = ["fixture_happy_data:" + pair_tool.STATE + ":rw"]
                    record["HostConfig"]["Mounts"] = [bind]
                elif case != "unrelated":
                    record["HostConfig"]["Mounts"] = {} if case == "bad-mounts" else [spec, bind]
                    if case == "duplicate": record["HostConfig"]["Mounts"].append(spec)
                observations = 0
                peer_source = {"app_alias": app / "data", "media_alias": media,
                               "unrelated": root / "unrelated"}.get(case, root / "unused")
                peer = {"Id": other_id if case != "wrong_peer" else "6" * 64,
                        "Mounts": [{"Type": "bind", "Source": str(peer_source)}]}

                def execute(args):
                    nonlocal observations
                    if args == ["container", "ls", "-aq", "--no-trunc"]:
                        return (source_id + "\n" + other_id + "\n").encode()
                    if args == ["container", "inspect", source_id]:
                        observations += 1
                        if case == "late-subpath" and observations == 2: options["Subpath"] = "changed"
                        if case == "late-options" and observations == 2: options["NoCopy"] = True
                        return json.dumps([record]).encode()
                    self.assertEqual(args, ["container", "inspect", other_id])
                    return json.dumps([] if case == "missing_peer" else [peer]).encode()

                def capture(*args):
                    raise ReachedCopy

                real_stat = os.stat

                def stat_with_fixture_uid(path, *args, **kwargs):
                    st = real_stat(path, *args, **kwargs)
                    if path != str(media) or kwargs.get("follow_symlinks") is not False:
                        return st
                    return SimpleNamespace(st_mode=st.st_mode, st_uid=int(pair_tool.UID.split(":")[0]),
                                           st_dev=st.st_dev, st_ino=st.st_ino)

                expected = ReachedCopy if case in allowed else ValueError
                with patch.object(pair_tool.os, "stat", side_effect=stat_with_fixture_uid):
                    with self.assertRaises(expected):
                        pair_tool.backup(source_id, str(dest), execute=execute, capture=capture)
                self.assertEqual(list(dest.iterdir()), [])


class StorageOwnerStatus(unittest.TestCase):
    def test_exact_split_owner_probe(self):
        for mode in ("owner_enrolled_login_not_checked", "owner_enrollment_required", "owner_recovery_required"):
            with self.subTest(mode=mode):
                self.exercise(mode)

    def test_no_unverified_probe_or_status(self):
        for failure in ("image", "origin", "volume", "shared", "engine", "restart", "host", "app",
                        "mount", "late", "reply", "timeout", "mixed", "missing", "duplicate"):
            with self.subTest(failure=failure):
                self.exercise("owner_enrolled_login_not_checked", failure)

    def test_owner_status_mount_order_is_not_identity(self):
        for order in ((2, 4), (3, 4), (1, 3)):
            for tmpfs in (False, True):
                with self.subTest(order=order, tmpfs=tmpfs):
                    self.exercise("owner_enrollment_required", reverse=order, tmpfs=tmpfs)

    def test_reordered_mounts_must_still_match_every_field(self):
        for failure in ("changed_source", "changed_rw", "changed_mode", "duplicate_target", "invalid_rw"):
            with self.subTest(failure=failure):
                self.exercise("owner_enrolled_login_not_checked", failure, reverse=(4,), tmpfs=True)

    def exercise(self, mode, failure=None, *, reverse=(), tmpfs=False):
        import re
        t = upgrade_tool
        cid, image = "a" * 64, "sha256:" + "b" * 64
        port, subnet = "17666", "172.30.92.0/24"
        addr, origin = "127.0.0.1:" + port, "https://localhost:" + port
        command = ["-data", t.STATE, "-listen", addr, "-container-bind", "0.0.0.0:" + port,
                   "-password-policy", t.STATE + "/password-policy.json", "-container-management-network", subnet,
                   "-management-origin", origin, "-management-tls-input", t.STATE + "/management-tls.json"]
        ca = t.STATE + "/management-ca.pem"
        health = ["CMD", "/usr/local/bin/happy", "-healthcheck", "-listen", addr,
                  "-management-origin", origin, "-management-ca", ca]
        ports = {port + "/tcp": [{"HostIp": "127.0.0.1", "HostPort": port}]}
        app = {"Name": "lab_happy_data", "Type": "volume", "Source": "/fixture/app",
               "Driver": "local", "Destination": t.STATE, "RW": True}
        media = {"Type": "bind", "Source": "/fixture/files", "Destination": t.MEDIA,
                 "Propagation": "rprivate", "RW": True}
        endpoint = "unix:///var/run/docker.sock"
        probes = []
        calls = []

        def execute(argv, env, timeout):
            calls.append(argv)
            if argv == ["docker", "context", "inspect", "--format", "{{json .Endpoints.docker.Host}}"]:
                return json.dumps(endpoint).encode()
            self.assertEqual(argv[:3], ["docker", "--host", endpoint])
            op = argv[3:]
            if op == ["info", "--format", "{{.ID}}"]:
                return b"engine-changed" if failure == "engine" and probes else b"engine-fixed"
            if op[:3] == ["container", "inspect", "--format"]:
                self.assertEqual(op[4:], [cid])
                self.assertNotIn(".Config.Env", op[3])
                inspections = sum("--format" in c and "container" in c for c in calls)
                changed = failure == "restart" and probes or failure == "late" and inspections == 4
                epoch = "2026-12-11T00:10:00.12345678" + ("8Z" if changed else "9Z")
                record = {"Id": cid, "Image": "sha256:" + "c"*64 if failure == "image" else image,
                    "Mounts": [app, media], "RestartCount": 0,
                    "State": {"Status": "running", "Running": True, "Restarting": False,
                              "StartedAt": epoch, "Pid": 123, "Health": {"Status": "healthy"}},
                    "Config": {"Image": image, "User": t.UID, "Entrypoint": ["/usr/local/bin/happy"],
                               "Labels": {"com.docker.compose.project": "lab", "com.docker.compose.service": "happy",
                                          "com.docker.compose.oneoff": "False"},
                               "Cmd": command, "Healthcheck": {"Test": health}, "ExposedPorts": {}},
                    "HostConfig": {"Privileged": False, "ReadonlyRootfs": True, "PortBindings": ports},
                    "NetworkSettings": {"Networks": {"lab_happy_storage_management": {}}, "Ports": ports}}
                mounts = record["Mounts"]
                if tmpfs:
                    mounts.append({"Type": "tmpfs", "Destination": "/tmp", "RW": True})
                if inspections in reverse:
                    if failure == "changed_source":
                        mounts[1] = dict(media, Source="/fixture/other")
                    if failure == "changed_rw":
                        mounts[1] = dict(media, RW=False)
                    if failure == "changed_mode":
                        mounts[1] = dict(media, Mode="changed")
                    if failure == "duplicate_target":
                        mounts[1] = dict(media, Destination=t.STATE)
                    if failure == "invalid_rw":
                        mounts[2] = dict(mounts[2], RW=1)
                    mounts.reverse()

                def field(match):
                    name = match[1]
                    if name.startswith("(index .Config.Labels "):
                        return json.dumps(record["Config"]["Labels"][name.split('"')[1]])
                    value = record
                    for key in name.lstrip(".").split("."):
                        value = value[key]
                    return json.dumps(value)
                return re.sub(r"\{\{json ([^{}]+)\}\}", field, op[3]).encode()
            if op == ["volume", "inspect", app["Name"]]:
                return json.dumps([{"Name": app["Name"], "Driver": "local", "Scope": "local",
                                    "Mountpoint": app["Source"],
                                    "Options": {"o": "bind"} if failure == "volume" else None}]).encode()
            if op == ["container", "ls", "-aq", "--no-trunc"]:
                return ((cid + "\n") * (2 if failure == "shared" else 1)).encode()
            if op == ["container", "exec", cid, "/usr/bin/stat", "-c", "%d:%i", "--", t.STATE, t.MEDIA]:
                if failure == "app" and probes:
                    return b"7:9\n2:3\n"
                if failure == "mount":
                    return b"2:3\n2:3\n"
                return b"1:8\n2:3\n"
            self.assertEqual(op, ["container", "exec", cid, "/usr/local/bin/happy", "owner-enrollment-status",
                                   "--listen", addr, "--management-origin", origin, "--management-ca", ca])
            probes.append(cid)
            if failure == "timeout":
                raise subprocess.TimeoutExpired(op, timeout)
            return (mode + "\n" + ("private-test-value" if failure == "reply" else "")).encode()

        if failure == "origin":
            command[11] = "https://other.invalid:" + port
        args = ["probe", "--check-owner-status", cid, "--image", image]
        if failure == "mixed":
            args.append("--apply")
        if failure == "missing":
            args = args[:-2]
        if failure == "duplicate":
            args += ["--image", image]
        out, err = io.StringIO(), io.StringIO()
        with patch.object(t, "run", execute), patch.object(sys, "argv", args), \
                patch.object(t, "host_identity", side_effect=lambda _: (2, 4 if probes and failure == "host" else 3)), \
                patch.dict(os.environ, {}, clear=True), patch.object(sys, "stderr", err), redirect_stdout(out):
            if failure in ("mixed", "missing", "duplicate"):
                with self.assertRaises(SystemExit) as refused:
                    t.main()
                self.assertEqual(refused.exception.code, 2)
                self.assertFalse(calls)
                return
            result = t.main()
        if failure is None:
            self.assertEqual(result, 0)
            self.assertEqual(json.loads(out.getvalue()), {"status": mode, "container": cid, "image": image})
        else:
            self.assertEqual(result, 1)
            self.assertEqual(out.getvalue(), "")
            self.assertNotIn("private-test-value", err.getvalue())
        self.assertEqual(probes, [] if failure in ("image", "origin", "volume", "shared", "mount") else [cid])


class UpgradePinnedStorage(unittest.TestCase):
    def test_pinned_pair_and_standard_tag(self):
        for case in ("preview", "apply", "standard", "missing", "swapped", "same-image",
                     "wrong-source", "source-tag", "wrong-arch", "target-tag", "build", "pull",
                     "media", "volume", "late-pin", "late-source", "backup", "wrong-created",
                     "restarted", "finish-drift", "late-network", "late-engine", "late-backup", "created-cmd",
                     "inverted-ns", "bad-stamp"):
            with self.subTest(case=case):
                self.exercise(case)

    def test_upgrade_requires_the_whole_original_app_volume(self):
        for mode in ("standard", "apply"):
            for fault in (None, "subpath", "driver_opts", "external", "source_subpath", "created_subpath"):
                with self.subTest(mode=mode, fault=fault):
                    self.exercise(mode, phase="roots", fault=fault)

    def test_live_recovery_after_lost_start_result(self):
        t = upgrade_tool
        intent, pending, inspect = self.exercise("standard", phase="receipt")
        encode = lambda x: (json.dumps(x, sort_keys=True, separators=(",", ":")) + "\n").encode()
        self.assertEqual(intent["version"], 2)
        self.assertEqual(intent["applicationIdentity"], [10, 21])
        self.assertEqual(pending["intentSHA256"], hashlib.sha256(encode(intent)).hexdigest())
        for fault, code, probes in (("ok",0,2), ("app",1,1), ("media",1,1), ("pid",1,1),
                ("timeout",1,1), ("volume",1,0), ("engine",1,0), ("wrong-image",1,0),
                ("wrong-target",1,0), ("wrong-pin",1,0), ("missing",1,0), ("legacy",1,0),
                ("mixed",1,0), ("boolean",1,0), ("late",1,2), ("default",0,0), ("old-default",0,0)):
            with self.subTest(fault=fault):
                plan, start = dict(intent), dict(pending)
                if fault in ("legacy", "old-default"):
                    plan["version"] = start["version"] = 1
                    del plan["applicationIdentity"], start["intentSHA256"]
                if fault == "mixed":
                    start["version"] = 1
                if fault == "wrong-pin":
                    start["intentSHA256"] = "f"*64
                if fault == "boolean":
                    plan["applicationIdentity"] = [True, 21]
                    start["intentSHA256"] = hashlib.sha256(encode(plan)).hexdigest()
                target = start["target"]
                calls = []

                def read(path, limit):
                    if path.name == "intent.json":
                        return encode(plan) + (b" " if fault == "late" and calls else b"")
                    self.assertEqual(path.name, "start-pending.json")
                    if fault == "missing":
                        raise FileNotFoundError
                    return encode(start)

                def execute(argv, env, timeout):
                    op = argv[1:]
                    if op == ["info", "--format", "{{.ID}}"]:
                        return b"not-engine" if fault == "engine" else plan["engine"].encode()
                    if op == ["container", "inspect", target]:
                        row = json.loads(inspect(argv, env, timeout))[0]
                        row["RestartCount"] = 1
                        row["State"].update(StartedAt="2026-12-11T01:10:00Z", Dead=False,
                            Paused=False, Error="", OOMKilled=False, Pid=44 if fault == "pid" and calls else 43)
                        return json.dumps([row]).encode()
                    if op == ["volume", "inspect", plan["app"]["Name"]]:
                        return b"[{}]" if fault == "volume" else inspect(argv, env, timeout)
                    if op == ["container", "ls", "-aq", "--no-trunc"]:
                        return target.encode()
                    self.assertEqual(op, ["container", "exec", target, "/usr/bin/stat", "-c", "%d:%i", "--", t.STATE, t.MEDIA])
                    calls.append(target)
                    if fault == "timeout":
                        raise subprocess.TimeoutExpired(argv, timeout)
                    return {"app":b"10:99\n10:20\n", "media":b"10:21\n10:99\n"}.get(fault, b"10:21\n10:20\n")

                argv = [UPGRADE.origin, "--inspect-recovery", "/fixture/happy-storage-upgrade.abcdefgh"]
                if not fault.endswith("default"):
                    argv += ["--check-running-roots", "8"*64 if fault == "wrong-target" else target,
                             plan["originalImage"] if fault == "wrong-image" else plan["image"]]
                output = io.StringIO()
                with (patch.object(t.PAIR, "private_parent", side_effect=Path),
                      patch.object(t.PAIR, "small_file", side_effect=read), patch.object(t.PAIR, "validate_pair"),
                      patch.object(t, "docker_connection", return_value=(["docker"], {})), patch.object(t, "run", execute),
                      patch.object(t, "host_identity", return_value=(10, 20)), patch.object(t.os, "umask"),
                      patch.object(sys, "argv", argv), patch.object(sys, "stderr", io.StringIO()), redirect_stdout(output)):
                    self.assertEqual(t.main(), code)
                self.assertEqual(len(calls), probes)
                if code:
                    self.assertEqual(output.getvalue(), "")
                elif fault == "ok":
                    self.assertEqual(json.loads(output.getvalue()), {"status":"storage_recovery_target_has_run",
                        "container":target, "liveRoots":{"status":"both_roots_observed", "startedAt":"2026-12-11T01:10:00Z"}})
                else:
                    self.assertNotIn("liveRoots", json.loads(output.getvalue()))

    def test_upgrade_requires_original_compose_volume_generation(self):
        for mode in ("standard", "apply"):
            for fault in ("foreign_project", "foreign_role", "unknown_birth", "after_stop", "before_start"):
                with self.subTest(mode=mode, fault=fault):
                    self.exercise(mode, phase="roots", fault=fault)

    def test_upgrade_retains_both_live_roots(self):
        for mode in ("standard", "apply"):
            for fault in ("source_root_changed", "target_root_changed"):
                with self.subTest(mode=mode, fault=fault):
                    self.exercise(mode, phase="roots", fault=fault)

    def test_upgrade_requires_startable_management_endpoint_before_stop(self):
        for mode in ("standard", "apply"):
            for port, subnet, reason in (
                    ("1024", "10.0.0.0/8", None), ("65535", "192.168.7.0/24", None),
                    ("443", "172.30.92.0/24", "expected_loopback_https"),
                    ("1023", "172.30.92.0/24", "expected_loopback_https"),
                    ("16971", "192.0.2.0/24", "unexpected_management_subnet"),
                    ("16971", "127.0.0.0/8", "unexpected_management_subnet"),
                    ("16971", "169.254.0.0/16", "unexpected_management_subnet")):
                with self.subTest(mode=mode, port=port, subnet=subnet):
                    self.exercise(mode, phase="roots", fault=reason, endpoint=(port, subnet))

    def test_standard_upgrade_guards_both_sides_of_retag(self):
        for phase in ("before", "after"):
            for fault in ("restarted", "finish-drift"):
                with self.subTest(phase=phase, fault=fault):
                    self.exercise("standard", phase=phase, fault=fault)

    def test_standard_upgrade_checks_pending_target_before_start(self):
        self.exercise("standard", phase="implicit-latest")
        for fault in ("tag", "engine", "network", "command", "reference"):
            with self.subTest(fault=fault):
                self.exercise("standard", phase="pending", fault=fault)

    def test_standard_upgrade_keeps_the_exact_cold_pair(self):
        with tempfile.TemporaryDirectory() as tmp:
            other, _ = pack(Path(tmp), "b", b"other cold generation")
            self.exercise("standard", pair=pack(Path(tmp), "a", b"original generation", upgrade_epoch="3"))
            for phase in ("before", "after"):
                for member in ("app.tgz", "media.tgz", "manifest.json"):
                    with self.subTest(phase=phase, member=member), tempfile.TemporaryDirectory() as root:
                        pair = pack(Path(root), "a", b"original generation", upgrade_epoch="3")
                        self.exercise("standard", phase=phase, fault=member, pair=pair, other=other)

    def test_upgrade_refuses_a_valid_cold_pair_from_a_new_registration_epoch(self):
        with tempfile.TemporaryDirectory() as root:
            owned = Path(root)
            original = pack(owned, "a", b"original generation", upgrade_epoch="3")
            replacement = pack(owned, "b", b"new generation", upgrade_epoch="4")
            self.exercise("standard", pair=original)
            self.exercise("standard", phase="cold-registration", fault="new-epoch", pair=replacement)
            # Both valid pairs and their manifest seals are still readable.
            for path, seal in (original, replacement):
                pair_tool.validate_pair(str(path), seal)

    def test_registration_probe_reads_a_fixed_bounded_regular_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "registration"
            args = ["/bin/sh", "-c", upgrade_tool.REGISTRATION_PROBE, "--", str(path)]
            self.assertNotEqual(subprocess.run(args, capture_output=True, timeout=3).returncode, 0)
            path.mkdir()
            self.assertNotEqual(subprocess.run(args, capture_output=True, timeout=3).returncode, 0)
            path.rmdir()
            raw = b'{"store":"fixture"}'
            path.write_bytes(raw)
            self.assertEqual(subprocess.check_output(args, timeout=3), raw)
            path.write_bytes(b"x" * 8192)
            self.assertEqual(subprocess.check_output(args, timeout=3), b"x" * 4097)
            with self.assertRaises(ValueError):
                upgrade_tool.run(args, {}, 3, output_limit=4096)
            path.write_bytes(b"x" * 4096)
            self.assertEqual(upgrade_tool.run(args, {}, 3, output_limit=4096), b"x" * 4096)

    def test_mounted_profile_without_verifier_refuses_before_downtime(self):
        for fault in ("apply-missing", "preview-missing", "unreadable", "malformed", "oversized", "changed"):
            with self.subTest(fault=fault):
                self.exercise("standard", phase="registration", fault=fault)

    def test_mounted_upgrade_replays_an_independently_pinned_catalog(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            verifier = base / "owned-helper"
            verifier.write_bytes(b"not an actual executable")
            verifier.chmod(0o700)
            digest = hashlib.sha256(verifier.read_bytes()).hexdigest()
            vault = base / "vault"
            vault.mkdir(mode=0o700)
            pair = vault / "happy-pair.12345678"
            pair.mkdir(mode=0o700)
            binding = dict(store="fs-"+"1"*32, owner="2"*64, epoch="3"*64,
                           largeMediaProfile="mounted-media-v1")
            catalog = json.dumps({"format":"happy-owned-folders-v9","namespace":{"binding":binding}},
                                 separators=(",",":")).encode()
            registration = json.dumps({**binding, "mediaRoot": pair_tool.MEDIA}, separators=(",",":")).encode()
            blob, raw = "b-" + "4"*32, b"operator fixture"
            app = archive(pair/"app.tgz", [(".",None),("./state.json",b"{}"),
                ("./file-folders-enrolled-v1.json",registration)])
            media = archive(pair/"media.tgz", [(".",None),("./private-files-v1",None),
                ("./private-files-v1/index.json",catalog),("./private-files-v1/"+blob,raw)])
            record = (json.dumps(dict(version=1,generation="a"*32,app=app,media=media))+"\n").encode()
            manifest = pair/"manifest.json"
            manifest.write_bytes(record)
            manifest.chmod(0o600)
            archive_pair = (pair, hashlib.sha256(record).hexdigest())
            with self.assertRaises(ValueError):
                pair_tool.validate_pair(str(pair), archive_pair[1])

            # Synthetic report only. Exercise the real sealed FD, exact input,
            # archive digests, CLI, and mount boundaries, never a live Engine.
            def report(argv, **kwargs):
                self.assertEqual(argv[1:], ["folders-cold-catalog-check"])
                self.assertEqual(Path(argv[0]).read_bytes(), verifier.read_bytes())
                payload = kwargs["input"]
                end = 4 + int.from_bytes(payload[:4], "big")
                self.assertEqual(json.loads(payload[4:end]), binding)
                self.assertEqual(payload[end:], catalog)
                result = {"version":1, "blobs":[{"id":blob,"bytes":len(raw),
                          "sha256":hashlib.sha256(raw).hexdigest()}]}
                return SimpleNamespace(stdout=json.dumps(result).encode())

            t = upgrade_tool
            with patch.object(subprocess, "run", side_effect=report) as checked:
                self.exercise("standard", pair=archive_pair, catalog=(verifier, "0"*64), fault="pin")
                link = base / "link"
                link.symlink_to(verifier)
                self.exercise("standard", pair=archive_pair, catalog=(link, digest), fault="pin")
                verifier.chmod(0o600)
                self.exercise("standard", pair=archive_pair, catalog=(verifier, digest), fault="pin")
                verifier.chmod(0o700)
                self.assertEqual(checked.call_count, 0)
                intent = self.exercise("standard", pair=archive_pair, catalog=(verifier, digest))
                self.assertEqual(checked.call_count, 3)
                self.assertEqual(intent["mountedCatalogSHA256"], digest)
                receipt = vault / "happy-storage-upgrade.12345678"
                receipt.mkdir(mode=0o700)
                t.save_record(receipt, "intent.json", intent)
                flags = ["--mounted-catalog-verifier", str(verifier),
                         "--mounted-catalog-verifier-sha256", digest]
                for args, code in (([],1), (flags[:-1]+["0"*64],1), (flags,0)):
                    out = io.StringIO()
                    with (patch.object(sys, "argv", [UPGRADE.origin, "--inspect-recovery", str(receipt), *args]),
                          patch.object(t.os, "umask"), patch.object(t, "observe_stopped_source", return_value={}),
                          redirect_stdout(out), patch.object(sys, "stderr", io.StringIO())):
                        self.assertEqual(t.main(), code)
                    if not code:
                        self.assertEqual(json.loads(out.getvalue())["manifestSHA256"], archive_pair[1])
                self.assertEqual(checked.call_count, 4)
                for path in (vault, base / "app", base / "media"):
                    if path != vault:
                        path.mkdir()
                    mount_app = {"Source": str(base / "app")}
                    mount_media = {"Source": str(base / "media")}
                    with self.assertRaisesRegex(ValueError, "catalog_verifier_overlaps_storage"):
                        t.catalog_options(str(path / "helper"), digest, vault, mount_app, mount_media)
                self.assertEqual(checked.call_count, 4)
                # Digest approval at preflight must not permit later replacement.
                options = t.catalog_options(str(verifier), digest, vault, mount_app, mount_media)
                verifier.write_bytes(b"different reviewed bytes")
                with self.assertRaises(ValueError):
                    t.PAIR.validate_pair(str(pair), archive_pair[1], **options)
                self.assertEqual(checked.call_count, 4)

    def exercise(self, case, *, phase=None, fault=None, pair=None, other=None, catalog=None, endpoint=None):
        t = upgrade_tool
        old, new = "sha256:" + "1" * 64, "sha256:" + "2" * 64
        source, target = "3" * 64, "4" * 64
        project, port, subnet = "test", "16971", "172.30.92.0/24"
        if endpoint:
            port, subnet = endpoint
        network = project + "_happy_storage_management"
        base = Path(__file__).resolve().parent
        before, after = base / "before.yml", base / "after.yml"
        pins = {before: old, after: new}
        standard = case == "standard"
        tag = "test-happy:latest"
        app = {"Name": "test_happy_data", "Source": "/fixture/app", "Type": "volume",
               "Driver": "local", "Destination": t.STATE, "RW": True}
        media = {"Source": "/fixture/media", "Type": "bind", "Destination": t.MEDIA,
                 "Propagation": "rprivate", "RW": True}
        origin = "https://localhost:" + port
        cmd = ["-data", t.STATE, "-listen", "127.0.0.1:" + port, "-container-bind", "0.0.0.0:" + port,
               "-management-origin", origin, "-management-tls-input", t.STATE + "/management-tls.json",
               "-container-management-network", subnet]
        health = ["CMD", "/usr/local/bin/happy", "-healthcheck", "-listen", "127.0.0.1:" + port,
                  "-management-origin", origin, "-management-ca", t.STATE + "/management-ca.pem"]
        ports = {port + "/tcp": [{"HostIp": "127.0.0.1", "HostPort": port}]}
        current, status, tagged = source, "running", old
        changes, rendered = [], []
        live_checks = []
        profile_reads = 0
        validate_original = t.PAIR.validate_pair
        private_parent = t.PAIR.private_parent

        def replace_member(when):
            if pair and phase == when:
                shutil.copyfile(other / fault, pair[0] / fault)

        def snapshot(path):
            image = pins[path]
            if case == "swapped":
                image = new if path == before else old
            if case == "wrong-source" and path == before:
                image = new
            stamp = 2 if case == "late-pin" and rendered else 1
            return stamp, t.PIN.service(image, "amd64")

        def execute(argv, env, timeout, *, output_limit=None):
            nonlocal current, status, tagged, profile_reads
            self.assertEqual(argv[0], "docker")
            op = argv[1:]
            if op[:2] == ["container", "inspect"]:
                self.assertEqual(op[2:], [current])
                image = old if current == source else new
                ref = image
                if standard or case == "source-tag" or (case == "wrong-created" and current == target):
                    ref = tag
                if case == "late-source" and rendered:
                    ref = new
                if phase == "implicit-latest" and current == target:
                    ref = tag.removesuffix(":latest")
                if phase == "pending" and "pending" in changes and fault == "reference":
                    ref = "unrelated:latest"
                changed = "verified" in changes and current == source
                started = "2026-12-11T00:10:00.123456789Z"
                finished = "2026-12-11T00:10:00.123456790Z"
                if changed and fault and phase == ("after" if "tag" in changes else "before"):
                    if fault == "restarted":
                        started = "2026-12-11T00:10:01Z"
                        finished = "2026-12-11T00:10:02Z"
                    if fault == "finish-drift":
                        finished = "2026-12-11T00:10:01Z"
                if changed and case == "restarted":
                    started = finished
                if changed and case == "finish-drift":
                    finished = "2026-12-11T00:11:00Z"
                if case == "inverted-ns":
                    finished = "2026-12-11T00:10:00.123456788Z"
                if case == "bad-stamp":
                    finished = "2026-02-30T00:11:00Z"
                host = {"Privileged": False, "ReadonlyRootfs": True, "PortBindings": ports}
                if phase == "roots":
                    sub = ((fault == "source_subpath" and current == source) or
                           (fault == "created_subpath" and current == target))
                    host["Mounts"] = [
                        {"Type":"volume", "Source":app["Name"], "Target":t.STATE,
                         "VolumeOptions":{"Subpath":"other" if sub else "", "NoCopy":False}},
                        {"Type":"bind", "Source":media["Source"], "Target":t.MEDIA}]
                return json.dumps([{"Id": current, "Image": image, "Mounts": [app, media],
                    "State": {"Status": status, "Running": status == "running", "Restarting": False,
                              "StartedAt": t.ZERO_STARTED if status == "created" else started,
                              "FinishedAt": finished, "ExitCode": 0, "Pid": 0, "Health": {"Status": "healthy"}},
                    "Config": {"Image": ref, "User": t.UID, "Entrypoint": ["/usr/local/bin/happy"],
                               "Labels": {"com.docker.compose.project": project, "com.docker.compose.service": "happy",
                                          "com.docker.compose.oneoff": "False"},
                               "Cmd": cmd + (["unexpected"] if current == target and (case == "created-cmd" or
                                   (phase == "pending" and "pending" in changes and fault == "command")) else []),
                               "Healthcheck": {"Test": health}},
                    "HostConfig": host,
                    "NetworkSettings": {"Networks": {network: {}}, "Ports": ports}}]).encode()
            if op[:2] == ["image", "inspect"]:
                self.assertIn(op[2], (old, new, tag) if standard else (old, new))
                arch = "arm64" if case == "wrong-arch" and op[2] == new else "amd64"
                return json.dumps([{"Id": tagged if op[2] == tag else op[2], "Os": "linux", "Architecture": arch,
                                    "Config": {"User": t.UID, "Entrypoint": ["/usr/local/bin/happy"]}}]).encode()
            if op[:2] == ["volume", "inspect"]:
                labels = {"com.docker.compose.project": "old" if fault == "foreign_project" else project,
                          "com.docker.compose.volume": "other" if fault == "foreign_role" else "happy_data"}
                created = "2026-11-12T07:08:09.000000001+08:00"
                if fault == "unknown_birth":
                    created = "2026-11-12T07:08:09"
                if (fault == "after_stop" and "stop" in changes) or (fault == "before_start" and "create" in changes):
                    created = "2026-11-12T07:08:09.000000002+08:00"
                return json.dumps([{"Name": app["Name"], "Driver": "local", "Scope": "local",
                                    "Labels": labels, "CreatedAt": created,
                                    "Mountpoint": app["Source"], "Options": None}]).encode()
            if op[:2] == ["network", "inspect"]:
                changed = case == "late-network" or (phase == "pending" and fault == "network")
                net_id = "other" if changed and "pending" in changes else "network"
                return json.dumps([{"Id": net_id, "Driver": "bridge",
                                    "Labels": {"com.docker.compose.project": project,
                                               "com.docker.compose.network": "happy_storage_management"},
                                    "IPAM": {"Config": [{"Subnet": subnet}]}}]).encode()
            if op[0] == "compose":
                self.assertEqual(op.count("-f"), 1 if standard else 2)
                desired = None if standard else pins[Path(op[op.index("-f", op.index("-f") + 1) + 1])]
                if op[-3:] == ["config", "--format", "json"]:
                    rendered.append(desired)
                    service = {"user": t.UID, "read_only": True, "command": cmd, "healthcheck": {"test": health},
                               "networks": {"happy_storage_management": {}}, "ports": [{"host_ip": "127.0.0.1", "target": int(port),
                                                                        "published": port, "protocol": "tcp"}],
                               "volumes": [{"type": "volume", "source": "happy_data", "target": t.STATE},
                                           {"type": "bind", "source": media["Source"], "target": t.MEDIA, "bind": {}}]}
                    if desired:
                        service.update(image=desired, pull_policy="never", platform="linux/amd64")
                    if desired == new:
                        if case == "media":
                            service["volumes"][1]["source"] = "/fixture/wrong"
                        if case == "volume":
                            service["volumes"][0]["source"] = "wrong"
                        if case == "build":
                            service["build"] = {"context": "."}
                        if case == "pull":
                            service["pull_policy"] = "always"
                        if case == "target-tag":
                            service["image"] = tag
                    definition = {"name": app["Name"]}
                    if phase == "roots":
                        # Both pins inherit the same base Compose definition.
                        definition.update(driver="local", external=fault == "external")
                        if fault == "driver_opts":
                            definition["driver_opts"] = {"type":"none", "o":"bind", "device":media["Source"]}
                        service["volumes"][0]["volume"] = ({"subpath":"other"} if fault == "subpath"
                                                             else {"nocopy":False})
                    return json.dumps({"name": project, "services": {"happy": service},
                                       "volumes": {"happy_data": definition},
                                       "networks": {"happy_storage_management": {"name": network,
                                           "ipam": {"config": [{"subnet": subnet}]}}}}).encode()
                if op[-4:] == ["ps", "--all", "--quiet", "happy"]:
                    self.assertTrue(standard or desired == (old if current == source else new))
                    return current.encode()
                if op[-6:] == ["create", "--no-build", "--pull", "never", "--force-recreate", "happy"]:
                    self.assertTrue(standard or desired == new)
                    changes.append("create")
                    current, status = target, "created"
                    return b""
            if op == ["container", "ls", "-aq", "--no-trunc"]:
                return current.encode()
            if op == ["container", "exec", current, "/usr/bin/stat", "-c", "%d:%i", "--", t.STATE, t.MEDIA]:
                live_checks.append(current)
                if ((fault == "source_root_changed" and current == source and len(live_checks) > 1)
                        or (fault == "target_root_changed" and current == target)):
                    return b"10:99\n10:20\n"
                return b"10:21\n10:20\n"
            if op[:3] == ["container", "exec", source] and op[-1] == t.STATE + "/" + t.PAIR.APP_REGISTRATION:
                self.assertEqual(status, "running")
                self.assertLessEqual(timeout, 5)
                self.assertEqual(output_limit, 4096)
                profile_reads += 1
                if phase == "registration":
                    if fault == "unreadable":
                        raise subprocess.CalledProcessError(1, op)
                    if fault == "malformed":
                        return b"not registration"
                    if fault == "oversized":
                        return b" " * 4097
                binding = dict(store="fs-" + "1"*32, owner="2"*64,
                               epoch=("4" if phase == "registration" and fault == "changed" and profile_reads > 1
                                      else "3")*64)
                if catalog or phase == "registration" and fault.endswith("-missing"):
                    binding["largeMediaProfile"] = "mounted-media-v1"
                return json.dumps({**binding, "mediaRoot": t.MEDIA}, separators=(",", ":")).encode()
            if op == ["container", "stop", "--time", "15", source]:
                changes.append("stop")
                status = "exited"
                return b""
            if op == ["image", "tag", new, tag] and standard:
                changes.append("tag")
                tagged = new
                replace_member("after")
                return b""
            if op == ["container", "start", target]:
                changes.append("start")
                status = "running"
                return b""
            self.fail(op)

        def backup(cid, *args, **kwargs):
            self.assertEqual((cid, status), (source, "exited"))
            if catalog:
                self.assertTrue(callable(kwargs.get("mounted_catalog")))
            changes.append("backup")
            if pair:
                return pair
            return Path("/fixture/backup/happy-pair.12345678"), "5" * 64

        def validate(path, digest, **options):
            if pair:
                self.assertEqual((path, digest), (str(pair[0]), pair[1]))
                validate_original(path, digest, **options)
                if "verified" not in changes:
                    changes.append("verified")
                return
            self.assertEqual((path, digest), ("/fixture/backup/happy-pair.12345678", "5" * 64))
            if "verified" in changes:
                if case == "late-backup":
                    raise ValueError("changed pair")
                return
            changes.append("verified")
            if case == "backup":
                raise ValueError("bad pair")

        def save_record(path, name, payload):
            nonlocal tagged
            if name == "intent.json":
                replace_member("before")
            if name == "start-pending.json" and (case in ("late-network", "late-engine") or phase == "pending"):
                changes.append("pending")
                if phase == "pending" and fault == "tag":
                    tagged = old  # Simulate a separate retag, never a rollback by the upgrader.

        def engine(_):
            changed = case == "late-engine" or (phase == "pending" and fault == "engine")
            return "other" if changed and "pending" in changes else "engine-test"

        args = SimpleNamespace(source_container=source, image=old if case == "same-image" else new,
                               source_pin=None if standard else before, target_pin=None if standard or case == "missing" else after,
                               private_parent="/fixture/backup", apply=case != "preview", resume_on_backup_refusal=False)
        with (patch.object(t, "docker_connection", return_value=(["docker"], {})),
              patch.object(t.PAIR, "private_parent", side_effect=lambda p: Path(p) if p == "/fixture/backup" else private_parent(p)),
              patch.object(t, "ambient_matches"),
              patch.object(t, "host_identity", return_value=(10, 20)), patch.object(t, "engine_identity", side_effect=engine),
              patch.object(t, "storage_lock", return_value=nullcontext()), patch.object(t.PIN, "snapshot", side_effect=snapshot),
              patch.object(t.PAIR, "backup", side_effect=backup), patch.object(t.PAIR, "validate_pair", side_effect=validate),
              patch.object(t.PAIR, "make_private", return_value=Path("/fixture/backup/receipt")),
              patch.object(t.PAIR, "sync_dir"), patch.object(t, "save_record", side_effect=save_record) as save, redirect_stdout(io.StringIO())):
            if standard or phase == "roots":
                # Exercise the real CLI with a controlled Engine driver. A
                # late refusal must never retag back, recreate or resume.
                run_upgrade = t.upgrade
                argv = [UPGRADE.origin, "--source-container", source, "--image", new,
                        "--private-parent", args.private_parent, "--apply", "--resume-on-backup-refusal"]
                if phase == "registration" and fault == "preview-missing":
                    argv.remove("--apply")
                    argv.remove("--resume-on-backup-refusal")
                if not standard:
                    argv.extend(["--source-pin", str(before), "--target-pin", str(after)])
                if catalog:
                    argv.extend(["--mounted-catalog-verifier", str(catalog[0]),
                                 "--mounted-catalog-verifier-sha256", catalog[1]])
                output, error = io.StringIO(), io.StringIO()
                with (patch.object(sys, "argv", argv), patch.object(t.os, "umask"),
                      patch.object(t, "upgrade", side_effect=lambda request: run_upgrade(request, execute=execute)),
                      redirect_stdout(output), patch.object(sys, "stderr", error)):
                    code = t.main()
                self.assertEqual(code, int(bool(fault)), error.getvalue())
                if phase == "registration":
                    reason = ("mounted_catalog_verifier_required" if fault.endswith("-missing") else
                              "running_storage_registration_changed" if fault == "changed" else
                              "running_storage_registration_unverified")
                    self.assertIn("storage_upgrade_refused_or_unverified: " + reason, error.getvalue())
                    self.assertEqual((changes, current, status), ([], source, "running"))
                    self.assertEqual(profile_reads, 2 if fault == "changed" else 1)
                    save.assert_not_called()
                    self.assertNotIn("storage_upgrade_ready", output.getvalue())
                    return
                if phase == "cold-registration":
                    self.assertIn("storage_upgrade_refused_or_unverified: cold_storage_registration_changed",
                                  error.getvalue())
                    self.assertEqual((changes, current, status, tagged), (["stop", "backup"], source, "exited", old))
                    save.assert_not_called()
                    self.assertEqual(output.getvalue(), "")
                    return
                if phase == "roots" and fault:
                    if endpoint:
                        self.assertIn("storage_upgrade_refused_or_unverified: " + fault, error.getvalue())
                    if fault in ("source_root_changed", "target_root_changed"):
                        self.assertIn("application_volume_identity_changed", error.getvalue())
                    if fault in ("foreign_project", "foreign_role", "unknown_birth", "after_stop", "before_start"):
                        self.assertIn("application_volume_changed", error.getvalue())
                    if fault == "after_stop":
                        self.assertEqual(changes, ["stop"])
                        self.assertEqual((current, status), (source, "exited"))
                        save.assert_not_called()
                    elif fault == "before_start":
                        self.assertEqual(changes, ["stop", "backup", "verified"] + (["tag"] if standard else []) + ["create"])
                        self.assertEqual((current, status), (target, "created"))
                        self.assertEqual([r.args[1] for r in save.call_args_list], ["intent.json", "start-pending.json"])
                    elif fault == "target_root_changed":
                        self.assertEqual(changes, ["stop", "backup", "verified"] + (["tag"] if standard else []) + ["create", "start"])
                        self.assertEqual((current, status), (target, "running"))
                        self.assertEqual([r.args[1] for r in save.call_args_list], ["intent.json", "start-pending.json"])
                    elif fault == "created_subpath":
                        self.assertEqual(changes, ["stop", "backup", "verified"] + (["tag"] if standard else []) + ["create"])
                        self.assertEqual(status, "created")
                    else:
                        self.assertEqual(changes, [])
                        self.assertEqual(status, "running")
                        save.assert_not_called()
                    self.assertNotIn("storage_upgrade_healthy", output.getvalue())
                    return
                if fault == "pin":
                    self.assertEqual(changes, [])
                    self.assertEqual(status, "running")
                    return
                if phase == "pending":
                    self.assertEqual(changes, ["stop", "backup", "verified", "tag", "create", "pending"])
                    self.assertEqual((current, status), (target, "created"))
                    self.assertEqual(tagged, old if fault == "tag" else new)
                    self.assertEqual([row.args[1] for row in save.call_args_list],
                                     ["intent.json", "start-pending.json"])
                    self.assertNotIn("storage_upgrade_healthy", output.getvalue())
                    reason = "deployment_changed" if fault in ("command", "reference") else "upgrade_preflight_changed"
                    self.assertIn("storage_upgrade_refused_or_unverified: " + reason, error.getvalue())
                    return
                if fault:
                    self.assertEqual(changes, ["stop", "backup", "verified"] + (["tag"] if phase == "after" else []))
                    self.assertEqual(tagged, new if phase == "after" else old)
                    self.assertEqual((current, status), (source, "exited"))
                    self.assertEqual(save.call_count, 1)
                    self.assertNotIn("storage_upgrade_healthy", output.getvalue())
                    if not pair:
                        self.assertIn("source_epoch_changed", error.getvalue())
                    return
                result = json.loads(output.getvalue().splitlines()[-1])

            if case in ("apply", "preview", "standard"):
                if not standard and phase != "roots":
                    result = t.upgrade(args, execute=execute)
                if case == "preview":
                    self.assertEqual((result["status"], set(rendered), changes), ("storage_upgrade_ready", {old, new}, []))
                    return
                self.assertEqual(result["status"], "storage_upgrade_healthy")
                self.assertEqual(changes, ["stop", "backup", "verified"] + (["tag"] if standard else []) + ["create", "start"])
                intent = save.call_args_list[0].args[2]
                self.assertEqual(intent["sourceFinishedAt"], "2026-12-11T00:10:00.123456790Z")
                self.assertEqual((intent["originalImage"], intent["image"], intent["app"], intent["media"]),
                                 (old, new, app, media))
                if phase == "receipt":
                    return intent, save.call_args_list[1].args[2], execute
                if catalog:
                    return intent
            else:
                with self.assertRaises(ValueError):
                    t.upgrade(args, execute=execute)
                if case in ("inverted-ns", "bad-stamp"):
                    self.assertEqual(changes, ["stop"])
                    save.assert_not_called()
                    return
                prior = ["stop", "backup", "verified"]
                if case in ("late-network", "late-engine"):
                    self.assertEqual(changes, prior + ["create", "pending"])
                elif case in ("wrong-created", "created-cmd"):
                    self.assertEqual(changes, prior + ["create"])
                else:
                    self.assertEqual(changes, prior if case in ("backup", "late-backup", "restarted", "finish-drift") else [])


class UpgradeManagementPorts(unittest.TestCase):
    def test_declared_unpublished_image_port_is_not_a_binding(self):
        t = upgrade_tool
        cid = "3" * 64
        port, subnet = "16973", "172.30.93.0/24"
        endpoint = port + "/tcp"
        bind = [{"HostIp": "127.0.0.1", "HostPort": port}]
        origin = "https://localhost:" + port
        network = "fixture_happy_storage_management"
        record = {
            "Id": cid, "Image": "sha256:" + "4" * 64,
            "Config": {"User": t.UID, "Entrypoint": ["/usr/local/bin/happy"], "ExposedPorts": {"16666/tcp": {}, endpoint: {}},
                       "Labels": {"com.docker.compose.project": "fixture", "com.docker.compose.service": "happy",
                                  "com.docker.compose.oneoff": "False"},
                       "Cmd": ["-data", t.STATE, "-listen", "127.0.0.1:"+port, "-container-bind", "0.0.0.0:"+port,
                               "-management-origin", origin, "-management-tls-input", t.STATE+"/management-tls.json",
                               "-container-management-network", subnet],
                       "Healthcheck": {"Test": ["CMD", "/usr/local/bin/happy", "-healthcheck", "-listen", "127.0.0.1:"+port,
                                                "-management-origin", origin, "-management-ca", t.STATE+"/management-ca.pem"]}},
            "State": {"Status": "running", "Running": True, "Restarting": False, "Health": {"Status": "healthy"}},
            "HostConfig": {"Privileged": False, "ReadonlyRootfs": True, "PortBindings": {endpoint: bind}},
            "Mounts": [
                {"Destination": t.STATE, "Type": "volume", "Driver": "local", "Name": "fixture_happy_data",
                 "Source": "/owned/app", "RW": True},
                {"Destination": t.MEDIA, "Type": "bind", "Propagation": "rprivate", "Source": "/owned/media", "RW": True},
            ],
            "NetworkSettings": {"Networks": {network: {}}, "Ports": {endpoint: bind, "16666/tcp": None}},
        }
        self.assertEqual(t.topology(record, cid, "running")[:3], ("fixture", port, subnet))
        for ports in (
            {endpoint: bind, "16666/tcp": [{"HostIp": "0.0.0.0", "HostPort": "16666"}]},
            {endpoint: bind, "9080/tcp": None},
            {endpoint: None, "16666/tcp": None},
            {endpoint: [{"HostIp": "0.0.0.0", "HostPort": port}], "16666/tcp": None},
        ):
            with self.subTest(ports=ports):
                record["NetworkSettings"]["Ports"] = ports
                with self.assertRaises(ValueError):
                    t.topology(record, cid, "running")
        record["NetworkSettings"]["Ports"] = {endpoint: bind, "16666/tcp": None}
        record["State"]["Health"]["Status"] = "unhealthy"
        with self.assertRaisesRegex(ValueError, "management_not_healthy"):
            t.topology(record, cid, "running")


class UpgradeBackupRefusal(unittest.TestCase):
    def test_completed_metadata_refusal_keeps_the_operator_diagnostic(self):
        tool = upgrade_tool
        output = io.StringIO()
        args = [UPGRADE.origin, "--source-container", "fixture", "--image", "fixture",
                "--private-parent", "/fixture/backup"]
        with (patch.object(sys, "argv", args), patch.object(tool.os, "umask"),
              patch.object(tool, "upgrade", side_effect=tool.BackupMetadataRefusal("storage_backup_metadata_unavailable")),
              patch.object(sys, "stderr", output)):
            self.assertEqual(tool.main(), 1)
        self.assertEqual(output.getvalue(), "storage_upgrade_refused_or_unverified: storage_backup_metadata_unavailable\n")

    def test_failed_backup_read_only_probe_can_resume_only_original_epoch(self):
        for fault, phase, should_resume in (
            (subprocess.CalledProcessError(1, ["docker", "container", "inspect"]), "metadata", True),
            (subprocess.CalledProcessError(1, ["docker", "container", "inspect"]), "changed", False),
            (subprocess.TimeoutExpired(["docker", "container", "inspect"], 35), "timeout", False),
            (subprocess.CalledProcessError(1, ["docker", "run"]), "archive", False),
            (subprocess.CalledProcessError(1, ["docker", "container", "inspect"]), "unreadable", False),
            (subprocess.CalledProcessError(1, ["docker", "container", "ls"]), "after_capture", False),
            (ValueError("archive streaming refused"), "capture_overrun", False),
            (OSError("archive cleanup unavailable"), "cleanup", False),
            (ValueError("malformed backup metadata"), "invalid_metadata", False),
        ):
            with self.subTest(fault=type(fault).__name__, phase=phase):
                self.check_refusal(fault, phase, should_resume)

    def test_metadata_refusal_cannot_resume_recreated_volume(self):
        self.check_refusal(subprocess.CalledProcessError(1, ["docker", "container", "ls"]),
                           "metadata", False, volume_case="after-refusal")

    def test_upgrade_rejects_nonstandard_app_volume_before_stopping(self):
        for volume_case in ("redirected", "options-missing", "different-name", "nonlocal",
                            "wrong-scope", "moved", "redirected-at-second-probe"):
            with self.subTest(volume_case=volume_case):
                self.check_refusal(ValueError("unused backup fault"), "volume", False, volume_case=volume_case)

    def test_upgrade_accepts_plain_local_volume_with_empty_options(self):
        self.check_refusal(ValueError("archive streaming refused"), "capture_overrun", False,
                           volume_case="empty-options")

    def test_upgrade_refuses_unverified_or_shared_live_roots_before_stop(self):
        for root_case, diagnostic in (
            ("same", "application_and_storage_share_root"),
            ("missing", "running_mount_identity_unverified"),
            ("extra", "running_mount_identity_unverified"),
            ("wrong-media", "running_bind_differs_from_host_directory"),
        ):
            with self.subTest(root_case=root_case):
                self.check_refusal(ValueError("unused backup fault"), "root", False,
                                   root_case=root_case, root_diagnostic=diagnostic)

    def check_refusal(self, fault, phase, should_resume, *, volume_case=None,
                      root_case=None, root_diagnostic=None):
        tool = upgrade_tool
        old, new = "sha256:" + "1" * 64, "sha256:" + "2" * 64
        cid = "3" * 64
        project, port, subnet = "test", "16971", "172.30.92.0/24"
        app = {"Name": "test_happy_data", "Source": "/fixture/app"}
        media = {"Source": "/fixture/media"}
        state = {"Status": "running", "StartedAt": "2026-12-11T00:10:00Z", "FinishedAt": "",
                 "Health": {"Status": "healthy"}}
        mutations = []
        fail_metadata = False
        fresh_guard_unreadable = False
        captures = []
        volume_reads = 0

        def execute(argv, env, timeout, *, output_limit=None):
            nonlocal volume_reads
            argv = argv[1:]
            if argv[:2] == ["container", "inspect"]:
                if fresh_guard_unreadable:
                    raise fault
                assert argv[2:] == [cid]
                return json.dumps([{"Image": old, "State": state,
                                    "Config": {"Image": "test-happy",
                                               "Cmd": [], "Healthcheck": {"Test": []}}}]).encode()
            if argv[:2] == ["image", "inspect"]:
                return json.dumps([{"Id": new if argv[2] == new else old, "Os": "linux",
                                    "Architecture": "amd64", "Config": {"User": tool.UID,
                                    "Entrypoint": ["/usr/local/bin/happy"]}}]).encode()
            if argv[:2] == ["volume", "inspect"]:
                self.assertEqual(argv[2:], [app["Name"]])
                volume_reads += 1
                record = {"Name": app["Name"], "Driver": "local", "Scope": "local",
                          "Labels": {"com.docker.compose.project": project, "com.docker.compose.volume": "happy_data"},
                          "CreatedAt": "2026-12-01T00:00:00Z", "Mountpoint": app["Source"], "Options": None}
                if volume_case == "after-refusal" and backup.called:
                    record["CreatedAt"] = "2026-12-02T00:00:00Z"
                if volume_case == "redirected" or (volume_case == "redirected-at-second-probe" and volume_reads > 1):
                    record["Options"] = {"type": "none", "o": "bind", "device": media["Source"]}
                elif volume_case == "options-missing":
                    del record["Options"]
                elif volume_case == "different-name":
                    record["Name"] = "other"
                elif volume_case == "nonlocal":
                    record["Driver"] = "other"
                elif volume_case == "wrong-scope":
                    record["Scope"] = "global"
                elif volume_case == "moved":
                    record["Mountpoint"] = "/fixture/moved"
                elif volume_case == "empty-options":
                    record["Options"] = {}
                return json.dumps([record]).encode()
            if argv[:2] == ["network", "inspect"]:
                return json.dumps([{"Id": "network", "Driver": "bridge",
                                    "Labels": {"com.docker.compose.project": project,
                                               "com.docker.compose.network": "happy_storage_management"},
                                    "IPAM": {"Config": [{"Subnet": subnet}]}}]).encode()
            if argv[:1] == ["compose"]:
                if argv[-3:] == ["config", "--format", "json"]:
                    return b"{}"
                if argv[-4:] == ["ps", "--all", "--quiet", "happy"]:
                    return cid.encode()
            nonlocal fail_metadata
            if argv[:2] == ["container", "ls"]:
                if fail_metadata:
                    fail_metadata = False
                    raise fault
                return cid.encode()
            if argv[:3] == ["container", "exec", cid] and argv[-1] == tool.STATE + "/" + tool.PAIR.APP_REGISTRATION:
                return json.dumps(dict(store="fs-exact", owner="owner", epoch="epoch", mediaRoot=tool.MEDIA)).encode()
            if argv[:2] == ["container", "exec"]:
                if argv == ["container", "exec", cid, "/usr/bin/stat", "-c", "%d:%i", tool.MEDIA]:
                    # Only the test-only RED preimage uses the old single-role probe.
                    return b"10:20"
                self.assertEqual(argv, ["container", "exec", cid, "/usr/bin/stat", "-c", "%d:%i",
                                        "--", tool.STATE, tool.MEDIA])
                return {
                    "same": b"10:20\n10:20\n",
                    "missing": b"10:20\n",
                    "extra": b"10:21\n10:20\n10:22\n",
                    "wrong-media": b"10:21\n10:22\n",
                }.get(root_case, b"10:21\n10:20\n")
            if argv[:2] == ["container", "stop"]:
                self.assertEqual(argv, ["container", "stop", "--time", "15", cid])
                mutations.append(("stop", argv[-1]))
                state.update(Status="exited", FinishedAt="2026-12-11T00:11:00Z")
                return b""
            if argv[:2] == ["container", "start"]:
                mutations.append(("start", argv[-1]))
                state.update(Status="running", StartedAt="resumed")
                return b""
            raise AssertionError(f"unexpected Docker command: {argv}")

        def topology(record, target, requested_status, **kwargs):
            self.assertEqual(record["State"]["Status"], requested_status)
            self.assertEqual(target, cid)
            return project, port, subnet, app, media

        def failed_backup(*args, **kwargs):
            nonlocal fail_metadata, fresh_guard_unreadable
            if phase == "changed":
                state.update(FinishedAt="different-stop")
            if phase in ("after_capture", "capture_overrun", "cleanup"):
                kwargs["capture"]([], io.BytesIO(), 10)
            if phase in ("metadata", "changed", "unreadable", "after_capture"):
                fresh_guard_unreadable = phase == "unreadable"
                fail_metadata = True
                return kwargs["execute"](["container", "ls", "-aq", "--no-trunc"])
            raise fault

        verified_copy = tool.PAIR.restore.copy_bounded_readback

        def capture_local(*unused, **ignored):
            captures.append(1)
            if phase == "capture_overrun":
                # Real bounded stream helper, fed by a small owned local child;
                # there is no Engine, Docker socket or live volume in this test.
                verified_copy([sys.executable, "-c", "import sys; sys.stdout.write('X'*11)"],
                              {}, io.BytesIO(), 10, subprocess.Popen, timeout=3)

        args = SimpleNamespace(source_container=cid, image=new, private_parent="/fixture/backup",
                               apply=True, resume_on_backup_refusal=True)
        output = io.StringIO()
        with (patch.object(tool, "docker_connection", return_value=(["docker"], {})),
              patch.object(tool.PAIR, "private_parent", side_effect=Path),
              patch.object(tool, "topology", side_effect=topology),
              patch.object(tool, "ambient_matches"),
              patch.object(tool, "host_identity", return_value=(10, 20)),
              patch.object(tool, "validate_render"),
              patch.object(tool, "engine_identity", return_value="engine"),
              patch.object(tool, "storage_lock", return_value=nullcontext()),
              patch.object(tool.PAIR, "backup", side_effect=failed_backup) as backup,
              patch.object(tool.PAIR.restore, "copy_bounded_readback", side_effect=capture_local),
              redirect_stdout(output)):
            if phase in ("volume", "root"):
                diagnostic = "application_volume_changed" if phase == "volume" else root_diagnostic
                with self.assertRaisesRegex(ValueError, diagnostic):
                    tool.upgrade(args, execute=execute)
            else:
                expected_error = ValueError if phase in ("metadata", "changed") else type(fault)
                with self.assertRaises(expected_error) as caught:
                    tool.upgrade(args, execute=execute)
                if volume_case == "after-refusal":
                    self.assertEqual(str(caught.exception), "application_volume_changed")
        if phase in ("volume", "root"):
            self.assertEqual(volume_reads, 2 if volume_case == "redirected-at-second-probe" else 1)
            self.assertEqual(backup.call_count, 0)
            self.assertEqual((captures, mutations, output.getvalue()), ([], [], ""))
            return
        self.assertEqual(backup.call_count, 1)
        self.assertEqual(captures, [1] if phase in ("after_capture", "capture_overrun", "cleanup") else [])
        expected = [("stop", cid)] + ([("start", cid)] if should_resume else [])
        self.assertEqual(mutations, expected)
        self.assertEqual("storage_upgrade_refused_source_resumed" in output.getvalue(), should_resume)



class RecoverySourceBeforePending(unittest.TestCase):
    def test_missing_target_record_is_never_permission_to_resume(self):
        for case in ("same", "tag", "legacy", "missing-intent", "bad-pair", "bad-id", "truncated-pending",
                     "late-pending", "changed-intent", "old-image", "late-tag", "new-epoch",
                     "new-stop", "running", "wrong-mount", "wrong-volume", "replaced", "peer",
                     "engine", "unavailable", "bad-time", "stale-pending", "nanoseconds", "whole",
                     "reverse-ns", "reverse-whole", "fraction-width", "offset", "too-long", "bad-date"):
            with self.subTest(case=case):
                self.check_source(case)

    def check_source(self, case):
        t = upgrade_tool
        source, peer, digest = "1"*64, "2"*64, "3"*64
        old, new = "sha256:"+"4"*64, "sha256:"+"5"*64
        start, finish = "2026-12-11T00:10:00Z", "2026-12-11T00:11:00.001Z"
        app = {"Name": "demo_happy_data", "Source": "/fixture/app", "Type": "volume",
               "Driver": "local", "Destination": t.STATE, "RW": True}
        media = {"Source": "/fixture/media", "Type": "bind", "Destination": t.MEDIA,
                 "Propagation": "rprivate", "RW": True}
        origin = "https://localhost:16666"
        receipt = Path("/fixture/happy-storage-upgrade.abcdefgh")
        plan = {"version": 1, "originalImage": old, "image": new, "manifestSHA256": digest,
                "project": "demo", "engine": "demo-engine", "pair": "happy-pair.abcdefgh",
                "source": source, "sourceStartedAt": start, "sourceFinishedAt": finish,
                "app": app, "media": media, "origin": origin, "storageIdentity": [11, 12]}
        if case in ("nanoseconds", "reverse-ns"):
            start, finish = "2026-12-11T00:10:00.999999998Z", "2026-12-11T00:10:00.999999999Z"
        if case in ("whole", "reverse-whole"):
            finish = "2026-12-11T00:11:00Z"
        if case in ("reverse-ns", "reverse-whole"):
            start, finish = finish, start
        if case == "fraction-width":
            start, finish = "2026-12-11T00:10:00.9Z", "2026-12-11T00:10:00.900000001Z"
        if case == "offset":
            finish = "2026-12-11T00:11:00+00:00"
        if case == "too-long":
            finish = "2026-12-11T00:11:00.1234567890Z"
        if case == "bad-date":
            finish = "2026-02-30T00:11:00Z"
        plan.update(sourceStartedAt=start, sourceFinishedAt=finish)
        if case == "legacy":
            del plan["sourceFinishedAt"]
        if case == "bad-time":
            plan["sourceStartedAt"] = start = "2026-+"
        if case == "bad-id":
            plan["source"] = "wrong"
        reads = []

        def read(path, limit):
            self.assertEqual(path.parent, receipt)
            if path.name == "intent.json":
                if case == "missing-intent":
                    raise FileNotFoundError
                if case == "changed-intent" and reads:
                    return json.dumps(dict(plan, source=peer)).encode()
                return json.dumps(plan).encode()
            self.assertEqual(path.name, "start-pending.json")
            if case == "stale-pending":
                return json.dumps({"version": 1, "phase": "start_pending", "target": peer, "manifestSHA256": "0"*64}).encode()
            if case == "truncated-pending" or (case == "late-pending" and reads):
                return b"{"
            raise FileNotFoundError

        def execute(argv, env, timeout):
            if argv[:3] == ["docker", "context", "inspect"]:
                return b'"unix:///var/run/docker.sock"'
            self.assertEqual(argv[:3], ["docker", "--host", "unix:///var/run/docker.sock"])
            op, late = argv[3:], bool(reads)
            if op == ["info", "--format", "{{.ID}}"]:
                return b"other-engine" if late and case == "engine" else b"demo-engine"
            if op == ["container", "ls", "-aq", "--no-trunc"]:
                if case == "unavailable":
                    raise subprocess.TimeoutExpired(argv, 15)
                if case == "replaced":
                    return peer.encode()
                return (source + ("\n" + peer if case == "peer" else "")).encode()
            if op[:3] == ["container", "inspect", "--format"] and op[-1] == peer:
                return json.dumps([peer, "demo", "happy", []]).encode()
            if op == ["volume", "inspect", app["Name"]]:
                return json.dumps([{"Name": app["Name"], "Mountpoint": app["Source"], "Driver": "local",
                                    "Scope": "local", "Options": {"device":"other"} if case == "wrong-volume" else None}]).encode()
            self.assertEqual(op, ["container", "inspect", source])
            reads.append(source)
            cfg = {"Image": "demo-happy:latest" if case == "tag" or (late and case == "late-tag") else old,
                   "Labels": {"com.docker.compose.project": "demo", "com.docker.compose.service": "happy",
                              "com.docker.compose.oneoff": "False"},
                   "User": t.UID, "Entrypoint": ["/usr/local/bin/happy"],
                   "Cmd": ["-data", t.STATE, "-listen", "127.0.0.1:16666", "-container-bind", "0.0.0.0:16666",
                           "-management-origin", origin, "-management-tls-input", t.STATE + "/management-tls.json",
                           "-container-management-network", "172.30.92.0/24"],
                   "Healthcheck": {"Test": ["CMD", "/usr/local/bin/happy", "-healthcheck", "-listen",
                        "127.0.0.1:16666", "-management-origin", origin, "-management-ca", t.STATE + "/management-ca.pem"]}}
            state = {"Status": "exited", "Pid": 0, "Running": case == "running", "Restarting": False,
                     "Dead": False, "Paused": False, "OOMKilled": False, "Error": "", "ExitCode": 0,
                     "StartedAt": finish if late and case == "new-epoch" else start,
                     "FinishedAt": start if late and case == "new-stop" else finish}
            host = {"Privileged": False, "ReadonlyRootfs": True,
                    "PortBindings": {"16666/tcp": [{"HostIp": "127.0.0.1", "HostPort": "16666"}]}}
            return json.dumps([{"Id": source, "Image": new if case == "old-image" else old,
                                "Config": cfg, "State": state, "HostConfig": host,
                                "Mounts": [app, dict(media, Source="/other") if case == "wrong-mount" else media]}]).encode()

        with (patch.object(t.PAIR, "private_parent", side_effect=Path),
              patch.object(t.PAIR, "small_file", side_effect=read),
              patch.object(t.PAIR, "validate_pair", side_effect=ValueError if case == "bad-pair" else None),
              patch.object(t, "host_identity", return_value=(11, 12)),
              patch.dict(os.environ, {"DOCKER_HOST": "", "DOCKER_CONTEXT": ""})):
            if case in ("missing-intent", "bad-pair", "bad-id"):
                with self.assertRaises((ValueError, FileNotFoundError)):
                    t.inspect_recovery(str(receipt), execute=execute)
                self.assertFalse(reads)
                return
            result = t.inspect_recovery(str(receipt), execute=execute)
            self.assertEqual(result["status"], "storage_recovery_state_unknown")
            self.assertNotIn("container", result)
            if case in ("same", "tag", "nanoseconds", "whole", "fraction-width"):
                self.assertEqual(result["sourceObservation"], {"container": source, "status": "exited_same_epoch"})
                self.assertEqual(reads, [source, source])
            else:
                self.assertNotIn("sourceObservation", result)
            if case in ("legacy", "truncated-pending", "stale-pending", "bad-time",
                        "reverse-ns", "reverse-whole", "offset", "too-long", "bad-date"):
                self.assertFalse(reads)


class UpgradeRecoveryReceipt(unittest.TestCase):
    def test_readonly_recovery_requires_a_pristine_exclusive_unchanged_target(self):
        outcomes = {
            "original-created": "storage_recovery_target_not_started",
            "foreign-sibling": "storage_recovery_target_not_started",
            "already-ran": "storage_recovery_target_has_run",
            "prior-finish": "storage_recovery_state_unknown",
            "target-subpath": "storage_recovery_state_unknown",
            "failed-start": "storage_recovery_state_unknown",
            "restarted": "storage_recovery_state_unknown",
            "other-mount-user": "storage_recovery_state_unknown",
            "other-project-target": "storage_recovery_state_unknown",
            "second-read-started": "storage_recovery_state_unknown",
            "inventory-unavailable": "storage_recovery_state_unknown",
        }
        for fault, expected in outcomes.items():
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as d:
                parent = Path(d)
                pair, digest = pack(parent, "a", b"owned pair for read-only recovery")
                real_pair = parent / "happy-pair.abcdefgh"
                pair.rename(real_pair)
                receipt = parent / "happy-storage-upgrade.abcdefgh"
                receipt.mkdir(mode=0o700)

                tool = upgrade_tool
                source, target, peer = "1" * 64, "2" * 64, "3" * 64
                old, new = "sha256:" + "4" * 64, "sha256:" + "5" * 64
                app = {"Type": "volume", "Driver": "local", "Name": "owned_happy_data",
                       "Source": "/fixture/application", "Destination": tool.STATE, "RW": True}
                media = {"Type": "bind", "Source": "/fixture/media", "Destination": tool.MEDIA,
                         "RW": True, "Propagation": "rprivate"}
                origin, project, epoch = "https://localhost:16971", "owned", "2026-12-11T00:10:00Z"
                stamp = (101, 202)
                tool.save_record(receipt, "intent.json", {
                    "version": 1, "pair": real_pair.name, "manifestSHA256": digest,
                    "project": project, "originalImage": old, "image": new, "source": source,
                    "engine": "engine-fixture-01", "storageIdentity": list(stamp),
                    "origin": origin, "app": app, "media": media,
                })
                tool.save_record(receipt, "start-pending.json", {
                    "version": 1, "phase": "start_pending", "target": target, "manifestSHA256": digest,
                })
                state = {"Status": "created", "Pid": 0, "Running": False, "Restarting": False,
                         "Dead": False, "Paused": False, "OOMKilled": False, "Error": "",
                         "ExitCode": 0, "StartedAt": tool.ZERO_STARTED, "FinishedAt": tool.ZERO_STARTED}
                if fault == "already-ran":
                    state.update(StartedAt=epoch, Status="exited")
                if fault == "prior-finish":
                    state["FinishedAt"] = epoch
                if fault == "failed-start":
                    state["Error"] = "owned synthetic start failure"

                observations = []

                def execute(argv, env, timeout):
                    if argv[:3] == ["docker", "context", "inspect"]:
                        return b'"unix:///var/run/docker.sock"\n'
                    self.assertEqual(argv[:3], ["docker", "--host", "unix:///var/run/docker.sock"])
                    args = argv[3:]
                    if args == ["info", "--format", "{{.ID}}"]:
                        return b"engine-fixture-01\n"
                    if args == ["container", "inspect", target]:
                        observations.append("target")
                        latest = dict(state)
                        if fault == "second-read-started" and observations.count("target") > 1:
                            latest.update(Status="running", Running=True, Pid=17, StartedAt=epoch)
                        return json.dumps([{
                            "Id": target, "Image": new, "State": latest, "Mounts": [app, media],
                            "HostConfig": {"Mounts": [{"Type":"volume", "Target":tool.STATE, "Source":app["Name"],
                                "VolumeOptions":{"Subpath":"other" if fault == "target-subpath" else ""}}]},
                            "RestartCount": 1 if fault == "restarted" else 0,
                            "Config": {"Cmd": ["-management-origin", origin], "Labels": {
                                "com.docker.compose.project": project, "com.docker.compose.service": "happy"}},
                        }]).encode()
                    if args == ["container", "ls", "-aq", "--no-trunc"]:
                        if fault == "inventory-unavailable":
                            raise subprocess.CalledProcessError(1, argv)
                        suffix = peer + "\n" if fault in ("other-mount-user", "other-project-target", "foreign-sibling") else ""
                        return (target + "\n" + suffix).encode()
                    if args[:3] == ["container", "inspect", "--format"] and args[-1] == peer:
                        labels = [project, "happy"] if fault == "other-project-target" else ["unrelated", "worker"]
                        mounts = [{**media, "Source": "/fixture/media-sibling"}] if fault == "foreign-sibling" else [app] if fault == "other-mount-user" else []
                        return (json.dumps([peer, *labels, mounts]) + "\n").encode()
                    self.fail("inspection ran an unexpected non-read-only command: " + repr(args))

                with (patch.object(tool, "host_identity", return_value=stamp),
                      patch.dict(os.environ, {"DOCKER_HOST": "", "DOCKER_CONTEXT": ""})):
                    actual = tool.inspect_recovery(str(receipt), execute=execute)
                self.assertEqual(actual["status"], expected)
                self.assertEqual(actual["path"], str(real_pair))
                self.assertEqual(actual["manifestSHA256"], digest)
                if expected == "storage_recovery_target_not_started":
                    self.assertGreaterEqual(observations.count("target"), 2)


class MountedMediaColdPair(unittest.TestCase):
    def test_mounted_pair_requires_trusted_canonical_roster_and_every_blob(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            snapshots, fresh = root / "snapshots", root / "fresh"
            snapshots.mkdir(mode=0o700)
            fresh.mkdir(mode=0o700)
            binding = dict(store="fs-"+"1"*32, owner="2"*64, epoch="3"*64,
                           largeMediaProfile="mounted-media-v1")
            catalog = json.dumps({"format":"happy-owned-folders-v9","namespace":{"binding":binding}},
                                 separators=(",",":")).encode()
            b = "b-"+"4"*32
            raw = b"exact owned media bytes"
            roster = {b: (len(raw),hashlib.sha256(raw).hexdigest())}

            def inspect(bound,index):
                self.assertEqual(bound,binding)
                self.assertEqual(index,catalog)
                return roster

            def make(case, value, extras=(), canonical_registration=True):
                pair = snapshots / case
                pair.mkdir(mode=0o700)
                reg = json.dumps({**binding,"mediaRoot":pair_tool.MEDIA}, separators=(",",":")).encode()
                if not canonical_registration:
                    reg += b" "
                app = archive(pair/"app.tgz", [(".",None),("./state.json",b"{}"),
                    ("./file-folders-enrolled-v1.json",reg)])
                media = archive(pair/"media.tgz", [(".",None),("./private-files-v1",None),
                    ("./private-files-v1/index.json",catalog),("./private-files-v1/"+b,value),*extras])
                record=(json.dumps(dict(version=1,generation=case*32,app=app,media=media))+"\n").encode()
                manifest=pair/"manifest.json"
                manifest.write_bytes(record)
                manifest.chmod(0o600)
                return str(pair),hashlib.sha256(record).hexdigest()

            good, sha = make("a",raw)
            with self.assertRaises(ValueError):
                pair_tool.stage(good,sha,str(fresh))
            self.assertEqual(list(fresh.iterdir()),[])
            saved = pair_tool.stage(good,sha,str(fresh),mounted_catalog=inspect)
            self.assertEqual((saved/"media"/"private-files-v1"/b).read_bytes(),raw)
            original_registration = (saved/"app"/pair_tool.APP_REGISTRATION).read_bytes()
            parsed = pair_tool.validate_pair(good, sha, mounted_catalog=inspect, include_registration=True)
            self.assertEqual(parsed[2], (True, hashlib.sha256(original_registration).digest()))
            for case,value,extras in [
                ("b",b"x"+raw[1:],()),
                ("c",raw,(("./private-files-v1/b-"+"5"*32,b"orphan"),)),
            ]:
                bad,bad_sha=make(case,value,extras)
                with self.assertRaises(ValueError):
                    pair_tool.stage(bad,bad_sha,str(fresh),mounted_catalog=inspect)
                self.assertEqual(list(fresh.iterdir()),[saved])
            bad, bad_sha = make("d",raw,canonical_registration=False)
            with self.assertRaises(ValueError):
                pair_tool.stage(bad,bad_sha,str(fresh),mounted_catalog=inspect)
            self.assertEqual(list(fresh.iterdir()),[saved])


    def test_exact_native_catalog_and_real_oversized_pair_stage(self):
        native = os.getenv("HAPPY_COLD_MOUNTED_VERIFIER")
        if not native:
            self.skipTest("requires opt-in compiled native mounted catalog verifier")
        native_sha = hashlib.sha256(Path(native).read_bytes()).hexdigest()
        inspect = pair_tool.trusted_catalog_inspector(native, native_sha)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            snapshots, fresh = root / "snapshots", root / "fresh"
            snapshots.mkdir(mode=0o700)
            fresh.mkdir(mode=0o700)
            binding = dict(store="fs-"+"1"*32, owner="2"*64, epoch="3"*64,
                           largeMediaProfile="mounted-media-v1")
            file_id, child, blob = "f-"+"4"*32, "d-"+"5"*32, "b-"+"6"*32
            payload = b"\0" * ((16 << 20) + 4)
            payload_digest = hashlib.sha256(payload).hexdigest()
            index = dict(schema=1,storeId=binding["store"],generation=4,catalogVersion=0,
                records=[dict(ownerId=binding["owner"],ownerEpoch=binding["epoch"],blobId=blob,
                    item=dict(id=file_id,name="approved.wav",bytes=len(payload),sha256=payload_digest,revision=1,trashed=False))],
                stages=[],intents=[],receipts=[])
            namespace = dict(binding=binding,version=3,
                nodes={child: dict(Parent="root",Name="media",Rev=2), "root":dict(Parent="",Name="root",Rev=2)},
                files={file_id:child})
            raw_index = json.dumps(dict(format="happy-owned-folders-v9",index=index,namespace=namespace),
                                    separators=(",",":")).encode()
            self.assertEqual(inspect(binding,raw_index), {blob:(len(payload),payload_digest)})
            with self.assertRaises(subprocess.CalledProcessError):
                inspect(binding,raw_index+b" ")
            with self.assertRaises(ValueError):
                pair_tool.trusted_catalog_inspector(native,"0"*64)(binding,raw_index)
            app = archive(snapshots/"app.tgz",[(".",None),("./state.json",b"{}"),
                ("./file-folders-enrolled-v1.json",json.dumps({**binding,"mediaRoot":pair_tool.MEDIA},separators=(",",":")).encode())])
            media = archive(snapshots/"media.tgz",[(".",None),("./private-files-v1",None),
                ("./private-files-v1/index.json",raw_index),("./private-files-v1/"+blob,payload)])
            raw_manifest=(json.dumps(dict(version=1,generation="f"*32,app=app,media=media))+"\n").encode()
            manifest=snapshots/"manifest.json"
            manifest.write_bytes(raw_manifest)
            manifest.chmod(0o600)
            saved = pair_tool.stage(str(snapshots),hashlib.sha256(raw_manifest).hexdigest(),str(fresh),mounted_catalog=inspect)
            restored = saved/"media"/"private-files-v1"/blob
            self.assertEqual(restored.stat().st_size,len(payload))
            with restored.open("rb") as stream:
                self.assertEqual(hashlib.file_digest(stream,"sha256").hexdigest(),payload_digest)


if __name__ == "__main__":
    os.umask(0o077)
    unittest.main()
