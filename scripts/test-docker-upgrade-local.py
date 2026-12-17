"""Operator upgrade contract using an isolated simulated Docker command runner."""
import contextlib
import fcntl
import hashlib
import importlib.util
import io
import json
import os
import shutil
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("upgrade_local", ROOT / "docker/upgrade-local.py")
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)
OLD, NEW, OTHER = 'a' * 64, 'b' * 64, 'f' * 64
BEFORE, AFTER = 'sha256:' + 'c' * 64, 'sha256:' + 'd' * 64
PROJECT, PORT = "happy-test-01", 16667


class ProjectDiscovery(unittest.TestCase):
    def inspect(self, **patches):
        project = "old-directory-install"
        port = 18671
        bindings = {f"{port}/tcp": [{"HostIp": "127.0.0.1", "HostPort": str(port)}]}
        return dict(id=OLD, image=BEFORE, project=project, service="happy", user="10001:10001",
                    status="running", health="healthy", bindings=bindings, actual=bindings,
                    mounts=[{"Type": "volume", "Destination": "/var/lib/happy",
                             "Name": project + "_happy_data", "RW": True}]) | patches

    def discover(self, record, endpoint="unix:///var/run/docker.sock"):
        calls = []

        def execute(argv, *, env, timeout):
            calls.append(argv)
            self.assertNotIn("COMPOSE_PROJECT_NAME", env)
            if argv[:3] == ["docker", "context", "inspect"]:
                return json.dumps(endpoint)
            self.assertEqual(argv, ["docker", "--host", endpoint, "container", "inspect",
                                    "--format", MODULE.MOUNT.INSPECT, OLD])
            return json.dumps(record)

        with patch.dict(os.environ, {"COMPOSE_PROJECT_NAME": "wrong-new-directory"}, clear=True):
            result = MODULE.discover_existing_project(OLD, execute=execute)
        self.assertEqual(len(calls), 2)
        return result

    def test_uses_original_engine_project_volume_and_port(self):
        self.assertEqual(self.discover(self.inspect()), ("old-directory-install", 18671, "unix:///var/run/docker.sock"))

    def test_refuses_unknown_source_foreign_mount_or_published_ports(self):
        records = [
            self.inspect(id=OTHER), self.inspect(project="invalid name"), self.inspect(service="other"),
            self.inspect(health="starting"), self.inspect(status="exited"),
            self.inspect(mounts=[{"Type": "volume", "Destination": "/var/lib/happy", "Name": "different", "RW": True}]),
            self.inspect(bindings={"18671/tcp": [{"HostIp": "0.0.0.0", "HostPort": "18671"}]}),
            self.inspect(actual={"18671/tcp": [{"HostIp": "127.0.0.1", "HostPort": "18672"}]}),
        ]
        for rec in records:
            with self.subTest(rec=rec):
                with self.assertRaises(ValueError):
                    self.discover(rec)

    def test_refuses_remote_context_before_inspecting_container(self):
        calls = []
        def execute(argv, *, env, timeout):
            calls.append(argv)
            return json.dumps("ssh://nonlocal.invalid")
        with patch.dict(os.environ, {}, clear=True), self.assertRaises(ValueError):
            MODULE.discover_existing_project(OLD, execute=execute)
        self.assertEqual(len(calls), 1)


class UpgradeLocal(unittest.TestCase):
    def scenario(self, fault="", apply=False, resume=False, managed=False, login=None, resume_created=None, finalize_running=None):
        calls = []
        state = dict(id=OLD, status="running", changed=False, epoch="2026-11-30T07:48:00.123456Z")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            parser = os.environ.get("HAPPY_COMPOSE_PARSER")
            if parser:
                (root / "docker/compose").mkdir(parents=True, exist_ok=True)
                shutil.copyfile(ROOT / "docker/compose/source.yml", root / "docker/compose/source.yml")

            pin = root / f"docker-compose.local-{PROJECT}.yml"
            def expected_pin(image):
                return (
                    "services:\n  happy:\n    build: !reset null\n"
                    f'    image: "{image}"\n    pull_policy: never\n    platform: linux/amd64\n'
                    f'volumes:\n  happy_data:\n    external: true\n    name: "{PROJECT}_happy_data"\n'
                )
            before_pin = expected_pin(BEFORE)
            if managed:
                if fault == "pin-symlink":
                    other = root / "other.yml"
                    other.write_text(before_pin)
                    pin.symlink_to(other)
                else:
                    pin.write_text(before_pin if fault != "pin-edited" else "operator config\n")
                    pin.chmod(0o644 if fault == "pin-public" else 0o600)
            def parsed_pin():
                result = subprocess.run(
                    [parser, "--project-directory", str(root), "-p", PROJECT, "-f",
                     str(root / "docker/compose/source.yml"), "-f", str(pin), "config", "--format", "json"],
                    env={"PATH": os.defpath, "COMPOSE_DISABLE_ENV_FILE": "1", "HAPPY_PORT": str(PORT)},
                    check=True, capture_output=True, text=True, timeout=15,
                )
                return json.loads(result.stdout)

            before_config = parsed_pin() if parser and managed and not fault else None
            archive = root / "backup/happy-volume.ABC123"
            archive.parent.mkdir()
            data = root / "fixture-data"
            data.mkdir()
            (data / ("unrelated.txt" if fault == "missing-state" else "state.json")).write_text("{}")
            subprocess.run(["tar", "--format=ustar", "-C", str(data), "-czf", str(archive), "."], check=True)
            archive.chmod(0o600)
            good_digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            active_digest = "e" * 64 if fault == "wrong-backup-digest" else good_digest

            def fake(argv, *, env, timeout):
                self.assertEqual(env["COMPOSE_PROJECT_NAME"], PROJECT)
                self.assertEqual(env["HAPPY_PORT"], str(PORT))
                self.assertNotIn("COMPOSE_PROFILES", env)
                self.assertEqual(env["HAPPY_BACKUP_EXPECT_CONTAINER"], OLD)
                self.assertEqual(env["COMPOSE_DISABLE_ENV_FILE"], "1")
                host = "unix:///var/run/docker.sock"
                if argv[:3] == ["docker", "context", "inspect"]:
                    calls.append("context")
                    return json.dumps("ssh://different-host" if login == "remote" else host)
                if argv[:3] == ["docker", "--host", host]:
                    argv = ["docker", *argv[3:]]
                if argv[:3] == ["docker", "container", "exec"]:
                    calls.append("owner-mode")
                    self.assertEqual(argv, ["docker", "container", "exec", NEW, "/usr/local/bin/happy",
                                            "owner-enrollment-status", "--listen", f"127.0.0.1:{PORT}"])
                    return ("owner_enrollment_required" if login == "unenrolled"
                            else "owner_enrolled_login_not_checked") + "\n"
                if argv[:3] == ["docker", "image", "inspect"]:
                    calls.append("image")
                    return (AFTER if fault != "wrong-candidate" else BEFORE) + "|10001:10001|linux|amd64\n"
                def conflicting_mount():
                    if fault == "shared-at-preflight":
                        return {"Type": "volume", "Name": PROJECT + "_happy_data",
                                "Source": "/private/source", "Destination": "/elsewhere"}
                    if fault in ("overlap-after-backup", "overlap-at-resume") and state["status"] == "exited":
                        return {"Type": "bind", "Source": "/private", "Destination": "/elsewhere"}
                    if fault == "overlap-before-start" and state["status"] == "created":
                        return {"Type": "bind", "Source": "/private/source/child", "Destination": "/elsewhere"}
                    if (fault == "overlap-after-start" and state["id"] == NEW and state["status"] == "running"
                            or login == "shared-volume" and "login-check-phase" in calls):
                        return {"Type": "volume", "Name": "other-volume", "Source": "/private/source",
                                "Destination": "/elsewhere"}
                    if fault == "shared-sibling":
                        return {"Type": "bind", "Source": "/private/source-other", "Destination": "/elsewhere"}
                    return None

                if argv[:3] == ["docker", "container", "ls"]:
                    self.assertEqual(argv[3:], ["--all", "--quiet", "--no-trunc"])
                    return state["id"] + "\n" + (OTHER + "\n" if conflicting_mount() else "")
                if argv[:5] == ["docker", "container", "inspect", "--format", '[{{json .Id}},{{json .Mounts}}]']:
                    self.assertEqual(argv[5], state["id"])
                    rows = [[state["id"], [{"Type": "volume", "Name": PROJECT + "_happy_data",
                                            "Source": "/private/source", "Destination": "/var/lib/happy"}]]]
                    if conflicting_mount():
                        self.assertEqual(argv[6:], [OTHER])
                        rows.append([OTHER, [conflicting_mount()]])
                    return "".join(json.dumps(row) + "\n" for row in rows)
                if argv[:3] == ["docker", "container", "inspect"]:
                    self.assertEqual(argv[-1], state["id"])
                    calls.append("inspect")
                    if finalize_running == "epoch-drift" and calls.count("finalization-epoch") >= 2:
                        state["epoch"] = "2026-11-30T07:48:05Z"
                    if "finalization" in calls and argv[4] == MODULE.INSTALL.INSPECT_EPOCH:
                        calls.append("finalization-epoch")
                    if fault == "archive-refused-source-changed" and state["status"] == "exited":
                        state["changed"] = True
                    if state["id"] == OLD and state["status"] == "exited" and fault == "late-archive-replaced":
                        staged = archive.with_suffix(".replaced")
                        staged.write_bytes(b"not the original private archive")
                        staged.chmod(0o600)
                        staged.replace(archive)
                    return json.dumps({
                        "id": state["id"], "image": BEFORE if state["id"] == OLD else AFTER,
                        "user": "10001:10001", "project": PROJECT, "service": "happy",
                        "status": state["status"], "started_at": state["epoch"], "health": (
                            "unhealthy" if fault == "archive-refused-restart-unhealthy" and "resume-original" in calls
                            else "starting" if fault == "archive-refused-restart-wait" and calls[-2:] == ["resume-original", "inspect"]
                            else "starting" if fault == "target-starting" and calls[-3:] == ["start", "ps", "inspect"]
                            else "healthy" if state["status"] == "running" else None
                        ),
                        "mounts": [{"Type": "volume", "Name": PROJECT + "_happy_data",
                                    "Destination": "/var/lib/happy", "RW": True,
                                    "Source": "/private/source" if not state["changed"] else "/private/wrong",
                                    "Driver": "local"}],
                        "bindings": {f"{PORT}/tcp": [{"HostIp": "127.0.0.1", "HostPort": str(PORT)}]},
                        "actual": {"16666/tcp": None,
                                   f"{PORT}/tcp": [{"HostIp": "127.0.0.1", "HostPort": str(PORT)}],
                                   **({"8080/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8080"}]}
                                      if fault == "unexpected-publication" else {})},
                    })
                if argv[:3] == ["docker", "container", "start"]:
                    if argv[-1] == NEW:
                        self.assertEqual(argv, ["docker", "container", "start", NEW])
                        self.assertEqual(state["id"], NEW)
                        self.assertEqual(state["status"], "created")
                        calls.append("resume-created")
                        state["status"] = "running"
                        return NEW + "\n"
                    self.assertEqual(argv, ["docker", "container", "start", OLD])
                    self.assertEqual(state["id"], OLD)
                    self.assertEqual(state["status"], "exited")
                    self.assertFalse(state["changed"])
                    calls.append("resume-original")
                    state["status"] = "running"
                    return OLD + "\n"
                if argv[:2] == ["sh", str(root / "docker/cold-backup.sh")]:
                    calls.append("backup")
                    self.assertEqual(env["COMPOSE_FILE"], str(root / "docker/compose/source.yml"))
                    state["status"] = "exited" if fault != "backup-still-running" else "running"
                    state["changed"] = fault == "source-mount-changed"
                    if fault == "pin-changed-after-backup":
                        pin.write_text("operator edited during backup\n")
                    if fault in ("early-archive-damaged", "archive-refused-source-changed", "archive-refused-restart-unhealthy",
                                 "archive-refused-restart-wait", "overlap-at-resume"):
                        archive.write_bytes(b"wrong bytes after backup exited")
                    if fault == "archive-vanished":
                        archive.unlink()
                    return f"Private cold archive: {archive}\nSHA-256: {active_digest}\nCaptured instance remains stopped.\n"
                if argv[:2] == ["docker", "compose"]:
                    self.assertIn(str(root / "docker/compose/source.yml"), argv)
                    commands = [word for word in argv if word in ("ps", "config", "create", "start")]
                    self.assertEqual(len(commands), 1)
                    cmd = commands[0]
                    calls.append(cmd)
                    if cmd == "ps":
                        return state["id"] + "\n"
                    if cmd == "config":
                        override = Path(argv[argv.index("config") - 1]).read_text()
                        self.assertIn('build: !reset null', override)
                        self.assertIn(AFTER, override)
                        self.assertIn("pull_policy: never", override)
                        self.assertIn("platform: linux/amd64", override)
                        self.assertIn("external: true", override)
                        self.assertIn(PROJECT + "_happy_data", override)
                    if cmd == "create":
                        self.assertIn("--no-build", argv)
                        self.assertIn("never", argv)
                        state["id"], state["status"] = NEW, "created"
                        state["changed"] = fault == "target-mount-changed"
                    if cmd == "start":
                        if fault == "interrupted-before-start":
                            raise ValueError("fixture interruption")
                        self.assertEqual(state["status"], "created")
                        self.assertEqual(argv[-2:], ["start", "happy"])
                        self.assertNotIn("--wait", argv)
                        if managed:
                            self.assertEqual(pin.read_text(), before_pin)
                        if fault == "pin-changed-during-start":
                            pin.write_text("operator edited during start\n")
                        state["status"] = "running" if fault != "wait-unhealthy" else "exited"
                    return ""
                self.fail(f"unexpected command {argv}")

            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                if fault and fault not in ("target-starting", "shared-sibling"):
                    with self.assertRaises(ValueError):
                        if resume:
                            MODULE.upgrade(root, PROJECT, PORT, OLD, AFTER, apply=apply,
                                           restart_source_on_backup_refusal=True, execute=fake)
                        else:
                            MODULE.upgrade(root, PROJECT, PORT, OLD, AFTER, apply=apply, execute=fake)
                else:
                    MODULE.upgrade(root, PROJECT, PORT, OLD, AFTER, apply=apply, execute=fake)
            if finalize_running is not None:
                self.assertEqual(state["status"], "created")
                state["status"] = "running"
                started = state["epoch"]
                if finalize_running == "wrong-epoch":
                    started = "2026-11-30T07:48:10Z"
                elif finalize_running == "already-pinned":
                    pin.write_text(expected_pin(AFTER))
                elif finalize_running == "pin-changed":
                    pin.write_text("operator changed the override")
                elif finalize_running == "archive-changed":
                    archive.write_bytes(b"operator changed the archive")
                elif finalize_running == "not-running":
                    state["status"] = "exited"
                elif finalize_running == "mount-changed":
                    state["changed"] = True
                ready = root / f"docker-upgrade.local-{PROJECT}-{NEW}.json"
                calls.append("finalization")
                before = len(calls)
                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    def finalize():
                        MODULE.upgrade(root, PROJECT, PORT, OLD, AFTER, finalize_running=NEW,
                                       expect_started_at=started, execute=fake)
                    if finalize_running in ("ok", "already-pinned"):
                        finalize()
                        data = json.loads(ready.read_bytes())
                        self.assertEqual(data["startedAt"], started)
                        self.assertEqual(data["savedPin"], managed)
                        if managed:
                            self.assertEqual(pin.read_text(), expected_pin(AFTER))
                        else:
                            self.assertFalse(pin.exists())
                        with self.assertRaises(ValueError):
                            finalize()
                    else:
                        with self.assertRaises(ValueError):
                            finalize()
                        self.assertFalse(ready.exists())
                        if managed and finalize_running not in ("pin-changed",):
                            self.assertEqual(pin.read_text(), before_pin)
                return calls[before:], output.getvalue()

            if resume_created is not None:
                self.assertEqual(state["status"], "created")
                self.assertFalse((root / f"docker-upgrade.local-{PROJECT}-{NEW}.json").exists())
                intent = root / f"docker-upgrade-created.local-{PROJECT}-{NEW}.json"
                self.assertEqual(intent.stat().st_mode & 0o777, 0o600)
                if resume_created == "archive-changed":
                    archive.write_bytes(b"altered archive")
                elif resume_created == "pin-changed":
                    pin.write_text("operator changed the override")
                elif resume_created == "already-running":
                    state["status"] = "running"
                elif resume_created == "changed-mount":
                    state["changed"] = True
                elif resume_created == "changed-intent":
                    intent.write_bytes(intent.read_bytes() + b"\n")
                before = len(calls)
                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    def continue_upgrade():
                        MODULE.upgrade(root, PROJECT, PORT, OLD, AFTER, resume_created=NEW, execute=fake)
                    if resume_created == "ok":
                        continue_upgrade()
                        self.assertIsNotNone(MODULE.PIN.snapshot(root / f"docker-upgrade.local-{PROJECT}-{NEW}.json"))
                        if managed:
                            self.assertEqual(pin.read_text(), expected_pin(AFTER))
                        else:
                            self.assertFalse(pin.exists())
                        with self.assertRaises(ValueError):
                            continue_upgrade()  # not a second start
                    else:
                        if resume_created == "busy":
                            with intent.open("rb") as holder:
                                fcntl.flock(holder, fcntl.LOCK_EX | fcntl.LOCK_NB)
                                with self.assertRaises(BlockingIOError):
                                    continue_upgrade()
                        else:
                            with self.assertRaises(ValueError):
                                continue_upgrade()
                        self.assertFalse((root / f"docker-upgrade.local-{PROJECT}-{NEW}.json").exists())
                return calls[before:], output.getvalue()

            if login is not None:
                receipt = root / f"docker-upgrade.local-{PROJECT}-{NEW}.json"
                self.assertTrue(receipt.is_file())
                self.assertEqual(receipt.stat().st_mode & 0o777, 0o600)
                calls.append("login-check-phase")
                before = len(calls)
                if login == "wrong-mount":
                    state["changed"] = True
                if login == "changed-receipt":
                    receipt.write_bytes(receipt.read_bytes() + b"\n")
                strict_epoch = "2026-11-30T07:49:00Z"
                rule = {"kind": "tcp", "name": "prior-rule", "listen": "127.0.0.1:27271",
                        "target": "127.0.0.1:27272", "enabled": False}
                rule_path = root / "old-rule.json"
                opts = {}
                if login.startswith("rule-"):
                    rule_path.write_text(json.dumps(rule))
                    rule_path.chmod(0o644 if login == "rule-insecure" else 0o600)
                    opts["expect_tcp_rule"] = rule_path

                def read_credentials():
                    calls.append("operator-tty")
                    if login == "restarted-before-login":
                        state["epoch"] = strict_epoch
                    if login == "rule-edited-before":
                        rule_path.write_text(json.dumps(dict(rule, enabled=True)))
                    return b'{"username":"owned-fixture","password":"secret-fixture-only"}'

                def login_attempt(argv, *, env, timeout, payload):
                    calls.append("verify-admin")
                    self.assertEqual(argv, ["docker", "--host", "unix:///var/run/docker.sock",
                                            "container", "exec", "-i", NEW, "/usr/local/bin/happy",
                                            "owner-login-check", "--listen", f"127.0.0.1:{PORT}"])
                    expected = {"username": "owned-fixture", "password": "secret-fixture-only"}
                    if opts:
                        expected["tcpRule"] = rule
                    self.assertEqual(json.loads(payload), expected)
                    self.assertNotIn("secret-fixture-only", repr(env))
                    if login == "restarted-after-login":
                        state["epoch"] = strict_epoch
                    if login == "rule-edited-after":
                        rule_path.write_text(json.dumps(dict(rule, enabled=True)))
                    if opts and login != "rule-unconfirmed":
                        return b"owner_login_and_tcp_rule_verified_and_signed_out\n"
                    return b"owner_login_verified_and_signed_out\n" if login != "invalid" else b"unexpected\n"

                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    def verify():
                        MODULE.upgrade(root, PROJECT, PORT, OLD, AFTER, check_owner_login=NEW,
                                       execute=fake, read_credentials=read_credentials,
                                       execute_owner_login=login_attempt, **opts)
                    if login in ("ok", "rule-ok"):
                        verify()
                    else:
                        with self.assertRaises(ValueError):
                            verify()
                return calls[before:], output.getvalue()

            if managed:
                expected = {
                    "pin-edited": "operator config\n",
                    "pin-changed-after-backup": "operator edited during backup\n",
                    "pin-changed-during-start": "operator edited during start\n",
                }.get(fault, expected_pin(AFTER) if apply and fault in ("", "shared-sibling") else before_pin)
                self.assertEqual(pin.read_text(), expected)
                if fault == "pin-symlink":
                    self.assertTrue(pin.is_symlink())
                elif fault != "pin-public":
                    self.assertEqual(pin.stat().st_mode & 0o777, 0o600)
            else:
                self.assertFalse(pin.exists())
            self.assertFalse(list(root.glob(".happy-upgrade-pin-*")))
            if before_config:
                self.assertEqual(before_config["services"]["happy"]["image"], BEFORE)
                after_config = parsed_pin()  # new process; the temporary candidate override is gone
                if apply:
                    before_config["services"]["happy"]["image"] = AFTER
                self.assertEqual(after_config, before_config)
                self.assertTrue(after_config["volumes"]["happy_data"]["external"])
                self.assertEqual(after_config["volumes"]["happy_data"]["name"], PROJECT + "_happy_data")
                self.assertEqual(after_config["services"]["happy"]["ports"][0]["host_ip"], "127.0.0.1")
            return calls, output.getvalue()

    def test_upgrade_original_admin_session_on_exact_replacement(self):
        for managed in (True, False):
            with self.subTest(managed=managed):
                calls, output = self.scenario(apply=True, managed=managed, login="ok")
                self.assertEqual(calls.count("verify-admin"), 1)
                self.assertLess(calls.index("owner-mode"), calls.index("operator-tty"))
                self.assertIn("upgrade_owner_login_verified_and_signed_out", output)
                self.assertNotIn("secret-fixture-only", output)
                self.assertFalse({"backup", "create", "start"} & set(calls))

    def test_upgrade_login_refuses_wrong_target_stale_receipt_and_unverified_login(self):
        for fault in ("remote", "wrong-mount", "changed-receipt", "unenrolled",
                      "restarted-before-login", "restarted-after-login", "invalid"):
            with self.subTest(fault=fault):
                calls, output = self.scenario(apply=True, managed=True, login=fault)
                self.assertEqual(calls.count("verify-admin"), int(fault in ("restarted-after-login", "invalid")))
                self.assertEqual(calls.count("operator-tty"), int(fault in
                    ("restarted-before-login", "restarted-after-login", "invalid")))
                self.assertNotIn("upgrade_owner_login_verified_and_signed_out", output)
                self.assertFalse({"backup", "create", "start"} & set(calls))

    def test_upgrade_checks_original_owner_and_one_independently_recorded_rule(self):
        for outcome, credentials, attempt in (
                ("rule-ok", 1, 1), ("rule-insecure", 0, 0),
                ("rule-edited-before", 1, 0), ("rule-edited-after", 1, 1), ("rule-unconfirmed", 1, 1)):
            with self.subTest(outcome=outcome):
                calls, output = self.scenario(apply=True, managed=True, login=outcome)
                self.assertEqual(calls.count("operator-tty"), credentials)
                self.assertEqual(calls.count("verify-admin"), attempt)
                self.assertEqual("upgrade_owner_login_and_one_tcp_rule_verified_and_signed_out" in output,
                                 outcome == "rule-ok")
                self.assertFalse({"backup", "create", "start"} & set(calls))

    def test_tcp_rule_without_login_check_is_refused_before_engine_contact(self):
        with tempfile.TemporaryDirectory() as folder:
            with self.assertRaises(ValueError):
                MODULE.upgrade(Path(folder), PROJECT, PORT, OLD, AFTER, expect_tcp_rule=Path(folder) / "rule",
                               execute=lambda *a, **kw: self.fail("contacted Docker"))

    def test_finalize_after_start_preserves_container_and_current_start_epoch(self):
        for managed, result in ((False, "ok"), (True, "ok"), (True, "already-pinned")):
            with self.subTest(managed=managed, result=result):
                calls, output = self.scenario("interrupted-before-start", apply=True, managed=managed, finalize_running=result)
                self.assertFalse({"backup", "create", "start", "resume-created", "owner-mode"} & set(calls))
                self.assertIn("upgrade_container_ready", output)
                self.assertIn("account_login_not_checked", output)
                self.assertEqual("upgrade_override_saved" in output, managed and result == "ok")

    def test_finalize_refuses_different_start_epoch_or_recovery_evidence(self):
        for result in ("wrong-epoch", "epoch-drift", "not-running", "pin-changed", "mount-changed", "archive-changed"):
            with self.subTest(result=result):
                calls, output = self.scenario("interrupted-before-start", apply=True, managed=True, finalize_running=result)
                self.assertFalse({"backup", "create", "start", "resume-created", "owner-mode"} & set(calls))
                self.assertNotIn("upgrade_container_ready", output)

    def test_interrupted_upgrade_starts_only_the_original_created_replacement(self):
        for managed in (False, True):
            with self.subTest(managed=managed):
                calls, output = self.scenario("interrupted-before-start", apply=True, managed=managed, resume_created="ok")
                self.assertEqual(calls.count("resume-created"), 1)
                self.assertFalse({"backup", "create", "start"} & set(calls))
                self.assertIn("upgrade_container_ready", output)
                self.assertIn("account_login_not_checked", output)

    def test_interrupted_upgrade_never_starts_after_evidence_or_target_changes(self):
        for outcome in ("archive-changed", "pin-changed", "already-running", "changed-mount", "changed-intent", "busy"):
            with self.subTest(outcome=outcome):
                calls, output = self.scenario("interrupted-before-start", apply=True, managed=True, resume_created=outcome)
                self.assertFalse({"backup", "create", "start", "resume-created"} & set(calls))
                self.assertNotIn("upgrade_container_ready", output)

    def test_upgrade_refuses_foreign_volume_and_path_attachments_at_each_gate(self):
        for fault, expected in (
                ("shared-at-preflight", []),
                ("overlap-after-backup", ["backup"]),
                ("overlap-before-start", ["backup", "create"]),
                ("overlap-after-start", ["backup", "create", "start"])):
            with self.subTest(fault=fault):
                calls, output = self.scenario(fault, apply=True, managed=True)
                self.assertEqual([item for item in calls if item in ("backup", "create", "start")], expected)
                self.assertNotIn("upgrade_container_ready", output)
                self.assertNotIn("upgrade_login_receipt_saved", output)

    def test_upgrade_does_not_resume_original_with_new_foreign_attachment(self):
        calls, output = self.scenario("overlap-at-resume", apply=True, resume=True)
        self.assertIn("backup", calls)
        self.assertFalse({"create", "start", "resume-original"} & set(calls))
        self.assertNotIn("upgrade_refused_source_resumed", output)

    def test_upgrade_accepts_non_overlapping_sibling_bind(self):
        _, output = self.scenario("shared-sibling", apply=True, managed=True)
        self.assertIn("upgrade_container_ready", output)

    def test_upgrade_login_refuses_new_foreign_attachment_before_credentials(self):
        calls, output = self.scenario(apply=True, managed=True, login="shared-volume")
        self.assertNotIn("operator-tty", calls)
        self.assertNotIn("verify-admin", calls)
        self.assertNotIn("upgrade_owner_login_verified_and_signed_out", output)

    def test_plan_is_read_only(self):
        calls, output = self.scenario()
        self.assertEqual(calls, ["ps", "inspect", "image", "config"])
        self.assertIn("upgrade_plan_verified", output)
        self.assertNotIn("upgrade_container_ready", output)

    def test_apply_makes_durable_backup_then_creates_checks_and_starts(self):
        calls, output = self.scenario(apply=True)
        self.assertEqual(calls, ["ps", "inspect", "image", "config", "backup", "ps",
                                 "inspect", "create", "ps", "inspect", "ps", "inspect", "start", "ps", "inspect", "ps", "inspect"])
        self.assertLess(output.index("SHA-256:"), output.index("upgrade_login_receipt_saved"))
        self.assertLess(output.index("upgrade_login_receipt_saved"), output.index("upgrade_container_ready"))
        self.assertIn("account_login_not_checked", output)

    def test_managed_install_pin_tracks_healthy_upgrade_for_later_compose_commands(self):
        _, output = self.scenario(apply=True, managed=True)
        self.assertLess(output.index("upgrade_override_saved"), output.index("upgrade_container_ready"))

    def test_managed_preview_does_not_change_pin(self):
        _, output = self.scenario(managed=True)
        self.assertNotIn("upgrade_override_saved", output)

    def test_unsafe_managed_pin_stops_before_backup(self):
        for fault in ("pin-edited", "pin-symlink", "pin-public"):
            with self.subTest(fault=fault):
                calls, output = self.scenario(fault=fault, managed=True, apply=True)
                self.assertNotIn("backup", calls)
                self.assertNotIn("upgrade_container_ready", output)

    def test_managed_pin_changed_during_backup_stops_before_recreation(self):
        calls, output = self.scenario(fault="pin-changed-after-backup", managed=True, apply=True)
        self.assertIn("backup", calls)
        self.assertNotIn("create", calls)
        self.assertNotIn("upgrade_container_ready", output)

    def test_unhealthy_or_concurrently_edited_managed_pin_is_not_replaced(self):
        for fault in ("wrong-backup-digest", "wait-unhealthy", "pin-changed-during-start"):
            with self.subTest(fault=fault):
                _, output = self.scenario(fault=fault, managed=True, apply=True)
                self.assertNotIn("upgrade_override_saved", output)
                self.assertNotIn("upgrade_container_ready", output)

    def test_archive_must_match_reported_digest_and_have_state_before_recreate(self):
        for fault in ("wrong-backup-digest", "missing-state", "early-archive-damaged", "late-archive-replaced"):
            with self.subTest(fault=fault):
                calls, output = self.scenario(fault=fault, apply=True)
                self.assertIn("backup", calls)
                self.assertNotIn("create", calls)
                self.assertNotIn("start", calls)
                self.assertNotIn("upgrade_container_ready", output)
                self.assertNotIn("upgrade_backup_verified", output)

    def test_backup_refusal_can_restart_only_original_when_explicitly_enabled(self):
        calls, output = self.scenario(fault="early-archive-damaged", apply=True, resume=True)
        self.assertEqual(calls.count("resume-original"), 1)
        self.assertNotIn("create", calls)
        self.assertNotIn("start", calls)
        self.assertIn("upgrade_refused_source_resumed", output)
        self.assertIn("account_login_not_checked", output)
        self.assertNotIn("upgrade_container_ready", output)

    def test_backup_refusal_can_resume_when_reported_archive_disappears(self):
        calls, output = self.scenario(fault="archive-vanished", apply=True, resume=True)
        self.assertEqual(calls.count("resume-original"), 1)
        self.assertNotIn("create", calls)
        self.assertIn("upgrade_refused_source_resumed", output)

    def test_original_reports_resume_only_after_health_turns_green(self):
        with patch.object(MODULE.MOUNT.time, "sleep") as wait:
            calls, output = self.scenario(fault="archive-refused-restart-wait", apply=True, resume=True)
            wait.assert_called_once()
        self.assertEqual(calls[-4:], ["resume-original", "inspect", "inspect", "ps"])
        self.assertIn("upgrade_refused_source_resumed", output)

    def test_opt_in_without_apply_refuses_before_contacting_docker(self):
        with self.assertRaises(ValueError):
            MODULE.upgrade(ROOT, PROJECT, PORT, OLD, AFTER, restart_source_on_backup_refusal=True,
                           execute=lambda *a, **kw: self.fail("preview contacted Docker"))

    def test_started_but_unhealthy_source_is_not_reported_resumed(self):
        calls, output = self.scenario(fault="archive-refused-restart-unhealthy", apply=True, resume=True)
        self.assertEqual(calls.count("resume-original"), 1)
        self.assertNotIn("create", calls)
        self.assertNotIn("upgrade_refused_source_resumed", output)

    def test_backup_refusal_never_resumes_changed_mount(self):
        calls, output = self.scenario(fault="archive-refused-source-changed", apply=True, resume=True)
        self.assertIn("backup", calls)
        self.assertNotIn("resume-original", calls)
        self.assertNotIn("create", calls)
        self.assertNotIn("upgrade_refused_source_resumed", output)

    def test_opt_in_does_not_undo_started_upgrade(self):
        calls, output = self.scenario(fault="wait-unhealthy", apply=True, resume=True)
        self.assertIn("create", calls)
        self.assertIn("start", calls)
        self.assertNotIn("resume-original", calls)
        self.assertNotIn("upgrade_refused_source_resumed", output)

    def test_candidate_mismatch_never_stops_existing_service(self):
        calls, output = self.scenario(fault="wrong-candidate", apply=True)
        self.assertNotIn("backup", calls)
        self.assertNotIn("create", calls)
        self.assertEqual(output, "")

    def test_published_extra_endpoint_is_rejected_but_unbound_expose_is_not(self):
        calls, output = self.scenario(fault="unexpected-publication", apply=True)
        self.assertNotIn("backup", calls)
        self.assertEqual(output, "")

    def test_source_must_be_stopped_on_unchanged_mount_before_recreate(self):
        for fault in ("source-mount-changed", "backup-still-running"):
            with self.subTest(fault=fault):
                calls, output = self.scenario(fault=fault, apply=True)
                self.assertIn("SHA-256:", output)
                self.assertNotIn("create", calls)
                self.assertNotIn("start", calls)

    def test_changed_target_mount_refuses_to_start_and_keeps_backup(self):
        calls, output = self.scenario(fault="target-mount-changed", apply=True)
        self.assertIn("create", calls)
        self.assertNotIn("start", calls)
        self.assertIn("SHA-256:", output)
        self.assertNotIn("upgrade_container_ready", output)

    def test_upgrade_waits_for_exact_started_target_to_be_healthy(self):
        with patch.object(MODULE.MOUNT.time, "sleep") as wait:
            calls, output = self.scenario(fault="target-starting", apply=True)
            wait.assert_called_once()
        self.assertIn("upgrade_container_ready", output)
        self.assertEqual(calls.count("start"), 1)

    def test_health_is_checked_after_start_no_auto_rollback(self):
        calls, output = self.scenario(fault="wait-unhealthy", apply=True)
        self.assertIn("start", calls)
        self.assertEqual(calls.count("create"), 1)
        self.assertIn("SHA-256:", output)
        self.assertNotIn("upgrade_container_ready", output)


if __name__ == "__main__":
    unittest.main()
