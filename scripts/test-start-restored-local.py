"""Isolated restore start contract, with optional real Compose configuration parser."""
import argparse
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import shutil
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("restore_start", ROOT / "docker/start-restored-local.py")
SOURCE, TARGET, FOREIGN = "a" * 64, "b" * 64, "e" * 64
IMAGE = "sha256:" + "c" * 64
SUFFIX = "d" * 32
SOURCE_VOLUME, VOLUME = "existing_happy_data", "happy-restore-" + SUFFIX
PROJECT, PORT = "restore-check", 23365
SOURCE_MOUNT, RESTORE_MOUNT = "/private/source", "/private/restore"


class RestoreStart(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = importlib.util.module_from_spec(SPEC)
        SPEC.loader.exec_module(cls.mod)

    def scenario(self, fault="", apply=False, resume_fault=None, owner_result=None, owner_fault="", archive_fault=None,
                 login_result=None, with_rule=False):
        events = []
        state = ""
        interrupted = False
        changed = False
        binding = {f"{PORT}/tcp": [{"HostIp": "127.0.0.1", "HostPort": str(PORT)}]}
        options = argparse.Namespace(source_container=SOURCE, source_volume=SOURCE_VOLUME,
                                     restore_volume=VOLUME, image=IMAGE, project=PROJECT, port=PORT)
        payload = b'{"username":"private-fixture","password":"private-fixture-secret"}'
        rule = {"kind": "tcp", "name": "private-rule", "listen": "127.0.0.1:23366",
                "target": "127.0.0.1:23367", "enabled": False}
        local_socket = "unix:///var/run/docker.sock"

        def prompt():
            nonlocal changed
            events.append("prompt")
            if owner_fault == "changed-while-prompted":
                changed = True
            if owner_fault == "changed-rule":
                Path(options.expect_tcp_rule).write_text("{}")
            return payload

        def login(argv, *, env, timeout, payload: bytes):
            nonlocal changed
            self.assertEqual(argv, ["docker", "--host", local_socket, "container", "exec", "-i", TARGET,
                                    "/usr/local/bin/happy", "owner-login-check", "--listen", f"127.0.0.1:{PORT}"])
            self.assertEqual(json.loads(payload),
                             {"username": "private-fixture", "password": "private-fixture-secret",
                              **({"tcpRule": rule} if with_rule else {})})
            self.assertNotIn("private-fixture", str(env))
            self.assertEqual(timeout, 20)
            changed = True
            events.append("login")
            return login_result

        def runner(argv, *, env, timeout):
            nonlocal state, interrupted, changed
            self.assertEqual(env["COMPOSE_PROJECT_NAME"], PROJECT)
            self.assertEqual(env["COMPOSE_DISABLE_ENV_FILE"], "1")
            self.assertEqual(env["HAPPY_RESTORE_VOLUME"], VOLUME)
            self.assertEqual(env["HAPPY_RESTORE_IMAGE"], IMAGE)
            self.assertNotIn("COMPOSE_PROFILES", env)
            if argv[:3] == ["docker", "context", "inspect"]:
                return json.dumps("ssh://foreign-host" if owner_fault == "remote" else local_socket)
            pinned = argv[:3] == ["docker", "--host", local_socket]
            if pinned:
                argv = ["docker", *argv[3:]]
            if argv[:3] == ["docker", "image", "inspect"]:
                return json.dumps([IMAGE, "10001:10001", "linux", "amd64", ["/usr/local/bin/happy"]])
            if argv[:3] == ["docker", "volume", "inspect"]:
                self.assertEqual(argv[-1], VOLUME)
                labels = {"org.happy.restore-run": SUFFIX} if fault != "unlabeled" else {}
                return json.dumps([VOLUME, "local", "local", labels,
                                   SOURCE_MOUNT if fault == "same-mount" else SOURCE_MOUNT + "/nested" if fault == "source-mount-parent" else RESTORE_MOUNT,
                                   {"o":"bind"} if fault == "bind-volume" else None, "2026-11-29T14:01:00Z" if changed and resume_fault == "new-volume" else "2026-11-29T14:00:00Z"])
            if argv[:3] == ["docker", "container", "exec"]:
                self.assertTrue(pinned)
                self.assertEqual(argv, ["docker", "container", "exec", TARGET, "/usr/local/bin/happy",
                                        "owner-enrollment-status", "--listen", f"127.0.0.1:{PORT}"])
                self.assertEqual(timeout, 5)
                events.append("owner-status")
                if login_result is not None:
                    changed = owner_fault == "restart-before-prompt"
                    return owner_result if owner_result is not None else "owner_enrolled_login_not_checked\n"
                changed = True
                return owner_result
            if argv[:3] == ["docker", "container", "inspect"]:
                if argv[4] == self.mod.ATTACHMENTS:
                    def entries(cid):
                        if cid == FOREIGN:
                            paths = {"bind-parent": "/private", "bind-child": RESTORE_MOUNT + "/private",
                                     "secondary-volume": RESTORE_MOUNT, "malformed-mount-path": "/private/../restore",
                                     "bind-after-create": RESTORE_MOUNT, "same-prefix": RESTORE_MOUNT + "-other"}
                            return [{"Type": "volume" if fault == "secondary-volume" else "bind",
                                     "Name": "foreign_data" if fault == "secondary-volume" else "",
                                     "Source": paths[fault], "Destination": "/data"}]
                        is_restore = (cid == TARGET or fault == "attached" or fault == "second-consumer" and state
                                      or changed and resume_fault == "second-consumer")
                        return [{"Type": "volume", "Name": VOLUME if is_restore else SOURCE_VOLUME,
                                 "Source": RESTORE_MOUNT if is_restore else SOURCE_MOUNT,
                                 "Destination": "/var/lib/happy"}]
                    return "\n".join(json.dumps([cid, entries(cid)]) for cid in argv[5:])
                target = argv[-1] == TARGET
                if not target:
                    self.assertEqual(argv[-1], SOURCE)
                events.append("inspect-" + state if target else "source")
                runtime_fault = resume_fault if changed else owner_fault if pinned else ""
                cmd = ["-data", "/var/lib/happy", "-listen", f"127.0.0.1:{PORT}",
                       "-container-bind", f"0.0.0.0:{PORT}", "-password-policy",
                       "/var/lib/happy/password-policy.json"]
                health = ["CMD", "/usr/local/bin/happy", "-healthcheck", "-listen", f"127.0.0.1:{PORT}"]
                entrypoint = ["/usr/local/bin/happy"]
                if not target or runtime_fault == "runtime-entrypoint":
                    entrypoint = ["/bin/legacy"]
                if not target or runtime_fault == "runtime-command":
                    cmd = ["-offline"]
                if not target or runtime_fault == "runtime-healthcheck":
                    health = ["CMD", "/bin/true"]

                self.assertIn('index .HostConfig "Mounts"', argv[4])
                opts = {"NoCopy": False, "Subpath": ""}
                if (not target and fault == "source-subpath" or target and
                        (fault == "target-subpath" or runtime_fault == "resume-subpath" or
                         archive_fault == "late-subpath" and "readback" in events)):
                    opts["Subpath"] = "other"
                raw = [{"Type": "volume", "Target": "/var/lib/happy",
                        "Source": VOLUME if target else SOURCE_VOLUME, "VolumeOptions": opts}]
                if target and fault == "wrong-raw-name": raw[0]["Source"] = SOURCE_VOLUME
                if target and fault == "unknown-option": opts["SubPath"] = "other"
                if target and fault == "nocopy": opts["NoCopy"] = True
                if target and fault == "mapped": opts["DriverConfig"] = {"Name": "local", "Options": {"o": "bind"}}
                if target and fault == "bad-options": raw[0]["VolumeOptions"] = []
                if target and fault == "legacy": raw = None
                return json.dumps({
                    "specs": raw,
                    "id": TARGET if target else SOURCE,
                    "image": IMAGE, "project": PROJECT if target or fault == "source-project" else "existing",
                    "service": "happy", "user": "10001:10001", "status": state if target else "running",
                    "started_at": ("2026-11-29T14:02:00.123456789Z" if changed and owner_fault in ("restarted", "changed-while-prompted", "restart-before-prompt")
                                   else "2026-11-29T14:01:00.123456789Z"),
                    "bindings": binding,
                    "entrypoint": entrypoint, "command": cmd, "healthcheck_test": health,
                    "actual": {**binding, **({"17777/tcp": []} if fault == "extra-port" else {})},
                    "health": ("unhealthy" if fault == "unhealthy" else
                               "starting" if fault == "starting" and events.count("inspect-running") == 1 else "healthy"),
                    "mounts": [{"Type":"volume", "Destination":"/var/lib/happy", "RW":True, "Driver":"local",
                                "Name": VOLUME if target else SOURCE_VOLUME,
                                "Source": RESTORE_MOUNT if target and fault != "target-mount" else SOURCE_MOUNT}],
                })
            if argv[:3] == ["docker", "container", "ls"]:
                self.assertIn("--all", argv)
                foreign = fault in ("bind-parent", "bind-child", "secondary-volume", "malformed-mount-path", "same-prefix") or fault == "bind-after-create" and state
                return SOURCE + "\n" + (TARGET + "\n" if state else "") + (FOREIGN + "\n" if foreign else "")
            if argv[:3] == ["docker", "container", "start"]:
                self.assertEqual(argv[-1], TARGET)
                self.assertEqual(state, "created")
                events.append("start")
                if resume_fault is not None and not interrupted:
                    interrupted = True
                    raise subprocess.TimeoutExpired(argv, timeout)
                state = "running"
                return TARGET + "\n"
            if argv[:2] == ["docker","compose"]:
                action, = (word for word in argv if word in ("config", "ps", "create"))
                events.append(action)
                if action == "config":
                    parser = os.environ.get("HAPPY_COMPOSE_PARSER")
                    if parser and not fault and resume_fault != "config-changed":
                        return subprocess.run([parser, *argv[2:]], env=env, check=True, text=True,
                                              capture_output=True, timeout=timeout).stdout
                    return json.dumps({"services":{"happy":{
                        "image":IMAGE, "pull_policy":"never", "user":"10001:10001", "read_only":True,
                        "command": ["-data", "/var/lib/happy", "-listen", f"127.0.0.1:{PORT}",
                                    "-container-bind", f"0.0.0.0:{PORT}", "-password-policy",
                                    "/var/lib/happy/password-policy.json"],
                        "healthcheck": {"test": ["CMD", "/usr/local/bin/happy", "-healthcheck",
                                                 "-listen", f"127.0.0.1:{PORT}"]},
                        "ports":[{"host_ip":"127.0.0.1","published":str(PORT),"target":PORT,"protocol":"tcp"}],
                        "volumes":[{"type":"volume","source":"happy_data","target":"/var/lib/happy"}],
                        "init": not (changed and resume_fault == "config-changed"),
                    }}, "volumes":{"happy_data":{"external":True,"name":SOURCE_VOLUME if fault == "unsafe" else VOLUME}}})
                if action == "ps":
                    return "foreign\n" if fault == "existing-project" else (TARGET + "\n" if state else "")
                if action == "create":
                    self.assertEqual(argv[-5:], ["create", "--no-build", "--pull", "never", "happy"])
                    self.assertFalse(state)
                    state = "created"
                return ""
            self.fail(f"Unexpected operation: {argv}")

        output = io.StringIO()
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(output), patch.object(self.mod.MOUNT.time, "sleep") as wait:
            work = Path(tmp)
            (work / "docker/compose/compat").mkdir(parents=True)
            for name in ("docker/compose/source.yml", "docker/compose/compat/restore.yml"):
                shutil.copyfile(ROOT / name, work / name)
            if archive_fault is not None:
                options.archive = str(work / "fixture.tar.gz")
                options.sha256 = "1" * 64
                expected = {"state.json": ("file", 1, "hash")}
                def recheck(*args, env):
                    self.assertEqual(env["COMPOSE_PROJECT_NAME"], PROJECT)
                    self.assertEqual(args[:3], (options.archive, options.sha256, IMAGE))
                    self.assertEqual(args[3], VOLUME)
                    self.assertEqual(state, "created")
                    events.append("readback")
                    if archive_fault == "wrong-bytes":
                        raise ValueError
                    return expected
                with patch.object(self.mod.RESTORE, "checked_archive_inventory", return_value=expected) as parse, patch.object(
                        self.mod.RESTORE, "recheck_restored_volume", side_effect=recheck) as verify:
                    if archive_fault == "too-long":
                        with self.assertRaises(ValueError):
                            self.mod.start_restored(work, options, apply=apply, execute=runner)
                        self.assertFalse((work / f"docker-restore-start.local-{PROJECT}.json").exists())
                        verify.assert_not_called()
                        return events, output.getvalue()
                    if archive_fault in ("resume", "already-running", "missing-pin"):
                        interrupted = False
                        resume_fault = "created"
                        with self.assertRaises(subprocess.TimeoutExpired):
                            self.mod.start_restored(work, options, apply=True, execute=runner)
                        events.clear()
                        if archive_fault == "already-running":
                            state = "running"
                        if archive_fault == "missing-pin":
                            options.archive = options.sha256 = None
                            with self.assertRaises(ValueError):
                                self.mod.start_restored(work, options, apply=True, resume_start=True, execute=runner)
                        else:
                            self.mod.start_restored(work, options, apply=True, resume_start=True, execute=runner)
                    elif archive_fault in ("wrong-bytes", "late-subpath"):
                        with self.assertRaises(ValueError):
                            self.mod.start_restored(work, options, apply=True, execute=runner)
                    else:
                        self.mod.start_restored(work, options, apply=(archive_fault != "preview"), execute=runner)
                    self.assertEqual(verify.call_count, 0 if archive_fault == "preview" else 2 if archive_fault == "resume" else 1)
                    self.assertGreaterEqual(parse.call_count, int(archive_fault == "preview"))
            elif login_result is not None:
                self.mod.start_restored(work, options, apply=True, execute=runner)
                if with_rule:
                    expected = work / "known-tcp.json"
                    expected.write_text(json.dumps(rule))
                    expected.chmod(0o644 if owner_fault == "rule-perms" else 0o600)
                    options.expect_tcp_rule = str(expected)
                receipt = work / f"docker-restore-start.local-{PROJECT}.json"
                original = receipt.read_bytes()
                events.clear()
                output.truncate(0)
                output.seek(0)
                with patch.dict(os.environ, {"DOCKER_HOST": "", "DOCKER_CONTEXT": ""}):
                    args = dict(check_owner_login=True, execute=runner, read_credentials=prompt, execute_owner_login=login)
                    if owner_fault:
                        with self.assertRaises(ValueError):
                            self.mod.start_restored(work, options, **args)
                    else:
                        self.assertTrue(self.mod.start_restored(work, options, **args))
                self.assertEqual(receipt.read_bytes(), original)
            elif owner_result is not None:
                self.mod.start_restored(work, options, apply=True, execute=runner)
                receipt = work / f"docker-restore-start.local-{PROJECT}.json"
                original_receipt = receipt.read_bytes()
                events.clear()
                output.truncate(0)
                output.seek(0)
                if owner_fault == "missing":
                    receipt.unlink()
                if owner_fault == "starting":
                    state = "created"
                if owner_fault:
                    with self.assertRaises(ValueError):
                        self.mod.start_restored(work, options, check_owner_status=True, execute=runner)
                else:
                    ok = self.mod.start_restored(work, options, check_owner_status=True, execute=runner)
                    self.assertIs(ok, owner_result == "owner_enrolled_login_not_checked\n")
                if owner_fault != "missing":
                    self.assertEqual(receipt.read_bytes(), original_receipt)
            elif resume_fault is not None:
                with self.assertRaises(subprocess.TimeoutExpired):
                    self.mod.start_restored(work, options, apply=True, execute=runner)
                receipt = work / f"docker-restore-start.local-{PROJECT}.json"
                self.assertTrue(receipt.is_file(), "missing durable pre-start receipt")
                self.assertEqual(receipt.stat().st_mode & 0o777, 0o600)
                self.assertNotIn("restore_container_ready", output.getvalue())
                changed = True
                if resume_fault in ("already-running", "runtime-entrypoint", "runtime-command", "runtime-healthcheck"):
                    state = "running"
                elif resume_fault == "exited":
                    state = "exited"
                elif resume_fault == "tampered":
                    receipt.write_bytes(receipt.read_bytes()[:-1])
                elif resume_fault == "missing":
                    receipt.unlink()
                before = len(events)
                output.truncate(0)
                output.seek(0)
                if resume_fault in ("new-volume", "second-consumer", "exited", "tampered", "missing", "config-changed",
                                    "runtime-entrypoint", "runtime-command", "runtime-healthcheck", "resume-subpath"):
                    with self.assertRaises(ValueError):
                        self.mod.start_restored(work, options, apply=True, resume_start=True, execute=runner)
                else:
                    self.mod.start_restored(work, options, resume_start=True, execute=runner)
                    self.assertNotIn("start", events[before:])
                    self.mod.start_restored(work, options, apply=True, resume_start=True, execute=runner)
                events = events[before:]
            elif fault and fault not in ("starting", "same-prefix", "legacy"):
                with self.assertRaises(ValueError):
                    self.mod.start_restored(work, options, apply=apply, execute=runner)
            else:
                self.mod.start_restored(work, options, apply=apply, execute=runner)
            if fault == "starting":
                wait.assert_called_once()
        return events, output.getvalue()

    def test_restore_requires_whole_source_and_target(self):
        for fault in ("source-subpath", "target-subpath", "wrong-raw-name", "unknown-option", "bad-options",
                      "nocopy", "mapped"):
            with self.subTest(fault=fault):
                events, output = self.scenario(fault=fault, apply=True)
                if fault == "source-subpath":
                    self.assertNotIn("create", events)
                self.assertNotIn("restore_start_receipt_saved", output)
                self.assertNotIn("start", events)
        self.assertIn("start", self.scenario(fault="legacy", apply=True)[0])

    def test_restore_rechecks_whole_volume_before_start(self):
        for args in (dict(archive_fault="late-subpath"), dict(resume_fault="resume-subpath")):
            with self.subTest(args=args):
                events, output = self.scenario(apply=True, **args)
                self.assertNotIn("start", events)
                self.assertNotIn("restore_container_ready", output)

    def test_restore_login_requires_current_enrollment_before_prompt(self):
        enrolled = "owner_enrolled_login_not_checked\n"
        for fault, status in (("bootstrap", "owner_enrollment_required\n"),
                              ("recovery", "owner_recovery_required\n"),
                              ("unknown", enrolled + "extra\n"), ("empty", ""),
                              ("restart-before-prompt", enrolled), ("", enrolled)):
            with self.subTest(fault=fault):
                events, output = self.scenario(owner_result=status, owner_fault=fault,
                                               login_result=b"owner_login_verified_and_signed_out\n")
                observed = [e for e in events if e in ("owner-status", "prompt", "login", "create", "start")]
                self.assertEqual(observed, ["owner-status"] if fault else ["owner-status", "prompt", "login"])
                self.assertEqual("restored_owner_login_verified_and_signed_out" in output, not fault)

    def test_explicit_original_owner_login_pins_container_and_closes_its_session(self):
        ok = b"owner_login_verified_and_signed_out\n"
        for fault, result, prompt, login in (
            ("", ok, True, True), ("bad-receipt", b"login failed\n", True, True),
            ("remote", ok, False, False), ("changed-while-prompted", ok, True, False),
            ("restarted", ok, True, True),
        ):
            with self.subTest(fault=fault):
                events, output = self.scenario(owner_fault=fault, login_result=result)
                self.assertEqual(events.count("prompt"), int(prompt))
                self.assertEqual(events.count("login"), int(login))
                self.assertNotIn("start", events)
                self.assertNotIn("create", events)
                self.assertNotIn("private-fixture", output)
                self.assertEqual("restored_owner_login_verified_and_signed_out" in output, not fault)

    def test_optional_tcp_rule_is_bound_to_the_private_expectation(self):
        ok = b"owner_login_and_tcp_rule_verified_and_signed_out\n"
        for fault, result, prompt, login in (
            ("", ok, True, True), ("rule-perms", ok, False, False),
            ("changed-rule", ok, True, False),
            ("login-only", b"owner_login_verified_and_signed_out\n", True, True),
        ):
            with self.subTest(fault=fault):
                events, output = self.scenario(owner_fault=fault, login_result=result, with_rule=True)
                self.assertEqual(events.count("prompt"), int(prompt))
                self.assertEqual(events.count("login"), int(login))
                self.assertNotIn("private-rule", output)
                self.assertEqual("restored_owner_login_and_one_tcp_rule_verified_and_signed_out" in output, not fault)

    def test_restore_refuses_foreign_paths_that_alias_the_restored_volume(self):
        for fault in ("bind-parent", "bind-child", "secondary-volume", "malformed-mount-path", "source-mount-parent"):
            with self.subTest(fault=fault):
                events, output = self.scenario(fault, apply=True)
                self.assertNotIn("create", events)
                self.assertNotIn("start", events)
                self.assertNotIn("restore_container_ready", output)

    def test_restore_rechecks_aliases_after_creation_without_starting(self):
        events, output = self.scenario("bind-after-create", apply=True)
        self.assertIn("create", events)
        self.assertNotIn("start", events)
        self.assertNotIn("restore_start_receipt_saved", output)

    def test_restore_accepts_a_foreign_sibling_with_a_shared_name_prefix(self):
        events, output = self.scenario("same-prefix", apply=True)
        self.assertEqual(events.count("start"), 1)
        self.assertIn("restore_container_ready", output)

    def test_preview_does_not_create_or_start(self):
        events, output = self.scenario()
        self.assertNotIn("create", events)
        self.assertNotIn("start", events)
        self.assertIn("restore_start_plan_verified", output)

    def test_apply_checks_restored_mount_before_start_and_allows_health_wait(self):
        for fault in ("", "starting"):
            with self.subTest(fault=fault):
                events, output = self.scenario(fault, apply=True)
                self.assertLess(events.index("inspect-created"), events.index("start"))
                self.assertIn("restore_container_ready", output)
                self.assertIn("account_login_and_archive_bytes_not_checked", output)

    def test_refuses_source_retargeted_or_nonexclusive_fresh_volume(self):
        for fault in ("unlabeled", "bind-volume", "same-mount", "source-project", "existing-project", "attached", "unsafe"):
            with self.subTest(fault=fault):
                events, output = self.scenario(fault, apply=True)
                self.assertNotIn("create", events)
                self.assertNotIn("restore_container_ready", output)

    def test_resume_recovers_only_exact_receipted_target(self):
        for fault in ("created", "already-running"):
            with self.subTest(fault=fault):
                events, output = self.scenario(resume_fault=fault)
                self.assertNotIn("create", events)
                self.assertEqual(events.count("start"), int(fault == "created"))
                self.assertIn("restore_resume_plan_verified", output)
                self.assertIn("account_login_and_archive_bytes_not_checked", output)

    def test_resume_refuses_replaced_volume_extra_consumer_and_unusable_target(self):
        for fault in ("new-volume", "second-consumer", "exited", "tampered", "missing", "config-changed"):
            with self.subTest(fault=fault):
                events, output = self.scenario(resume_fault=fault)
                self.assertNotIn("create", events)
                self.assertNotIn("start", events)
                self.assertNotIn("restore_container_ready", output)

    def test_restore_rejects_runtime_custody_drift_before_readiness_or_owner_probe(self):
        for mismatch in ("runtime-entrypoint", "runtime-command", "runtime-healthcheck"):
            with self.subTest(phase="resume", mismatch=mismatch):
                events, output = self.scenario(resume_fault=mismatch)
                self.assertNotIn("start", events)
                self.assertNotIn("restore_container_ready", output)
            with self.subTest(phase="status", mismatch=mismatch):
                events, output = self.scenario(owner_result="owner_enrolled_login_not_checked\n",
                                               owner_fault=mismatch)
                self.assertNotIn("owner-status", events)
                self.assertNotIn("owner_enrolled_login_not_checked", output)
            with self.subTest(phase="login", mismatch=mismatch):
                events, output = self.scenario(login_result=b"owner_login_verified_and_signed_out\n",
                                               owner_fault=mismatch)
                self.assertNotIn("prompt", events)
                self.assertNotIn("login", events)
                self.assertNotIn("restored_owner_login_verified", output)

    def test_restored_owner_status_reports_enrolled_bootstrap_and_recovery_distinctly(self):
        for status in ("owner_enrolled_login_not_checked", "owner_enrollment_required", "owner_recovery_required"):
            with self.subTest(status=status):
                events, output = self.scenario(owner_result=status + "\n")
                self.assertEqual(output, status + "\n")
                self.assertEqual(events.count("owner-status"), 1)
                self.assertGreaterEqual(events.count("inspect-running"), 2)
                self.assertNotIn("create", events)
                self.assertNotIn("start", events)

    def test_restored_owner_status_refuses_unknown_results_restart_and_unstartable_target(self):
        for fault in ("restarted", "invalid", "missing", "starting"):
            with self.subTest(fault=fault):
                result = "untrusted process output\n" if fault == "invalid" else "owner_enrolled_login_not_checked\n"
                events, output = self.scenario(owner_result=result, owner_fault=fault)
                self.assertEqual(output, "")
                self.assertEqual("owner-status" in events, fault in ("restarted", "invalid"))
                self.assertNotIn("create", events)
                self.assertNotIn("start", events)

    def test_owner_status_refuses_remote_before_container_or_engine_work(self):
        events, output = self.scenario(owner_result="owner_enrolled_login_not_checked\n", owner_fault="remote")
        self.assertEqual(events, [])
        self.assertEqual(output, "")

    def test_owner_status_cannot_be_combined_with_mutating_or_resume_modes(self):
        for args in ({"apply": True}, {"resume_start": True}):
            with self.subTest(args=args), self.assertRaises(ValueError):
                self.mod.start_restored(ROOT, argparse.Namespace(), check_owner_status=True, **args)

    def test_cli_uses_nonzero_status_when_no_enrolled_owner_is_verified(self):
        argv = ["start-restored-local.py", "--source-container", SOURCE, "--source-volume", SOURCE_VOLUME,
                "--restore-volume", VOLUME, "--image", IMAGE, "--project", PROJECT, "--port", str(PORT),
                "--check-owner-status"]
        for enrolled in (False, True):
            with self.subTest(enrolled=enrolled), patch.object(sys, "argv", argv), patch.object(
                    self.mod, "start_restored", return_value=enrolled) as check:
                self.assertEqual(self.mod.main(), 0 if enrolled else 1)
                self.assertTrue(check.call_args.kwargs["check_owner_status"])
                self.assertFalse(check.call_args.kwargs["apply"])

    def test_restore_refuses_oversized_receipt_before_preview_or_create(self):
        # Original fixture with a pinned cold archive: two mount paths
        # differing by one byte each take the receipt from 1023 to 1025.
        def roots(prefix):
            base = prefix + "space/" * 19 + "docker/volumes/"
            return patch.dict(globals(), SOURCE_MOUNT=base + SOURCE_VOLUME + "/_data",
                              RESTORE_MOUNT=base + VOLUME + "/_data")

        with roots("/ds/"):
            events, output = self.scenario(archive_fault="fresh")
            self.assertEqual(events.count("create"), 1)
            self.assertEqual(events.count("start"), 1)
            self.assertIn("restore_container_ready", output)
        for apply in (False, True):
            with self.subTest(apply=apply), roots("/srv/"):
                events, output = self.scenario(apply=apply, archive_fault="too-long")
                self.assertNotIn("create", events)
                self.assertNotIn("start", events)
                self.assertNotIn("restore_start_plan_verified", output)
                self.assertNotIn("restore_start_receipt_saved", output)

    def test_checked_archive_on_first_start_and_before_resuming_a_created_target(self):
        for case in ("fresh", "resume", "already-running", "preview", "wrong-bytes", "missing-pin"):
            with self.subTest(case=case):
                events, output = self.scenario(archive_fault=case)
                if case in ("fresh", "resume"):
                    self.assertLess(events.index("readback"), events.index("start"))
                    self.assertIn("restore_prestart_archive_bytes_verified", output)
                else:
                    self.assertNotIn("start", events)
                if case in ("preview", "wrong-bytes", "missing-pin"):
                    self.assertNotIn("restore_container_ready", output)

    def test_bad_mount_never_starts_and_unhealthy_or_extra_ports_never_report_ready(self):
        for fault in ("target-mount", "extra-port", "unhealthy", "second-consumer"):
            with self.subTest(fault=fault):
                events, output = self.scenario(fault, apply=True)
                self.assertNotIn("restore_container_ready", output)
                self.assertEqual("start" in events, fault in ("extra-port", "unhealthy"))


if __name__ == "__main__":
    unittest.main()
