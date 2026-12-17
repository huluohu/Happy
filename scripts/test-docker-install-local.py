"""Fresh local Compose installation contract against an isolated Engine model."""
import contextlib
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("install_local", ROOT / "docker/install-local.py")
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)
PROJECT, PORT = "happy-new", 16670
SYSTEM = "unix:///var/run/docker.sock"
ROOTLESS = f"unix:///run/user/{os.getuid()}/docker.sock"
CONTEXT = ["docker", "context", "inspect", "--format", "{{json .Endpoints.docker.Host}}"]
VOLUME = PROJECT + "_happy_data"
IMAGE, CONTAINER = "sha256:" + "a" * 64, "b" * 64


class InstallLocal(unittest.TestCase):
    @patch.dict(os.environ, {}, clear=True)
    def test_management_ports_rejected_before_engine_or_install(self):
        def unexpected(*args, **kwargs):
            self.fail("unsupported management port reached an installation side effect")

        with patch.object(MODULE, "save_private", unexpected), patch.object(tempfile, "TemporaryDirectory", unexpected):
            for port in (0, 1, 80, 443, 1023, 65536):
                for mode in ({}, {"apply": True}, {"resume_start": True},
                             {"check_owner_status": True}, {"check_owner_login": True}):
                    with self.subTest(port=port, mode=mode), self.assertRaises(ValueError):
                        MODULE.install(ROOT, PROJECT, port, IMAGE, execute=unexpected,
                                       read_credentials=unexpected, execute_owner_login=unexpected, **mode)

    @patch.dict(os.environ, {}, clear=True)
    def test_supported_management_ports_reach_local_image_inspection(self):
        class Inspected(Exception):
            pass

        def inspect(argv, *, env, timeout):
            if argv == CONTEXT:
                return json.dumps(SYSTEM)
            self.assertEqual(argv, ["docker", "--host", SYSTEM, "image", "inspect", "--format", MODULE.IMAGE_FIELDS, IMAGE])
            self.assertEqual(env["HAPPY_PORT"], str(port))
            raise Inspected

        for port in (1024, 16666, 65535):
            with self.subTest(port=port), self.assertRaises(Inspected):
                MODULE.install(ROOT, PROJECT, port, IMAGE, apply=True, execute=inspect)

    def test_cli_refuses_nonlocal_before_image_or_install(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            script = root / "docker/install-local.py"
            script.parent.mkdir()
            for name in ("install-local.py", "local-image-pin.py", "verify-restore-mount.py"):
                shutil.copyfile(ROOT / "docker" / name, script.parent / name)
            fake = root / "bin/docker"
            fake.parent.mkdir()
            fake.write_text('#!/bin/sh\nprintf "%s\\n" "$*" >> "$TRACE"\nprintf "%s\\n" "$ENDPOINT"\n')
            fake.chmod(0o700)
            trace = root / "trace"
            cli = [sys.executable, "-IB", str(script)]
            env = dict(PATH=str(fake.parent), TRACE=str(trace))
            result = subprocess.run(cli + ["--help"], env=env, capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 0)
            self.assertFalse(trace.exists())
            for flags in ([], ["--apply"], ["--resume-start"], ["--resume-start", "--apply"]):
                for endpoint, override in (("ssh://other", {}), ("tcp://127.0.0.1:2375", {}),
                        (f"unix:///run/user/{os.getuid()+1}/docker.sock", {}),
                        (SYSTEM, {"DOCKER_HOST": SYSTEM}), (SYSTEM, {"DOCKER_CONTEXT": "default"}),
                        (SYSTEM, {"DOCKER_CONFIG": str(root)})):
                    with self.subTest(flags=flags, endpoint=endpoint, override=override):
                        trace.write_text("")
                        result = subprocess.run(cli + ["--project", PROJECT, "--image", IMAGE, *flags],
                            env=dict(env, ENDPOINT=json.dumps(endpoint), **override), capture_output=True, timeout=5)
                        self.assertEqual(result.returncode, 1)
                        self.assertIn(b"install_refused_or_unverified", result.stderr)
                        self.assertEqual(trace.read_text().splitlines(),
                                         [] if override else [" ".join(CONTEXT[1:])])
                        self.assertFalse(list(root.glob("docker-*.local-*")))

    @patch.dict(os.environ, {}, clear=True)
    def test_bad_context_precedes_temporary_directory(self):
        def reject(argv, *, env, timeout):
            self.assertEqual(argv, CONTEXT)
            return json.dumps("ssh://other")
        with patch.object(tempfile, "TemporaryDirectory", side_effect=AssertionError):
            for mode in ({}, {"apply": True}, {"resume_start": True}, {"resume_start": True, "apply": True}):
                with self.subTest(mode=mode), self.assertRaises(ValueError):
                    MODULE.install(ROOT, PROJECT, PORT, IMAGE, execute=reject, **mode)

    def test_local_socket_pinned_for_both_architectures(self):
        for endpoint in (SYSTEM, ROOTLESS):
            for arch in ("amd64", "arm64"):
                for mode in ({}, {"apply": True}, {"resume_fault": ""}):
                    with self.subTest(endpoint=endpoint, arch=arch, mode=mode):
                        events, _ = self.scenario(endpoint=endpoint, arch=arch, **mode)
                        self.assertEqual(events.count("local-context"), 2 if "resume_fault" in mode else 1)
                        self.assertEqual(events.count("start-exact"), int(bool(mode)))

    @patch.dict(os.environ)
    def scenario(self, fault="", apply=False, resume_fault=None, owner_status=None, login=None, tcp=False,
                 volume_options=None, endpoint=SYSTEM, arch="amd64"):
        for key in ("DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG"):
            os.environ.pop(key, None)
        events = []
        epoch = "2026-11-30T05:00:00.123456789Z"
        info = {"epoch": epoch, "id": "", "status": "", "nonce": "", "mount": "/var/lib/docker/volumes/pinned/_data"}
        binding = {f"{PORT}/tcp": [{"HostIp": "127.0.0.1", "HostPort": str(PORT)}]}

        def driver(argv, *, env, timeout):
            self.assertFalse(any(key.startswith("DOCKER_") for key in env))
            self.assertNotIn("COMPOSE_PROFILES", env)
            self.assertEqual(env["COMPOSE_DISABLE_ENV_FILE"], "1")
            self.assertEqual(env["HAPPY_PORT"], str(PORT))
            if argv == CONTEXT:
                remote = "start-exact" in events and (login == "remote" or owner_status == "remote-context")
                events.append("local-context")
                return json.dumps("ssh://other" if remote else endpoint)
            self.assertEqual(argv[:3], ["docker", "--host", endpoint])
            argv = ["docker", *argv[3:]]
            role = tuple(argv[:3])
            if role == ("docker", "image", "inspect"):
                events.append("image")
                return json.dumps([IMAGE, "10001:10001", "linux", arch, ["/usr/local/bin/happy"]])
            if role == ("docker", "volume", "ls"):
                events.append("list-volume")
                return VOLUME + "\n" if fault == "existing-volume" else ""
            if role == ("docker", "volume", "create"):
                self.assertTrue((root / f"docker-compose.local-{PROJECT}.yml").is_file())
                self.assertEqual(argv[-1], VOLUME)
                events.append("new-volume")
                info["nonce"] = argv[argv.index("--label") + 1].split("=", 1)[1]
                return VOLUME + "\n"
            if role == ("docker", "volume", "inspect"):
                events.append("inspect-volume")
                row = [VOLUME, "local", "local", {} if fault == "volume-race" else
                       {MODULE.VOLUME_LABEL: info["nonce"]}, info["mount"]]
                if ".Options" in argv[4]:
                    row.append(info.get("options"))
                return json.dumps(row)
            if role == ("docker", "container", "ls"):
                self.assertIn("--all", argv)
                events.append("list-containers")
                if (fault == "lost-health-at-checkpoint" or resume_fault == "lost-health-at-checkpoint"
                        ) and "inspect-running" in events and "start-exact" in events:
                    info["lost-health"] = True
                return CONTAINER + ("\n" + "c" * 64 if (fault == "unexpected-consumer" or
                    resume_fault == "other-consumer" and "start-exact" in events) else "")
            if role == ("docker", "container", "inspect") and argv[4] == '[{{json .Id}},{{json .Mounts}}]':
                return "\n".join(json.dumps([cid, [{"Type":"volume","Name":VOLUME}]]) for cid in argv[5:])
            if role == ("docker", "container", "exec"):
                self.assertEqual(argv, ["docker", "container", "exec", CONTAINER,
                    "/usr/local/bin/happy", "owner-enrollment-status", "--listen", f"127.0.0.1:{PORT}"])
                self.assertEqual(timeout, 5)
                events.append("owner-probe")
                if owner_status == "remote-context":
                    return "owner_enrollment_required\n"
                if owner_status == "restart-during-probe":
                    info["epoch"] = "2026-11-30T05:01:00Z"
                    return "owner_enrollment_required\n"
                if owner_status == "displaced":
                    info["mount"] = "/replaced"
                    return "owner_enrolled_login_not_checked\n"
                return (owner_status or ("owner_enrollment_required" if login == "unenrolled"
                                         else "owner_enrolled_login_not_checked")) + "\n"
            if role == ("docker", "container", "start"):
                self.assertEqual(argv, ["docker", "container", "start", CONTAINER])
                events.append("start-exact")
                if resume_fault is not None and events.count("start-exact") == 1:
                    raise subprocess.TimeoutExpired(argv, 60)
                info["status"] = "running"
                return CONTAINER
            if role == ("docker", "container", "inspect"):
                self.assertEqual(argv[-1], CONTAINER)
                events.append("inspect-" + info["status"])
                return json.dumps({"id": CONTAINER, "image": IMAGE, "project": PROJECT, "service": "happy",
                    "user": "10001:10001", "status": info["status"], "bindings": binding,
                    "started_at": info["epoch"],
                    "actual": binding, "health": "unhealthy" if fault == "unhealthy" or info.get("lost-health") else "healthy",
                    "mounts": [{"Type":"volume", "Name":VOLUME, "Destination":"/var/lib/happy", "RW":True,
                        "Driver":"local", "Source":"/wrong" if fault == "wrong-mount" else info["mount"]}]})
            if argv[:2] == ["docker", "compose"]:
                selected = [word for word in argv if word in ("ps", "config", "create")]
                self.assertEqual(len(selected), 1)
                action = selected[0]
                events.append(action)
                if action == "ps":
                    return CONTAINER + "\n" if fault == "existing-project" or info["id"] else ""
                if action == "config":
                    override = Path(argv[argv.index("config") - 1]).read_text()
                    self.assertIn("pull_policy: never", override)
                    self.assertIn(IMAGE, override)
                    self.assertIn(VOLUME, override)
                    parser = os.environ.get("HAPPY_COMPOSE_PARSER")
                    if parser and fault != "extra-effective-bind":
                        return subprocess.run([parser, *argv[2:]], env=env, check=True, text=True,
                                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10).stdout
                    mounts = [{"type":"volume", "source":"happy_data", "target":"/var/lib/happy"}]
                    if volume_options is not None and (login is None or info["status"] == "running"):
                        mounts[0]["volume"] = volume_options
                    if fault == "extra-effective-bind":
                        mounts.append({"type":"bind", "source":"/outside", "target":"/outside"})
                    return json.dumps({"services":{"happy":{"image":IMAGE, "platform":"linux/" + arch,
                        "pull_policy":"never", "user":"10001:10001", "read_only":True, "volumes":mounts,
                        "command": ["-data", "/var/lib/happy", "-listen", f"127.0.0.1:{PORT}",
                                    "-container-bind", f"0.0.0.0:{PORT}", "-password-policy",
                                    "/var/lib/happy/password-policy.json"
                                    if fault != "effective-command" else "/tmp/wrong-policy.json"],
                        "healthcheck": {"test": ["CMD", "/usr/local/bin/happy", "-healthcheck", "-listen",
                                                 f"127.0.0.1:{PORT}"]
                                        if fault != "effective-healthcheck" else ["CMD", "true"]},
                        "ports":[{"host_ip":"127.0.0.1","published":str(PORT),"target":PORT,"protocol":"tcp"}]}},
                        "volumes":{"happy_data":{"name":VOLUME,"external":True}}})
                if action == "create":
                    self.assertIn("--no-build", argv)
                    self.assertEqual(argv[argv.index("--pull") + 1], "never")
                    info.update(id=CONTAINER,status="created")
                return ""
            self.fail(f"unexpected command: {argv}")

        payload = b'{"username":"synthetic-owner","password":"private-fixture-secret"}'

        rule = {"kind": "tcp", "name": "private-fixture-rule", "listen": "127.0.0.1:23101",
                "target": "127.0.0.1:23102", "enabled": False}

        def replace_rule():
            copy = root / "replacement.json"
            copy.write_bytes(rule_path.read_bytes())
            copy.chmod(0o600)
            copy.replace(rule_path)

        def credentials():
            events.append("owner-prompt")
            if login == "rule-replaced-at-prompt":
                replace_rule()
            if login == "local-volume-options-after-prompt":
                info["options"] = {"type": "tmpfs", "device": "tmpfs"}
            if login == "restart-before":
                info["epoch"] = "2026-11-30T05:01:00Z"
            if login == "replace-receipt":
                receipt = root / f"docker-install.local-{PROJECT}.json"
                receipt.write_bytes(receipt.read_bytes() + b"\n")
            return payload

        def login_check(argv, *, env, timeout, payload):
            self.assertEqual(argv, ["docker", "--host", endpoint, "container", "exec",
                                   "-i", CONTAINER, "/usr/local/bin/happy", "owner-login-check",
                                   "--listen", f"127.0.0.1:{PORT}"])
            if tcp:
                self.assertEqual(json.loads(payload), {"username": "synthetic-owner",
                                 "password": "private-fixture-secret", "tcpRule": rule})
                self.assertNotIn(rule["name"], repr((argv, env)))
            else:
                self.assertEqual(payload, b'{"username":"synthetic-owner","password":"private-fixture-secret"}')
            self.assertNotIn("private-fixture-secret", repr(env))
            self.assertEqual(timeout, 20)
            events.append("owner-login")
            if login == "restart-after":
                info["epoch"] = "2026-11-30T05:01:00Z"
            if login == "rule-replaced-after":
                replace_rule()
            if tcp and login != "login-only-reply":
                return b"owner_login_and_tcp_rule_verified_and_signed_out\n"
            return b"owner_login_verified_and_signed_out\n" if login != "bad-reply" else b"invalid\n"

        output = io.StringIO()
        with tempfile.TemporaryDirectory() as work, contextlib.redirect_stdout(output):
            root = Path(work)
            (root / "docker/compose").mkdir(parents=True)
            shutil.copyfile(ROOT / "docker/compose/source.yml", root / "docker/compose/source.yml")
            base = root / "docker/compose/source.yml"
            def render_options():
                original = "      - happy_data:/var/lib/happy"
                source = base.read_text()
                self.assertIn(original, source)
                changed = ("      - type: volume\n        source: happy_data\n"
                           "        target: /var/lib/happy\n        volume: " + json.dumps(volume_options))
                base.write_text(source.replace(original, changed, 1))

            if volume_options is not None and login is None:
                render_options()
            if fault in ("effective-command", "effective-healthcheck"):
                originals = {
                    "effective-command": ("- /var/lib/happy/password-policy.json", "- /tmp/wrong-policy.json"),
                    "effective-healthcheck": (
                        '["CMD", "/usr/local/bin/happy", "-healthcheck", "-listen", "127.0.0.1:${HAPPY_PORT:-16666}"]',
                        '["CMD", "true"]'),
                }
                original, changed = originals[fault]
                source = base.read_text()
                self.assertIn(original, source)
                base.write_text(source.replace(original, changed, 1))
            permanent = root / f"docker-compose.local-{PROJECT}.yml"
            if resume_fault is not None:
                with self.assertRaises(subprocess.TimeoutExpired):
                    MODULE.install(root, PROJECT, PORT, IMAGE, apply=True, execute=driver)
                receipt = root / f"docker-install.local-{PROJECT}.json"
                self.assertEqual(receipt.stat().st_mode & 0o777, 0o600)
                if resume_fault == "wrong-nonce":
                    info["nonce"] = "0" * 32
                elif resume_fault == "changed-override":
                    permanent.write_bytes(permanent.read_bytes() + b"# changed\n")
                elif resume_fault == "running":
                    info["status"] = "running"
                elif resume_fault == "damaged-receipt":
                    receipt.write_bytes(receipt.read_bytes()[:-3])
                elif resume_fault == "exited":
                    info["status"] = "exited"
                before = len(events)
                if login is not None:
                    info["status"] = "running"
                    if volume_options is not None:
                        render_options()
                    if tcp:
                        rule_path = root / "expected.json"
                        raw = json.dumps(rule)
                        if login == "rule-duplicate":
                            raw = '{"kind":"tcp",' + raw[1:]
                        rule_path.write_text(raw)
                        rule_path.chmod(0o644 if login == "rule-public" else 0o600)
                        args = ["install-local.py", "--project", PROJECT, "--port", str(PORT), "--image", IMAGE,
                                "--check-owner-login", "--expect-tcp-rule", str(rule_path)]
                        install = MODULE.install

                        def controlled(*positional, **kwargs):
                            return install(*positional, **kwargs, execute=driver, read_credentials=credentials,
                                           execute_owner_login=login_check)

                        errors = io.StringIO()
                        with patch.object(MODULE, "ROOT", root), patch.object(MODULE, "install", controlled), \
                                patch("sys.argv", args), contextlib.redirect_stderr(errors):
                            self.assertEqual(MODULE.main(), 0 if login == "ok" else 1)
                        for private in (rule["name"], rule["listen"], "private-fixture-secret", str(rule_path)):
                            self.assertNotIn(private, errors.getvalue() + output.getvalue())
                        return events[before:], output.getvalue()

                    def verify():
                        MODULE.install(root, PROJECT, PORT, IMAGE, check_owner_login=True, execute=driver,
                                       read_credentials=credentials, execute_owner_login=login_check)
                    if login == "local-volume-options":
                        info["options"] = {"type": "tmpfs", "device": "tmpfs"}
                    if login == "ok":
                        verify()
                    else:
                        with self.assertRaises(ValueError):
                            verify()
                    return events[before:], output.getvalue()
                if owner_status is not None:
                    if resume_fault != "created":
                        info["status"] = "running"
                    if owner_status in ("unrecognized", "displaced", "restart-during-probe", "remote-context") or resume_fault in ("created", "wrong-nonce"):
                        with self.assertRaises(ValueError):
                            MODULE.install(root, PROJECT, PORT, IMAGE, check_owner_status=True, execute=driver)
                    else:
                        MODULE.install(root, PROJECT, PORT, IMAGE, check_owner_status=True, execute=driver)
                    return events[before:], output.getvalue()
                if resume_fault in ("wrong-nonce", "changed-override", "other-consumer", "damaged-receipt",
                                    "exited", "lost-health-at-checkpoint"):
                    with self.assertRaises(ValueError):
                        MODULE.install(root, PROJECT, PORT, IMAGE, apply=True, resume_start=True, execute=driver)
                else:
                    MODULE.install(root, PROJECT, PORT, IMAGE, resume_start=True, execute=driver)
                    self.assertNotIn("start-exact", events[before:])
                    MODULE.install(root, PROJECT, PORT, IMAGE, apply=True, resume_start=True, execute=driver)
                return events[before:], output.getvalue()
            if fault == "existing-override":
                permanent.write_text("keep this untouched")
                with self.assertRaises(FileExistsError):
                    MODULE.install(root, PROJECT, PORT, IMAGE, apply=apply, execute=driver)
                self.assertEqual(permanent.read_text(), "keep this untouched")
            elif fault:
                with self.assertRaises(ValueError):
                    MODULE.install(root, PROJECT, PORT, IMAGE, apply=apply, execute=driver)
            else:
                MODULE.install(root, PROJECT, PORT, IMAGE, apply=apply, execute=driver)
                if apply:
                    self.assertIn(IMAGE, permanent.read_text())
                    self.assertEqual(permanent.stat().st_mode & 0o777, 0o600)
                else:
                    self.assertFalse(permanent.exists())
        return events, output.getvalue()

    def test_preview_never_creates_volume_or_container(self):
        events, output = self.scenario()
        self.assertEqual(events, ["local-context", "image", "config", "ps", "list-volume"])
        self.assertIn("install_plan_verified", output)

    def test_apply_verifies_fresh_volume_and_starts_without_claiming_login(self):
        events, output = self.scenario(apply=True)
        self.assertLess(events.index("new-volume"), events.index("create"))
        self.assertLess(events.index("inspect-created"), events.index("start-exact"))
        self.assertIn("list-containers", events[:events.index("start-exact")])
        self.assertNotIn("start", events)
        self.assertIn("inspect-running", events)
        self.assertIn("account_enrollment_and_login_not_checked", output)

    def test_existing_project_or_volume_is_not_reused(self):
        for fault in ("existing-project", "existing-volume", "extra-effective-bind"):
            with self.subTest(fault=fault):
                events, output = self.scenario(fault=fault, apply=True)
                self.assertNotIn("new-volume", events)
                self.assertNotIn("create", events)
                self.assertNotIn("install_container_ready", output)

    def test_wrong_effective_command_or_healthcheck_never_mutates_engine(self):
        for fault in ("effective-command", "effective-healthcheck"):
            with self.subTest(fault=fault):
                events, output = self.scenario(fault=fault, apply=True)
                self.assertEqual(events, ["local-context", "image", "config"])
                self.assertNotIn("install_plan_verified", output)
                self.assertNotIn("install_container_ready", output)

    def test_whole_application_volume_required_before_install_or_owner_prompt(self):
        for options in ({"subpath": "alternate"}, {"nocopy": True}):
            with self.subTest(options=options, phase="install"):
                events, output = self.scenario(fault="wrong-volume-options", apply=True, volume_options=options)
                self.assertEqual(events, ["local-context", "image", "config"])
                self.assertNotIn("install_plan_verified", output)
            with self.subTest(options=options, phase="owner"):
                events, output = self.scenario(resume_fault="running", login="wrong-volume-options",
                                               volume_options=options)
                self.assertEqual(events, ["local-context", "image", "config"])
                self.assertNotIn("install_owner_login_verified", output)

    def test_normal_whole_volume_renderings_remain_supported(self):
        for options in ({}, {"nocopy": False}):
            with self.subTest(options=options):
                events, output = self.scenario(volume_options=options)
                self.assertEqual(events, ["local-context", "image", "config", "ps", "list-volume"])
                self.assertIn("install_plan_verified", output)

    def test_existing_override_is_not_overwritten_and_no_volume_is_created(self):
        events, output = self.scenario(fault="existing-override", apply=True)
        self.assertNotIn("new-volume", events)
        self.assertNotIn("create", events)
        self.assertNotIn("install_container_ready", output)

    def test_volume_collision_or_wrong_mount_does_not_start(self):
        for fault in ("volume-race", "wrong-mount", "unexpected-consumer"):
            with self.subTest(fault=fault):
                events, output = self.scenario(fault=fault, apply=True)
                self.assertNotIn("start-exact", events)
                self.assertNotIn("install_container_ready", output)

    def test_resume_starts_only_the_recorded_created_container(self):
        events, output = self.scenario(resume_fault="")
        self.assertEqual(events.count("start-exact"), 1)
        self.assertNotIn("create", events)
        self.assertNotIn("new-volume", events)
        self.assertIn("install_resume_plan_verified", output)
        self.assertIn("account_enrollment_and_login_not_checked", output)

    def test_resume_running_and_mismatches_have_no_start_side_effect(self):
        for fault in ("running", "wrong-nonce", "changed-override", "other-consumer", "damaged-receipt", "exited"):
            with self.subTest(fault=fault):
                events, output = self.scenario(resume_fault=fault)
                self.assertNotIn("start-exact", events)
                self.assertNotIn("create", events)
                self.assertNotIn("new-volume", events)
                if fault != "running":
                    self.assertNotIn("install_container_ready", output)

    def test_check_owner_status_uses_one_exact_running_container_without_mutating(self):
        for status in ("owner_enrollment_required", "owner_enrolled_login_not_checked", "owner_recovery_required"):
            with self.subTest(status=status):
                events, output = self.scenario(resume_fault="running", owner_status=status)
                self.assertEqual(events.count("owner-probe"), 1)
                self.assertLess(events.index("local-context"), events.index("image"))
                self.assertLess(events.index("inspect-running"), events.index("owner-probe"))
                self.assertNotIn("start-exact", events)
                self.assertNotIn("create", events)
                self.assertNotIn("new-volume", events)
                self.assertIn(status, output)

    def test_check_owner_status_refuses_unbound_or_invalid_response(self):
        for fault, status in (("running", "unrecognized"), ("running", "displaced"),
                              ("created", "owner_enrolled_login_not_checked"),
                              ("wrong-nonce", "owner_enrolled_login_not_checked")):
            with self.subTest(fault=fault, status=status):
                events, output = self.scenario(resume_fault=fault, owner_status=status)
                self.assertNotIn("owner_enrolled_login_not_checked", output)
                self.assertNotIn("start-exact", events)
                if fault != "running":
                    self.assertNotIn("owner-probe", events)

    def test_check_owner_status_refuses_remote_context_before_inspect_or_probe(self):
        events, output = self.scenario(resume_fault="running", owner_status="remote-context")
        self.assertEqual(events, ["local-context"])
        self.assertNotIn("owner_enrollment_required", output)

    def test_check_owner_status_refuses_a_reply_from_the_previous_started_epoch(self):
        events, output = self.scenario(resume_fault="running", owner_status="restart-during-probe")
        self.assertEqual(events.count("owner-probe"), 1)
        self.assertNotIn("owner_enrollment_required", output)

    def test_fresh_owner_login_requires_real_auth_and_logout_in_exact_container(self):
        events, output = self.scenario(resume_fault="running", login="ok")
        self.assertLess(events.index("owner-probe"), events.index("owner-prompt"))
        self.assertEqual(events.count("owner-login"), 1)
        self.assertFalse({"create", "new-volume", "start-exact"} & set(events))
        self.assertIn("install_owner_login_verified_and_signed_out", output)
        self.assertNotIn("private-fixture-secret", output)

    def test_owner_login_refuses_changed_local_volume_provenance(self):
        for fault in ("local-volume-options", "local-volume-options-after-prompt"):
            with self.subTest(fault=fault):
                events, output = self.scenario(resume_fault="running", login=fault)
                self.assertEqual(events.count("owner-prompt"), int(fault.endswith("after-prompt")))
                self.assertNotIn("owner-login", events)
                self.assertNotIn("install_owner_login_verified_and_signed_out", output)

    def test_fresh_owner_login_fences_remote_endpoint_unenrolled_restart_and_bad_response(self):
        for fault in ("remote", "unenrolled", "restart-before", "replace-receipt", "restart-after", "bad-reply"):
            with self.subTest(fault=fault):
                events, output = self.scenario(resume_fault="running", login=fault)
                self.assertEqual(events.count("owner-login"), int(fault in ("restart-after", "bad-reply")))
                self.assertEqual(events.count("owner-prompt"), int(fault not in ("remote", "unenrolled")))
                self.assertNotIn("install_owner_login_verified_and_signed_out", output)
                self.assertFalse({"create", "new-volume", "start-exact"} & set(events))

    def test_local_owner_matches_one_saved_tcp_rule_only_on_exact_receipt(self):
        for case in ("ok", "login-only-reply", "rule-replaced-at-prompt", "rule-replaced-after",
                     "rule-duplicate", "rule-public", "restart-before", "restart-after", "remote"):
            with self.subTest(case=case):
                events, output = self.scenario(resume_fault="running", login=case, tcp=True)
                self.assertEqual(events.count("owner-prompt"), int(case not in ("rule-duplicate", "rule-public", "remote")))
                self.assertEqual(events.count("owner-login"), int(case in (
                    "ok", "login-only-reply", "rule-replaced-after", "restart-after")))
                self.assertEqual("install_owner_login_and_one_tcp_rule_verified_and_signed_out" in output, case == "ok")
                self.assertNotIn("install_owner_login_verified_and_signed_out", output)
                self.assertFalse({"new-volume", "start-exact", "create"} & set(events))

    def test_expect_tcp_rule_requires_exclusive_login_before_engine_access(self):
        for opts in ({}, {"check_owner_status": True}, {"resume_start": True}, {"apply": True},
                     {"check_owner_login": True, "apply": True}):
            with self.subTest(opts=opts), self.assertRaises(ValueError):
                MODULE.install(ROOT, PROJECT, PORT, IMAGE, expect_tcp_rule="unused",
                               execute=lambda *_a, **_kw: self.fail("unexpected engine call"), **opts)

    def test_rule_cli_rejects_duplicate_or_missing_login_before_install(self):
        base = ["install-local.py", "--project", PROJECT, "--image", IMAGE, "--expect-tcp-rule", "first"]
        for opts in ([], ["--check-owner-status"], ["--check-owner-login", "--expect-tcp-rule", "second"]):
            with self.subTest(opts=opts), patch("sys.argv", base + opts), patch.object(MODULE, "install") as install, \
                    contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as stopped:
                MODULE.main()
            self.assertEqual(stopped.exception.code, 2)
            install.assert_not_called()

    def test_ready_is_refused_when_health_is_lost_during_final_checkpoint(self):
        for kwargs in ({"fault": "lost-health-at-checkpoint", "apply": True},
                       {"resume_fault": "lost-health-at-checkpoint"}):
            with self.subTest(kwargs=kwargs):
                events, output = self.scenario(**kwargs)
                self.assertIn("inspect-running", events)
                self.assertNotIn("install_container_ready", output)

    def test_unhealthy_start_does_not_report_ready(self):
        events, output = self.scenario(fault="unhealthy", apply=True)
        self.assertIn("start-exact", events)
        self.assertNotIn("install_container_ready", output)


if __name__ == "__main__":
    unittest.main()
