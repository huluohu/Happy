import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


CLI = Path(__file__).resolve().parents[1] / "verify-mounted-procd-registration.py"
ARGS = ["/usr/sbin/happy", "--data", "/mnt/happy-data/state", "--listen", "127.0.0.1:16666",
        "--password-policy", "/mnt/happy-data/state/password-policy.json",
        "--management-origin", "https://127.0.0.1:16666", "--management-tls-input",
        "/mnt/happy-data/state/management-tls.json", "--management-trust-ca"]


def scope(**extra):
    i = {"running": False, "exit_code": 0, "command": ARGS.copy(), "user": "happy",
         "group": "happy", "term_timeout": 5}
    i.update(extra)
    return {"happy": {"instances": {"instance1": i}}}


class ControllerReadback(unittest.TestCase):
    def invoke(self, before, after, *, alias=False, split=False):
        with tempfile.TemporaryDirectory() as td:
            first, last = Path(td) / "first", Path(td) / "last"
            first.write_text(before if isinstance(before, str) else json.dumps(before))
            if alias:
                last.symlink_to(first)
            else:
                last.write_text(after if isinstance(after, str) else json.dumps(after))
            flags = ["--split"] if split else []
            return subprocess.run([sys.executable, str(CLI), "--port", "16666", *flags, str(first), str(last)],
                                  text=True, capture_output=True, check=False)

    def test_mounted_https_arguments_match_the_actual_packaged_init(self):
        init = CLI.parent / "files/happy.init"
        shell = """
. "$1"
happy_service_context() {
    enabled=1 port=16666 storage=mounted data=/mnt/happy-data/state management_transport=https
}
happy_https_preflight() { return 0; }
procd_open_instance() { :; }
procd_close_instance() { :; }
procd_set_param() { if [ "$1" = command ]; then shift; printf '%s\n' "$@"; fi; }
start_service
"""
        result = subprocess.run(["sh", "-c", shell, "fixture", str(init)],
                                text=True, capture_output=True, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines(), ARGS)

    def test_split_capture_requires_exact_expected_mount_argument(self):
        split = scope(command=ARGS + ["--require-enrolled-media-root=/mnt/happy-user-files"])
        result = self.invoke(split, split, split=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["readiness"], "not-verified")
        for before, after, requested in ((split, split, False), (scope(), split, True),
                                          (split, scope(), True)):
            with self.subTest(split=requested):
                refused = self.invoke(before, after, split=requested)
                self.assertEqual((refused.returncode, refused.stdout), (1, ""))

    def test_explicit_attempt_only_matches_the_same_split_registration(self):
        data = {"happy_attempt": "11111111-2222-4333-8444-555555555555"}
        def sample(details):
            return scope(command=ARGS + ["--require-enrolled-media-root=/mnt/happy-user-files"], data=details)
        a = sample(data)
        self.assertEqual(self.invoke(a, a, split=True).returncode, 0)
        for other in (sample({"happy_attempt": "31111111-2222-4333-8444-555555555555"}),
                      sample(dict(data, extra=True)), sample({"happy_attempt": "no"})):
            self.assertEqual(self.invoke(a, other, split=True).returncode, 1)
        self.assertEqual(self.invoke(scope(data=data), scope(data=data)).returncode, 1)

    def test_existing_same_endpoint_without_enrollment_flag_is_not_split_registration(self):
        # Both samples report the same running PID, matching endpoint and
        # daemon command except for the required enrolled-media argument.
        prior = scope(running=True, pid=177)
        del prior["happy"]["instances"]["instance1"]["exit_code"]
        result = self.invoke(prior, prior, split=True)
        self.assertEqual((result.returncode, result.stdout), (1, ""))

    def test_exact_registered_stopped_has_no_readiness_receipt(self):
        result = self.invoke(scope(), scope())
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), {"claim": "matching-controller-metadata-only",
                                         "instance": "happy/instance1", "reported": "stopped", "readiness": "not-verified"})

    def test_exact_pending_snapshot_is_not_readiness(self):
        active = scope(running=True, pid=177)
        del active["happy"]["instances"]["instance1"]["exit_code"]
        result = self.invoke(active, active)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["readiness"], "not-verified")
        self.assertEqual(json.loads(result.stdout)["reported"], "pending")

    def test_refuses_missing_wrong_ambiguous_or_changed_scope(self):
        wrong_command = ARGS.copy()
        wrong_command[2] = "/wrong"
        v = scope()
        row = v["happy"]["instances"]["instance1"]
        multi = {"happy": {"instances": {"instance1": row, "instance2": row}}}
        dups = json.dumps(v).replace('"running": false', '"running": false, "running": false')
        for candidate in ({}, {"happy": {}}, multi, scope(group="root"), scope(command=wrong_command),
                          scope(env={"LD_PRELOAD": "other"}), scope(running=0), dups,
                          scope(exit_code=17), scope(respawn={"threshold": 3600}), " " * 32769):
            with self.subTest(candidate=str(candidate)[:90]):
                result = self.invoke(scope(), candidate)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertEqual(result.stdout, "")
                self.assertIn("registration refused", result.stderr)

    def test_alias_is_not_a_second_capture(self):
        result = self.invoke(scope(), scope(), alias=True)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertEqual(result.stdout, "")

    def test_special_capture_never_opens_a_payload_descriptor(self):
        spec = importlib.util.spec_from_file_location("procd_registration", CLI)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            regular, fifo, alias, directory = (root / n for n in ("regular", "fifo", "alias", "directory"))
            regular.write_bytes(b"owned fixture")
            os.mkfifo(fifo)
            alias.symlink_to(regular)
            directory.mkdir()
            actual_open = os.open
            for candidate in (fifo, alias, directory):
                with self.subTest(candidate=candidate), mock.patch.object(module.os, "open", wraps=actual_open) as observed:
                    with self.assertRaisesRegex(ValueError, "bounded regular capture"):
                        module.read_capture(candidate)
                    attempts = observed.call_args_list
                    self.assertEqual(len(attempts), 1)
                    self.assertEqual(attempts[0].args[1] & os.O_PATH, os.O_PATH)
            with mock.patch.object(module.os, "open", wraps=actual_open) as observed:
                self.assertEqual(module.read_capture(regular)[0], b"owned fixture")
                attempts = observed.call_args_list
                self.assertEqual(len(attempts), 2)
                self.assertEqual(attempts[0].args[1] & os.O_PATH, os.O_PATH)
                self.assertRegex(attempts[1].args[0], r"^/proc/self/fd/[0-9]+$")
                self.assertEqual(attempts[1].args[1] & os.O_PATH, 0)

    def test_unavailable_proc_fd_reopen_fails_closed(self):
        spec = importlib.util.spec_from_file_location("procd_registration", CLI)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory() as td:
            regular = Path(td) / "regular"
            regular.write_bytes(b"owned fixture")
            actual_open = os.open
            attempts = []

            def open_scoped(path, flags):
                attempts.append(path)
                if isinstance(path, str) and path.startswith("/proc/self/fd/"):
                    raise FileNotFoundError("proc unavailable")
                return actual_open(path, flags)

            with mock.patch.object(module.os, "open", side_effect=open_scoped):
                with self.assertRaises(FileNotFoundError):
                    module.read_capture(regular)
            self.assertEqual(len(attempts), 2)
            self.assertEqual(attempts[0], regular)
