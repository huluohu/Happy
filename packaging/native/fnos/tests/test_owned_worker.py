import errno
import os
import signal
import socket
import sys
import unittest
from unittest.mock import patch


from pathlib import Path
import runpy

MODULE = runpy.run_path(str(Path(__file__).resolve().parents[1] / "owned-worker.py"))
OwnedWorker = MODULE["OwnedWorker"]
serve_one = MODULE["serve_one"]
run_lifetime = MODULE["run_lifetime"]
lifetime_request = MODULE["lifetime_request"]


class TerminalReceiptTest(unittest.TestCase):
    def test_manager_requires_durable_released_stop(self):
        import tempfile
        with tempfile.TemporaryDirectory(prefix="happy-fnos-terminal-") as app:
            state = Path(app) / "happy-lifecycle"
            state.mkdir(mode=0o700)
            directory = os.open(state, os.O_RDONLY | os.O_DIRECTORY)
            try:
                MODULE["record_stopped"](directory)
            finally:
                os.close(directory)
            self.exercise_terminal(app)

    def exercise_terminal(self, app):
        import fcntl
        main = runpy.run_path(str(Path(__file__).resolve().parents[1] / "happy-fnos-lifecycle.py"))["main"]
        ns = main.__globals__
        preflight = ns["load"]("installer-input-preflight")
        lifetime = ns["load"]("owned-worker")
        modules = {"installer-input-preflight": preflight, "owned-worker": lifetime}
        state = Path(app) / "happy-lifecycle"
        original = (state / "worker.stopped").stat()
        confirmed = lifetime.confirmed_stopped
        env = {"TRIM_PKGVAR": str(app), "TRIM_PKGETC": app + "-cfg", "TRIM_APPDEST": app + "-dest"}
        peer = os.open(state, os.O_RDONLY | os.O_DIRECTORY)
        try:
            for action, code in (("stop", 0), ("status", 3)):
                for case in ("busy", "unconfirmed", "released", "changed", "sync-failure"):
                    if action == "status" and case == "sync-failure":
                        continue
                    with self.subTest(action=action, case=case):
                        fcntl.flock(peer, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        # Simulate only the live IPC reply and its prior running
                        # observation. The lock and stopped marker are real.
                        def reply(directory, verb):
                            self.assertEqual(verb, action)
                            self.assertTrue(os.path.samestat(os.fstat(directory), os.fstat(peer)))
                            if case not in ("busy", "released"):
                                fcntl.flock(peer, fcntl.LOCK_UN)
                            return code

                        def wait(_):
                            if case == "released":
                                fcntl.flock(peer, fcntl.LOCK_UN)

                        checks = []
                        def stopped(directory):
                            checks.append(directory)
                            return len(checks) > 1 and case != "unconfirmed" and confirmed(directory)

                        def changed(edges):
                            if case == "changed":
                                raise ValueError("changed installation")
                            return unchanged(edges)

                        unchanged = preflight.unchanged
                        with patch.dict(os.environ, env, clear=True), \
                                patch.dict(ns, load=modules.__getitem__, verify_package_labels=lambda *_: None), \
                                patch.object(lifetime, "lifetime_request", side_effect=reply) as ipc, \
                                patch.object(lifetime, "confirmed_stopped", side_effect=stopped), \
                                patch.object(preflight, "unchanged", side_effect=changed), \
                                patch("time.monotonic", side_effect=[0, 0.1, 3]), patch("time.sleep", side_effect=wait), \
                                patch("os.fsync", wraps=os.fsync) as sync:
                            if case == "sync-failure":
                                sync.side_effect = OSError("sync failed")
                            self.assertEqual(main(action), code if case == "released" else 1)
                            ipc.assert_called_once()
                            if case == "released" and action == "stop":
                                sync.assert_called_once_with(checks[-1])
                            if action == "status":
                                sync.assert_not_called()
                        if case == "busy":
                            fcntl.flock(peer, fcntl.LOCK_UN)
                        self.assertTrue(confirmed(peer))
                        self.assertTrue(os.path.samestat(original, (state / "worker.stopped").stat()))
                        # A subsequent manager command can immediately lock.
                        fcntl.flock(peer, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        fcntl.flock(peer, fcntl.LOCK_UN)
        finally:
            os.close(peer)


class OwnedWorkerTest(unittest.TestCase):
    def test_named_lifetime_retains_custody_across_independent_clients(self):
        import tempfile
        import threading
        import time

        try:
            with MODULE["private_socket"]():
                pass
        except MODULE["PrivateIPCUnavailable"] as exc:
            self.skipTest(f"named Unix SOCK_SEQPACKET unavailable: errno {exc.errno}")
        with tempfile.TemporaryDirectory(prefix="happy-owned-worker-") as temp:
            directory = os.open(temp, os.O_DIRECTORY | os.O_RDONLY)
            MODULE["record_stopped"](directory)
            executable = os.open(os.path.realpath(sys.executable), os.O_RDONLY)
            args = [sys.executable, "-IB", "-c", "import time; time.sleep(30)"]
            errors = []

            def supervisor():
                try:
                    run_lifetime(directory, executable, args)
                except BaseException as error:
                    errors.append(error)

            owner = threading.Thread(target=supervisor, daemon=True)
            owner.start()
            try:
                until = time.monotonic() + 4
                while lifetime_request(directory, "status") != 0 and time.monotonic() < until:
                    time.sleep(0.02)
                self.assertEqual(errors, [])
                self.assertEqual(lifetime_request(directory, "status"), 0)
                self.assertTrue(os.path.isfile(os.path.join(temp, "launch.pending")))
                self.assertEqual(lifetime_request(directory, "stop"), 0)
                owner.join(timeout=6)
                self.assertFalse(owner.is_alive())
                self.assertEqual(errors, [])
                self.assertEqual(os.listdir(temp), ["worker.stopped"])
                self.assertEqual(lifetime_request(directory, "status"), 3)
            finally:
                if owner.is_alive():
                    lifetime_request(directory, "stop")
                    owner.join(timeout=6)
                os.close(executable)
                os.close(directory)

    def test_unsupported_socket_refuses_before_any_launch_side_effect(self):
        ns = run_lifetime.__globals__
        with patch.object(ns["os"], "fstat") as fstat, \
                patch.object(ns["os"], "open") as opened, \
                patch.object(ns["os"], "fork") as forked, \
                patch.object(ns["socket"], "socket", side_effect=PermissionError(errno.EPERM, "no IPC")):
            fstat.return_value.st_mode = 0o40700
            fstat.return_value.st_uid = os.geteuid()
            fstat.return_value.st_gid = os.getegid()
            for go, args in ((run_lifetime, (10, 11, [])),
                             (ns["launch_and_wait"], (10, 11, [], None))):
                with self.assertRaises(ns["PrivateIPCUnavailable"]) as denied:
                    go(*args)
                self.assertEqual(denied.exception.strerror, "happy_fnos_private_ipc_unavailable")
            opened.assert_not_called()
            forked.assert_not_called()

    def test_actual_worker_status_and_stop_via_peer_checked_ipc(self):
        exe = os.open(os.path.realpath(sys.executable), os.O_RDONLY | os.O_CLOEXEC)
        try:
            worker = OwnedWorker.spawn(exe, [sys.executable, "-IB", "-c",
                                      "import time; time.sleep(30)"])
        finally:
            os.close(exe)
        try:
            def request(command):
                a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
                with a, b:
                    a.settimeout(2)
                    a.sendall(command)
                    serve_one(b, worker)
                    return a.recv(1)
            self.assertEqual(request(b"status"), b"\x00")
            self.assertEqual(request(b"bogus"), b"\x01")
            self.assertEqual(request(b"stop"), b"\x00")
            self.assertEqual(request(b"status"), b"\x03")
            self.assertEqual(worker.process.returncode, -signal.SIGTERM)
        finally:
            worker.stop()
            worker.close()


if __name__ == "__main__":
    unittest.main()
