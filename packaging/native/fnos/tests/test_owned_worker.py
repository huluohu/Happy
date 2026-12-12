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
