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
    def test_covered_lifecycle_or_marker_cannot_claim_stopped_or_select_an_endpoint(self):
        import tempfile
        main = runpy.run_path(str(Path(__file__).resolve().parents[1] / "happy-fnos-lifecycle.py"))["main"]
        ns = main.__globals__
        modules = {name: ns["load"](name) for name in ("installer-input-preflight", "owned-worker")}
        p, worker = modules["installer-input-preflight"], modules["owned-worker"]
        mount = p.fd_mount_id
        with tempfile.TemporaryDirectory(prefix="happy-fnos-custody-") as temp:
            app, cfg = Path(temp) / "app", Path(temp) / "cfg"
            app.mkdir(mode=0o700)
            cfg.mkdir(mode=0o700)
            (Path(temp) / "dest").mkdir(mode=0o700)
            env = {"TRIM_PKGVAR": str(app), "TRIM_PKGETC": str(cfg), "TRIM_APPDEST": temp + "/dest"}
            state = app / "happy-lifecycle"
            marker = state / "worker.stopped"
            with patch.dict(os.environ, env, clear=True), \
                    patch.dict(ns, load=modules.__getitem__, verify_package_labels=lambda *_: None):
                self.assertEqual(main("install_callback"), 0)
                original = marker.stat()

                def covered(fd):
                    if os.path.samestat(os.fstat(fd), selected.stat()):
                        return b"90000000"
                    return mount(fd)

                for selected in (state, marker):
                    with patch.object(p, "fd_mount_id", side_effect=covered), \
                            patch.object(worker, "lifetime_request", return_value=0) as request, \
                            patch.object(worker, "launch_and_wait") as launch:
                        for action in ("install_callback", "stop", "status", "uninstall_init",
                                       "upgrade_init", "upgrade_callback", "config_init", "start"):
                            with self.subTest(selected=selected.name, action=action):
                                self.assertEqual(main(action), 1)
                        request.assert_not_called()
                        launch.assert_not_called()
                self.assertTrue(os.path.samestat(original, marker.stat()))
                self.assertEqual(marker.read_bytes(), worker.STOPPED)
                # A broken configuration is unrelated to correct stop custody.
                (cfg / "launch-approval.json").write_bytes(b"bad")
                self.assertEqual(main("stop"), 0)
                self.assertEqual(main("status"), 3)
                (cfg / "launch-approval.json").unlink()
                self.assertEqual(main("upgrade_init"), 0)

                def drift(fd):
                    return b"90000000" if replied and os.path.samestat(os.fstat(fd), original) else mount(fd)

                def stopped(*_):
                    replied.append(True)
                    return 0

                replied = []
                with patch.object(p, "fd_mount_id", side_effect=drift), \
                        patch.object(worker, "lifetime_request", side_effect=stopped):
                    self.assertEqual(main("stop"), 1)
                self.assertEqual(replied, [True])
                marker.unlink()
                for selected in (state / "worker.sock", state / "launch.pending"):
                    selected.write_bytes(b"controlled")
                    with patch.object(p, "fd_mount_id", side_effect=covered), \
                            patch.object(worker, "lifetime_request", return_value=0) as request:
                        self.assertEqual(main("stop"), 1)
                        request.assert_not_called()
                    selected.unlink()

    def test_live_status_is_bound_to_original_installation(self):
        import tempfile
        main = runpy.run_path(str(Path(__file__).resolve().parents[1] / "happy-fnos-lifecycle.py"))["main"]
        ns = main.__globals__
        modules = {name: ns["load"](name) for name in ("installer-input-preflight", "owned-worker")}
        with tempfile.TemporaryDirectory(prefix="happy-fnos-status-") as app:
            state = Path(app) / "happy-lifecycle"
            state.mkdir(mode=0o700)
            env = {"TRIM_PKGVAR": app, "TRIM_PKGETC": app + "-cfg", "TRIM_APPDEST": app + "-dest"}

            def transition(directory, action):
                self.assertEqual(action, "status")
                self.assertTrue(os.path.samestat(os.fstat(directory), state.stat()))
                state.rename(Path(app) / "previous")
                state.mkdir(mode=0o700)
                return 0

            with patch.dict(os.environ, env, clear=True), \
                    patch.dict(ns, load=modules.__getitem__, verify_package_labels=lambda *_: None), \
                    patch.object(modules["owned-worker"], "lifetime_request", return_value=0) as ipc:
                self.assertEqual(main("status"), 0)
                ipc.side_effect = transition
                self.assertEqual(main("status"), 1)
                self.assertEqual(ipc.call_count, 2)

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



class ActiveReceiptTest(unittest.TestCase):
    def test_positive_reply_belongs_to_original_live_transition(self):
        # A real peer-credential channel and a pidfd for this test process.
        # Only the lifecycle file identities and the hand-over are modeled.
        import contextlib
        import types
        ns = lifetime_request.__globals__
        own = (os.geteuid(), os.getegid())
        marker = b"happy-fnos-owned-worker-v1\n"
        for verb in ("ready", "status", "stop"):
            changes = ("none", "socket", "journal", "permissions", "record", "exit")
            refused = ("missing", "bad-record", "other-marker", "peer-gone", "journal-moved")
            if verb == "stop":
                changes += (*refused, "already-stopped", "manual", "different-supervisor")
            for change in changes:
                with self.subTest(verb=verb, change=change), contextlib.ExitStack() as stack:
                    client, peer = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
                    stack.enter_context(client)
                    stack.enter_context(peer)
                    client.settimeout(1)
                    peer.settimeout(1)
                    peer.sendall(b"\0")
                    received = False

                    def attrs(number, mode):
                        return types.SimpleNamespace(st_dev=1, st_ino=number, st_mode=mode,
                                                     st_uid=own[0], st_gid=own[1], st_nlink=1,
                                                     st_size=len(marker), st_mtime_ns=1, st_ctime_ns=1)

                    directory, endpoint, journal = -10, -11, -12
                    original = {directory: attrs(1, 0o40700), endpoint: attrs(2, 0o140600),
                                journal: attrs(3, 0o100600)}
                    names = {"worker.sock": endpoint, "launch.pending": journal}

                    class Files:
                        def __getattr__(self, name):
                            return getattr(os, name)

                        def open(self, name, flags, *, dir_fd=None):
                            if name == f"/proc/self/fd/{journal}":
                                return journal
                            assert dir_fd == directory and flags & os.O_NOFOLLOW
                            if change == "missing" and name == "launch.pending":
                                raise FileNotFoundError(name)
                            return names[name]

                        def close(self, fd):
                            if fd not in (endpoint, journal):
                                os.close(fd)

                        def fstat(self, fd):
                            return original[fd]

                        def stat(self, name, *, dir_fd, follow_symlinks):
                            assert dir_fd == directory and not follow_symlinks
                            if received and change == "socket" and name == "worker.sock":
                                return attrs(4, 0o140600)
                            if name == "launch.pending" and ((received and change == "journal") or change == "journal-moved"):
                                return attrs(5, 0o100600)
                            if received and change == "permissions" and name == "worker.sock":
                                return attrs(2, 0o140666)
                            return original[names[name]]

                        def listdir(self, fd):
                            assert fd == directory
                            return [*names, "worker.stopped"] if change == "other-marker" else list(names)

                        def pread(self, fd, n, offset):
                            assert fd == journal and offset == 0
                            return b"invalid" if change == "bad-record" or (received and change == "record") else marker

                    class Channel:
                        def __getattr__(self, name):
                            return getattr(client, name)

                        def connect(self, address):
                            assert address == f"/proc/self/fd/{directory}/worker.sock"

                        def recvmsg(self, size):
                            nonlocal received
                            reply = client.recvmsg(size)
                            received = True
                            return reply

                    poll = ns["exited"]

                    def observed(fd):
                        return poll(fd) or change == "peer-gone" or (received and change == "exit")

                    with patch.dict(ns, os=Files(), exited=observed,
                                    private_socket=lambda: contextlib.nullcontext(Channel()),
                                    confirmed_stopped=lambda _: change == "already-stopped" or (received and verb == "stop")):
                        pinned = None if change in (*refused, "manual", "already-stopped") else os.getpid()
                        if change == "different-supervisor":
                            pinned = os.getpid() + 1
                        code = lifetime_request(directory, verb, expected_pid=pinned)
                    if change in (*refused, "already-stopped", "different-supervisor"):
                        peer.setblocking(False)
                        with self.assertRaises(BlockingIOError):
                            peer.recv(8)
                        self.assertEqual(code, 0 if change == "already-stopped" else 1)
                        continue
                    self.assertEqual(peer.recv(8), verb.encode("ascii"))
                    self.assertEqual(code, 0 if change == "none" or verb == "stop" else 1)

class OwnedWorkerTest(unittest.TestCase):
    def test_bound_requires_one_owned_listener_in_complete_namespace(self):
        import contextlib
        import io
        import struct
        from types import SimpleNamespace
        from unittest.mock import Mock

        header = b"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"

        def row(index, local, state, inode):
            remote = "00000000:0000" if state == "0A" else "0100007F:1F90"
            return (f"{index:4d}: {local} {remote} {state} 00000000:00000000 "
                    f"00:00000000 00000000  1000  0 {inode} 1 0000000000000000 100 0 0 10 0\n").encode()

        target = row(0, "0100007F:411A", "0A", 123)
        other = row(1, "0100007F:411A", "0A", 456)
        busy = b"".join(row(i, f'0100007F:{20000 + i:04X}', "01", 500 + i) for i in range(1, 1301))
        self.assertGreater(len(busy), 128 << 10)
        own = "socket:[123]"
        for label, body, link, states, ok in (
            ("short", target, own, [0, 0], True),
            ("busy", target + busy, own, [0, 0], True),
            ("late", busy + target, own, [0, 0], True),
            ("second", target + busy + other, own, [0, 0], False),
            ("invalid-inode", target + other.replace(b" 456 ", b" unknown "), own, [0, 0], False),
            ("truncated", target + busy[:100], own, [0, 0], False),
            ("wide", target + b" " * 4096 + row(1, "0100007F:211A", "01", 899), own, [0, 0], False),
            ("foreign", target, "socket:[456]", [0], False),
            ("exited", target, own, [0, 3], False),
        ):
            with self.subTest(case=label):
                worker, channel = Mock(), Mock()
                worker.process.pid = 234
                worker.status.side_effect = states
                channel.getsockopt.return_value = struct.pack("=iII", 321, 1000, 1000)
                channel.recvmsg.return_value = (b"bound", [], 0, None)
                table = io.BytesIO(header + body)
                opened = Mock(return_value=table)
                files = [SimpleNamespace(path="/proc/234/fd/8")]
                with patch.dict(serve_one.__globals__, open=opened), \
                        patch.object(os, "geteuid", return_value=1000), \
                        patch.object(os, "getegid", return_value=1000), \
                        patch.object(os, "scandir", return_value=contextlib.nullcontext(files)) as scan, \
                        patch.object(os, "readlink", return_value=link) as readlink:
                    serve_one(channel, worker)
                channel.sendall.assert_called_once_with(b"\x00" if ok else b"\x01")
                opened.assert_called_once_with("/proc/234/net/tcp", "rb")
                if ok:
                    scan.assert_called_once_with("/proc/234/fd")
                    readlink.assert_called_once_with(files[0].path)
                    self.assertEqual(worker.status.call_count, 2)
                elif label not in ("foreign", "exited"):
                    scan.assert_not_called()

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

    def test_bind_refusal_preserves_stop_and_never_removes_a_competing_name(self):
        import contextlib
        import fcntl
        import tempfile
        from unittest.mock import Mock

        ns = run_lifetime.__globals__
        for competing in (False, True):
            with self.subTest(competing=competing), tempfile.TemporaryDirectory() as temp, \
                    contextlib.ExitStack() as held:
                directory = os.open(temp, os.O_DIRECTORY | os.O_RDONLY)
                held.callback(os.close, directory)
                fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
                ns["record_stopped"](directory)
                stop = Path(temp) / "worker.stopped"
                original = stop.stat()
                other = Path(temp) / "worker.sock"

                def refuse(path):
                    self.assertEqual(path, f"/proc/self/fd/{directory}/worker.sock")
                    if competing:
                        other.write_bytes(b"not our endpoint")
                        raise OSError(errno.EADDRINUSE, "occupied")
                    raise PermissionError(errno.EPERM, "bind unavailable")

                server = Mock()
                server.bind.side_effect = refuse
                with patch.dict(ns, private_socket=lambda: contextlib.nullcontext(server)), \
                        patch.object(OwnedWorker, "spawn", side_effect=AssertionError("unexpected start")):
                    with self.assertRaises(OSError) as caught:
                        run_lifetime(directory, -1, [])
                self.assertEqual(caught.exception.errno, errno.EADDRINUSE if competing else errno.EPERM)
                server.listen.assert_not_called()
                self.assertFalse((Path(temp) / "launch.pending").exists())
                self.assertTrue(os.path.samestat(stop.stat(), original))
                self.assertEqual(stop.read_bytes(), ns["STOPPED"])
                self.assertEqual(ns["confirmed_stopped"](directory), not competing)
                if competing:
                    self.assertEqual(other.read_bytes(), b"not our endpoint")

    def test_start_requires_ready_reply_before_original_deadline(self):
        import contextlib
        from unittest.mock import Mock, call

        ns = run_lifetime.__globals__
        # The parent asks in time. Only the completion of the readiness
        # exchange advances the clock. Never fork, bind or signal a child.
        for reply, reaped, cleanup in ((21.999, 0, None), (22, 0, 0), (22.001, 0, 0),
                                       (23, 0, 1), (23, 123, None)):
            with self.subTest(reply=reply, reaped=reaped, cleanup=cleanup):
                clock, process = Mock(), Mock()
                clock.monotonic.return_value = 10
                process.fork.return_value = 123
                process.WNOHANG = os.WNOHANG
                process.waitpid.return_value = (reaped, 0)

                def request(directory, action, *, expected_pid):
                    if action == "ready":
                        clock.monotonic.return_value = reply
                        return 0
                    self.assertEqual(action, "stop")
                    return cleanup

                exchange = Mock(side_effect=request)
                with patch.dict(ns, time=clock, os=process, private_socket=contextlib.nullcontext,
                                require_pidfd_custody=lambda: None, lifetime_request=exchange):
                    result = ns["launch_and_wait"](-10, -11, [], None)
                expected = [call(-10, "ready", expected_pid=123)]
                if cleanup is not None:
                    expected.append(call(-10, "stop", expected_pid=123))
                self.assertEqual(exchange.call_args_list, expected)
                self.assertEqual(result, 0 if reply < 22 else 1)
                process.fork.assert_called_once_with()
                if reply < 22:
                    process.waitpid.assert_not_called()
                else:
                    process.waitpid.assert_called_once_with(123, os.WNOHANG)
                clock.sleep.assert_not_called()

    def test_delayed_supervisor_must_share_original_start_deadline(self):
        import contextlib
        import fcntl
        import tempfile
        from unittest.mock import Mock, mock_open

        class ChildExit(BaseException):
            pass

        ns = run_lifetime.__globals__
        for stage in ("boundary", "late", "journal", "spawn"):
            with self.subTest(stage=stage), tempfile.TemporaryDirectory() as temp, \
                    contextlib.ExitStack() as held:
                directory = os.open(temp, os.O_DIRECTORY | os.O_RDONLY)
                held.callback(os.close, directory)
                fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
                ns["record_stopped"](directory)
                marker = Path(temp) / "worker.stopped"
                before = marker.stat()
                pending = Path(temp) / "launch.pending"
                server, clock = Mock(), Mock()
                sync = os.fsync

                def checkpoint(fd):
                    sync(fd)
                    if stage == "journal" and fd == directory:
                        clock.monotonic.return_value = 23

                def custody():
                    if stage == "spawn" and server.listen.called:
                        clock.monotonic.return_value = 23

                def attempt(start, wake):
                    clock.monotonic.return_value = start
                    fork.side_effect = lambda: setattr(clock.monotonic, "return_value", wake) or 0
                    with self.assertRaises(ChildExit):
                        ns["launch_and_wait"](directory, -1, [], None)

                # Keep the real marker, lock and journal. Model only the
                # supervisor boundary; never fork, bind, signal or start Happy.
                with patch.dict(ns, private_socket=lambda: contextlib.nullcontext(server),
                                require_pidfd_custody=custody, time=clock, open=mock_open()), \
                        patch.object(os, "fork", return_value=0) as fork, \
                        patch.object(os, "setsid"), patch.object(signal, "signal"), \
                        patch.object(os, "dup2"), patch.object(os, "_exit", side_effect=ChildExit), \
                        patch.object(os, "fsync", side_effect=checkpoint), patch.object(os, "chmod"), \
                        patch.object(ns["subprocess"], "Popen", side_effect=OSError("fixture dispatch")) as dispatch:
                    attempt(10, {"boundary": 22, "late": 23}.get(stage, 11))
                    dispatch.assert_not_called()
                    if stage in ("boundary", "late"):
                        server.bind.assert_not_called()
                        server.listen.assert_not_called()
                        self.assertTrue(ns["confirmed_stopped"](directory))
                        self.assertTrue(os.path.samestat(before, marker.stat()))
                        self.assertEqual(before.st_ctime_ns, marker.stat().st_ctime_ns)
                        # Only a new explicit invocation gets a new deadline.
                        attempt(50, 51)
                        server.bind.assert_called_once()
                        server.listen.assert_called_once()
                        dispatch.assert_called_once()
                    elif stage == "journal":
                        server.listen.assert_not_called()
                        self.assertTrue(os.path.samestat(before, marker.stat()))
                    else:
                        server.listen.assert_called_once()
                    self.assertEqual(pending.read_bytes(), b"happy-fnos-owned-worker-v1\n")
                    self.assertFalse(ns["confirmed_stopped"](directory))

    def test_bind_before_reservation_and_listen_after_durable_transition(self):
        import contextlib
        from unittest.mock import Mock, mock_open

        ns = run_lifetime.__globals__
        events = []
        server = Mock()
        server.bind.side_effect = lambda name: events.append(("bind", name))
        server.listen.side_effect = lambda _: events.append("listen")
        journal = mock_open()
        journal.return_value.fileno.return_value = 11
        journal.return_value.write.side_effect = lambda _: events.append("write")

        def reserve(name, flags, mode, *, dir_fd):
            events.append(("reserve", name, dir_fd))
            return 11

        def spawn(*_, **_options):
            events.append("spawn")
            raise OSError(errno.EIO, "fixture ends at dispatch")

        with patch.dict(ns, private_socket=lambda: contextlib.nullcontext(server),
                        confirmed_stopped=lambda _: True,
                        require_pidfd_custody=lambda: events.append("pidfd")), \
                patch.object(os, "fstat") as info, \
                patch.object(os, "open", side_effect=reserve), \
                patch.object(os, "fdopen", journal), \
                patch.object(os, "fsync", side_effect=lambda fd: events.append(("sync", fd))), \
                patch.object(os, "unlink", side_effect=lambda name, **kw: events.append(("remove", name))), \
                patch.object(os, "chmod"), patch.object(OwnedWorker, "spawn", side_effect=spawn):
            info.return_value.st_mode = 0o40700
            info.return_value.st_uid = os.geteuid()
            info.return_value.st_gid = os.getegid()
            with self.assertRaisesRegex(OSError, "fixture ends"):
                run_lifetime(10, -1, [])
        self.assertEqual(events, [
            "pidfd", ("bind", "/proc/self/fd/10/worker.sock"), ("reserve", "launch.pending", 10),
            "write", ("sync", 11), ("sync", 10), ("remove", "worker.stopped"), ("sync", 10),
            "listen", "spawn",
        ])

    def test_missing_pidfd_never_reserves_a_launch(self):
        import contextlib
        ns = run_lifetime.__globals__
        for failure in ("missing-open", "missing-send", "kernel-open", "kernel-send"):
            for entry, args in ((run_lifetime, (10, 11, [])),
                                (ns["launch_and_wait"], (10, 11, [], None))):
                def denied(*_):
                    raise OSError(errno.ENOSYS, "pidfd unavailable")

                pidfd_open = {"missing-open": None, "kernel-open": denied}.get(failure, os.pidfd_open)
                send = {"missing-send": None, "kernel-send": denied}.get(failure, signal.pidfd_send_signal)
                with self.subTest(failure=failure, entry=entry.__name__), \
                        patch.dict(ns, private_socket=contextlib.nullcontext, confirmed_stopped=lambda _: True), \
                        patch.object(os, "pidfd_open", pidfd_open), \
                        patch.object(signal, "pidfd_send_signal", send), \
                        patch.object(os, "fstat") as fstat, \
                        patch.object(os, "open", side_effect=AssertionError("journal reserved")) as opened, \
                        patch.object(os, "fork", side_effect=AssertionError("unexpected fork")) as forked, \
                        patch.object(OwnedWorker, "spawn", side_effect=AssertionError("unexpected start")):
                    fstat.return_value.st_mode = 0o40700
                    fstat.return_value.st_uid = os.geteuid()
                    fstat.return_value.st_gid = os.getegid()
                    with self.assertRaises(OSError):
                        entry(*args)
                    opened.assert_not_called()
                    forked.assert_not_called()

    def test_pidfd_probe_uses_only_signal_zero_on_self_and_closes(self):
        ns = run_lifetime.__globals__
        with patch.object(os, "pidfd_open", wraps=os.pidfd_open) as opened, \
                patch.object(signal, "pidfd_send_signal", wraps=signal.pidfd_send_signal) as send:
            ns["require_pidfd_custody"]()
            opened.assert_called_once_with(os.getpid())
            fd = send.call_args.args[0]
            send.assert_called_once_with(fd, 0)
            with self.assertRaises(OSError) as closed:
                os.fstat(fd)
            self.assertEqual(closed.exception.errno, errno.EBADF)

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

    def test_timed_out_stop_is_not_sent_again_to_the_retained_child(self):
        # A slow but responsive fixture acknowledges TERM without exiting.
        # A second signal makes it fail, exposing an accidental stop retry.
        outer = r"""
import os, signal, sys
stops = 0
def term(signum, frame):
    global stops
    stops += 1
    os.write(1, b'S')
    if stops != 1:
        os._exit(7)
signal.signal(signal.SIGTERM, term)
os.write(1, b'R')
if sys.stdin.buffer.read(1) != b'x' or stops != 1:
    os._exit(8)
"""
        import select
        import subprocess
        process = subprocess.Popen(
            [sys.executable, "-IBS", "-c", outer], stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        )
        try:
            self.assertTrue(select.select([process.stdout], [], [], 2)[0])
            self.assertEqual(os.read(process.stdout.fileno(), 1), b"R")
            with os.fdopen(os.pidfd_open(process.pid), "rb") as fd:
                worker = OwnedWorker(process, fd.fileno())
                stop = worker.stop
                worker.stop = lambda: stop(timeout_ms=60)

                def request(command):
                    left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
                    with left, right:
                        left.settimeout(2)
                        left.sendall(command)
                        serve_one(right, worker)
                        return left.recv(1)

                with patch.object(signal, "pidfd_send_signal", wraps=signal.pidfd_send_signal) as send:
                    self.assertEqual(request(b"status"), b"\x00")
                    self.assertEqual(request(b"stop"), b"\x01")
                    self.assertTrue(select.select([process.stdout], [], [], 2)[0])
                    self.assertEqual(os.read(process.stdout.fileno(), 1), b"S")
                    send.assert_called_once_with(worker.pidfd, signal.SIGTERM)
                    second = request(b"stop")
                    send.assert_called_once_with(worker.pidfd, signal.SIGTERM)
                    self.assertEqual(second, b"\x01")
                    self.assertEqual(request(b"status"), b"\x00")
                    process.stdin.write(b"x")
                    process.stdin.flush()
                    self.assertEqual(process.wait(timeout=2), 0)
                    self.assertEqual(request(b"stop"), b"\x00")
                    self.assertEqual(request(b"status"), b"\x03")
                    send.assert_called_once_with(worker.pidfd, signal.SIGTERM)
        finally:
            if process.poll() is None:
                process.stdin.close()  # Close only our fixture's input pipe.
                process.wait(timeout=2)
            if not process.stdin.closed:
                process.stdin.close()
            process.stdout.close()

    def test_failed_signal_submission_does_not_consume_stop(self):
        exe = os.open(os.path.realpath(sys.executable), os.O_RDONLY | os.O_CLOEXEC)
        try:
            worker = OwnedWorker.spawn(exe, [sys.executable, "-IBS", "-c", "import time; time.sleep(30)"])
        finally:
            os.close(exe)
        send = signal.pidfd_send_signal
        attempts = []

        def deny_once(fd, sig):
            attempts.append((fd, sig))
            if len(attempts) == 1:
                raise PermissionError(errno.EPERM, "fixture refused the first submission")
            return send(fd, sig)

        def request(command):
            left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            with left, right:
                left.settimeout(2)
                left.sendall(command)
                serve_one(right, worker)
                return left.recv(1)

        try:
            with patch.object(signal, "pidfd_send_signal", side_effect=deny_once):
                self.assertEqual(request(b"stop"), b"\x01")
                self.assertEqual(request(b"status"), b"\x00")
                self.assertEqual(request(b"stop"), b"\x00")
                self.assertEqual(request(b"status"), b"\x03")
                self.assertEqual(attempts, [(worker.pidfd, signal.SIGTERM)]*2)
        finally:
            # The fixture owns this exact pidfd, even if the assertions fail.
            if worker.status() == 0:
                send(worker.pidfd, signal.SIGTERM)
                worker.process.wait(timeout=2)
            worker.close()

    def test_ready_refuses_exact_child_exit_before_reply(self):
        import select
        import subprocess

        program = (
            "import socket, sys\n"
            "with socket.socket() as listener:\n"
            "    listener.bind(('127.0.0.1', 0))\n"
            "    listener.listen(1)\n"
            "    print(listener.getsockname()[1], flush=True)\n"
            "    sys.stdin.buffer.read(1)\n"
        )
        process = subprocess.Popen(
            [sys.executable, "-IBS", "-c", program], stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        )
        try:
            self.assertTrue(select.select([process.stdout], [], [], 2)[0])
            port = int(process.stdout.readline())
            with os.fdopen(os.pidfd_open(process.pid), "rb") as fd:
                worker = OwnedWorker(process, fd.fileno())
                owns = MODULE["owns_management_listener"]

                def request(ready):
                    left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
                    with left, right:
                        left.settimeout(2)
                        left.sendall(b"ready")
                        serve_one(right, worker, ready)
                        return left.recv(1)

                # The fixture is only a private loopback listener. The
                # production TLS/health predicate keeps its separate checks.
                self.assertEqual(request(lambda held: owns(held, port)), b"\x00")

                def exit_after_listener_check(held):
                    self.assertIs(held, worker)
                    observed = owns(held, port)
                    self.assertTrue(observed)
                    # Schedule exit just after the final positive observation.
                    process.stdin.write(b"x")
                    process.stdin.flush()
                    self.assertEqual(process.wait(timeout=2), 0)
                    return observed

                self.assertEqual(request(exit_after_listener_check), b"\x01")
                self.assertEqual(worker.status(), 3)
        finally:
            process.stdin.close()
            process.wait(timeout=2)
            process.stdout.close()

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
            for bound, reply in ((False, b"\x01"), (True, b"\x00")):
                with patch.dict(serve_one.__globals__, owns_management_listener=lambda w: w is worker and bound):
                    self.assertEqual(request(b"bound"), reply)
            self.assertEqual(request(b"bogus"), b"\x01")
            self.assertEqual(request(b"stop"), b"\x00")
            self.assertEqual(request(b"status"), b"\x03")
            self.assertEqual(worker.process.returncode, -signal.SIGTERM)
        finally:
            worker.stop()
            worker.close()


if __name__ == "__main__":
    unittest.main()
