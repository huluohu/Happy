"""Private one-worker lifecycle core for the fnOS package adapter (Linux)."""

from contextlib import ExitStack
import errno
import os
import select
import signal
import socket
import struct
import stat
import subprocess
import time


# Capability refusal before any launch reservation or state mutation.
IPC_UNSUPPORTED = {errno.EACCES, errno.EPERM, errno.EAFNOSUPPORT,
                   errno.EPROTONOSUPPORT, errno.ESOCKTNOSUPPORT}


class PrivateIPCUnavailable(OSError):
    pass


def private_socket():
    try:
        return socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    except OSError as error:
        if error.errno in IPC_UNSUPPORTED:
            raise PrivateIPCUnavailable(error.errno, "happy_fnos_private_ipc_unavailable") from error
        raise


def exited(pidfd, timeout_ms=0):
    poll = select.poll()
    poll.register(pidfd, select.POLLIN)
    events = poll.poll(timeout_ms)
    if not events:
        return False
    if (len(events) != 1 or events[0][0] != pidfd
            or events[0][1] not in (select.POLLIN, select.POLLIN | select.POLLHUP)):
        raise OSError("worker exit cannot be established")
    return True


def require_pidfd_custody():
    # Probe both kernel operations on this process only. Signal zero checks
    # permission without delivering anything; never use a stored PID.
    if os.geteuid() == 0 or os.getegid() == 0:
        raise PermissionError("refuse root worker")
    if not callable(getattr(os, "pidfd_open", None)) or not callable(
        getattr(signal, "pidfd_send_signal", None)
    ):
        raise OSError("pidfd custody unavailable")
    with os.fdopen(os.pidfd_open(os.getpid()), "rb") as own:
        signal.pidfd_send_signal(own.fileno(), 0)


def require_start_window(deadline):
    # Only the parent creates the deadline, once, before scheduling the
    # supervisor. It covers admission, not the lifetime of a started child.
    if deadline is not None and time.monotonic() >= deadline:
        raise TimeoutError("expired worker start attempt")


class OwnedWorker:
    """Only a directly spawned child; never attach to or signal a stored PID."""

    def __init__(self, process, pidfd):
        self.process = process
        self.pidfd = pidfd
        self.stop_requested = False

    @classmethod
    def spawn(cls, executable_fd, argv, *, deadline=None):
        require_pidfd_custody()
        # The caller must hold and independently qualify the exact package ELF
        # and fixed Happy argv. Never execute a command provided by IPC.
        executable = f"/proc/self/fd/{executable_fd}"
        require_start_window(deadline)
        process = subprocess.Popen(
            argv, executable=executable, pass_fds=(executable_fd,),
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, cwd="/", start_new_session=True,
            env={"PATH": "/usr/bin:/bin", "LANG": "C", "HOME": "/nonexistent"},
        )
        try:
            # Do not reap before binding; an exited unreaped child cannot have
            # its PID reused under the default Python SIGCHLD handling.
            pidfd = os.pidfd_open(process.pid)
        except OSError:
            # Unknown state: do not fall back to signaling a numerical PID.
            raise
        return cls(process, pidfd)

    def status(self):
        if exited(self.pidfd):
            self.process.wait(timeout=1)
            return 3
        return 0

    def stop(self, timeout_ms=4000):
        if not exited(self.pidfd):
            if not self.stop_requested:
                try:
                    signal.pidfd_send_signal(self.pidfd, signal.SIGTERM)
                except ProcessLookupError:
                    if not exited(self.pidfd):
                        raise
                # A successful submission survives a timeout or lost reply.
                # Later requests only await this same retained child.
                self.stop_requested = True
            if not exited(self.pidfd, timeout_ms):
                return 1
        return 0 if self.status() == 3 else 1

    def close(self):
        os.close(self.pidfd)


def serve_one(conn, worker, ready=None):
    """Fixed private owner requests. No PID, path or action argument on wire."""
    conn.settimeout(2)
    credentials = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
    _, uid, gid = struct.unpack("=iII", credentials)
    if uid == 0 or (uid, gid) != (os.geteuid(), os.getegid()):
        return
    command, _, flags, _ = conn.recvmsg(8)
    if flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC):
        return
    try:
        if command == b"status":
            code = worker.status()
        elif command == b"ready" and ready is not None:
            # Health/listener checks may outlast the original child.
            code = 0 if ready(worker) and worker.status() == 0 else 1
        elif command == b"bound":
            # Check only this owned child. No HTTP request, PID or address input.
            code = 0 if owns_management_listener(worker) else 1
        elif command == b"stop":
            code = worker.stop()
        else:
            code = 1
    except (OSError, subprocess.SubprocessError):
        code = 1
    conn.sendall(bytes((code,)))


STOPPED = b"happy-fnos-stopped-v1\n"


def create_stopped(directory):
    fd = os.open("worker.stopped", os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                 os.O_CLOEXEC | os.O_NOFOLLOW, 0o600, dir_fd=directory)
    return os.fdopen(fd, "wb")


def write_stopped(out):
    out.write(STOPPED)
    out.flush()
    os.fsync(out.fileno())


def record_stopped(directory):
    with create_stopped(directory) as out:
        write_stopped(out)
    os.fsync(directory)


def confirmed_stopped(directory):
    # Missing, stale or ambiguous evidence is never a clean shutdown.
    if os.listdir(directory) != ["worker.stopped"]:
        return False
    with os.fdopen(os.open("worker.stopped", os.O_RDONLY | os.O_CLOEXEC |
                          os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory), "rb") as f:
        st = os.fstat(f.fileno())
        return (stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and
                (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)) ==
                (os.geteuid(), os.getegid(), 0o600) and f.read(64) == STOPPED and
                os.listdir(directory) == ["worker.stopped"])


def run_lifetime(directory_fd, executable_fd, argv, ready=None, *, deadline=None):
    """Serve a previously authorized start from a fixed already-held directory.

    The adapter must have independently verified fnOS manager/storage authority.
    A surviving marker after failure is quarantine, not a reason to relaunch.
    """
    state = os.fstat(directory_fd)
    if (not stat.S_ISDIR(state.st_mode) or stat.S_IMODE(state.st_mode) != 0o700
            or (state.st_uid, state.st_gid) != (os.geteuid(), os.getegid())
            or state.st_uid == 0 or state.st_gid == 0):
        raise PermissionError("unsafe package lifecycle directory")
    base = f"/proc/self/fd/{directory_fd}"
    with private_socket() as server:
        if not confirmed_stopped(directory_fd):
            raise ValueError("missing known stopped state")
        # Refuse before invalidating a known stopped installation.
        require_pidfd_custody()
        # A permitted socket() can still be refused at bind(). Reserve the
        # private name under the existing transition lock before disturbing
        # the stopped record. Never remove a competing or ambiguous name.
        # Only the durable transition below permits listen and child launch.
        require_start_window(deadline)
        server.bind(base + "/worker.sock")
        # Never undo an ambiguous reservation on expiry. The existing
        # quarantine/reconciliation rules apply until a confirmed stop.
        require_start_window(deadline)
        journal = os.open("launch.pending", os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                          os.O_CLOEXEC | os.O_NOFOLLOW, 0o600, dir_fd=directory_fd)
        with os.fdopen(journal, "wb") as committed:
            committed.write(b"happy-fnos-owned-worker-v1\n")
            committed.flush()
            os.fsync(committed.fileno())
        os.fsync(directory_fd)
        require_start_window(deadline)
        os.unlink("worker.stopped", dir_fd=directory_fd)
        os.fsync(directory_fd)
        require_start_window(deadline)
        os.chmod("worker.sock", 0o600, dir_fd=directory_fd)
        server.listen(4)
        server.settimeout(0.1)
        worker = OwnedWorker.spawn(executable_fd, argv, deadline=deadline)
        try:
            while worker.status() == 0:
                try:
                    connection, _ = server.accept()
                except TimeoutError:
                    continue
                with connection:
                    try:
                        serve_one(connection, worker, ready)
                    except OSError:
                        # No retry, no inference of a stopped worker on IPC loss.
                        pass
            if worker.status() != 3:
                raise OSError("exact child exit not verified")
        finally:
            worker.close()
    os.unlink("worker.sock", dir_fd=directory_fd)
    os.fsync(directory_fd)
    record_stopped(directory_fd)
    os.unlink("launch.pending", dir_fd=directory_fd)
    os.fsync(directory_fd)


def active_transition(stack, directory, supervisor, endpoint):
    """Keep the replying supervisor and both live names pinned until readback."""
    if supervisor <= 0 or not callable(getattr(os, "pidfd_open", None)):
        raise ValueError("no supervisor custody")
    peer = os.pidfd_open(supervisor)
    stack.callback(os.close, peer)
    marker = b"happy-fnos-owned-worker-v1\n"
    held = {}

    def stamp(st):
        return (st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_gid, st.st_nlink,
                st.st_size, st.st_mtime_ns, st.st_ctime_ns)

    for name, mode in (("worker.sock", stat.S_IFSOCK), ("launch.pending", stat.S_IFREG)):
        fd = os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
        stack.callback(os.close, fd)
        st = os.fstat(fd)
        if ((st.st_mode, st.st_nlink, st.st_uid, st.st_gid) !=
                (mode | 0o600, 1, os.geteuid(), os.getegid())
                or (name == "worker.sock" and stamp(st) != stamp(endpoint))):
            raise ValueError("invalid active transition")
        held[name] = (fd, stamp(st))
    record = os.open(f"/proc/self/fd/{held['launch.pending'][0]}", os.O_RDONLY | os.O_CLOEXEC)
    stack.callback(os.close, record)

    def current():
        return (stamp(os.fstat(record)) == held["launch.pending"][1]
                and os.pread(record, len(marker) + 1, 0) == marker
                and set(os.listdir(directory)) == set(held)
                and all(stamp(os.fstat(fd)) == expected ==
                        stamp(os.stat(name, dir_fd=directory, follow_symlinks=False))
                        for name, (fd, expected) in held.items())
                and not exited(peer))

    return current


def lifetime_request(directory_fd, action, expected_pid=None):
    if action not in ("status", "stop", "ready", "bound"):
        return 1
    state = os.fstat(directory_fd)
    own = (os.geteuid(), os.getegid())
    if 0 in own or (state.st_uid, state.st_gid, stat.S_IMODE(state.st_mode)) != (*own, 0o700):
        return 1
    try:
        if confirmed_stopped(directory_fd):
            return 3 if action == "status" else (0 if action == "stop" else 1)
        endpoint = os.stat("worker.sock", dir_fd=directory_fd, follow_symlinks=False)
        if not stat.S_ISSOCK(endpoint.st_mode) or (
            endpoint.st_uid, endpoint.st_gid, stat.S_IMODE(endpoint.st_mode)
        ) != (*own, 0o600):
            return 1
        with ExitStack() as held, private_socket() as client:
            client.settimeout(6)
            client.connect(f"/proc/self/fd/{directory_fd}/worker.sock")
            pid, uid, gid = struct.unpack("=iII", client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            if (uid, gid) != own or (expected_pid is not None and pid != expected_pid):
                return 1
            current = os.stat("worker.sock", dir_fd=directory_fd, follow_symlinks=False)
            if (current.st_dev, current.st_ino) != (endpoint.st_dev, endpoint.st_ino):
                return 1
            # Require the same live supervisor and journal before any request,
            # including stop. A successful stop then consumes these live names;
            # its reply is confirmed against the stopped marker instead.
            try:
                active = active_transition(held, directory_fd, pid, endpoint)
            except ValueError:
                return 1
            if not active():
                return 1
            client.sendall(action.encode("ascii"))
            raw, _, flags, _ = client.recvmsg(1)
            permitted = (b"\x00", b"\x01", b"\x03") if action == "status" else (b"\x00", b"\x01")
            if flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC) or raw not in permitted:
                return 1
            if action in ("status", "ready", "bound") and raw == b"\x00" and not active():
                return 1
            if action == "stop" and raw == b"\x00":
                # Do not let a subsequent upgrade race the owner's durable
                # shutdown record, even after exact child exit was observed.
                until = time.monotonic() + 2
                while not confirmed_stopped(directory_fd):
                    if time.monotonic() >= until:
                        return 1
                    time.sleep(0.02)
            return raw[0]
    except PrivateIPCUnavailable:
        raise
    except OSError:
        return 1


def owns_management_listener(worker, port=16666):
    # A successful HTTPS response from some other program on the same port
    # is not readiness. Match the literal loopback LISTEN inode to this child.
    if worker.status() != 0:
        return False
    pid = worker.process.pid
    address = f"0100007F:{port:04X}".encode("ascii")
    listener = None
    # This table covers the entire network namespace, not just Happy.
    # Bound both work and memory, and require EOF even after finding a match.
    with open(f"/proc/{pid}/net/tcp", "rb") as f:
        total = lines = 0
        while True:
            row = f.readline(4097)
            if not row:
                break
            total += len(row)
            lines += 1
            if (total > 4 << 20 or lines > 32769 or len(row) > 4096
                    or not row.endswith(b"\n") or not row.isascii()):
                return False
            cols = row.split()
            if lines == 1:
                if cols[:4] != [b"sl", b"local_address", b"rem_address", b"st"]:
                    return False
                continue
            if len(cols) < 10:
                return False
            if cols[1].upper() != address:
                continue
            if (cols[1] != address or len(cols[3]) != 2
                    or any(c not in b"0123456789ABCDEF" for c in cols[3])):
                return False
            if cols[3] == b"0A":
                if (listener is not None or not cols[9].isdigit() or cols[9].startswith(b"0")
                        or len(cols[9]) > 20 or cols[2] != b"00000000:0000"):
                    return False
                listener = f"socket:[{cols[9].decode('ascii')}]"
    if listener is None:
        return False
    entries = f"/proc/{pid}/fd"
    with os.scandir(entries) as files:
        for index, entry in enumerate(files):
            if index >= 4096:
                return False
            try:
                if os.readlink(entry.path) == listener:
                    return worker.status() == 0
            except FileNotFoundError:
                continue
    return False


def launch_and_wait(directory, executable, argv, health):
    # Refuse unsupported or sandbox-blocked IPC before fork or a durable mark.
    with private_socket():
        pass
    require_pidfd_custody()
    deadline = time.monotonic() + 12
    worker_pid = os.fork()
    if worker_pid == 0:
        try:
            os.setsid()
            signal.signal(signal.SIGCHLD, signal.SIG_DFL)
            with open("/dev/null", "r+b", buffering=0) as devnull:
                for fd in (0, 1, 2):
                    os.dup2(devnull.fileno(), fd)
            run_lifetime(directory, executable, argv, deadline=deadline,
                         ready=lambda worker: owns_management_listener(worker) and health()
                         and owns_management_listener(worker))
        except BaseException:
            os._exit(1)
        os._exit(0)
    while time.monotonic() < deadline:
        ready = lifetime_request(directory, "ready", expected_pid=worker_pid)
        # A timely request can finish outside the original start window.
        # Never publish late readiness, or stop a reaped supervisor by PID.
        expired = time.monotonic() >= deadline
        if ready == 0 and not expired:
            return 0
        if os.waitpid(worker_pid, os.WNOHANG)[0] == worker_pid:
            return 1
        if expired:
            break
        time.sleep(0.1)
    # Suppress a failed readiness result without leaving this attempt running.
    # A different incumbent supervisor cannot be selected for cleanup.
    lifetime_request(directory, "stop", expected_pid=worker_pid)
    return 1
