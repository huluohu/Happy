"""Embedded by prepare-stage.py into each DSM callback. Linux, Python >=3.9."""
from contextlib import ExitStack
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import select
import stat
import subprocess
import sys
import time


def require(condition):
    if not condition:
        raise ValueError("unconfirmed package state")


def folder(path, owners, mode=None):
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid in owners and not info.st_mode & 0o022)
    if mode is not None:
        require(stat.S_IMODE(info.st_mode) == mode)


def regular(path, owners, mode, limit):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid in owners and info.st_nlink == 1
            and stat.S_IMODE(info.st_mode) == mode and 0 < info.st_size <= limit)
    stream = os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb")
    require(os.path.samestat(info, os.fstat(stream.fileno())))
    return stream


def product(target, pin):
    owners = {0, os.getuid()}
    folder(target, owners)
    folder(target/"bin", owners)
    exe = regular(target/"bin"/"happy", owners, 0o755, 64 << 20)
    digest = hashlib.sha256()
    for block in iter(lambda: exe.read(1 << 20), b""):
        digest.update(block)
    require(digest.hexdigest() == pin)
    exe.seek(0)
    return exe


def private_inputs(app, pin):
    stamps = []
    for name in ("state.json.identity-pending", "access-token"):
        require(not os.path.lexists(app/name))
    for name, limit, expected in (
        ("enable", 65, (pin+"\n").encode()),
        ("state.json.identity-required", 128, b"happy-identity-required-v1\n"),
        ("state.json", 8 << 20, None),
        ("management-ca.pem", 1 << 20, None),
        ("management-tls.json", 2 << 20, None),
        ("password-policy.json", 2 << 20, None),
    ):
        with regular(app/name, {os.getuid()}, 0o600, limit) as stream:
            if expected is not None:
                require(stream.read(limit+1) == expected)
            st = os.fstat(stream.fileno())
            stamps.append((st.st_dev, st.st_ino, st.st_ctime_ns, st.st_size))
    return stamps


def check_start_inputs(app, exe):
    # Use the pinned Happy commands before creating the live worker marker.
    # Invalid private inputs can then be repaired without guessing worker state.
    fd = exe.fileno()
    for args in (("management-tls-check", "--data="+str(app), "--listen=127.0.0.1:16666"),
                 ("password-policy-check", "--file", str(app/"password-policy.json"))):
        subprocess.run([f"/proc/self/fd/{fd}", *args], pass_fds=(fd,), check=True, timeout=3,
                       cwd="/", stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, env={"LANG": "C", "PATH": "/usr/bin:/bin", "HOME": "/nonexistent"})


def check_media_mount(app, root):
    # Refuse the bare directory left behind by a detached mount. This
    # admission snapshot is not a substitute for Happy's per-I/O pin.
    folder(root, {os.getuid()}, 0o700)
    require(root.stat().st_dev != app.stat().st_dev and root.is_mount()
            and not os.statvfs(root).f_flag & os.ST_RDONLY)
    mount = os.fsencode(root).replace(b" ", b"\\040")
    found = False
    with open("/proc/self/mountinfo", "rb") as mounts:
        for line in mounts:
            fields = line.rstrip(b"\n").split(b" ")
            require(not fields[4].startswith(mount+b"/"))
            if fields[4] == mount:
                require(not found and fields[-3] not in (b"tmpfs", b"ramfs", b"devtmpfs", b"proc", b"sysfs"))
                found = True
    require(found)


def empty_rehearsal_mounts(candidates, hold, app, var, target, media, vault, filesystem):
    # No adoption of caller-selected folders, no creation or writes. The
    # supplied mount IDs come from a separate approval in this namespace.
    require(set(candidates) == {"app", "store"})
    excluded = [var, target, media, vault]
    retained = {}
    for path, expected in candidates.values():
        require(path.is_absolute() and path.resolve(strict=True) == path and all(
            path != old and path not in old.parents and old not in path.parents for old in excluded))
        excluded.append(path)
        retained[path] = hold(path), expected

    def inspect():
        devices = {p.stat().st_dev for p in (app, media, vault)}
        stamps, mounts = {}, set()
        for path, (fd, expected) in retained.items():
            check_media_mount(app, path)
            info = os.fstat(fd)
            mount = filesystem(fd)
            mounts.add(mount)
            require(f"{info.st_dev}:{info.st_ino}:" + mount.decode("ascii") == expected
                    and not os.listdir(fd) and path.resolve(strict=True) == path)
            # A newly mounted alias can have the very same device and inode.
            current = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                require(filesystem(current) == mount and os.path.samestat(info, os.fstat(current)))
            finally:
                os.close(current)
            stamps[path] = launch_identity(info)
            devices.add(info.st_dev)
        require(len(devices) == 5)
        require(len(mounts) == 2)
        return stamps

    return inspect


def decode_enrollment(raw):
    registration = json.loads(raw)
    require(type(registration) is dict)
    binding = {key: registration[key] for key in ("store", "owner", "epoch")}
    require(re.fullmatch("fs-[0-9a-f]{32}", binding["store"])
            and all(re.fullmatch("[0-9a-f]{64}", binding[key]) for key in ("owner", "epoch")))
    if "largeMediaProfile" in registration:
        require(registration["largeMediaProfile"] == "mounted-media-v1" and "mediaRoot" in registration)
        binding["largeMediaProfile"] = "mounted-media-v1"
    encoded = json.dumps(binding, separators=(",", ":")).encode()
    if "mediaRoot" not in registration:
        require(raw == encoded)
    return registration, binding, encoded


def launch_identity(info):
    return info.st_dev, info.st_ino, info.st_ctime_ns, info.st_size


def require_settled_folders(names):
    # Native enrollment renames this stage away on success. Its presence
    # can veto a launch but never authorize one. Do not follow or clear it.
    require(not any(name.startswith(".folders-enrollment-") for name in names))


def launch_registration(app):
    path = app/"file-folders-enrolled-v1.json"
    try:
        initial = path.lstat()
    except FileNotFoundError:
        return None
    with regular(path, {os.getuid()}, 0o600, 4096) as stream:
        digest = hashlib.sha256(stream.read(4097)).digest()
        require(launch_identity(initial) == launch_identity(os.fstat(stream.fileno()))
                == launch_identity(path.lstat()))
        return launch_identity(initial), digest


def launch_store(app, root, *, observe=True):
    require(root.resolve(strict=True) == root)
    check_media_mount(app, root)
    store = root/"private-files-v1"
    folder(store, {os.getuid()}, 0o700)
    if observe:
        return tuple(launch_identity(p.lstat()) for p in (root, store, store/"index.json"))


def hold_reviewed_store(scope, root, snapshot):
    # Match backup-pair's hold(store) even when the other maintenance
    # command has a different package var. This is not a worker lease.
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    parent = os.open(root, flags)
    scope.callback(os.close, parent)
    require(launch_identity(os.fstat(parent)) == snapshot[0])
    store = os.open("private-files-v1", flags, dir_fd=parent)
    scope.callback(os.close, store)
    require(launch_identity(os.fstat(store)) == snapshot[1])
    fcntl.flock(store, fcntl.LOCK_EX | fcntl.LOCK_NB)
    require(launch_identity(os.fstat(store)) == snapshot[1]
            and launch_identity((root/"private-files-v1").lstat()) == snapshot[1]
            and launch_identity(root.lstat()) == snapshot[0])


def library_root(path, app, target):
    require(type(path) is str and path.startswith("/") and path != "/"
            and not any(c in path for c in ("\\", "\0", "\n", "\r", "\t")))
    root = Path(path)
    require(str(root.resolve(strict=True)) == path)
    for private in (app.parent, target):
        require(root != private and root not in private.parents and private not in root.parents)
    return root


def enrolled_media(app, target, exe, *, expected=None, observed=None, maintenance=None):
    manifest = app/"file-folders-enrolled-v1.json"
    try:
        manifest.lstat()
    except FileNotFoundError:
        require(observed is None or observed["registration"] is None)
        return []
    with regular(manifest, {os.getuid()}, 0o600, 4096) as stream:
        raw = stream.read(4097)
        if observed is not None:
            require(observed["registration"] == (launch_identity(os.fstat(stream.fileno())), hashlib.sha256(raw).digest()))
    require(expected is None or raw == expected)
    registration, binding, encoded = decode_enrollment(raw)
    if "mediaRoot" not in registration:
        return []  # Existing single-volume enrollment.
    path = registration["mediaRoot"]
    require(list(registration) == [*binding, "mediaRoot"])
    # Go's encoding/json escapes HTML-sensitive characters and line separators.
    canonical = json.dumps(registration, ensure_ascii=False, separators=(",", ":"))
    for char in "<>&\u2028\u2029":
        canonical = canonical.replace(char, "\\u%04x" % ord(char))
    require(canonical.encode() == raw)
    root = library_root(path, app, target)
    snapshot = launch_store(app, root, observe=observed is not None)
    if maintenance is not None:
        require(observed is not None)
        hold_reviewed_store(maintenance, root, snapshot)
    if observed is not None:
        observed["store"] = root, snapshot
    store = root/"private-files-v1"
    with regular(store/"index.json", {os.getuid()}, 0o600, 2 << 20) as index:
        if observed is not None:
            require(launch_identity(os.fstat(index.fileno())) == snapshot[-1])
        if "largeMediaProfile" in binding:
            data = len(encoded).to_bytes(4, "big")+encoded+index.read((2 << 20)+1)
            fd = exe.fileno()
            subprocess.run([f"/proc/self/fd/{fd}", "folders-cold-catalog-check"],
                           input=data, check=True, timeout=5, pass_fds=(fd,), cwd="/",
                           env={"LANG": "C", "PATH": "/usr/bin:/bin", "HOME": "/nonexistent"},
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return ["--require-enrolled-media-root="+path]


def worker_owns_management_listener(worker, exe, port=16666):
    # FnOS uses the same literal IPv4 /proc LISTEN-inode check. Here only
    # the retained monitor observes its unreaped direct child: the DSM
    # callback does not trust a saved PID or require a newer pidfd kernel.
    if worker.poll() is not None:
        return False
    pid = worker.pid
    proc = f"/proc/{pid}"
    address = f"0100007F:{port:04X}".encode("ascii")
    listener = None
    try:
        expected = os.fstat(exe.fileno())
        if not os.path.samestat(expected, os.stat(proc + "/exe")):
            return False
        with open(proc + "/net/tcp", "rb") as table:
            total = count = 0
            while True:
                row = table.readline(4097)
                if not row:
                    break
                total += len(row)
                count += 1
                if (total > 4 << 20 or count > 32769 or len(row) > 4096
                        or not row.endswith(b"\n") or not row.isascii()):
                    return False
                cols = row.split()
                if count == 1:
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
        with os.scandir(proc + "/fd") as files:
            for index, entry in enumerate(files):
                if index >= 4096:
                    return False
                try:
                    if os.readlink(entry.path) == listener:
                        return (worker.poll() is None
                                and os.path.samestat(expected, os.stat(proc + "/exe")))
                except FileNotFoundError:
                    continue
    except (OSError, ValueError):
        pass
    return False


def supervise(app, exe, notify, lock, media, lease, recheck):
    # The monitor alone retains the direct child. No callback signals a
    # recorded PID. Losing the monitor leaves the active marker indeterminate.
    os.setsid()
    os.chdir("/")
    with open("/dev/null", "r+b") as null:
        for fd in (0, 1, 2):
            os.dup2(null.fileno(), fd)
    # Inherit both locks. Publish only after fork succeeded, without
    # relinquishing the callback lease or replacing an existing marker.
    marker = app/"active"
    folder(app.parent, {os.getuid()})
    folder(app, {os.getuid()}, 0o700)
    require(os.path.samestat(os.fstat(lock), app.parent.lstat())
            and os.path.samestat(os.fstat(lease), app.lstat()))
    # Complete descriptor discovery before publishing the worker marker.
    # Keep both leases during cleanup and recheck the inputs immediately after.
    fd = exe.fileno()
    for name in os.listdir("/proc/self/fd"):
        other = int(name)
        if other > 2 and other not in (fd, lock, lease, notify):
            try:
                os.close(other)
            except OSError:
                pass
    recheck()
    os.mkdir("active", mode=0o700, dir_fd=lease)
    worker = None
    stop_submitted = False
    try:
        marker_fd = os.open("active", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=lease)
        try:
            worker = subprocess.Popen(
                [f"/proc/self/fd/{fd}", "-data", str(app), "-listen", "127.0.0.1:16666",
                 "-password-policy", str(app/"password-policy.json"),
                 "-management-origin", "https://127.0.0.1:16666",
                 "-management-tls-input", str(app/"management-tls.json"), "-management-trust-ca", *media],
                pass_fds=(fd, lease), env={"LANG": "C", "PATH": "/usr/bin:/bin", "HOME": "/nonexistent"})
            time.sleep(0.4)
            if worker.poll() is not None:
                # Only this monitor knows it reaped its direct child before
                # acknowledging launch. Keep both leases and retire only its
                # own empty, unacknowledged marker. Any doubt retains it.
                require(os.path.samestat(os.fstat(lock), app.parent.lstat())
                        and os.path.samestat(os.fstat(lease), app.lstat())
                        and os.path.samestat(os.fstat(marker_fd),
                                             os.stat("active", dir_fd=lease, follow_symlinks=False))
                        and not os.listdir(marker_fd))
                os.rmdir("active", dir_fd=lease)
                raise ValueError("worker exited before launch acknowledgement")
            require(os.write(notify, b"running") == 7)
        finally:
            os.close(marker_fd)
        os.close(lock)
        os.close(notify)
        while worker.poll() is None:
            time.sleep(0.15)
            commands = list(marker.iterdir())
            if not commands:
                continue
            require(len(commands) == 1)
            request = commands[0]
            if request.name.startswith(("running-", "unbound-")):
                continue
            require(re.fullmatch(r"(status|bound|stop)-[0-9a-f]{32}", request.name))
            require(worker.poll() is None)
            if request.name.startswith("status-"):
                request.rename(marker/("running-"+request.name[7:]))
            elif request.name.startswith("bound-"):
                prefix = "running-" if worker_owns_management_listener(worker, exe) else "unbound-"
                request.rename(marker/(prefix+request.name[6:]))
            else:
                # A bounded callback can lose its reply while the original
                # child is still shutting down. Keep the same submission, child
                # and request until exact reap; never retry the signal.
                command = request.lstat()
                require(stat.S_ISREG(command.st_mode) and command.st_uid == os.getuid()
                        and stat.S_IMODE(command.st_mode) == 0o600
                        and command.st_nlink == 1 and command.st_size == 0)
                marker_pin, command_pin = launch_identity(marker.lstat()), launch_identity(command)

                def original_stop():
                    require(os.path.samestat(os.fstat(lease), app.lstat())
                            and launch_identity(marker.lstat()) == marker_pin
                            and launch_identity(request.lstat()) == command_pin)

                original_stop()
                worker.terminate()
                stop_submitted = True
                proof_valid = True
                while True:
                    try:
                        code = worker.wait(timeout=1)
                    except subprocess.TimeoutExpired:
                        if proof_valid:
                            try:
                                original_stop()
                            except (OSError, ValueError):
                                # Never bless a returned/replaced name. Still
                                # retain this child and reap it without re-send.
                                proof_valid = False
                    else:
                        break
                require(proof_valid)
                original_stop()
                require(code in (0, -15))
                # Publish proof only after this monitor reaped its own worker.
                with (marker/"reaped-v1").open("xb") as proof:
                    proof.write(stop_record(app, marker, request.name)[0])
                os.close(lease)
                marker.rename(app/("stopped-"+request.name[5:]))
                return
    finally:
        if worker is not None and not stop_submitted and worker.poll() is None:
            worker.terminate()
            worker.wait(timeout=12)


def launch(app, exe, lock, media, expected, recheck):
    lease = os.open("happy", os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY, dir_fd=lock)
    try:
        require(os.path.samestat(expected, os.fstat(lease)))
        fcntl.flock(lease, fcntl.LOCK_EX | fcntl.LOCK_NB)
        recheck()
        reader, writer = os.pipe()
        try:
            try:
                if os.fork() == 0:
                    try:
                        os.close(reader)
                        supervise(app, exe, writer, lock, media, lease, recheck)
                    except BaseException:
                        os._exit(4)
                    os._exit(0)
            finally:
                os.close(writer)
            require(select.select([reader], [], [], 5)[0] and os.read(reader, 16) == b"running")
        finally:
            os.close(reader)
    finally:
        os.close(lease)


def retire_status_receipt(marker, callback_lock, *, review=None, approved=None):
    # Every callback holds the same package lock until it consumes its reply.
    # The monitor never modifies a running-* receipt after publishing it.
    require(os.path.samestat(os.fstat(callback_lock), marker.parent.parent.lstat()))
    fcntl.flock(callback_lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    directory = os.open(marker, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
    try:
        name, = os.listdir(directory)
        require(re.fullmatch(r"(running|unbound)-[0-9a-f]{32}", name))
        observed = os.stat(name, dir_fd=directory, follow_symlinks=False)
        require(stat.S_ISREG(observed.st_mode) and observed.st_uid == os.getuid()
                and stat.S_IMODE(observed.st_mode) == 0o600
                and observed.st_nlink == 1 and observed.st_size == 0)
        held = os.open(name, os.O_PATH | os.O_NOFOLLOW, dir_fd=directory)
        try:
            require(os.path.samestat(os.fstat(directory), marker.lstat()) and os.listdir(directory) == [name]
                    and os.path.samestat(observed, os.fstat(held)))
            current = os.stat(name, dir_fd=directory, follow_symlinks=False)
            require(os.path.samestat(observed, current) and observed.st_ctime_ns == current.st_ctime_ns)
            if review is not None:
                digest = review(os.fstat(directory), name, current)
                if approved is None:
                    return digest
                require(approved == digest and os.path.samestat(os.fstat(directory), marker.lstat())
                        and os.listdir(directory) == [name])
                final = os.stat(name, dir_fd=directory, follow_symlinks=False)
                require(os.path.samestat(current, final) and current.st_ctime_ns == final.st_ctime_ns)
            os.unlink(name, dir_fd=directory)
            if review is not None:
                os.fsync(directory)
        finally:
            os.close(held)
    finally:
        os.close(directory)


def stop_record(app, receipt, command):
    folder(receipt, {os.getuid()}, 0o700)
    require(set(os.listdir(receipt)) == {command, "reaped-v1"})
    stamps = [path.lstat() for path in (app, receipt, receipt/command, receipt/"reaped-v1")]
    for info in stamps[2:]:
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
                and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1)
    require(stamps[2].st_size == 0)
    ids = " ".join(f"{s.st_dev}:{s.st_ino}" for s in stamps)
    return f"reaped-v1 {command} {ids}\n".encode("ascii"), [s.st_ctime_ns for s in stamps]


def verify_reaped(app, receipt, command):
    expected = stop_record(app, receipt, command)
    with regular(receipt/"reaped-v1", {os.getuid()}, 0o600, 512) as proof:
        require(proof.read(513) == expected[0] and stop_record(app, receipt, command) == expected)


def retain_reaped(app, probe, callback_lock, name):
    # A stop or its explicit retry, holding both callback and worker locks.
    # Never infer a successful wait from a legacy empty request or a directory.
    import ctypes
    require(os.path.samestat(os.fstat(callback_lock), app.parent.lstat()))
    fcntl.flock(callback_lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    require(re.fullmatch(r"stopped-[0-9a-f]{32}", name))
    rename = getattr(ctypes.CDLL(None, use_errno=True), "renameat2", None)
    require(rename is not None)
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    require(os.path.samestat(os.fstat(probe), app.lstat()))
    receipt = app/name
    original = receipt.lstat()
    verify_reaped(app, receipt, "stop-"+name[8:])
    current = os.stat(name, dir_fd=probe, follow_symlinks=False)
    require(os.path.samestat(original, current) and original.st_ctime_ns == current.st_ctime_ns)
    target = ".retained-"+name
    require(rename(probe, os.fsencode(name), probe, os.fsencode(target), 1) == 0)
    os.fsync(probe)
    require(os.path.samestat(original, os.stat(target, dir_fd=probe, follow_symlinks=False)))


def stopped(app, expected, retry_lock=None, *, reply=None):
    probe = os.open(app, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
    try:
        require(os.path.samestat(expected, os.fstat(probe)))
        try:
            fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
            idle = True
        except BlockingIOError:
            idle = False
        entries = os.listdir(probe)
        pending = [name for name in entries if name.startswith("stopped-")]
        if reply is not None:
            require(pending == [reply])
        if pending:
            require(retry_lock is not None and idle and "active" not in entries and len(pending) == 1)
            retain_reaped(app, probe, retry_lock, pending[0])
            entries = os.listdir(probe)
            require(not any(name.startswith("stopped-") for name in entries))
        require(os.path.samestat(expected, app.lstat()) and ("active" in entries) != idle)
        return idle
    finally:
        os.close(probe)


def service(app, action, callback_lock=None, *, retry_stop=False, confirm_by=None):
    require(confirm_by is None or action == "status")
    marker = app/"active"
    stamp = app.lstat()
    if stopped(app, stamp, callback_lock if action == "stop" and retry_stop else None):
        return 3
    require(action != "check-stopped")
    folder(marker, {os.getuid()}, 0o700)
    if action == "stop" and callback_lock is not None and list(marker.iterdir()):
        retire_status_receipt(marker, callback_lock)
    require(not list(marker.iterdir()))
    token = secrets.token_hex(16)
    stop = action == "stop"
    command = ("stop-" if stop else "bound-" if confirm_by is not None else "status-")+token
    result = app/("stopped-"+token) if stop else marker/("running-"+token)
    unbound = marker/("unbound-"+token) if confirm_by is not None else None
    require(confirm_by is None or time.monotonic() < confirm_by)
    (marker/command).touch(mode=0o600, exist_ok=False)
    deadline = time.monotonic() + (14 if stop else 2)
    if confirm_by is not None:
        deadline = min(deadline, confirm_by)
    while time.monotonic() < deadline:
        if os.path.lexists(result):
            if stop:
                # Wait proof alone cannot release a descendant's lease. Keep
                # both files together until the exact reply can retire under
                # both locks. A lost reply never leaves a half-deleted proof.
                require(stopped(app, stamp, callback_lock, reply=result.name))
            else:
                result.unlink()
                require(confirm_by is None or time.monotonic() < deadline)
            return 0
        if unbound is not None and os.path.lexists(unbound):
            require(not os.path.lexists(result))
            unbound.unlink()
            require(time.monotonic() < deadline)
            return 1
        if confirm_by is None:
            time.sleep(0.05)
        else:
            remaining = deadline-time.monotonic()
            if remaining <= 0:
                break
            time.sleep(min(0.05, remaining))
    raise ValueError("no process receipt")


def ready(app, exe, starting, original):
    # Probe only after the monitor confirmed its own worker. Do not give
    # the probe a data argument, the TLS private input, or the worker lease.
    deadline = time.monotonic() + (5 if starting else 3)
    # The monitor polls its command slot every 150 ms. Do not open a
    # fresh check when an ordinary round trip no longer fits; a truly
    # lost reply remains unconfirmed rather than being deleted.
    request_window = 0.35
    fd = exe.fileno()
    ca = app/"management-ca.pem"
    marker = app/"active"
    with regular(ca, {os.getuid()}, 0o600, 1 << 20) as checked:
        authority = launch_identity(os.fstat(checked.fileno()))

        def same_inputs():
            require(launch_identity(ca.lstat()) == authority and os.path.samestat(original, marker.lstat()))

        while True:
            same_inputs()
            remaining = deadline-time.monotonic()
            if remaining < request_window:
                break
            if service(app, "status", confirm_by=deadline) != 0:
                remaining = deadline-time.monotonic()
                if not starting or remaining <= 0:
                    break
                time.sleep(min(0.25, remaining))
                continue
            same_inputs()
            remaining = deadline-time.monotonic()
            if remaining <= 0:
                break
            try:
                probe = subprocess.run(
                    [f"/proc/self/fd/{fd}", "-healthcheck", "-listen", "127.0.0.1:16666",
                     "-management-origin", "https://127.0.0.1:16666", "-management-ca", str(ca)],
                    pass_fds=(fd,), env={"LANG": "C", "PATH": "/usr/bin:/bin", "HOME": "/nonexistent"},
                    cwd="/", stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    timeout=min(3, remaining))
            except subprocess.TimeoutExpired:
                # run() has killed and waited for the probe, never the worker.
                if not starting:
                    raise
            else:
                if probe.returncode == 0:
                    same_inputs()
                    require(deadline-time.monotonic() >= request_window
                            and service(app, "status", confirm_by=deadline) == 0)
                    same_inputs()
                    require(time.monotonic() < deadline)
                    return
            same_inputs()
            remaining = deadline-time.monotonic()
            if not starting or remaining <= 0:
                break
            time.sleep(min(0.25, remaining))
    raise ValueError("management HTTPS not ready")


def version_parts(text):
    # Same restricted numeric INFO grammar as the Happy DSM stage generator.
    require(re.fullmatch(r"[0-9]{1,10}(?:\.[0-9]{1,10}){0,2}-[0-9]{1,10}", text))
    *features, build = map(int, re.split(r"[.-]", text))
    require(max(*features, build) <= 2**31 - 1)
    return features + [0]*(3-len(features)), build


def removal_grant(app, lock, hook, pin, check_lease=None):
    # DSM calls preupgrade from the incoming package. Only the outgoing
    # package can identify which grant it is entitled to withdraw.
    directory = os.open("happy", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=lock)
    try:
        require(os.path.samestat(os.fstat(directory), app.lstat()))
        try:
            seen = os.stat("enable", dir_fd=directory, follow_symlinks=False)
        except FileNotFoundError:
            if hook == "postuninst":
                os.fsync(directory)  # Also finish a retry after an interrupted withdrawal.
            return
        with regular(app/"enable", {os.getuid()}, 0o600, 65) as grant:
            require(os.path.samestat(seen, os.fstat(grant.fileno())))
            data = grant.read(66)
            if hook == "preupgrade":
                require(re.fullmatch(rb"[0-9a-f]{64}\n", data))
            else:
                require(data == (pin+"\n").encode())
            require(os.path.samestat(os.fstat(directory), app.lstat()))
            current = os.stat("enable", dir_fd=directory, follow_symlinks=False)
            require(os.path.samestat(seen, current) and current.st_ctime_ns == seen.st_ctime_ns)
            if hook == "postuninst":
                if check_lease is not None:
                    check_lease()
                os.unlink("enable", dir_fd=directory)
                os.fsync(directory)
    finally:
        os.close(directory)


def check_outgoing_media(app, target, pin, state):
    # Only the outgoing preuninst has both the old approved binary and a
    # non-mutating point to refuse removal. Never run it from postuninst.
    path = app/"file-folders-enrolled-v1.json"
    try:
        initial = path.lstat()
    except FileNotFoundError:
        return
    with ExitStack() as scope, regular(path, {os.getuid()}, 0o600, 4096) as source:
        require(os.path.samestat(initial, os.fstat(source.fileno())))
        raw = source.read(4097)
        # Missing media keys imply local storage only for a canonical
        # registration that the launcher itself would admit.
        registration, _, _ = decode_enrollment(raw)
        # mediaRoot also exists on legacy external libraries. The profile
        # selects larger file limits, not whether the disk must be present.
        if "mediaRoot" in registration or "largeMediaProfile" in registration:
            require("mediaRoot" in registration and state is not None)
            with product(target, pin) as exe:
                observed = {"registration": (launch_identity(initial), hashlib.sha256(raw).digest())}
                require(enrolled_media(app, target, exe, expected=raw, observed=observed, maintenance=scope))
                fd = exe.fileno()
                result = subprocess.run(
                    [f"/proc/self/fd/{fd}", "folders-upgrade-media-check", "--data", str(app),
                     "--registration-sha256", hashlib.sha256(raw).hexdigest()],
                    stdin=subprocess.DEVNULL, capture_output=True, check=True, pass_fds=(fd,),
                    cwd="/", timeout=20, env={"LANG": "C", "PATH": "/usr/bin:/bin", "HOME": "/nonexistent"})
                require(not result.stderr and re.fullmatch(
                    rb'\{"status":"verified","receipt":"[a-f0-9]{64}"\}\n', result.stdout))
        final = path.lstat()
        require(os.path.samestat(initial, final) and initial.st_ctime_ns == final.st_ctime_ns)
        if "mediaRoot" in registration:
            # A verified reply covers the checked external catalog, not a
            # replacement at the same path while the product was returning.
            root, snapshot = observed["store"]
            require(launch_store(app, root) == snapshot)


def locked_removal_grant(app, lock, hook, pin, target, *, upgrading):
    # A stopped monitor does not exclude a local owner-maintenance command.
    # Match core.lockState, but do not create locks for old installations.
    # DSM runs separate callbacks. This lease only covers the current hook;
    # recheck it here even when the previous hook reported success.
    directory = os.open("happy", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=lock)
    state = None
    try:
        require(os.path.samestat(os.fstat(directory), app.lstat()))
        fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
        names = os.listdir(directory)
        require("active" not in names and not any(n.startswith("stopped-") for n in names))
        name = "state.json.lock"
        if name in names:
            before = os.stat(name, dir_fd=directory, follow_symlinks=False)
            require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and before.st_size == 0
                    and stat.S_IMODE(before.st_mode) == 0o600 and before.st_uid == os.getuid())
            state = os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=directory)
            require(os.path.samestat(before, os.fstat(state)))
            try:
                fcntl.flock(state, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                action = "upgrade" if upgrading else "uninstall"
                print(f"Happy {action} refused: application state is busy; finish local maintenance and retry.",
                      file=sys.stderr)
                raise

        def check():
            require(os.path.samestat(os.fstat(directory), app.lstat()))
            if state is None:
                require(name not in os.listdir(directory))
            else:
                state_entry = os.stat(name, dir_fd=directory, follow_symlinks=False)
                require(os.path.samestat(before, state_entry) and before.st_ctime_ns == state_entry.st_ctime_ns)
            # A staged grant belongs to the installed binary. Once replaced,
            # it cannot be finished, and the new package cannot grant afresh.
            # Match check_fresh_slot without treating any name as approval.
            if upgrading and hook in ("preupgrade", "preuninst"):
                current = os.listdir(directory)
                # The first owner and the separately reviewed package-user
                # setup helpers can leave incomplete inputs for recovery.
                # Use the held roster: a dangling entry is not absence.
                if any(n in ("state.json.identity-pending", ".initial-management-ca.pending",
                             ".initial-management-tls.pending") or re.fullmatch(r"\.policy-[0-9a-f]{32}", n)
                       for n in current):
                    print("Happy upgrade refused: review the pending first setup with the installed package "
                          "before upgrading. Keep Happy stopped.", file=sys.stderr)
                    raise ValueError("pending first setup")
                if any(n.startswith(".launch-") for n in current):
                    print("Happy upgrade refused: review the pending manual launch with the installed package "
                          "before upgrading. Keep Happy stopped.", file=sys.stderr)
                    raise ValueError("pending manual launch")
                try:
                    require_settled_folders(current)
                except ValueError:
                    print("Happy upgrade refused: review the pending folder enrollment with the installed package "
                          "before upgrading. Keep Happy stopped.", file=sys.stderr)
                    raise

        check()
        removal_grant(app, lock, hook, pin, check)
        if upgrading and hook == "preuninst":
            try:
                check_outgoing_media(app, target, pin, state)
            except Exception:
                print("Happy upgrade refused: verify the registered media mount and catalog before retrying.",
                      file=sys.stderr)
                raise
        check()
    finally:
        if state is not None:
            os.close(state)
        os.close(directory)


def main(hook, pin, version, args):
    os.umask(0o077)
    actor = pwd.getpwnam("Happy")
    require(os.getuid() == os.geteuid() == actor.pw_uid > 0
            and os.getgid() == os.getegid() == actor.pw_gid > 0 and 0 not in os.getgroups()
            and os.environ["SYNOPKG_PKGNAME"] == "Happy")
    target = Path(os.environ["SYNOPKG_PKGDEST"]).resolve()
    var = Path(os.environ["SYNOPKG_PKGVAR"]).resolve()
    require(re.fullmatch(r"/volume[1-9][0-9]*/@appstore/Happy", str(target))
            and re.fullmatch(r"/volume[1-9][0-9]*/@appdata/Happy", str(var)))
    phase = os.environ.get("SYNOPKG_PKG_STATUS", "")
    if hook == "start-stop-status":
        require(len(args) == 1 and args[0] in ("status", "start", "stop"))
        if args[0] == "start":
            # An automatic install/upgrade callback is not a new launch grant.
            require(phase in ("START", ""))
        # Boot and ordinary requests must match this generated hook's INFO.
        # During upgrade DSM exports the incoming version even to the old
        # package. Never block stop on a version check.
        if args[0] in ("start", "status") and phase in ("START", ""):
            require(os.environ.get("SYNOPKG_PKGVER") == version)
    else:
        phases = {"preinst": ("INSTALL", "UPGRADE"), "postinst": ("INSTALL", "UPGRADE"),
                  "preuninst": ("UNINSTALL", "UPGRADE"), "postuninst": ("UNINSTALL", "UPGRADE"),
                  "preupgrade": ("UPGRADE",), "postupgrade": ("UPGRADE",)}
        require(not args and phase in phases[hook])
        # DSM runs preupgrade from the incoming package before it calls
        # preuninst from the outgoing one. Do not bind the latter to the
        # incoming version or prevent a stop during the transition.
        if hook == "preupgrade":
            require(os.environ["SYNOPKG_PKGVER"] == version)
            old, previous = version_parts(os.environ["SYNOPKG_OLD_PKGVER"])
            new, proposed = version_parts(version)
            require(new >= old and proposed > previous)
    if hook in ("preinst", "postuninst") and not os.path.lexists(var):
        require(phase != "UPGRADE")
        return 0  # No previous package data on fresh install or after removal.
    folder(var, {actor.pw_uid})
    app = var/"happy"
    lock = os.open(var, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if phase == "UPGRADE":
            require(os.path.lexists(app))
        if phase == "INSTALL" and hook in ("preinst", "postinst"):
            # DSM's INSTALL phase carries no approval to adopt any retained
            # directory, including an empty one from an interrupted callback.
            def retained_app():
                print("Happy fresh installation refused: existing application data. "
                      "Keep it and the separate file library unchanged; verify the prior installation "
                      "before choosing an upgrade or recovery.", file=sys.stderr)
                raise ValueError("existing application data on fresh install")

            if os.path.lexists(app):
                retained_app()
            if hook == "postinst":
                product(target, pin).close()
                try:
                    app.mkdir(mode=0o700)
                except FileExistsError:
                    retained_app()
        elif hook == "postinst":
            product(target, pin).close()
        if hook == "preinst" and not os.path.lexists(app):
            return 0
        folder(app, {actor.pw_uid}, 0o700)
        if hook == "start-stop-status":
            action = args[0]
            if action == "start":
                require_settled_folders(os.listdir(app))
            status = service(app, action, lock, retry_stop=phase in ("STOP", ""))
            if action == "stop":
                return 0
            if action == "status" and status == 3:
                return 3
            starting = status == 3
            with product(target, pin) as exe:
                if starting:
                    expected = app.lstat()
                    inputs = private_inputs(app, pin)
                    registration = launch_registration(app)
                    observed = {"registration": registration}
                    check_start_inputs(app, exe)
                    media = enrolled_media(app, target, exe, observed=observed)
                    require(private_inputs(app, pin) == inputs)

                    # The registration is optional, but a change in either
                    # direction invalidates the already selected worker argv.
                    def recheck():
                        require_settled_folders(os.listdir(app))
                        require(launch_registration(app) == registration)
                        if "store" in observed:
                            root, snapshot = observed["store"]
                            require(launch_store(app, root) == snapshot)
                        # Bind the grant and private inputs through the app lease
                        # and again in the monitor before publishing active.
                        require(inputs == private_inputs(app, pin))

                    launch(app, exe, lock, media, expected, recheck)
                marker = app/"active"
                original = marker.lstat()
                held = None
                try:
                    held = os.open(marker, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
                    require(os.path.samestat(original, os.fstat(held)))
                    ready(app, exe, starting, original)
                except Exception:
                    # Failed first start: retire only the worker just launched.
                    # Failed status or repeated start must not disrupt a live worker.
                    if starting and os.path.samestat(original, marker.lstat()):
                        service(app, "stop", lock)
                    raise
                finally:
                    if held is not None:
                        os.close(held)
            return 0
        # DSM pre-hooks are checks only. Never enqueue a status request
        # against a live monitor; still test the lease if no marker exists.
        require(service(app, "check-stopped") == 3)
        if hook in ("preupgrade", "preuninst", "postuninst"):
            locked_removal_grant(app, lock, hook, pin, target, upgrading=phase == "UPGRADE")
        elif hook in ("postinst", "postupgrade"):
            product(target, pin).close()
            require(not os.path.lexists(app/"enable"))
        else:
            require(hook == "preinst" and not os.path.lexists(app/"enable"))
        return 0
    finally:
        os.close(lock)


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4:]))
    except Exception:
        sys.exit(4)
