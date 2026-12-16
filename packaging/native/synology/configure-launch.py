#!/usr/bin/env python3
"""Grant or revoke manual start for a reviewed Happy binary. Never start or stop a service.

If authorization was interrupted before enable exists, leave Happy stopped.
Only after independently approving the current installed Happy binary,
its deployment and the sole complete private .launch-xxxxxxxx file, use
--confirm finish-staged-manual-start --grant-id DEV:INO with that file's
reviewed decimal device and inode. This grants fresh permission, not proof
of previous consent. If enable already exists use finish-manual-start only
to verify that existing grant. Never delete an ambiguous or partial file.

To decline instead, keep the stopped installation exclusive. Independently
verify the sole complete staged file and its private application directory.
Use --confirm withdraw-staged-manual-start with --grant-id and --app-id
(each DEV:INO) plus the installed binary pin. This moves that unpublished
record into package var as .withdrawn-launch-DEV-INO, never into enable.
If interrupted, preserve both locations and inspect before any retry.
"""
import argparse
from contextlib import ExitStack
import ctypes
import errno
import fcntl
import hashlib
import os
from pathlib import Path
import pwd
import re
import runpy
import stat
import struct
import subprocess
import tempfile

hooks = runpy.run_path(str(Path(__file__).with_name("lifecycle.py")))
require = hooks["require"]


class PendingGrant(ValueError):
    pass


class MaintenanceCapabilityUnavailable(ValueError):
    pass


class MaintenanceCapabilityUnconfirmed(ValueError):
    pass


def maintenance_mount_id(fd):
    # Linux UAPI statx struct: 256 bytes, 8-byte alignment. Probe the same
    # STATX_MNT_ID_UNIQUE | STATX_INO bits as the installed product's upgrade
    # reader, without accepting the legacy, reusable STATX_MNT_ID.
    statx = getattr(ctypes.CDLL(None, use_errno=True), "statx", None)
    if statx is None:
        raise MaintenanceCapabilityUnconfirmed()
    statx.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_uint, ctypes.c_void_p]
    statx.restype = ctypes.c_int
    at_empty_path, unique, ino = 0x1000, 0x4000, 0x100
    record = (ctypes.c_uint64 * 32)()
    if statx(fd, b"", at_empty_path, unique | ino, record):
        if ctypes.get_errno() == errno.ENOSYS:
            raise MaintenanceCapabilityUnavailable()
        raise MaintenanceCapabilityUnconfirmed()
    mask, = struct.unpack_from("=I", record, 0)
    inode, = struct.unpack_from("=Q", record, 0x20)
    major, minor, mount = struct.unpack_from("=IIQ", record, 0x88)
    st = os.fstat(fd)
    if not mask & ino or inode != st.st_ino or (major, minor) != (os.major(st.st_dev), os.minor(st.st_dev)):
        raise MaintenanceCapabilityUnconfirmed()
    if not mask & unique:
        raise MaintenanceCapabilityUnavailable()
    if not mount:
        raise MaintenanceCapabilityUnconfirmed()
    return mount


def check_fresh_slot(directory, own=None):
    # Do not strand an interrupted approval beside a second grant. A name
    # alone can block a fresh grant but can never authorize a staged one.
    if any(name.startswith(".launch-") and name != own for name in os.listdir(directory)):
        raise PendingGrant()


class PendingInputs:
    """Run the unchanged private-input checks before exposing the new enable file."""

    def __init__(self, app, pending):
        self.app, self.pending = app, pending

    def __truediv__(self, name):
        return self.pending if name == "enable" else self.app/name


def publish(pending, directory):
    rename = getattr(ctypes.CDLL(None, use_errno=True), "renameat2", None)
    require(rename is not None)
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    # RENAME_NOREPLACE also protects a late competing file or dangling link.
    if rename(-100, os.fsencode(pending), directory, b"enable", 1):
        raise OSError(ctypes.get_errno(), "cannot publish without replacement")


def retain_unpublished(directory, name, parent, archive):
    # Both names are relative to locked directory descriptors. Keep the
    # original file for review, never replace another withdrawal record.
    rename = getattr(ctypes.CDLL(None, use_errno=True), "renameat2", None)
    require(rename is not None)
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    if rename(directory, os.fsencode(name), parent, os.fsencode(archive), 1):
        raise OSError(ctypes.get_errno(), "cannot retain staged grant without replacement")
    os.fsync(parent)
    os.fsync(directory)


def withdraw(app, directory, pin, check_identity):
    # The package callback lock is already held. Retain the worker lease too,
    # so a concurrent launch cannot take effect between inspection and removal.
    fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
    check_identity()
    names = os.listdir(directory)
    require("active" not in names and not any(n.startswith("stopped-") for n in names))
    if "enable" in names:
        with hooks["regular"](app/"enable", {os.getuid()}, 0o600, 65) as stream:
            before = os.fstat(stream.fileno())
            require(stream.read(66) == (pin+"\n").encode("ascii"))
            check_identity()
            current = os.stat("enable", dir_fd=directory, follow_symlinks=False)
            require(os.path.samestat(before, current) and before.st_ctime_ns == current.st_ctime_ns)
            os.unlink("enable", dir_fd=directory)
    os.fsync(directory)
    check_identity()
    require("enable" not in os.listdir(directory))


def status_reply(target, app, lock, directory, pin, check_identity, approved):
    # The worker already holds the application lease. The caller holds the
    # separate callback lock, excluding any ordinary status/stop/start caller.
    marker = app/"active"
    binary = target/"bin"/"happy"
    original = binary.lstat()

    def identity(st):
        return st.st_dev, st.st_ino, st.st_ctime_ns

    with hooks["product"](target, pin) as exe, \
            hooks["regular"](app/"enable", {os.getuid()}, 0o600, 65) as grant:
        require(grant.read(66) == (pin+"\n").encode("ascii"))
        authorization = identity(os.fstat(grant.fileno()))
        hooks["folder"](marker, {os.getuid()}, 0o700)

        def review(active, name, reply):
            check_identity()
            require(identity(original) == identity(os.fstat(exe.fileno())) == identity(binary.lstat())
                    and authorization == identity(os.fstat(grant.fileno())) == identity((app/"enable").lstat())
                    and identity(active) == identity(marker.lstat())
                    and not hooks["stopped"](app, os.fstat(directory)))
            fields = ("happy-dsm-status-reply-v1", pin, identity(original), authorization,
                      identity(os.fstat(lock)), identity(os.fstat(directory)), identity(active), name, identity(reply))
            return hashlib.sha256(repr(fields).encode("ascii")).hexdigest()

        return hooks["retire_status_receipt"](marker, lock, review=review, approved=approved)


def inspect_inventory(exe, app, registration_pin):
    # Same read-only operation as preuninst UPGRADE, not a service action.
    fd = exe.fileno()
    result = subprocess.run(
        [f"/proc/self/fd/{fd}", "folders-upgrade-media-check", "--data", str(app),
         "--registration-sha256", registration_pin],
        stdin=subprocess.DEVNULL, capture_output=True, check=True, pass_fds=(fd,),
        cwd="/", timeout=20, env={"LANG": "C", "PATH": "/usr/bin:/bin", "HOME": "/nonexistent"})
    match = re.fullmatch(rb'\{"status":"verified","receipt":"([a-f0-9]{64})"\}\n', result.stdout)
    require(match and not result.stderr)
    return match[1].decode("ascii")


def configure(pin, *, revoke=False, grant_id=None, resume=False, reply=False, approved=None,
              registration_pin=None, withdrawal_app=None, first_library=None, first_maintenance=False):
    require(not first_maintenance or first_library is not None)
    require(first_library is None or not (revoke or grant_id or resume or reply or approved
                                          or registration_pin or withdrawal_app))
    declining = withdrawal_app is not None
    if declining:
        require(grant_id is not None and not (revoke or resume or reply or registration_pin or approved)
                and re.fullmatch(r"(?:0|[1-9][0-9]*):[1-9][0-9]*", withdrawal_app))
    if registration_pin is not None:
        require(not (revoke or grant_id or resume or reply or approved)
                and re.fullmatch("[a-f0-9]{64}", registration_pin))
    require(not reply or not (revoke or grant_id or resume))
    require(approved is None or reply and re.fullmatch("[a-f0-9]{64}", approved))
    finish = grant_id is not None and not (resume or declining)
    require(not resume or grant_id is not None)
    require(grant_id is None or not revoke and re.fullmatch(r"(?:0|[1-9][0-9]*):[1-9][0-9]*", grant_id))
    require(re.fullmatch("[a-f0-9]{64}", pin))
    actor = pwd.getpwnam("Happy")
    require(os.getuid() == os.geteuid() == actor.pw_uid > 0
            and os.getgid() == os.getegid() == actor.pw_gid > 0 and 0 not in os.getgroups()
            and os.environ["SYNOPKG_PKGNAME"] == "Happy" and not os.environ.get("SYNOPKG_PKG_STATUS"))
    target = Path(os.environ["SYNOPKG_PKGDEST"]).resolve(strict=True)
    var = Path(os.environ["SYNOPKG_PKGVAR"]).resolve(strict=True)
    require(re.fullmatch(r"/volume[1-9][0-9]*/@appstore/Happy", str(target))
            and re.fullmatch(r"/volume[1-9][0-9]*/@appdata/Happy", str(var)))
    app = var/"happy"
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    lock = os.open(var, flags)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        directory = os.open("happy", flags, dir_fd=lock)
        try:
            def check_identity():
                hooks["folder"](var, {actor.pw_uid})
                hooks["folder"](app, {actor.pw_uid}, 0o700)
                require(os.path.samestat(os.fstat(lock), var.lstat())
                        and os.path.samestat(os.fstat(directory), app.lstat()))

            if reply:
                check_identity()
                return status_reply(target, app, lock, directory, pin, check_identity, approved)

            def stopped():
                check_identity()
                require((revoke or finish or not os.path.lexists(app/"enable"))
                        and hooks["service"](app, "check-stopped") == 3)

            stopped()
            if revoke:
                binary = target/"bin"/"happy"
                original = binary.lstat()
                with hooks["product"](target, pin) as exe:
                    require(os.path.samestat(original, os.fstat(exe.fileno())))

                    def current_install():
                        check_identity()
                        current = binary.lstat()
                        require(os.path.samestat(original, current) and current.st_ctime_ns == original.st_ctime_ns)

                    withdraw(app, directory, pin, current_install)
                return
            fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with ExitStack() as scope:
                def stamp(info):
                    return info.st_dev, info.st_ino, info.st_ctime_ns, info.st_size

                def entry(name):
                    try:
                        return stamp(os.stat(name, dir_fd=directory, follow_symlinks=False))
                    except FileNotFoundError:
                        return None

                # Never synthesize a missing legacy lock or silently accept a
                # change from registered to unregistered during the checks.
                state = entry("state.json.lock")
                require(grant_id is None or state is not None)
                if state is not None:
                    meta = os.stat("state.json.lock", dir_fd=directory, follow_symlinks=False)
                    require(stamp(meta) == state and stat.S_ISREG(meta.st_mode) and meta.st_size == 0
                            and stat.S_IMODE(meta.st_mode) == 0o600 and meta.st_uid == actor.pw_uid
                            and meta.st_nlink == 1)
                    fd = os.open("state.json.lock", os.O_NOFOLLOW | os.O_NONBLOCK | os.O_RDONLY, dir_fd=directory)
                    scope.callback(os.close, fd)
                    require(stamp(os.fstat(fd)) == state)
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                registration = entry("file-folders-enrolled-v1.json")

                def unchanged():
                    check_identity()
                    names = os.listdir(directory)
                    if not declining and registration_pin is None:
                        hooks["require_settled_folders"](names)
                    if finish and any(n.startswith(".launch-") for n in names):
                        raise PendingGrant()
                    require("active" not in names and not any(n.startswith("stopped-") for n in names)
                            and entry("state.json.lock") == state
                            and entry("file-folders-enrolled-v1.json") == registration)

                unchanged()
                exe = scope.enter_context(hooks["product"](target, pin))
                binary = stamp(os.fstat(exe.fileno()))
                if first_library is not None:
                    require(state is not None and registration is None)
                    root = hooks["library_root"](first_library, app, target)
                    media = os.open(root, flags)
                    scope.callback(os.close, media)

                    def mounted(fd):
                        with open(f"/proc/self/fdinfo/{fd}", "rb") as info:
                            ids = re.findall(rb"(?m)^mnt_id:[ \t]+([1-9][0-9]{0,19})$", info.read(4097))
                        require(len(ids) == 1)
                        return stamp(os.fstat(fd)), ids[0]

                    expected = mounted(media)

                    def observe_destination():
                        unchanged()
                        check_fresh_slot(directory)
                        require(entry("enable") is None and entry("state.json.lock") == stamp(os.fstat(fd))
                                and stamp((target/"bin"/"happy").lstat()) == binary == stamp(os.fstat(exe.fileno()))
                                and not any(entry(name) is not None for name in
                                            ("access-token", "state.json.identity-pending", "private-folders-v1", "private-files-v1")))
                        owner_inputs = []
                        for name, limit in (("state.json", 8 << 20), ("state.json.identity-required", 128)):
                            with hooks["regular"](app/name, {actor.pw_uid}, 0o600, limit) as item:
                                observed = stamp(os.fstat(item.fileno()))
                                require(entry(name) == observed and observed[-1] > 0)
                                if name.endswith(".identity-required"):
                                    require(item.read(limit+1) == b"happy-identity-required-v1\n")
                                owner_inputs.append(observed)
                        require(hooks["library_root"](first_library, app, target) == root)
                        hooks["check_media_mount"](app, root)
                        selected = os.open(root, flags)
                        try:
                            require(mounted(media) == mounted(selected) == expected)
                            capability = None
                            if first_maintenance:
                                capability = maintenance_mount_id(media)
                                if maintenance_mount_id(selected) != capability:
                                    raise MaintenanceCapabilityUnconfirmed()
                            try:
                                os.stat("private-files-v1", dir_fd=selected, follow_symlinks=False)
                            except FileNotFoundError:
                                pass
                            else:
                                require(False)
                        finally:
                            os.close(selected)
                        return tuple(owner_inputs), capability

                    first = observe_destination()
                    last = observe_destination()
                    if first[1] != last[1]:
                        raise MaintenanceCapabilityUnconfirmed()
                    require(last == first)
                    return
                if registration_pin is not None:
                    require(state is not None and registration is not None)

                    def same_source():
                        unchanged()
                        check_fresh_slot(directory)
                        require(entry("enable") is None and entry("state.json.lock") == stamp(os.fstat(fd))
                                and stamp((target/"bin"/"happy").lstat()) == binary == stamp(os.fstat(exe.fileno())))
                        return (hooks["launch_registration"](app), entry("state.json"),
                                entry("state.json.identity-required"))

                    binding, current, marker = same_source()
                    require(binding and binding[0] == registration and binding[1].hex() == registration_pin
                            and current and marker)
                    observed = {"registration": binding}
                    require(hooks["enrolled_media"](app, target, exe, observed=observed))
                    root, prior = observed["store"]
                    receipt = inspect_inventory(exe, app, registration_pin)
                    require(hooks["launch_store"](app, root) == prior
                            and same_source() == (binding, current, marker))
                    return receipt
                dispatched = False
                if resume or declining:
                    # Both choices require an independently reviewed,
                    # complete, unique unpublished file.
                    candidates = [n for n in os.listdir(directory) if n.startswith(".launch-")]
                    require(len(candidates) == 1 and re.fullmatch(r"\.launch-[a-z0-9_]{8}", candidates[0]))
                    pending = Path(f"/proc/self/fd/{directory}")/candidates[0]
                    grant = scope.enter_context(hooks["regular"](pending, {actor.pw_uid}, 0o600, 65))
                    grant_fd = grant.fileno()
                    staged = stamp(os.fstat(grant_fd))
                    require(grant_id == f"{staged[0]}:{staged[1]}")
                    require(grant.read(66) == (pin+"\n").encode("ascii"))
                    os.fsync(grant_fd)
                    if declining:
                        archive = ".withdrawn-launch-"+grant_id.replace(":", "-")

                        def check_withdrawal():
                            unchanged()
                            app_info = os.fstat(directory)
                            require(withdrawal_app == f"{app_info.st_dev}:{app_info.st_ino}"
                                    and entry("enable") is None and entry("state.json.lock") == stamp(os.fstat(fd))
                                    and stamp((target/"bin"/"happy").lstat()) == binary == stamp(os.fstat(exe.fileno())))

                        check_withdrawal()
                        check_fresh_slot(directory, pending.name)
                        require(entry(pending.name) == staged == stamp(os.fstat(grant_fd)))
                        retain_unpublished(directory, pending.name, lock, archive)
                        check_withdrawal()
                        check_fresh_slot(directory)
                        held = os.fstat(grant_fd)
                        require(os.path.samestat(held, os.stat(archive, dir_fd=lock, follow_symlinks=False))
                                and held.st_nlink == 1 and stat.S_IMODE(held.st_mode) == 0o600
                                and held.st_uid == actor.pw_uid and held.st_size == 65
                                and os.pread(grant_fd, 66, 0) == (pin+"\n").encode("ascii"))
                        return archive
                    inputs = PendingInputs(app, pending)
                elif finish:
                    grant = scope.enter_context(hooks["regular"](app/"enable", {actor.pw_uid}, 0o600, 65))
                    existing = stamp(os.fstat(grant.fileno()))
                    require(grant_id == f"{existing[0]}:{existing[1]}")
                    require(grant.read(66) == (pin+"\n").encode("ascii"))
                    inputs = app
                else:
                    check_fresh_slot(directory)
                    # Publish from the same locked directory: if the process
                    # exits after rename, no empty staging directory can remain
                    # alongside enable and block the strict backup roster.
                    grant_fd, name = tempfile.mkstemp(prefix=".launch-", dir=f"/proc/self/fd/{directory}")
                    scope.callback(os.close, grant_fd)
                    pending = Path(name)

                    def discard_own_pending():
                        if dispatched:
                            return
                        try:
                            current = pending.lstat()
                        except FileNotFoundError:
                            return
                        require(os.path.samestat(current, os.fstat(grant_fd)) and current.st_nlink == 1)
                        pending.unlink()

                    scope.callback(discard_own_pending)
                    os.fchmod(grant_fd, 0o600)
                    content = (pin+"\n").encode("ascii")
                    require(os.write(grant_fd, content) == len(content))
                    os.fsync(grant_fd)
                    staged = stamp(os.fstat(grant_fd))
                    inputs = PendingInputs(app, pending)
                snapshot = hooks["private_inputs"](inputs, pin)
                hooks["check_start_inputs"](app, exe)
                observed = {"registration": hooks["launch_registration"](app)}
                hooks["enrolled_media"](app, target, exe, observed=observed, maintenance=scope)

                def reviewed(*, published=None):
                    unchanged()
                    with hooks["product"](target, pin) as current:
                        require(stamp(os.fstat(current.fileno())) == binary)
                    if published is None:
                        require(hooks["private_inputs"](inputs, pin) == snapshot)
                    else:
                        # Only the grant's ctime may change on rename. Reopen
                        # enable and check the pinned bytes and original fd.
                        require(published[:2] == staged[:2] and published[3] == staged[3])
                        require(hooks["private_inputs"](app, pin) == [published, *snapshot[1:]])
                    if resume and published is None:
                        require(entry("enable") is None and entry(pending.name) == staged
                                and [n for n in os.listdir(directory) if n.startswith(".launch-")] == candidates)
                    # Every authorization depends on the same registered disk
                    # and catalog that passed the pinned product's checks.
                    require(hooks["launch_registration"](app) == observed["registration"])
                    if "store" in observed:
                        root, prior = observed["store"]
                        require(hooks["launch_store"](app, root) == prior)
                    if finish:
                        require(entry("enable") == existing)
                    if published is not None:
                        require(entry("enable") == published == stamp(os.fstat(grant_fd))
                                and not any(n.startswith(".launch-") for n in os.listdir(directory)))
                    unchanged()

                reviewed()
                if finish:
                    os.fsync(grant.fileno())
                    os.fsync(directory)
                    reviewed()
                    return
                if not resume:
                    check_fresh_slot(directory, pending.name)
                require(stamp(pending.lstat()) == staged)
                publish(pending, directory)
                dispatched = True
                published = stamp(os.fstat(grant_fd))
                os.fsync(directory)
                reviewed(published=published)
        finally:
            os.close(directory)
    finally:
        os.close(lock)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--binary-sha256", action="append", required=True, help="approved installed Happy ELF digest")
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--check-first-library", metavar="MEDIA_ROOT", action="append",
                       help="read-only check of a first library destination; not enrollment or permission")
    modes.add_argument("--confirm", action="append", choices=["allow-manual-start", "revoke-manual-start",
                                                             "finish-manual-start", "finish-staged-manual-start",
                                                             "inspect-status-reply", "retire-status-reply",
                                                             "withdraw-staged-manual-start", "inspect-stopped-library"])
    parser.add_argument("--check-maintenance-capability", action="count", default=0,
                        help="with --check-first-library only: probe unique Linux mount IDs for backup/upgrade")
    parser.add_argument("--registration-sha256", action="append",
                        help="inspect-stopped-library only: independently approved current external registration; "
                             "no grant or pending permission. Verifies index and inventory, not file content, "
                             "an empty library or permission to restore.")
    parser.add_argument("--status-sha256", action="append", help="reviewed interrupted status reply; retire only")
    parser.add_argument("--grant-id", action="append", help="reviewed enable or sole staged .launch-* DEV:INO; finish or withdrawal")
    parser.add_argument("--app-id", action="append", help="withdrawal only: reviewed happy directory DEV:INO")
    args = parser.parse_args(argv)
    if args.check_maintenance_capability > int(args.check_first_library is not None):
        parser.error("supply --check-maintenance-capability at most once and only with --check-first-library")
    if args.check_first_library is not None:
        if len(args.binary_sha256) != 1 or len(args.check_first_library) != 1 or any(
                item is not None for item in (args.registration_sha256, args.status_sha256, args.grant_id, args.app_id)):
            parser.error("supply one installed binary pin and one first library destination only")
        try:
            configure(args.binary_sha256[0], first_library=args.check_first_library[0],
                      first_maintenance=bool(args.check_maintenance_capability))
        except MaintenanceCapabilityUnavailable:
            parser.exit(1, "external-library-unique-mount-id-unavailable: the selected host/mount did not provide "
                           "the unique Linux mount ID required for paired backup and managed upgrade.\n")
        except MaintenanceCapabilityUnconfirmed:
            parser.exit(1, "external-library-maintenance-capability-unconfirmed: could not verify the selected "
                           "mount's unique Linux ID. This is not a kernel compatibility result.\n")
        except (OSError, KeyError, ValueError, TypeError):
            parser.exit(1, "First library path not confirmed. Keep Happy stopped and check the selected destination.\n")
        print("first-library-path-checked no-approval-or-reservation")
        if args.check_maintenance_capability:
            print("external-library-unique-mount-id-available no-maintenance-approval")
        return
    if len(args.binary_sha256) != 1 or len(args.confirm) != 1:
        parser.error("supply each grant argument exactly once")
    revoke = args.confirm[0] == "revoke-manual-start"
    finish = args.confirm[0] == "finish-manual-start"
    resume = args.confirm[0] == "finish-staged-manual-start"
    declining = args.confirm[0] == "withdraw-staged-manual-start"
    if len(args.grant_id or []) != int(finish or resume or declining):
        parser.error("finish or withdrawal requires one --grant-id DEV:INO")
    if len(args.app_id or []) != int(declining):
        parser.error("only withdrawal requires one --app-id DEV:INO")
    retire = args.confirm[0] == "retire-status-reply"
    if len(args.status_sha256 or []) != int(retire):
        parser.error("only retire-status-reply requires one --status-sha256")
    inspect = args.confirm[0] == "inspect-stopped-library"
    if len(args.registration_sha256 or []) != int(inspect):
        parser.error("only inspect-stopped-library requires one --registration-sha256")
    if declining:
        try:
            archive = configure(args.binary_sha256[0], grant_id=args.grant_id[0], withdrawal_app=args.app_id[0])
        except (OSError, KeyError, ValueError, TypeError):
            parser.exit(1, "Withdrawal unconfirmed. Keep Happy stopped; inspect the staged and withdrawn records.\n")
        print("Staged permission withdrawn without activation. Retained in package var:", archive)
        return
    if inspect:
        try:
            digest = configure(args.binary_sha256[0], registration_pin=args.registration_sha256[0])
        except (OSError, KeyError, ValueError, TypeError, RecursionError, subprocess.SubprocessError):
            parser.exit(1, "Current stopped library not confirmed. Keep Happy stopped.\n")
        print("stopped-library-inventory "+digest)
        return
    if retire or args.confirm[0] == "inspect-status-reply":
        try:
            digest = configure(args.binary_sha256[0], reply=True, approved=args.status_sha256[0] if retire else None)
        except (OSError, KeyError, ValueError, TypeError):
            parser.exit(1, "Status reply not confirmed. Check the current callback and package state.\n")
        print("Reply retired. Check package status separately." if retire else "status-reply "+digest)
        return
    try:
        configure(args.binary_sha256[0], revoke=revoke, grant_id=args.grant_id[0] if finish or resume else None, resume=resume)
    except PendingGrant:
        if finish:
            parser.exit(1, "Existing grant not confirmed. Keep Happy stopped and preserve enable "
                           "and all pending files for independent review.\n")
        parser.exit(1, "Pending grant found. Keep Happy stopped and preserve the files. "
                       "Only after independent review of a single complete staged grant, "
                       "use finish-staged-manual-start with its approved --grant-id.\n")
    except (OSError, KeyError, ValueError, TypeError, RecursionError, subprocess.SubprocessError):
        parser.exit(1, "Manual authorization change not confirmed. Keep Happy stopped. "
                       "The grant may already be present; inspect the current package and enable before retrying.\n")
    if finish:
        print("Confirmed existing manual start grant. Happy was not started.")
        return
    print("Manual start is not authorized." if revoke else "Manual start granted. Happy was not started.")


if __name__ == "__main__":
    os.umask(0o077)
    main()
